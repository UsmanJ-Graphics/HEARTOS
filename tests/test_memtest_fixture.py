#!/usr/bin/env python3
"""Host-side tests for the HeartOS Win64 compatibility stubs and MEMTEST.EXE.

Runs the REAL stub bytes produced by kernel/process/winapi_compat.cpp and the REAL
fixture produced by scripts/build_memory_api_pe64.py inside a Unicorn x86-64
emulator. `int 0x80` is answered by a small model of kernel/syscall/syscall.cpp
(argument registers, length limits, writable-buffer check, error codes).

This is NOT a substitute for booting HeartOS in QEMU; it checks calling-convention
and stub logic, which is where the "ReadFile -> exit code 5" bug lived.

Requires: pip install unicorn ; g++ ; (optional) HEARTOS_WINAPI_INCLUDE=<dir containing
the real winapi_compat.hpp>. Without it a stand-in header in tests/standin_include is used.

Run:  python3 tests/test_memtest_fixture.py -v
"""
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

try:
    from unicorn import (Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_INTR, UC_PROT_ALL,
                         UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UcError)
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                                   UC_X86_REG_RDX, UC_X86_REG_RDI, UC_X86_REG_RSI,
                                   UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP,
                                   UC_X86_REG_RIP)
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGE_BASE = 0x140000000
STUB_PAGE = IMAGE_BASE + 0x3000          # stub page directly after the 0x3000-byte image
COMMAND_LINE_PAGE = STUB_PAGE + 0x1000   # matches the loader's adjacent layout
STACK_LOW, STACK_TOP = 0x40006000, 0x40008000
USER_HEAP_BASE = 0x7000000000            # process.cpp: first allocation has a NON-ZERO upper dword
FIRST_FD = 3                              # Process::FIRST_FILE_DESCRIPTOR (adjust to your value)
SENTINEL = 0x800                          # where direct stub calls return to (hlt)

EINVAL, EFAULT, EBADF, ENOSYS = -22, -14, -9, -38
SYS_WRITE, SYS_EXIT, SYS_OPEN, SYS_READ, SYS_SEEK, SYS_CLOSE, SYS_ALLOC, SYS_FREE = 1, 2, 7, 8, 10, 0x0B, 0x25, 0x26
SYS_GET_FILE_SIZE = 39                    # HEARTOS_SYSCALL_GET_FILE_SIZE
SYS_SEEK_EX = 40                           # HEARTOS_SYSCALL_SEEK_FILE_EX
SYS_SEEK_EX_POINTER_MODE = 0x53465058      # Win64 SetFilePointerEx mode tag
SYS_GET_PATH_KIND = 41                     # HEARTOS_SYSCALL_GET_PATH_KIND
SYS_GET_TICKS = 0                          # HEARTOS_SYSCALL_GET_TICKS
SYS_GET_FILE_TYPE = 42                     # HEARTOS_SYSCALL_GET_FILE_TYPE
SYS_GET_PROCESS_ID = 43                    # HEARTOS_SYSCALL_GET_PROCESS_ID
SYS_GET_THREAD_ID = 44                     # HEARTOS_SYSCALL_GET_THREAD_ID
SYS_SLEEP_TICKS = 45                       # HEARTOS_SYSCALL_SLEEP_TICKS
SYS_GET_FILE_SIZE_LOW = 46                 # HEARTOS_SYSCALL_GET_FILE_SIZE_LOW
SYS_GET_LAST_ERROR = 47                    # HEARTOS_SYSCALL_GET_LAST_ERROR
SYS_SET_LAST_ERROR = 48                    # HEARTOS_SYSCALL_SET_LAST_ERROR
SYS_QUERY_PERFORMANCE = 49                 # HEARTOS_SYSCALL_QUERY_PERFORMANCE
MAX_FILE_IO_LENGTH = 256
HELLO_TXT = b"HeartOS disk-backed FAT32 read works.\r\n" * 16


class GuestKernel:
    """Tiny model of heartos_syscall_dispatch for the syscalls the stubs use."""

    def __init__(self, uc, files):
        self.uc, self.files = uc, files
        self.out = bytearray()
        self.exit_code = None
        self.syscalls = []              # (number, args) log
        self.open_fds = {}
        self.heap = {}                  # base -> size
        self.next_heap = USER_HEAP_BASE
        self.ticks = 1234
        self.process_id = 7
        self.thread_id = 11
        self.last_error = 0

    def _cstr(self, addr):
        s = bytearray()
        while True:
            c = bytes(self.uc.mem_read(addr + len(s), 1))
            if c == b"\0":
                return s.decode()
            s += c

    def _writable(self, addr, n):
        # Probe by write-back; mirrors Memory::Virtual::user_range_writable.
        try:
            if n:
                data = bytes(self.uc.mem_read(addr, n))
                self.uc.mem_write(addr, data)
            return True
        except UcError:
            return False

    def on_int(self, uc, intno, _):
        if intno != 0x80:
            raise RuntimeError(f"unexpected interrupt {intno:#x}")
        rax = uc.reg_read(UC_X86_REG_RAX)
        a1, a2, a3 = (uc.reg_read(r) for r in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX))
        a4 = uc.reg_read(UC_X86_REG_RBX)
        a5 = uc.reg_read(UC_X86_REG_R8)
        self.syscalls.append((rax, (a1, a2, a3)))
        ret = ENOSYS & 0xFFFFFFFFFFFFFFFF

        def neg(v):
            return v & 0xFFFFFFFFFFFFFFFF

        if rax == SYS_GET_TICKS:
            ret = self.ticks
        elif rax == SYS_GET_PROCESS_ID:
            ret = self.process_id
        elif rax == SYS_GET_THREAD_ID:
            ret = self.thread_id
        elif rax == SYS_GET_LAST_ERROR:
            ret = self.last_error
        elif rax == SYS_SET_LAST_ERROR:
            self.last_error = a1 & 0xFFFFFFFF
            ret = 0
        elif rax == SYS_QUERY_PERFORMANCE:
            if a2 > 1:
                ret = neg(EINVAL)
            elif not a1 or not self._writable(a1, 8):
                ret = neg(EFAULT)
            else:
                value = 100 if a2 == 1 else self.ticks
                uc.mem_write(a1, struct.pack("<Q", value))
                ret = 0
        elif rax == SYS_SLEEP_TICKS:
            self.ticks += a1
            ret = 0
        elif rax == SYS_GET_FILE_TYPE:
            if a1 == 1:
                ret = 2
            elif a1 in self.open_fds:
                ret = 1
            else:
                ret = neg(EBADF)
        elif rax == SYS_WRITE:
            if a2 > 256:
                ret = neg(EINVAL)
            else:
                try:
                    self.out += bytes(uc.mem_read(a1, a2)); ret = a2
                except UcError:
                    ret = neg(EFAULT)
        elif rax == SYS_EXIT:
            self.exit_code = a1 & 0xFFFFFFFF
            uc.emu_stop(); return
        elif rax == SYS_ALLOC:
            size = (a1 + 0xFFF) & ~0xFFF
            if a1 == 0 or a1 > 0x1000000 or len(self.heap) >= 64:
                ret = 0
            else:
                base = self.next_heap
                uc.mem_map(base, size, UC_PROT_READ | UC_PROT_WRITE)   # zero-filled
                self.heap[base] = size; self.next_heap += size; ret = base
        elif rax == SYS_FREE:
            if a1 in self.heap:
                uc.mem_unmap(a1, self.heap.pop(a1)); ret = 1
            else:
                ret = 0
        elif rax == SYS_OPEN:
            try:
                path = self._cstr(a1).upper() if a1 else None
            except UcError:
                path = None
            if path is None or path == "":
                ret = neg(EFAULT)
            elif not path.startswith("/"):
                ret = neg(EINVAL)
            elif path == "/EACCES":
                ret = neg(-13)          # EACCES
            elif path == "/EIO":
                ret = neg(-5)           # EIO
            elif path == "/ENOSPC":
                ret = neg(-28)          # ENOSPC
            elif len(self.open_fds) >= 8:
                ret = neg(-24)          # EMFILE
            elif path in self.files and a2 & 1:
                fd = FIRST_FD + len(self.open_fds)
                while fd in self.open_fds:
                    fd += 1
                self.open_fds[fd] = [path, 0]; ret = fd
            else:
                ret = neg(-2)           # ENOENT
        elif rax == SYS_READ:           # mirrors Syscall::READ_FILE dispatch
            if a1 > 0xFFFFFFFF or a3 > MAX_FILE_IO_LENGTH:
                ret = neg(EINVAL)
            elif a3 and not self._writable(a2, a3):
                ret = neg(EFAULT)
            elif a1 not in self.open_fds:
                ret = neg(EBADF)
            else:
                ent = self.open_fds[a1]; data = self.files[ent[0]][ent[1]:ent[1] + a3]
                ent[1] += len(data); uc.mem_write(a2, data) if data else None; ret = len(data)
        elif rax == SYS_SEEK:
            if a1 not in self.open_fds:
                ret = neg(EBADF)
            elif a2 > len(self.files[self.open_fds[a1][0]]):
                ret = neg(EINVAL)
            else:
                self.open_fds[a1][1] = a2; ret = 0
        elif rax == SYS_SEEK_EX:
            if a1 > 0xFFFFFFFF:
                ret = neg(EINVAL)
            elif a1 not in self.open_fds:
                ret = neg(EBADF)
            else:
                entry = self.open_fds[a1]
                file_size = len(self.files[entry[0]])
                if a5 == SYS_SEEK_EX_POINTER_MODE:
                    try:
                        signed_offset = struct.unpack(
                            "<q", bytes(uc.mem_read(a2, 8)))[0]
                    except UcError:
                        signed_offset = None
                        ret = neg(EFAULT)
                    if signed_offset is not None and a4 and not self._writable(a4, 8):
                        signed_offset = None
                        ret = neg(EFAULT)
                else:
                    signed_offset = struct.unpack("<q", struct.pack("<Q", a2))[0]
                if a3 == 0:
                    base = 0
                elif a3 == 1:
                    base = entry[1]
                elif a3 == 2:
                    base = file_size
                else:
                    ret = neg(EINVAL)
                    base = None
                if base is not None and signed_offset is not None:
                    target = base + signed_offset
                    if not 0 <= target <= 0xFFFFFFFF:
                        ret = neg(EINVAL)
                    else:
                        entry[1] = target
                        ret = target
                        if a5 == SYS_SEEK_EX_POINTER_MODE and a4:
                            uc.mem_write(a4, struct.pack("<q", target))
        elif rax == SYS_GET_FILE_SIZE:  # mirrors Syscall::GET_FILE_SIZE dispatch
            if a1 > 0xFFFFFFFF:
                ret = neg(EINVAL)
            elif not a2 or not self._writable(a2, 8):
                ret = neg(EFAULT)
            elif a1 not in self.open_fds:
                ret = neg(EBADF)
            else:
                uc.mem_write(a2, struct.pack("<q", len(self.files[self.open_fds[a1][0]])))
                ret = 0
        elif rax == SYS_GET_FILE_SIZE_LOW:
            if a1 > 0xFFFFFFFF:
                ret = neg(EINVAL)
            elif a1 not in self.open_fds:
                ret = neg(EBADF)
            elif a2 and not self._writable(a2, 4):
                ret = neg(EFAULT)
            else:
                size = len(self.files[self.open_fds[a1][0]])
                if a2:
                    uc.mem_write(a2, struct.pack("<I", size >> 32))
                ret = size & 0xFFFFFFFF
        elif rax == SYS_GET_PATH_KIND:
            try:
                path = self._cstr(a1).upper() if a1 else None
            except UcError:
                path = None
            if path is None or path == "":
                ret = neg(EFAULT)
            elif not path.startswith("/"):
                ret = neg(EINVAL)
            elif path in self.files:
                ret = 1  # VFS::PathKind::File
            elif any(name.startswith(path.rstrip("/") + "/") for name in self.files):
                ret = 2  # VFS::PathKind::Directory
            else:
                ret = neg(-2)
        elif rax == SYS_CLOSE:
            if a1 > 0xFFFFFFFF:
                ret = neg(EINVAL)
            else:
                ret = 0 if self.open_fds.pop(a1, None) is not None else neg(EBADF)
        uc.reg_write(UC_X86_REG_RAX, ret)


def _compile_stub_dump(workdir):
    includes = ["-I", str(ROOT / "kernel" / "process")]
    if os.environ.get("HEARTOS_WINAPI_INCLUDE"):
        includes = ["-I", os.environ["HEARTOS_WINAPI_INCLUDE"]] + includes
    exe = workdir / "stub_dump"
    subprocess.run(["g++", "-std=c++17", *includes, str(ROOT / "tests" / "winapi_stub_dump.cpp"),
                    str(ROOT / "kernel" / "process" / "winapi_compat.cpp"), "-o", str(exe)], check=True)
    return exe


def _run_stub_dump(exe, workdir, module_path="/MEMTEST.EXE",
                   command_line_path="/MEMTEST.EXE", arguments=""):
    stubs = workdir / "stubs.bin"
    offsets = workdir / "offsets.json"
    command_line = workdir / "command_line.bin"
    subprocess.run([str(exe), str(stubs), str(offsets), str(command_line),
                    module_path, command_line_path, arguments,
                    str(STUB_PAGE), str(COMMAND_LINE_PAGE)], check=True)
    return (stubs.read_bytes(), json.loads(offsets.read_text()),
            command_line.read_bytes())


def _build_fixture(workdir, name="MEMTEST.EXE", hello=None,
                   expect_command_line=None, error_suite=False):
    out = workdir / name
    cmd = [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"), str(out)]
    if error_suite:
        cmd += ["--error-suite"]
    else:
        if hello is not None:
            hello_path = workdir / (name + ".hello.txt")
            hello_path.write_bytes(hello)
            cmd += ["--hello-file", str(hello_path)]
        if expect_command_line is not None:
            cmd += ["--expect-command-line", expect_command_line]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    return bytearray(out.read_bytes())


def _expected_command_line(module_path, arguments):
    text = module_path
    if text.startswith("/"):
        text = "C:" + text
    text = text.replace("/", "\\")
    if " " in module_path or "\t" in module_path:
        text = '"' + text + '"'
    if arguments:
        text += " " + arguments
    return text


def _imports(pe):
    """Return [(iat_rva, name)] for each import descriptor in the fixture."""
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    opt = pe_off + 24
    imp_rva = struct.unpack_from("<I", pe, opt + 112 + 8)[0]
    result, descriptor = [], 0
    while True:
        desc_off = 0xA00 + (imp_rva - 0x2000) + descriptor * 20
        ilt, _, _, module_name, iat = struct.unpack_from("<IIIII", pe, desc_off)
        if not any((ilt, module_name, iat)):
            return result
        i = 0
        while True:
            thunk = struct.unpack_from("<Q", pe, 0xA00 + ilt - 0x2000 + i * 8)[0]
            if not thunk:
                break
            name_off = 0xA00 + thunk - 0x2000 + 2
            name = pe[name_off:pe.index(b"\0", name_off)].decode()
            result.append((iat + i * 8, name)); i += 1
        descriptor += 1


class Env:
    """Emulated process: PE image + stub page + user stack, wired like the HeartOS PE loader."""

    def __init__(self, pe, stubs, offsets, files=None, command_line_page=b""):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.stubs, self.off = stubs, offsets
        self.k = GuestKernel(self.uc, files if files is not None else {"/HELLO.TXT": HELLO_TXT})
        uc = self.uc
        uc.mem_map(IMAGE_BASE, 0x3000, UC_PROT_ALL)            # image (loader sets finer perms)
        uc.mem_write(IMAGE_BASE, bytes(pe[:0x200]))
        uc.mem_write(IMAGE_BASE + 0x1000, bytes(pe[0x200:0xA00]))
        uc.mem_write(IMAGE_BASE + 0x2000, bytes(pe[0xA00:0x1000]))
        uc.mem_map(STUB_PAGE, 0x1000, UC_PROT_ALL)
        uc.mem_write(STUB_PAGE, stubs)
        uc.mem_map(COMMAND_LINE_PAGE, 0x1000, UC_PROT_READ)
        uc.mem_write(COMMAND_LINE_PAGE, command_line_page)
        uc.mem_map(STACK_LOW, STACK_TOP - STACK_LOW, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(0, 0x1000, UC_PROT_ALL); uc.mem_write(SENTINEL, b"\xF4")  # hlt sentinel
        by_name = {"ExitProcess": "ExitProcess", "GetStdHandle": "GetStdHandle", "WriteFile": "WriteFile",
                   "VirtualAlloc": "VirtualAlloc", "VirtualFree": "VirtualFree",
                   "GetProcessHeap": "GetProcessHeap", "HeapAlloc": "HeapAlloc", "HeapFree": "HeapFree",
                   "CreateFileA": "CreateFileA", "ReadFile": "ReadFile", "CloseHandle": "CloseHandle"}
        by_name["SetFilePointer"] = "SetFilePointer"
        by_name["SetFilePointerEx"] = "SetFilePointerEx"
        by_name["GetFileSizeEx"] = "GetFileSizeEx"
        by_name["GetFileAttributesA"] = "GetFileAttributesA"
        by_name["GetFileAttributesW"] = "GetFileAttributesW"
        by_name["GetCommandLineA"] = "GetCommandLineA"
        by_name["GetCommandLineW"] = "GetCommandLineW"
        by_name["GetTickCount64"] = "GetTickCount64"
        by_name["GetFileType"] = "GetFileType"
        by_name["GetCurrentProcessId"] = "GetCurrentProcessId"
        by_name["GetCurrentProcess"] = "GetCurrentProcess"
        by_name["GetCurrentThreadId"] = "GetCurrentThreadId"
        by_name["Sleep"] = "Sleep"
        by_name["GetFileSize"] = "GetFileSize"
        by_name["GetLastError"] = "GetLastError"
        by_name["SetLastError"] = "SetLastError"
        by_name["GetTickCount"] = "GetTickCount"
        by_name["QueryPerformanceCounter"] = "QueryPerformanceCounter"
        by_name["QueryPerformanceFrequency"] = "QueryPerformanceFrequency"
        for name in ("memcpy", "memmove", "memset", "memcmp", "strlen",
                     "strcmp", "strcpy", "malloc", "free"):
            by_name[name] = name
        by_name["GetModuleHandleA"] = "GetModuleHandleA"
        by_name["GetModuleHandleW"] = "GetModuleHandleW"
        by_name["GetModuleFileNameA"] = "GetModuleFileNameA"
        by_name["GetModuleFileNameW"] = "GetModuleFileNameW"
        for iat_rva, name in _imports(pe):
            uc.mem_write(IMAGE_BASE + iat_rva, struct.pack("<Q", STUB_PAGE + offsets[by_name[name]]))
        uc.hook_add(UC_HOOK_INTR, self.k.on_int)

    def run_program(self):
        ret = STUB_PAGE + self.off["ReturnToExit"]
        rsp = STACK_TOP - 8
        self.uc.mem_write(rsp, struct.pack("<Q", ret))
        self.uc.reg_write(UC_X86_REG_RSP, rsp)
        try:
            self.uc.emu_start(IMAGE_BASE + 0x1000, 0, count=20000)
        except UcError as e:
            return ("fault", str(e), self.uc.reg_read(UC_X86_REG_RIP))
        return ("exit", self.k.exit_code)

    def call_stub(self, name, rcx=0, rdx=0, r8=0, r9=0, stack_args=(), dirty_slot=None):
        """Call a stub like a Win64 caller would: 32-byte shadow space, args 5+ at [rsp+0x28]...
        `dirty_slot`: pre-fill the 5th-arg slot (qword) before the call."""
        uc = self.uc
        frame = 0x40007E00
        uc.mem_write(frame, b"\xCC" * 0x80)
        uc.mem_write(frame, struct.pack("<Q", SENTINEL))           # return address
        for i, v in enumerate(stack_args):
            uc.mem_write(frame + 0x28 + 8 * i, struct.pack("<Q", v))
        if dirty_slot is not None:
            uc.mem_write(frame + 0x28, struct.pack("<Q", dirty_slot))
        for reg, v in ((UC_X86_REG_RCX, rcx), (UC_X86_REG_RDX, rdx), (UC_X86_REG_R8, r8), (UC_X86_REG_R9, r9)):
            uc.reg_write(reg, v)
        uc.reg_write(UC_X86_REG_RDI, 0x1111); uc.reg_write(UC_X86_REG_RSI, 0x2222)
        uc.reg_write(UC_X86_REG_RBX, 0x3333)
        uc.reg_write(UC_X86_REG_RSP, frame)
        uc.emu_start(STUB_PAGE + self.off[name], SENTINEL)
        return (uc.reg_read(UC_X86_REG_RAX), uc.reg_read(UC_X86_REG_RDI), uc.reg_read(UC_X86_REG_RSI),
                uc.reg_read(UC_X86_REG_RSP))


@unittest.skipUnless(HAVE_UNICORN, "pip install unicorn")
class MemtestAndStubTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="heartos_test_"))
        cls.stub_dump = _compile_stub_dump(cls.tmp)
        cls.stubs, cls.off, cls.command_line_page = _run_stub_dump(
            cls.stub_dump, cls.tmp)
        cls.pe = _build_fixture(cls.tmp,
                                expect_command_line=r"C:\MEMTEST.EXE")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def env(self, pe=None, files=None, command_line_page=None):
        return Env(pe if pe is not None else self.pe, self.stubs, self.off, files,
                   self.command_line_page if command_line_page is None
                   else command_line_page)

    def _command_line_env(self, command_line_path, arguments,
                          module_path="/MEMTEST.EXE", expected=None,
                          name="MEMTEST_CMDLINE.EXE"):
        if expected is None:
            expected = _expected_command_line(command_line_path, arguments)
        stubs, offsets, page = _run_stub_dump(
            self.stub_dump, self.tmp, module_path, command_line_path, arguments)
        pe = _build_fixture(self.tmp, name, expect_command_line=expected)
        return Env(pe, stubs, offsets, command_line_page=page)

    # ---- end-to-end ---------------------------------------------------------------------
    def test_memtest_exits_zero_and_prints_success(self):
        e = self.env()
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertEqual(bytes(e.k.out), b"Win64 CRT/time/file/seek APIs passed.\r\n")

    # ---- GetCommandLineA/W content ------------------------------------------------------
    def test_command_line_default_is_exact(self):
        self.assertEqual(self.env().run_program(), ("exit", 0))

    def test_command_line_with_single_argument_is_exact(self):
        e = self._command_line_env("/MEMTEST.EXE", "marker-123")
        self.assertEqual(e.run_program(), ("exit", 0))

    def test_command_line_with_spaced_path_is_quoted(self):
        e = self._command_line_env("/TEST DIR/MEMTEST.EXE", "alpha beta")
        self.assertEqual(e.run_program(), ("exit", 0))

    def test_command_line_with_multiple_arguments_is_exact(self):
        e = self._command_line_env("/MEMTEST.EXE", "one two three")
        self.assertEqual(e.run_program(), ("exit", 0))

    def test_command_line_supported_length_limit(self):
        module_path = "/" + "A" * 48 + "/MEMTEST.EXE"
        arguments = "a" * 256
        self.assertEqual(len(_expected_command_line(module_path, arguments)), 320)
        e = self._command_line_env(module_path, arguments)
        self.assertEqual(e.run_program(), ("exit", 0))

    def test_command_line_mismatch_is_rejected_by_fixture(self):
        e = self._command_line_env(
            "/MEMTEST.EXE", "marker-124",
            expected=r"C:\MEMTEST.EXE marker-123")
        self.assertEqual(e.run_program(), ("exit", 52))

    def test_command_line_a_and_w_return_stable_read_only_pointers(self):
        e = self.env()
        a_first, *_ = e.call_stub("GetCommandLineA")
        a_second, *_ = e.call_stub("GetCommandLineA")
        w_first, *_ = e.call_stub("GetCommandLineW")
        w_second, *_ = e.call_stub("GetCommandLineW")
        self.assertEqual((a_first, a_second), (COMMAND_LINE_PAGE, COMMAND_LINE_PAGE))
        self.assertEqual((w_first, w_second),
                         (COMMAND_LINE_PAGE + 512, COMMAND_LINE_PAGE + 512))
        self.assertEqual(bytes(e.uc.mem_read(a_first, 14)), b"C:\\MEMTEST.EXE")
        self.assertEqual(bytes(e.uc.mem_read(w_first, 28)),
                         "C:\\MEMTEST.EXE".encode("utf-16le"))

    def test_setfilepointerex_uses_signed_qword_and_returns_position(self):
        e = self.env(); h = self._open_hello(e)
        offset_ptr, result_ptr = 0x40007300, 0x40007310
        e.uc.mem_write(offset_ptr, struct.pack("<q", 5))
        e.uc.mem_write(result_ptr, b"\xAA" * 8)
        result, rdi, rsi, _ = e.call_stub(
            "SetFilePointerEx", rcx=h, rdx=offset_ptr, r8=result_ptr, r9=0)
        self.assertEqual(result, 1)
        self.assertEqual(struct.unpack("<q", bytes(e.uc.mem_read(result_ptr, 8)))[0], 5)
        self.assertEqual((rdi, rsi), (0x1111, 0x2222))
        self.assertEqual(e.k.open_fds[h][1], 5)

    def test_setfilepointerex_rejects_invalid_pointers_without_moving_cursor(self):
        e = self.env(); h = self._open_hello(e)
        offset_ptr, result_ptr = 0x40007300, 0x40007310
        e.uc.mem_write(offset_ptr, struct.pack("<q", 7))
        for displacement_ptr, output_ptr in ((0x50000000, result_ptr),
                                              (offset_ptr, 0x50000000)):
            result, *_ = e.call_stub("SetFilePointerEx", rcx=h,
                                     rdx=displacement_ptr, r8=output_ptr,
                                     r9=0)
            self.assertEqual(result, 0)
            self.assertEqual(e.k.open_fds[h][1], 0)

    def test_setfilepointerex_allows_null_result_pointer(self):
        e = self.env(); h = self._open_hello(e)
        offset_ptr = 0x40007300
        e.uc.mem_write(offset_ptr, struct.pack("<q", 3))
        result, *_ = e.call_stub("SetFilePointerEx", rcx=h, rdx=offset_ptr,
                                 r8=0, r9=0)
        self.assertEqual(result, 1)
        self.assertEqual(e.k.open_fds[h][1], 3)

    def test_regression_32bit_store_to_lpOverlapped_slot_gives_exit_5(self):
        """Re-create the original bug: lpOverlapped cleared with a DWORD store leaves the
        upper half of the saved heap pointer (0x70) in the 64-bit argument slot."""
        good = bytes.fromhex("48C74424200000" "0000")       # mov qword [rsp+0x20], 0
        bad = bytes.fromhex("C744242000000000" "90")        # mov dword [rsp+0x20], 0 ; nop
        pe = bytearray(self.pe)
        at = pe.find(good, 0x200)
        self.assertGreater(at, 0, "fixture no longer stores a QWORD NULL into the lpOverlapped slot")
        pe[at:at + len(good)] = bad
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 5))       # ReadFile returned FALSE

    def test_fixture_stores_full_qword_null_for_lpOverlapped(self):
        # Static guard: exactly one 9-byte `mov qword [rsp+0x20], 0` precedes the ReadFile call
        # (the WriteFile call has the other one).
        self.assertEqual(bytes(self.pe[0x200:0xA00]).count(bytes.fromhex("48C744242000000000")), 2)

    # ---- ReadFile stub contract ---------------------------------------------------------
    def _open_hello(self, e):
        path = 0x40007000; e.uc.mem_write(path, b"/HELLO.TXT\0")
        h, *_ = e.call_stub("CreateFileA", rcx=path, rdx=0x80000000, stack_args=(3,))
        self.assertEqual(h, FIRST_FD)
        return h

    def test_readfile_success_returns_true_and_writes_count(self):
        e = self.env(); h = self._open_hello(e)
        buf, cnt = 0x40007100, 0x40007200
        e.uc.mem_write(cnt, b"\xAA" * 4)
        rax, rdi, rsi, _ = e.call_stub("ReadFile", rcx=h, rdx=buf, r8=5, r9=cnt, stack_args=(0,))
        self.assertEqual(rax, 1)
        self.assertEqual(bytes(e.uc.mem_read(buf, 5)), HELLO_TXT[:5])
        self.assertEqual(struct.unpack("<I", bytes(e.uc.mem_read(cnt, 4)))[0], 5)
        self.assertEqual((rdi, rsi), (0x1111, 0x2222), "Win64 nonvolatile rdi/rsi must be preserved")

    def test_readfile_with_nonnull_overlapped_fails_without_syscall_or_count_write(self):
        e = self.env(); h = self._open_hello(e); e.k.syscalls.clear()
        buf, cnt = 0x40007100, 0x40007200
        e.uc.mem_write(cnt, b"\xAA" * 4)
        for overlapped in (1, 0x7000000000, 0xFFFFFFFF00000000):  # incl. nonzero UPPER dword only
            e.call_stub("SetLastError", rcx=0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("ReadFile", rcx=h, rdx=buf, r8=5, r9=cnt, stack_args=(overlapped,))
            self.assertEqual(rax, 0)
            self.assertEqual((rdi, rsi), (0x1111, 0x2222))
            self.assertEqual(e.call_stub("GetLastError")[0], 87)
        self.assertNotIn(SYS_READ, [n for n, _ in e.k.syscalls])
        self.assertEqual(bytes(e.uc.mem_read(cnt, 4)), b"\xAA" * 4)

    def test_readfile_failure_cases_return_false_and_keep_count_untouched(self):
        e = self.env(); h = self._open_hello(e)
        buf, cnt = 0x40007100, 0x40007200
        for label, args in (("bad handle", dict(rcx=99, rdx=buf, r8=5)),
                            ("oversized length", dict(rcx=h, rdx=buf, r8=257)),
                            ("unmapped buffer", dict(rcx=h, rdx=0x50000000, r8=5))):
            e.uc.mem_write(cnt, b"\xAA" * 4)
            rax, *_ = e.call_stub("ReadFile", r9=cnt, stack_args=(0,), **args)
            self.assertEqual(rax, 0, label)
            self.assertEqual(bytes(e.uc.mem_read(cnt, 4)), b"\xAA" * 4, label)

    def test_readfile_null_bytes_read_pointer_is_allowed(self):
        e = self.env(); h = self._open_hello(e)
        rax, *_ = e.call_stub("ReadFile", rcx=h, rdx=0x40007100, r8=5, r9=0, stack_args=(0,))
        self.assertEqual(rax, 1)

    # ---- MEMTEST GetFileSizeEx checks ----------------------------------------------------
    def test_memtest_imports_getfilesizeex(self):
        self.assertIn("GetFileSizeEx", [name for _, name in _imports(self.pe)])

    def test_memtest_imports_and_checks_setfilepointerex(self):
        self.assertIn("SetFilePointerEx", [name for _, name in _imports(self.pe)])
        self.assertEqual(self.env().run_program(), ("exit", 0))

    def test_memtest_exits_55_when_setfilepointerex_fails(self):
        e = self.env()
        iat_rva = dict((n, r) for r, n in _imports(self.pe))["SetFilePointerEx"]
        e.uc.mem_write(IMAGE_BASE + iat_rva,
                       struct.pack("<Q", STUB_PAGE + self.off["GetLastError"]))
        self.assertEqual(e.run_program(), ("exit", 55))

    def test_memtest_exits_11_when_file_size_differs(self):
        e = self.env(files={"/HELLO.TXT": HELLO_TXT + b"extra"})
        self.assertEqual(e.run_program(), ("exit", 11))

    def test_memtest_built_from_hello_file_checks_that_size(self):
        other = b"Never gonna seek you up\n"     # byte 1 = 'e', like the default
        pe = _build_fixture(self.tmp, "MEMTEST_OTHER.EXE", hello=other)
        self.assertEqual(self.env(pe, files={"/HELLO.TXT": other}).run_program(), ("exit", 0))
        self.assertEqual(self.env(pe).run_program(), ("exit", 11))

    def test_memtest_exits_10_when_getfilesizeex_fails(self):
        pe = bytearray(self.pe)
        names = [name for _, name in _imports(pe)]
        e = self.env(pe)
        iat_rva = dict((n, r) for r, n in _imports(pe))["GetFileSizeEx"]
        # Point the import at VirtualAlloc (fails with NULL == FALSE for nonzero handle rcx).
        e.uc.mem_write(IMAGE_BASE + iat_rva, struct.pack("<Q", STUB_PAGE + self.off["VirtualAlloc"]))
        self.assertIn("GetFileSizeEx", names)
        self.assertEqual(e.run_program(), ("exit", 10))

    def test_memtest_imports_and_checks_getfileattributesa(self):
        self.assertIn("GetFileAttributesA", [name for _, name in _imports(self.pe)])
        self.assertEqual(self.env().run_program(), ("exit", 0))

    def test_memtest_imports_and_checks_monotonic_tick_count(self):
        self.assertIn("GetTickCount64", [name for _, name in _imports(self.pe)])
        self.assertEqual(self.env().run_program(), ("exit", 0))

    def test_gettickcount64_converts_100_hz_ticks_to_milliseconds(self):
        e = self.env()
        rax, *_ = e.call_stub("GetTickCount64")
        self.assertEqual(rax, 12340)
        self.assertEqual([number for number, _ in e.k.syscalls], [SYS_GET_TICKS])

    def test_getfiletype_reports_disk_console_and_invalid_handles(self):
        e = self.env()
        h = self._open_hello(e)
        rax, rdi, *_ = e.call_stub("GetFileType", rcx=h)
        self.assertEqual((rax, rdi), (1, 0x1111))
        rax, *_ = e.call_stub("GetFileType", rcx=1)
        self.assertEqual(rax, 2)
        rax, *_ = e.call_stub("GetFileType", rcx=0xFFFFFFFF)
        self.assertEqual(rax, 0)

    def test_getcurrentprocessid_returns_current_process_id(self):
        e = self.env()
        rax, *_ = e.call_stub("GetCurrentProcessId")
        self.assertEqual(rax, 7)
        self.assertEqual([number for number, _ in e.k.syscalls], [SYS_GET_PROCESS_ID])

    def test_getcurrentprocess_returns_windows_pseudo_handle(self):
        e = self.env()
        rax, *_ = e.call_stub("GetCurrentProcess")
        self.assertEqual(rax, 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(e.k.syscalls, [])

    def test_getcurrentthreadid_returns_current_thread_id(self):
        e = self.env()
        rax, *_ = e.call_stub("GetCurrentThreadId")
        self.assertEqual(rax, 11)
        self.assertEqual([number for number, _ in e.k.syscalls], [SYS_GET_THREAD_ID])

    def test_sleep_rounds_milliseconds_up_to_pit_ticks(self):
        e = self.env()
        e.k.syscalls.clear()
        e.call_stub("Sleep", rcx=1)
        self.assertEqual(e.k.ticks, 1235)
        self.assertEqual([number for number, _ in e.k.syscalls], [SYS_SLEEP_TICKS])

    def test_sleep_zero_yields_without_waiting(self):
        e = self.env()
        e.call_stub("Sleep", rcx=0)
        self.assertEqual(e.k.ticks, 1234)

    def test_getfilesize_returns_low_part_and_writes_optional_high_part(self):
        e = self.env()
        h = self._open_hello(e)
        high = 0x40007100
        e.uc.mem_write(high, b"\xFF" * 4)
        e.k.syscalls.clear()
        low, *_ = e.call_stub("GetFileSize", rcx=h, rdx=high)
        self.assertEqual(low, len(HELLO_TXT))
        self.assertEqual(bytes(e.uc.mem_read(high, 4)), b"\0\0\0\0")
        self.assertEqual([number for number, _ in e.k.syscalls],
                         [SYS_GET_FILE_SIZE_LOW])

    def test_getfilesize_accepts_null_high_pointer_and_rejects_bad_pointer(self):
        e = self.env()
        h = self._open_hello(e)
        low, *_ = e.call_stub("GetFileSize", rcx=h, rdx=0)
        self.assertEqual(low, len(HELLO_TXT))
        low, *_ = e.call_stub("GetFileSize", rcx=h, rdx=0xDEADBEEF)
        self.assertEqual(low, 0xFFFFFFFF)
        self.assertEqual(e.call_stub("GetLastError")[0], 998)

    def test_getfilesize_failure_sets_thread_last_error(self):
        e = self.env()
        e.call_stub("SetLastError", rcx=0xDEADBEEF)
        low, *_ = e.call_stub("GetFileSize", rcx=0xFFFFFFFF, rdx=0)
        self.assertEqual(low, 0xFFFFFFFF)
        self.assertEqual(e.call_stub("GetLastError")[0], 6)

    def test_last_error_round_trip_and_zero_clear(self):
        e = self.env()
        self.assertEqual(e.call_stub("GetLastError")[0], 0)
        e.call_stub("SetLastError", rcx=0xFEDCBA98)
        self.assertEqual(e.call_stub("GetLastError")[0], 0xFEDCBA98)
        e.call_stub("SetLastError", rcx=0)
        self.assertEqual(e.call_stub("GetLastError")[0], 0)
        self.assertEqual([number for number, _ in e.k.syscalls],
                         [SYS_GET_LAST_ERROR, SYS_SET_LAST_ERROR,
                          SYS_GET_LAST_ERROR, SYS_SET_LAST_ERROR,
                          SYS_GET_LAST_ERROR])

    def test_getfileattributesa_reports_file_directory_and_missing(self):
        e = self.env(files={"/HELLO.TXT": HELLO_TXT, "/DOCS/README.TXT": b"doc"})
        e.uc.mem_write(0x40007100, b"/HELLO.TXT\0")
        rax, *_ = e.call_stub("GetFileAttributesA", rcx=0x40007100)
        self.assertEqual(rax, 0x80)
        e.uc.mem_write(0x40007100, b"/DOCS\0")
        rax, *_ = e.call_stub("GetFileAttributesA", rcx=0x40007100)
        self.assertEqual(rax, 0x10)
        e.uc.mem_write(0x40007100, b"/MISSING\0")
        rax, *_ = e.call_stub("GetFileAttributesA", rcx=0x40007100)
        self.assertEqual(rax, 0xFFFFFFFF)

    def test_getfileattributesw_reports_file_directory_and_missing(self):
        e = self.env(files={"/HELLO.TXT": HELLO_TXT,
                            "/DOCS/README.TXT": b"doc"})
        def call(path):
            e.uc.mem_write(0x40007100, path.encode("utf-16le") + b"\0\0")
            return e.call_stub("GetFileAttributesW", rcx=0x40007100)[0]
        self.assertEqual(call("/HELLO.TXT"), 0x80)
        self.assertEqual(call("/DOCS"), 0x10)
        self.assertEqual(call("/MISSING"), 0xFFFFFFFF)
        self.assertEqual(call("/NÖNASCII"), 0xFFFFFFFF)

    # ---- GetFileSizeEx stub contract ----------------------------------------------------
    def test_getfilesizeex_success_writes_full_signed_qword(self):
        e = self.env(); h = self._open_hello(e)
        out = 0x40007300; e.uc.mem_write(out, b"\xAA" * 8)
        rax, rdi, rsi, _ = e.call_stub("GetFileSizeEx", rcx=h, rdx=out)
        self.assertEqual(rax, 1)
        self.assertEqual(struct.unpack("<q", bytes(e.uc.mem_read(out, 8)))[0], len(HELLO_TXT))
        self.assertEqual((rdi, rsi), (0x1111, 0x2222), "Win64 nonvolatile rdi/rsi must be preserved")

    def test_getfilesizeex_failure_sets_thread_last_error(self):
        e = self.env()
        e.call_stub("SetLastError", rcx=0xDEADBEEF)
        result, *_ = e.call_stub("GetFileSizeEx", rcx=0xFFFFFFFF,
                                 rdx=0x40007300)
        self.assertEqual(result, 0)
        self.assertEqual(e.call_stub("GetLastError")[0], 6)

    def test_getfilesizeex_does_not_move_file_position(self):
        e = self.env(); h = self._open_hello(e)
        rax, *_ = e.call_stub("SetFilePointer", rcx=h, rdx=1, r8=0, r9=0)
        self.assertEqual(rax, 1)
        rax, *_ = e.call_stub("GetFileSizeEx", rcx=h, rdx=0x40007300)
        self.assertEqual(rax, 1)
        buf = 0x40007100
        rax, *_ = e.call_stub("ReadFile", rcx=h, rdx=buf, r8=4, r9=0, stack_args=(0,))
        self.assertEqual((rax, bytes(e.uc.mem_read(buf, 4))), (1, HELLO_TXT[1:5]))

    def test_getfilesizeex_failures_return_false_without_writing(self):
        e = self.env(); h = self._open_hello(e)
        out = 0x40007300
        for label, rcx, rdx in (("closed/unknown handle", 99, out),
                                ("INVALID_HANDLE_VALUE", 0xFFFFFFFFFFFFFFFF, out),
                                ("handle above 32 bits", (1 << 32) | h, out),
                                ("stdout pseudo-handle", 1, out),
                                ("NULL lpFileSize", h, 0),
                                ("unmapped lpFileSize", h, 0x50000000),
                                ("lpFileSize straddles end of stack", h, STACK_TOP - 4)):
            e.uc.mem_write(out, b"\xAA" * 8)
            rax, rdi, rsi, _ = e.call_stub("GetFileSizeEx", rcx=rcx, rdx=rdx)
            self.assertEqual(rax, 0, label)
            self.assertEqual((rdi, rsi), (0x1111, 0x2222), label)
            self.assertEqual(bytes(e.uc.mem_read(out, 8)), b"\xAA" * 8, label)

    def test_getfilesizeex_after_close_fails(self):
        e = self.env(); h = self._open_hello(e)
        rax, *_ = e.call_stub("CloseHandle", rcx=h)
        self.assertEqual(rax, 1)
        rax, *_ = e.call_stub("GetFileSizeEx", rcx=h, rdx=0x40007300)
        self.assertEqual(rax, 0)

    def test_getfilesizeex_stub_is_only_a_syscall_bridge(self):
        # The stub must never store through lpFileSize itself (the kernel does, via copy_to_user).
        e = self.env(); h = self._open_hello(e); e.k.syscalls.clear()
        e.call_stub("GetFileSizeEx", rcx=h, rdx=0x40007300)
        self.assertEqual([n for n, _ in e.k.syscalls], [SYS_GET_FILE_SIZE])

    def test_stub_slots_do_not_overlap(self):
        # Every non-zero byte run starting at a slot must end before the next slot.
        slots = sorted(v for k, v in self.off.items() if k not in ("StubPageSize", "WriteConsoleA"))
        for start, nxt in zip(slots, slots[1:] + [self.off["StubPageSize"]]):
            self.assertTrue(any(self.stubs[start:nxt]), f"slot {start:#x} is empty")

    def test_readfile_at_eof_is_true_with_zero_bytes(self):
        e = self.env(files={"/HELLO.TXT": b""}); h = self._open_hello(e)
        cnt = 0x40007200; e.uc.mem_write(cnt, b"\xAA" * 4)
        rax, *_ = e.call_stub("ReadFile", rcx=h, rdx=0x40007100, r8=5, r9=cnt, stack_args=(0,))
        self.assertEqual(rax, 1)
        self.assertEqual(struct.unpack("<I", bytes(e.uc.mem_read(cnt, 4)))[0], 0)

    # ---- Phase 17: consistent last-error coverage across all 13 APIs ------------------
    def _last_error(self, e):
        return e.call_stub("GetLastError")[0]

    def _seed(self, e, val=0x12345678):
        e.call_stub("SetLastError", rcx=val)
        return val

    def test_error_suite_pe_fixture_exits_zero(self):
        pe = _build_fixture(self.tmp, "ERRSUITE.EXE", error_suite=True)
        self.assertEqual(len(pe), 4096)
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))

    def test_all_in_scope_apis_preserve_last_error_on_success(self):
        e = self.env(files={"/HELLO.TXT": HELLO_TXT, "/DOCS/A.TXT": b"x"})
        sentinel = self._seed(e)

        va, rdi, rsi, _ = e.call_stub("VirtualAlloc", rcx=0, rdx=64, r8=0x3000, r9=4)
        self.assertNotEqual(va, 0)
        self.assertEqual((rdi, rsi, self._last_error(e)), (0x1111, 0x2222, sentinel))
        vf, rdi, rsi, _ = e.call_stub("VirtualFree", rcx=va, rdx=0, r8=0x8000)
        self.assertEqual((vf, rdi, rsi, self._last_error(e)), (1, 0x1111, 0x2222, sentinel))

        heap, *_ = e.call_stub("GetProcessHeap")
        ha, rdi, rsi, _ = e.call_stub("HeapAlloc", rcx=heap, rdx=8, r8=64)
        self.assertNotEqual(ha, 0)
        self.assertEqual((rdi, rsi, self._last_error(e)), (0x1111, 0x2222, sentinel))
        hf, rdi, rsi, _ = e.call_stub("HeapFree", rcx=heap, rdx=0, r8=ha)
        self.assertEqual((hf, rdi, rsi, self._last_error(e)), (1, 0x1111, 0x2222, sentinel))

        e.uc.mem_write(0x40007000, b"/HELLO.TXT\0")
        e.uc.mem_write(0x40007040, "/HELLO.TXT".encode("utf-16le") + b"\0\0")
        gaa, rdi, rsi, _ = e.call_stub("GetFileAttributesA", rcx=0x40007000)
        self.assertEqual((gaa, rdi, rsi, self._last_error(e)), (0x80, 0x1111, 0x2222, sentinel))
        gaw, rdi, rsi, _ = e.call_stub("GetFileAttributesW", rcx=0x40007040)
        self.assertEqual((gaw, rdi, rsi, self._last_error(e)), (0x80, 0x1111, 0x2222, sentinel))

        h, rdi, rsi, _ = e.call_stub("CreateFileA", rcx=0x40007000, rdx=0x80000000, stack_args=(3,))
        self.assertEqual((h, rdi, rsi, self._last_error(e)), (FIRST_FD, 0x1111, 0x2222, sentinel))

        out64, out32 = 0x40007300, 0x40007310
        gfs, rdi, rsi, _ = e.call_stub("GetFileSize", rcx=h, rdx=out32)
        self.assertEqual((gfs, rdi, rsi, self._last_error(e)), (len(HELLO_TXT), 0x1111, 0x2222, sentinel))
        gfse, rdi, rsi, _ = e.call_stub("GetFileSizeEx", rcx=h, rdx=out64)
        self.assertEqual((gfse, rdi, rsi, self._last_error(e)), (1, 0x1111, 0x2222, sentinel))

        sfp, rdi, rsi, _ = e.call_stub("SetFilePointer", rcx=h, rdx=300, r8=0, r9=0)
        self.assertEqual((sfp, rdi, rsi, self._last_error(e)), (300, 0x1111, 0x2222, sentinel))
        e.uc.mem_write(out64, struct.pack("<q", 310))
        sfpe, rdi, rsi, _ = e.call_stub("SetFilePointerEx", rcx=h, rdx=out64, r8=out64, r9=0)
        self.assertEqual((sfpe, rdi, rsi, self._last_error(e)), (1, 0x1111, 0x2222, sentinel))
        self.assertEqual(e.uc.reg_read(UC_X86_REG_RBX), 0x3333)

        rf, rdi, rsi, _ = e.call_stub("ReadFile", rcx=h, rdx=0x40007100, r8=4, r9=out32, stack_args=(0,))
        self.assertEqual((rf, rdi, rsi, self._last_error(e)), (1, 0x1111, 0x2222, sentinel))
        ch, rdi, rsi, _ = e.call_stub("CloseHandle", rcx=h)
        self.assertEqual((ch, rdi, rsi, self._last_error(e)), (1, 0x1111, 0x2222, sentinel))

    def test_virtualalloc_and_virtualfree_failure_last_error(self):
        e = self.env()
        for label, args, exp_err in (
            ("non-null base", dict(rcx=0x1000, rdx=4096, r8=0x3000, r9=4), 87),
            ("zero size", dict(rcx=0, rdx=0, r8=0x3000, r9=4), 87),
            ("bad alloc type", dict(rcx=0, rdx=4096, r8=0x1000, r9=4), 87),
            ("bad protect", dict(rcx=0, rdx=4096, r8=0x3000, r9=2), 87),
            ("exhaustion >16MiB", dict(rcx=0, rdx=0x1001000, r8=0x3000, r9=4), 8),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("VirtualAlloc", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0, 0x1111, 0x2222, exp_err), label)

        # Exhaust 64 allocation slots -> ERROR_NOT_ENOUGH_MEMORY (8)
        bases = [e.call_stub("VirtualAlloc", rcx=0, rdx=4096, r8=0x3000, r9=4)[0] for _ in range(64)]
        self.assertTrue(all(bases))
        self._seed(e, 0xDEADBEEF)
        rax, rdi, *_ = e.call_stub("VirtualAlloc", rcx=0, rdx=4096, r8=0x3000, r9=4)
        self.assertEqual((rax, rdi, self._last_error(e)), (0, 0x1111, 8))
        self.assertEqual(e.call_stub("VirtualFree", rcx=bases[0], rdx=0, r8=0x8000)[0], 1)

        for label, args in (
            ("null base", dict(rcx=0, rdx=0, r8=0x8000)),
            ("nonzero size", dict(rcx=bases[1], rdx=4096, r8=0x8000)),
            ("bad free type", dict(rcx=bases[1], rdx=0, r8=0x4000)),
            ("unknown ptr", dict(rcx=0x7000999000, rdx=0, r8=0x8000)),
            ("double free", dict(rcx=bases[0], rdx=0, r8=0x8000)),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("VirtualFree", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0, 0x1111, 0x2222, 87), label)

    def test_heapalloc_and_heapfree_failure_last_error(self):
        e = self.env()
        for label, args, exp_err in (
            ("bad handle 0", dict(rcx=0, rdx=0, r8=16), 87),
            ("bad handle upper bits", dict(rcx=(1 << 32) | 1, rdx=0, r8=16), 87),
            ("bad flags", dict(rcx=1, rdx=1, r8=16), 87),
            ("zero size", dict(rcx=1, rdx=0, r8=0), 87),
            ("exhaustion >16MiB", dict(rcx=1, rdx=8, r8=0x1001000), 8),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("HeapAlloc", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0, 0x1111, 0x2222, exp_err), label)

        p, *_ = e.call_stub("HeapAlloc", rcx=1, rdx=0, r8=32)
        self.assertNotEqual(p, 0)
        self.assertEqual(e.call_stub("HeapFree", rcx=1, rdx=0, r8=p)[0], 1)

        for label, args in (
            ("bad handle", dict(rcx=2, rdx=0, r8=p)),
            ("bad handle upper bits", dict(rcx=(1 << 32) | 1, rdx=0, r8=p)),
            ("bad flags", dict(rcx=1, rdx=8, r8=p)),
            ("null ptr", dict(rcx=1, rdx=0, r8=0)),
            ("double free", dict(rcx=1, rdx=0, r8=p)),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("HeapFree", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0, 0x1111, 0x2222, 87), label)

    def test_createfilea_and_closehandle_failure_last_error(self):
        e = self.env()
        path = 0x40007000
        e.uc.mem_write(path, b"/HELLO.TXT\0")
        miss = 0x40007020
        e.uc.mem_write(miss, b"/MISSING\0")
        bad_syntax = 0x40007040
        e.uc.mem_write(bad_syntax, b"NO_SLASH\0")

        for label, args, exp_err in (
            ("null path", dict(rcx=0, rdx=0x80000000, r9=0, stack_args=(3,)), 87),
            ("bad access", dict(rcx=path, rdx=0x40000000, r9=0, stack_args=(3,)), 87),
            ("non-null sec attr", dict(rcx=path, rdx=0x80000000, r9=1, stack_args=(3,)), 87),
            ("bad disposition", dict(rcx=path, rdx=0x80000000, r9=0, stack_args=(2,)), 87),
            ("unmapped path", dict(rcx=0x50000000, rdx=0x80000000, r9=0, stack_args=(3,)), 998),
            ("invalid VFS syntax", dict(rcx=bad_syntax, rdx=0x80000000, r9=0, stack_args=(3,)), 87),
            ("missing file", dict(rcx=miss, rdx=0x80000000, r9=0, stack_args=(3,)), 2),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("CreateFileA", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0xFFFFFFFFFFFFFFFF, 0x1111, 0x2222, exp_err), label)

        # Exhaust 8 per-process descriptors -> EMFILE -> ERROR_TOO_MANY_OPEN_FILES (4)
        handles = [e.call_stub("CreateFileA", rcx=path, rdx=0x80000000, stack_args=(3,))[0] for _ in range(8)]
        self.assertTrue(all(h >= FIRST_FD for h in handles))
        self._seed(e, 0xDEADBEEF)
        rax, rdi, rsi, _ = e.call_stub("CreateFileA", rcx=path, rdx=0x80000000, stack_args=(3,))
        self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                         (0xFFFFFFFFFFFFFFFF, 0x1111, 0x2222, 4))

        for label, bad_h, exp_err in (
            ("bad 32-bit handle", 0xFFFFFFFF, 6),
            ("close first valid", handles[0], None),
            ("double close", handles[0], 6),
            (">32-bit handle", 0xFFFFFFFFFFFFFFFF, 87),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("CloseHandle", rcx=bad_h)
            if exp_err is None:
                self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                                 (1, 0x1111, 0x2222, 0xDEADBEEF), label)
            else:
                self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                                 (0, 0x1111, 0x2222, exp_err), label)

    def test_readfile_and_seek_failure_last_error(self):
        e = self.env(); h = self._open_hello(e)
        buf, cnt = 0x40007100, 0x40007200
        for label, args, exp_err in (
            ("bad 32-bit handle", dict(rcx=99, rdx=buf, r8=4), 6),
            (">32-bit handle", dict(rcx=(1 << 32) | h, rdx=buf, r8=4), 87),
            ("oversized length", dict(rcx=h, rdx=buf, r8=257), 87),
            ("unmapped buffer", dict(rcx=h, rdx=0x50000000, r8=4), 998),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("ReadFile", r9=cnt, stack_args=(0,), **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0, 0x1111, 0x2222, exp_err), label)

        for label, args, exp_err in (
            ("non-null high ptr", dict(rcx=h, rdx=0, r8=0x40007200, r9=0), 87),
            ("bad origin", dict(rcx=h, rdx=0, r8=0, r9=3), 87),
            ("bad 32-bit handle", dict(rcx=0xFFFFFFFF, rdx=0, r8=0, r9=0), 6),
            ("negative begin", dict(rcx=h, rdx=0xFFFFFFFF, r8=0, r9=0), 87),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("SetFilePointer", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0xFFFFFFFF, 0x1111, 0x2222, exp_err), label)

        off_ptr, out_ptr = 0x40007300, 0x40007310
        e.uc.mem_write(off_ptr, struct.pack("<q", -1))
        for label, args, exp_err in (
            ("null displacement", dict(rcx=h, rdx=0, r8=0, r9=0), 87),
            ("bad origin", dict(rcx=h, rdx=off_ptr, r8=0, r9=3), 87),
            ("unmapped displacement", dict(rcx=h, rdx=0x50000000, r8=0, r9=0), 998),
            ("unmapped output", dict(rcx=h, rdx=off_ptr, r8=0x50000000, r9=0), 998),
            ("bad 32-bit handle", dict(rcx=0xFFFFFFFF, rdx=off_ptr, r8=0, r9=0), 6),
            ("negative seek target", dict(rcx=h, rdx=off_ptr, r8=out_ptr, r9=0), 87),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("SetFilePointerEx", **args)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0, 0x1111, 0x2222, exp_err), label)
            self.assertEqual(e.uc.reg_read(UC_X86_REG_RBX), 0x3333, label)

    def test_getfileattributes_failure_and_errno_fallback_mapping(self):
        e = self.env()
        e.uc.mem_write(0x40007000, b"/MISSING\0")
        e.uc.mem_write(0x40007020, b"NO_SLASH\0")
        for label, ptr, exp_err in (
            ("A null", 0, 87),
            ("A unmapped", 0x50000000, 998),
            ("A invalid syntax", 0x40007020, 87),
            ("A missing", 0x40007000, 2),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("GetFileAttributesA", rcx=ptr)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0xFFFFFFFF, 0x1111, 0x2222, exp_err), label)

        e.uc.mem_write(0x40007040, "/MISSING".encode("utf-16le") + b"\0\0")
        e.uc.mem_write(0x40007080, "NO_SLASH".encode("utf-16le") + b"\0\0")
        e.uc.mem_write(0x400070C0, "/NÖN".encode("utf-16le") + b"\0\0")
        e.uc.mem_write(0x40007100, ("/" + "A" * 260).encode("utf-16le") + b"\0\0")
        for label, ptr, exp_err in (
            ("W null", 0, 87),
            ("W non-ASCII", 0x400070C0, 87),
            ("W overlong", 0x40007100, 87),
            ("W invalid syntax", 0x40007080, 87),
            ("W missing", 0x40007040, 2),
        ):
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("GetFileAttributesW", rcx=ptr)
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0xFFFFFFFF, 0x1111, 0x2222, exp_err), label)

        # Verify EACCES (5) and unmapped errno -> ERROR_GEN_FAILURE (31)
        # (never falling through into ERROR_FILE_NOT_FOUND == 2).
        for path_bytes, exp_err in ((b"/EACCES\0", 5), (b"/EIO\0", 31), (b"/ENOSPC\0", 31)):
            e.uc.mem_write(0x40007000, path_bytes)
            self._seed(e, 0xDEADBEEF)
            rax, rdi, rsi, _ = e.call_stub("CreateFileA", rcx=0x40007000,
                                           rdx=0x80000000, stack_args=(3,))
            self.assertEqual((rax, rdi, rsi, self._last_error(e)),
                             (0xFFFFFFFFFFFFFFFF, 0x1111, 0x2222, exp_err),
                             path_bytes.decode())


if __name__ == "__main__":
    unittest.main()
