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
    from unicorn import (Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_INTR,
                         UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
                         UcError)
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                                   UC_X86_REG_RDX, UC_X86_REG_RBP, UC_X86_REG_RDI,
                                   UC_X86_REG_RSI, UC_X86_REG_R8, UC_X86_REG_R9,
                                   UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
                                   UC_X86_REG_R15, UC_X86_REG_RSP, UC_X86_REG_RIP,
                                   UC_X86_REG_EFLAGS, UC_X86_REG_R10)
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
SYS_REALLOC = 50                           # HEARTOS_SYSCALL_USER_MEMORY_REALLOCATE
SYS_ADD_ATOM = 51                          # HEARTOS_SYSCALL_ADD_ATOM
SYS_FIND_ATOM = 52                         # HEARTOS_SYSCALL_FIND_ATOM
SYS_GET_ATOM_NAME = 53                     # HEARTOS_SYSCALL_GET_ATOM_NAME
SYS_CREATE_EVENT, SYS_SET_EVENT, SYS_RESET_EVENT, SYS_WAIT_EVENT = 54, 55, 56, 57
SYS_CREATE_MUTEX, SYS_RELEASE_MUTEX = 58, 59
SYS_CREATE_SEMAPHORE, SYS_RELEASE_SEMAPHORE = 60, 61
SYS_WAIT_MULTIPLE_OBJECTS = 62
SYS_TLS_ALLOC, SYS_TLS_GET_VALUE, SYS_TLS_SET_VALUE = 63, 64, 65
SYS_GET_HANDLE_INFORMATION, SYS_DUPLICATE_LOCAL_SYNC_HANDLE = 72, 73
SYS_MULTIBYTE_TO_WIDECHAR = 74
SYS_WIDECHAR_TO_MULTIBYTE = 75
SYS_GET_BUILTIN_MODULE_HANDLE = 76
SYS_GET_BUILTIN_PROC_ADDRESS = 77
SYS_VIRTUALQUERY = 78
SYS_GET_THREAD_PRIORITY = 119
ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND, ERROR_NOACCESS = 126, 127, 998
BUILTIN_MODULES = {
    "kernel32.dll": 1, "kernelbase.dll": 2,
    "msvcrt.dll": 3, "ucrtbase.dll": 4,
}
BUILTIN_EXPORTS = {
    "kernel32.dll": {"gettickcount64": "GetTickCount64"},
    "kernelbase.dll": {"gettickcount64": "GetTickCount64"},
    "msvcrt.dll": {"memcpy": "memcpy", "isspace": "isspace"},
    "ucrtbase.dll": {"memcpy": "memcpy"},
}
CRT_EXPORT_NAMES = {
    "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp",
    "strcpy", "malloc", "calloc", "realloc", "free", "memchr",
    "strncmp", "_strnicmp", "wcslen", "isspace",
}
SYS_CRITICAL_SECTION = {
    "InitializeCriticalSection": 66,
    "DeleteCriticalSection": 67,
    "EnterCriticalSection": 68,
    "LeaveCriticalSection": 69,
    "TryEnterCriticalSection": 70,
    "SetCriticalSectionSpinCount": 71,
}
MAX_LOCAL_ATOMS = 32
MAX_LOCAL_ATOM_NAME_LENGTH = 255
FIRST_LOCAL_ATOM = 0xC000
MAX_LOCAL_OBJECTS = 16
MAX_TLS_SLOTS = 64
MAX_FILE_IO_LENGTH = 256
HELLO_TXT = b"HeartOS disk-backed FAT32 read works.\r\n" * 16
CP1252_HIGH = (
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
)
CP1252_LOW = {unit: 0x80 + index for index, unit in enumerate(CP1252_HIGH)}
MAX_CODEPAGE_INPUT = 4096


def _signed32(value):
    return struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0]


def _cp1252_decode(data):
    return [CP1252_HIGH[byte - 0x80] if 0x80 <= byte <= 0x9F else byte
            for byte in data]


def _cp1252_encode(units, default):
    out = bytearray()
    used = False
    for unit in units:
        if unit <= 0x7F or 0xA0 <= unit <= 0xFF:
            out.append(unit)
        elif unit in CP1252_LOW:
            out.append(CP1252_LOW[unit])
        else:
            out.append(default)
            used = True
    return bytes(out), used


class GuestKernel:
    """Tiny model of heartos_syscall_dispatch for the syscalls the stubs use."""

    def __init__(self, uc, files, stub_offsets=None):
        self.uc, self.files = uc, files
        self.stub_offsets = stub_offsets or {}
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
        self.atoms = []                 # ordered list of up to MAX_LOCAL_ATOMS names
        self.events = {}                # bounded per-process local event handles
        self.allocated_tls = set()
        self.tls_values = {}             # thread ID -> index -> opaque value

    def _cstr_bounded(self, addr, limit):
        if not addr:
            return None, EINVAL
        out = bytearray()
        for i in range(limit + 1):
            try:
                ch = bytes(self.uc.mem_read(addr + i, 1))[0]
            except UcError:
                return None, EFAULT
            if ch == 0:
                if i == 0:
                    return None, EINVAL
                return bytes(out).decode("latin1"), 0
            if i == limit:
                return None, EINVAL
            out.append(ch)
        return None, EINVAL

    def _wstr_ascii_bounded(self, addr, limit):
        if not addr:
            return None, 87
        out = []
        for i in range(limit + 1):
            raw = self._read_memory(addr + i * 2, 2)
            if raw is None:
                return None, ERROR_NOACCESS
            unit = struct.unpack("<H", raw)[0]
            if unit == 0:
                if i == 0:
                    return None, 87
                return "".join(out), 0
            if i == limit or unit > 0x7F:
                return None, 87
            out.append(chr(unit))
        return None, 87

    def _export_name_bounded(self, addr, limit):
        if not addr:
            return None, 87
        out = bytearray()
        for i in range(limit + 1):
            raw = self._read_memory(addr + i, 1)
            if raw is None:
                return None, ERROR_NOACCESS
            if raw[0] == 0:
                if i == 0:
                    return None, 87
                return out.decode("ascii", "replace"), 0
            if i == limit:
                return None, 87
            out += raw
        return None, 87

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

    def _read_memory(self, addr, n):
        if not addr and n:
            return None
        try:
            return bytes(self.uc.mem_read(addr, n))
        except UcError:
            return None

    def _write_memory(self, addr, data):
        try:
            self.uc.mem_write(addr, data)
            return True
        except UcError:
            return False

    def _codepage_validate(self, syscall, code_page, flags):
        if code_page == 65001:
            mask = 0x08 if syscall == SYS_MULTIBYTE_TO_WIDECHAR else 0x80
            return 0 if flags & ~mask == 0 else 1004
        if code_page == 1252:
            mask = 0 if syscall == SYS_MULTIBYTE_TO_WIDECHAR else 0x400
            return 0 if flags & ~mask == 0 else 1004
        return 87

    def _multi_byte_to_wide(self, code_page, flags, source, source_bytes,
                            destination, destination_units):
        error = self._codepage_validate(
            SYS_MULTIBYTE_TO_WIDECHAR, code_page, flags)
        if error:
            return 0, error
        if not source or source_bytes == 0 or source_bytes < -1:
            return 0, 87
        if destination_units < 0 or (destination_units > 0 and not destination):
            return 0, 87
        if source_bytes == -1:
            data = bytearray()
            for index in range(MAX_CODEPAGE_INPUT + 1):
                byte = self._read_memory(source + index, 1)
                if byte is None:
                    return 0, 998
                data += byte
                if byte == b"\0":
                    break
            if not data or data[-1] != 0 or len(data) > MAX_CODEPAGE_INPUT:
                return 0, 87
        else:
            length = source_bytes & 0xFFFFFFFF
            if length > MAX_CODEPAGE_INPUT:
                return 0, 87
            data = self._read_memory(source, length)
            if data is None:
                return 0, 998
        if code_page == 1252:
            units = _cp1252_decode(data)
        else:
            try:
                text = bytes(data).decode("utf-8", "strict")
            except UnicodeDecodeError:
                if flags & 0x08:
                    return 0, 1113
                text = bytes(data).decode("utf-8", "replace")
            encoded = text.encode("utf-16-le")
            units = list(struct.unpack("<%dH" % (len(encoded) // 2), encoded))
        required = len(units)
        if destination_units > 0:
            if required > destination_units:
                return 0, 122
            if required:
                payload = struct.pack("<%dH" % required, *units)
                if (not self._writable(destination, len(payload)) or
                        not self._write_memory(destination, payload)):
                    return 0, 998
        return required, 0

    def _wide_to_multi_byte(self, code_page, flags, source, source_units,
                            destination, destination_bytes, default_character,
                            used_default):
        error = self._codepage_validate(
            SYS_WIDECHAR_TO_MULTIBYTE, code_page, flags)
        if error:
            return 0, error
        if not source or source_units == 0 or source_units < -1:
            return 0, 87
        if destination_bytes < 0 or (destination_bytes > 0 and not destination):
            return 0, 87
        if source_units == -1:
            units = []
            for index in range(MAX_CODEPAGE_INPUT + 1):
                raw = self._read_memory(source + index * 2, 2)
                if raw is None:
                    return 0, 998
                unit = struct.unpack("<H", raw)[0]
                units.append(unit)
                if unit == 0:
                    break
            if not units or units[-1] != 0 or len(units) > MAX_CODEPAGE_INPUT:
                return 0, 87
        else:
            count = source_units & 0xFFFFFFFF
            if count > MAX_CODEPAGE_INPUT:
                return 0, 87
            raw = self._read_memory(source, count * 2)
            if raw is None:
                return 0, 998
            units = list(struct.unpack("<%dH" % count, raw))
        default = 0x3F
        if default_character:
            raw = self._read_memory(default_character, 1)
            if raw is None:
                return 0, 998
            default = raw[0]
        if used_default and not self._writable(used_default, 4):
            return 0, 998
        if code_page == 1252:
            out = bytearray()
            used = False
            index = 0
            while index < len(units):
                unit = units[index]
                byte = default
                mapped = False
                if 0xD800 <= unit <= 0xDBFF:
                    if (index + 1 < len(units) and
                            0xDC00 <= units[index + 1] <= 0xDFFF):
                        index += 1
                elif 0xDC00 <= unit <= 0xDFFF:
                    mapped = False
                elif unit <= 0x7F or 0xA0 <= unit <= 0xFF:
                    byte = unit
                    mapped = True
                elif unit in CP1252_LOW:
                    byte = CP1252_LOW[unit]
                    mapped = True
                if not mapped:
                    used = True
                out.append(byte)
                index += 1
            payload = bytes(out)
        else:
            raw = struct.pack("<%dH" % len(units), *units)
            try:
                text = raw.decode("utf-16-le", "strict")
            except UnicodeDecodeError:
                if flags & 0x80:
                    return 0, 1113
                text = raw.decode("utf-16-le", "replace")
            payload = text.encode("utf-8")
            used = False
        required = len(payload)
        if destination_bytes > 0:
            if required > destination_bytes:
                return 0, 122
            if required and (not self._writable(destination, required) or
                             not self._write_memory(destination, payload)):
                return 0, 998
        if used_default and not self._write_memory(
                used_default, struct.pack("<I", 1 if used else 0)):
            return 0, 998
        return required, 0

    def _wait_multiple(self, count, handles_ptr, wait_all, timeout_ms):
        if count < 1 or count > MAX_LOCAL_OBJECTS:
            return EINVAL
        if not handles_ptr:
            return EFAULT
        try:
            raw = bytes(self.uc.mem_read(handles_ptr, count * 8))
        except UcError:
            return EFAULT
        handles = struct.unpack("<" + "Q" * count, raw)
        if any(handle > 0xFFFFFFFF for handle in handles):
            return EBADF
        if len(set(handles)) != count:
            return EINVAL
        objects = [self.events.get(handle) for handle in handles]
        if any(obj is None for obj in objects):
            return EBADF

        def ready(obj):
            if obj["type"] == "event":
                return obj["signaled"]
            if obj["type"] == "mutex":
                return obj["owner"] in (0, self.thread_id)
            if obj["type"] == "semaphore":
                return obj["count"] > 0
            return False

        def acquire(obj):
            if obj["type"] == "event":
                if not obj["manual"]:
                    obj["signaled"] = False
            elif obj["type"] == "mutex":
                if obj["owner"] == 0:
                    obj["owner"] = self.thread_id
                    obj["recursion"] = 1
                else:
                    obj["recursion"] += 1
            elif obj["type"] == "semaphore":
                obj["count"] -= 1
                obj["signaled"] = obj["count"] != 0

        if wait_all:
            if not all(ready(obj) for obj in objects):
                result = 258
            elif any(obj["type"] == "mutex" and
                     obj["owner"] == self.thread_id and
                     obj["recursion"] == 0xFFFFFFFF for obj in objects):
                result = EINVAL
            else:
                for obj in objects:
                    acquire(obj)
                return 0
        else:
            for index, obj in enumerate(objects):
                if not ready(obj):
                    continue
                if (obj["type"] == "mutex" and
                        obj["owner"] == self.thread_id and
                        obj["recursion"] == 0xFFFFFFFF):
                    return EINVAL
                acquire(obj)
                return index
            result = 258

        if result != 258 or timeout_ms == 0:
            return result
        if timeout_ms == 0xFFFFFFFF:
            raise RuntimeError("unready infinite wait has no peer thread in Unicorn")
        self.ticks += (timeout_ms + 9) // 10
        return 258

    def _critical_section(self, syscall, address, spin_count=0):
        if not address or address & 7:
            return EINVAL & 0xFFFFFFFFFFFFFFFF
        if not self._writable(address, 40):
            return EFAULT & 0xFFFFFFFFFFFFFFFF
        try:
            fields = list(struct.unpack(
                "<QiiQQQ", bytes(self.uc.mem_read(address, 40))))
        except UcError:
            return EFAULT & 0xFFFFFFFFFFFFFFFF
        debug_info, lock_count, recursion, owner, lock_semaphore, spins = fields
        initialized = (
            debug_info == 0 and lock_semaphore == 0 and
            ((lock_count == -1 and recursion == 0 and owner == 0) or
             (lock_count >= 0 and recursion > 0 and owner != 0 and
              lock_count == recursion - 1))
        )
        if syscall == SYS_CRITICAL_SECTION["InitializeCriticalSection"]:
            if not initialized:
                fields = [0, -1, 0, 0, 0, 0]
                self.uc.mem_write(address, struct.pack("<QiiQQQ", *fields))
            return 0
        if not initialized:
            return EINVAL & 0xFFFFFFFFFFFFFFFF
        if syscall == SYS_CRITICAL_SECTION["DeleteCriticalSection"]:
            if owner:
                return -16 & 0xFFFFFFFFFFFFFFFF
            self.uc.mem_write(address, b"\0" * 40)
            return 0
        if syscall in (SYS_CRITICAL_SECTION["EnterCriticalSection"],
                       SYS_CRITICAL_SECTION["TryEnterCriticalSection"]):
            if owner not in (0, self.thread_id):
                return (0 if syscall ==
                        SYS_CRITICAL_SECTION["TryEnterCriticalSection"]
                        else -16 & 0xFFFFFFFFFFFFFFFF)
            if recursion == 0x7FFFFFFF:
                return -75 & 0xFFFFFFFFFFFFFFFF
            fields[1] += 1
            fields[2] += 1
            fields[3] = self.thread_id
            self.uc.mem_write(address, struct.pack("<QiiQQQ", *fields))
            return (1 if syscall ==
                    SYS_CRITICAL_SECTION["TryEnterCriticalSection"] else 0)
        if syscall == SYS_CRITICAL_SECTION["LeaveCriticalSection"]:
            if owner != self.thread_id:
                return -1 & 0xFFFFFFFFFFFFFFFF
            if recursion > 1:
                fields[1] -= 1
                fields[2] -= 1
            else:
                fields[1], fields[2], fields[3] = -1, 0, 0
            self.uc.mem_write(address, struct.pack("<QiiQQQ", *fields))
            return 0
        if syscall == SYS_CRITICAL_SECTION["SetCriticalSectionSpinCount"]:
            fields[5] = spin_count & 0xFFFFFFFF
            self.uc.mem_write(address, struct.pack("<QiiQQQ", *fields))
            return spins & 0xFFFFFFFF
        return ENOSYS & 0xFFFFFFFFFFFFFFFF

    def on_int(self, uc, intno, _):
        if intno != 0x80:
            raise RuntimeError(f"unexpected interrupt {intno:#x}")
        rax = uc.reg_read(UC_X86_REG_RAX)
        a1, a2, a3 = (uc.reg_read(r) for r in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX))
        a4 = uc.reg_read(UC_X86_REG_RBX)
        a5 = uc.reg_read(UC_X86_REG_R8)
        rcx = uc.reg_read(UC_X86_REG_RCX)
        r9 = uc.reg_read(UC_X86_REG_R9)
        r10 = uc.reg_read(UC_X86_REG_R10)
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
        elif rax == SYS_VIRTUALQUERY:
            address, flags, output, length = rcx, a3, a5, r9
            if flags != 0 or not output or length < 48:
                self.last_error = 87
                ret = 0
            elif not self._writable(output, 48):
                self.last_error = ERROR_NOACCESS
                ret = 0
            else:
                if IMAGE_BASE + 0x1000 <= address < IMAGE_BASE + 0x2000:
                    base, allocation, size = IMAGE_BASE + 0x1000, IMAGE_BASE, 0x1000
                    protect, region_type = 0x20, 0x1000000
                elif STACK_LOW <= address < STACK_TOP:
                    base, allocation, size = STACK_LOW, STACK_LOW, STACK_TOP - STACK_LOW
                    protect, region_type = 0x04, 0x20000
                else:
                    self.last_error = 87
                    ret = 0
                    base = None
                if base is not None:
                    self.uc.mem_write(output, struct.pack(
                        "<QQIHHQIIII", base, allocation, protect, 0, 0,
                        size, 0x1000, protect, region_type, 0))
                    ret = 48
        elif rax == SYS_GET_BUILTIN_MODULE_HANDLE:
            name, error = self._wstr_ascii_bounded(a1, 63)
            if error:
                self.last_error = error
                ret = 0
            else:
                module_id = BUILTIN_MODULES.get(name.lower())
                if module_id is None:
                    self.last_error = ERROR_MOD_NOT_FOUND
                    ret = 0
                else:
                    ret = (0x0000400000000000 |
                           (self.process_id << 8) | module_id)
        elif rax == SYS_GET_BUILTIN_PROC_ADDRESS:
            handle, name_ptr, stub_base = rcx, a3, a5
            handle_module = handle & 0xFF
            valid_handle = (
                handle_module in (1, 2, 3, 4) and
                (handle >> 47) == 0 and
                (handle & 0x00007F0000000000) == 0x0000400000000000 and
                ((handle >> 8) & 0xFFFFFFFF) == self.process_id
            )
            if not valid_handle:
                self.last_error = ERROR_MOD_NOT_FOUND
                ret = 0
            elif name_ptr and name_ptr <= 0xFFFF:
                self.last_error = ERROR_PROC_NOT_FOUND
                ret = 0
            else:
                name, error = self._export_name_bounded(name_ptr, 63)
                if error:
                    self.last_error = error
                    ret = 0
                else:
                    module_name = next(
                        key for key, value in BUILTIN_MODULES.items()
                        if value == handle_module)
                    export = BUILTIN_EXPORTS.get(module_name, {}).get(name.lower())
                    is_crt_module = module_name in ("msvcrt.dll", "ucrtbase.dll")
                    is_crt_export = name.lower() in CRT_EXPORT_NAMES
                    if is_crt_module != is_crt_export:
                        export = None
                    if export is None:
                        self.last_error = ERROR_PROC_NOT_FOUND
                        ret = 0
                    else:
                        ret = stub_base + self.stub_offsets[export]
        elif rax == SYS_MULTIBYTE_TO_WIDECHAR:
            count, error = self._multi_byte_to_wide(
                rcx & 0xFFFFFFFF, a3 & 0xFFFFFFFF, a5, _signed32(r9),
                a1, _signed32(a2))
            if error:
                self.last_error = error
            ret = count
        elif rax == SYS_WIDECHAR_TO_MULTIBYTE:
            count, error = self._wide_to_multi_byte(
                rcx & 0xFFFFFFFF, a3 & 0xFFFFFFFF, a5, _signed32(r9),
                a1, _signed32(a2), a4, r10)
            if error:
                self.last_error = error
            ret = count
        elif rax == SYS_TLS_ALLOC:
            index = next((candidate for candidate in range(MAX_TLS_SLOTS)
                          if candidate not in self.allocated_tls), None)
            if index is None:
                ret = neg(-12)
            else:
                self.allocated_tls.add(index)
                ret = index
        elif rax == SYS_TLS_GET_VALUE:
            if a1 >= MAX_TLS_SLOTS or a1 not in self.allocated_tls:
                self.last_error = 87
                ret = 0
            else:
                self.last_error = 0
                ret = self.tls_values.get(self.thread_id, {}).get(a1, 0)
        elif rax == SYS_TLS_SET_VALUE:
            if a1 >= MAX_TLS_SLOTS or a1 not in self.allocated_tls:
                self.last_error = 87
                ret = 0
            else:
                self.tls_values.setdefault(self.thread_id, {})[a1] = a2
                ret = 1
        elif rax in SYS_CRITICAL_SECTION.values():
            ret = self._critical_section(rax, a1, a2)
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
            mapped_size = (a1 + 0xFFF) & ~0xFFF
            if a1 == 0 or a1 > 0x1000000 or len(self.heap) >= 64:
                ret = 0
            else:
                base = self.next_heap
                uc.mem_map(base, mapped_size, UC_PROT_READ | UC_PROT_WRITE)   # zero-filled
                self.heap[base] = (mapped_size, a1)
                self.next_heap += mapped_size
                ret = base
        elif rax == SYS_FREE:
            if a1 in self.heap:
                mapped_size, _ = self.heap.pop(a1)
                uc.mem_unmap(a1, mapped_size)
                ret = 1
            else:
                ret = 0
        elif rax == SYS_REALLOC:
            if a1 == 0 or a2 == 0 or a2 > 0x1000000 or a1 not in self.heap:
                ret = 0
            else:
                old_mapped, old_req = self.heap[a1]
                if a2 == old_req:
                    ret = a1
                else:
                    new_mapped = (a2 + 0xFFF) & ~0xFFF
                    new_base = self.next_heap
                    uc.mem_map(new_base, new_mapped, UC_PROT_READ | UC_PROT_WRITE)
                    copy_len = min(old_req, a2)
                    if copy_len:
                        uc.mem_write(new_base, bytes(uc.mem_read(a1, copy_len)))
                    uc.mem_unmap(a1, old_mapped)
                    del self.heap[a1]
                    self.heap[new_base] = (new_mapped, a2)
                    self.next_heap += new_mapped
                    ret = new_base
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
            elif a1 >= 0x100:
                ret = 0 if self.events.pop(a1, None) is not None else neg(EBADF)
            else:
                ret = 0 if self.open_fds.pop(a1, None) is not None else neg(EBADF)
        elif rax == SYS_GET_HANDLE_INFORMATION:
            if not a2:
                self.last_error = 87
                ret = 0
            elif not self._writable(a2, 4):
                self.last_error = 998
                ret = 0
            elif a1 != 1 and a1 not in self.open_fds and a1 not in self.events:
                self.last_error = 6
                ret = 0
            else:
                uc.mem_write(a2, struct.pack("<I", 0))
                ret = 1
        elif rax == SYS_GET_THREAD_PRIORITY:
            if a1 == 0xFFFFFFFFFFFFFFFE:
                ret = 0
            elif a1 in self.events and self.events[a1].get("type") == "thread":
                ret = 0
            else:
                self.last_error = 6
                ret = 0x7FFFFFFF
        elif rax == SYS_DUPLICATE_LOCAL_SYNC_HANDLE:
            inherit, options = a5 >> 32, a5 & 0xFFFFFFFF
            if a1 != 0xFFFFFFFFFFFFFFFF or a3 != 0xFFFFFFFFFFFFFFFF:
                self.last_error = 6
                ret = 0
            elif a2 != 0xFFFFFFFFFFFFFFFE and (a2 > 0xFFFFFFFF or a2 not in self.events):
                self.last_error = 6
                ret = 0
            elif inherit != 0 or options != 2:
                self.last_error = 87
                ret = 0
            elif not a4:
                self.last_error = 87
                ret = 0
            elif not self._writable(a4, 8):
                self.last_error = 998
                ret = 0
            else:
                duplicate = next((candidate for candidate in
                                  range(0x100, 0x100 + MAX_LOCAL_OBJECTS)
                                  if candidate not in self.events), None)
                if duplicate is None:
                    self.last_error = 8
                    ret = 0
                else:
                    if a2 == 0xFFFFFFFFFFFFFFFE:
                        self.events[duplicate] = {"type": "thread", "tid": self.thread_id}
                    else:
                        self.events[duplicate] = self.events[a2]
                    uc.mem_write(a4, struct.pack("<Q", duplicate))
                    ret = 1
        elif rax == SYS_CREATE_EVENT:
            if len(self.events) >= 16:
                ret = neg(-12)
            else:
                handle = next(candidate for candidate in
                              range(0x100, 0x100 + MAX_LOCAL_OBJECTS)
                              if candidate not in self.events)
                self.events[handle] = {
                    "type": "event", "manual": bool(a1),
                    "signaled": bool(a2)}
                ret = handle
        elif rax == SYS_CREATE_MUTEX:
            name = None
            if a3:
                try:
                    raw = self._cstr(a3)
                except UcError:
                    ret = neg(EFAULT)
                    raw = None
                    name = False
                if name is not False:
                    if not raw or len(raw) > 127:
                        ret = neg(EINVAL)
                        name = False
                    else:
                        name = raw
            if name is False:
                pass
            else:
                existing = None
                if name is not None:
                    for obj in self.events.values():
                        if obj.get("type") == "mutex" and obj.get("name") == name:
                            existing = obj
                            break
                if len(self.events) >= 16:
                    ret = neg(-12)
                else:
                    handle = next(candidate for candidate in
                                  range(0x100, 0x100 + MAX_LOCAL_OBJECTS)
                                  if candidate not in self.events)
                    if existing is not None:
                        self.events[handle] = existing
                        self.last_error = 183
                    else:
                        initially_owned = bool(a2)
                        self.events[handle] = {
                            "type": "mutex",
                            "owner": self.thread_id if initially_owned else 0,
                            "recursion": 1 if initially_owned else 0,
                            "name": name}
                        if name is not None:
                            self.last_error = 0
                    ret = handle
        elif rax == SYS_RELEASE_MUTEX:
            obj = self.events.get(a1)
            if obj is None or obj.get("type") != "mutex":
                ret = neg(EBADF)
            elif obj["owner"] != self.thread_id:
                ret = neg(EINVAL)
            else:
                if obj["recursion"] > 1:
                    obj["recursion"] -= 1
                else:
                    obj["owner"] = 0
                    obj["recursion"] = 0
                ret = 0
        elif rax == SYS_CREATE_SEMAPHORE:
            initial, maximum = a2, a3
            if maximum == 0 or initial > maximum:
                ret = neg(EINVAL)
            elif len(self.events) >= 16:
                ret = neg(-12)
            else:
                handle = next(candidate for candidate in
                              range(0x100, 0x100 + MAX_LOCAL_OBJECTS)
                              if candidate not in self.events)
                self.events[handle] = {
                    "type": "semaphore", "count": initial, "max": maximum,
                    "signaled": initial != 0}
                ret = handle
        elif rax == SYS_RELEASE_SEMAPHORE:
            obj = self.events.get(a1)
            release_count = a2
            if obj is None or obj.get("type") != "semaphore":
                ret = neg(EBADF)
            elif release_count == 0:
                ret = neg(EINVAL)
            elif release_count > obj["max"] or obj["count"] > obj["max"] - release_count:
                ret = neg(EINVAL)
            else:
                previous = obj["count"]
                obj["count"] += release_count
                obj["signaled"] = obj["count"] != 0
                if a3:
                    uc.mem_write(a3, struct.pack("<I", previous))
                ret = 0
        elif rax in (SYS_SET_EVENT, SYS_RESET_EVENT):
            event = self.events.get(a1)
            if event is None or event.get("type") != "event":
                ret = neg(EBADF)
            else:
                event["signaled"] = (rax == SYS_SET_EVENT)
                ret = 0
        elif rax == SYS_WAIT_EVENT:
            obj = self.events.get(a1)
            if obj is None:
                ret = neg(EBADF)
            elif obj["type"] == "event":
                if obj["signaled"]:
                    if not obj["manual"]:
                        obj["signaled"] = False
                    ret = 0
                else:
                    ret = 258 if a2 == 0 else 258
            elif obj["type"] == "mutex":
                if obj["owner"] == 0:
                    obj["owner"] = self.thread_id
                    obj["recursion"] = 1
                    ret = 0
                elif obj["owner"] == self.thread_id:
                    obj["recursion"] += 1
                    ret = 0
                else:
                    ret = 258
            elif obj["type"] == "semaphore":
                if obj["count"] == 0:
                    ret = 258
                else:
                    obj["count"] -= 1
                    obj["signaled"] = obj["count"] != 0
                    ret = 0
            else:
                ret = neg(EBADF)
        elif rax == SYS_WAIT_MULTIPLE_OBJECTS:
            ret = neg(self._wait_multiple(a1, a2, a3 != 0, a4 & 0xFFFFFFFF))
        elif rax in (SYS_ADD_ATOM, SYS_FIND_ATOM):
            name, err = self._cstr_bounded(a1, MAX_LOCAL_ATOM_NAME_LENGTH)
            if name is None:
                ret = neg(err)
            else:
                low = name.lower()
                existing = next((i for i, v in enumerate(self.atoms)
                                 if v.lower() == low), None)
                if existing is not None:
                    ret = FIRST_LOCAL_ATOM + existing
                elif rax == SYS_FIND_ATOM:
                    ret = neg(-2)  # ENOENT
                elif len(self.atoms) >= MAX_LOCAL_ATOMS:
                    ret = neg(-12)  # ENOMEM
                else:
                    self.atoms.append(name)
                    ret = FIRST_LOCAL_ATOM + len(self.atoms) - 1
        elif rax == SYS_GET_ATOM_NAME:
            buf_size = struct.unpack("<q", struct.pack("<Q", a3))[0]
            if not a2 or buf_size <= 0 or buf_size > 0x7FFFFFFF:
                ret = neg(EINVAL)
            elif a1 < FIRST_LOCAL_ATOM or a1 >= FIRST_LOCAL_ATOM + len(self.atoms):
                ret = neg(EBADF)
            else:
                stored = self.atoms[a1 - FIRST_LOCAL_ATOM].encode("latin1")
                copied = min(len(stored), buf_size - 1)
                payload = stored[:copied] + b"\0"
                if not self._writable(a2, len(payload)):
                    ret = neg(EFAULT)
                else:
                    uc.mem_write(a2, payload)
                    ret = copied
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


def _build_critical_section_fixture(workdir, name="CRITSECT.EXE"):
    out = workdir / name
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
         str(out), "--critical-section-suite"],
        check=True, stdout=subprocess.DEVNULL)
    return bytearray(out.read_bytes())


def _build_crt_string_fixture(workdir, name="STRTEST.EXE"):
    out = workdir / name
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
         str(out), "--crt-string-suite"],
        check=True, stdout=subprocess.DEVNULL)
    return bytearray(out.read_bytes())


def _build_dbcs_fixture(workdir, name="DBCSTEST.EXE"):
    out = workdir / name
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
         str(out), "--dbcs-suite"],
        check=True, stdout=subprocess.DEVNULL)
    return bytearray(out.read_bytes())


def _build_wide_char_fixture(workdir, name="WIDETEST.EXE"):
    out = workdir / name
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
         str(out), "--wide-char-suite"],
        check=True, stdout=subprocess.DEVNULL)
    return bytearray(out.read_bytes())


def _build_module_fixture(workdir, name="MODULETEST.EXE"):
    out = workdir / name
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
         str(out), "--module-test"],
        check=True, stdout=subprocess.DEVNULL)
    return bytearray(out.read_bytes())


def _build_virtualquery_fixture(workdir, name="VIRTUALQUERY.EXE"):
    out = workdir / name
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_virtualquery_pe64.py"),
         str(out), "--virtualquery-suite"],
        check=True, stdout=subprocess.DEVNULL)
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
    opt_size = struct.unpack_from("<H", pe, pe_off + 20)[0]
    num_sections = struct.unpack_from("<H", pe, pe_off + 6)[0]
    imp_rva = struct.unpack_from("<I", pe, opt + 112 + 8)[0]
    idata_raw, idata_rva = 0xA00, 0x2000
    for s in range(num_sections):
        sec = opt + opt_size + s * 40
        vsize, vrva, rsize, rptr = struct.unpack_from("<IIII", pe, sec + 8)
        span = max(vsize, rsize)
        if vrva <= imp_rva < vrva + span:
            idata_raw, idata_rva = rptr, vrva
            break
    result, descriptor = [], 0
    while True:
        desc_off = idata_raw + (imp_rva - idata_rva) + descriptor * 20
        ilt, _, _, module_name, iat = struct.unpack_from("<IIIII", pe, desc_off)
        if not any((ilt, module_name, iat)):
            return result
        i = 0
        while True:
            thunk = struct.unpack_from("<Q", pe, idata_raw + ilt - idata_rva + i * 8)[0]
            if not thunk:
                break
            name_off = idata_raw + thunk - idata_rva + 2
            name = pe[name_off:pe.index(b"\0", name_off)].decode()
            result.append((iat + i * 8, name)); i += 1
        descriptor += 1


class Env:
    """Emulated process: PE image + stub page + user stack, wired like the HeartOS PE loader."""

    def __init__(self, pe, stubs, offsets, files=None, command_line_page=b""):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        self.stubs, self.off = stubs, offsets
        self.k = GuestKernel(self.uc, files if files is not None else {"/HELLO.TXT": HELLO_TXT}, offsets)
        uc = self.uc
        uc.mem_map(IMAGE_BASE, 0x3000, UC_PROT_ALL)            # image (loader sets finer perms)
        uc.mem_write(IMAGE_BASE, bytes(pe[:0x200]))
        pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
        opt_size = struct.unpack_from("<H", pe, pe_off + 20)[0]
        num_sections = struct.unpack_from("<H", pe, pe_off + 6)[0]
        for s in range(num_sections):
            sec = pe_off + 24 + opt_size + s * 40
            _, vrva, rsize, rptr = struct.unpack_from("<IIII", pe, sec + 8)
            if rsize:
                uc.mem_write(IMAGE_BASE + vrva, bytes(pe[rptr:rptr + rsize]))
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
        by_name["GetStartupInfoA"] = "GetStartupInfoA"
        by_name["GetFileType"] = "GetFileType"
        by_name["GetCurrentProcessId"] = "GetCurrentProcessId"
        by_name["GetCurrentProcess"] = "GetCurrentProcess"
        by_name["GetCurrentThreadId"] = "GetCurrentThreadId"
        by_name["GetCurrentThread"] = "GetCurrentThread"
        by_name["GetThreadPriority"] = "GetThreadPriority"
        by_name["GetProcessAffinityMask"] = "GetProcessAffinityMask"
        by_name["SetProcessAffinityMask"] = "SetProcessAffinityMask"
        by_name["IsDBCSLeadByteEx"] = "IsDBCSLeadByteEx"
        by_name["MultiByteToWideChar"] = "MultiByteToWideChar"
        by_name["WideCharToMultiByte"] = "WideCharToMultiByte"
        by_name["GetHandleInformation"] = "GetHandleInformation"
        by_name["DuplicateHandle"] = "DuplicateHandle"
        by_name["Sleep"] = "Sleep"
        by_name["GetFileSize"] = "GetFileSize"
        by_name["GetLastError"] = "GetLastError"
        by_name["SetLastError"] = "SetLastError"
        by_name["GetTickCount"] = "GetTickCount"
        by_name["QueryPerformanceCounter"] = "QueryPerformanceCounter"
        by_name["QueryPerformanceFrequency"] = "QueryPerformanceFrequency"
        for name in ("memcpy", "memmove", "memset", "memcmp", "strlen",
                     "strcmp", "strcpy", "memchr", "strncmp", "_strnicmp",
                     "wcslen", "isspace",
                     "malloc", "calloc", "realloc", "free"):
            by_name[name] = name
        by_name["GetModuleHandleA"] = "GetModuleHandleA"
        by_name["GetModuleHandleW"] = "GetModuleHandleW"
        by_name["GetProcAddress"] = "GetProcAddress"
        by_name["VirtualQuery"] = "VirtualQuery"
        by_name["GetModuleFileNameA"] = "GetModuleFileNameA"
        by_name["GetModuleFileNameW"] = "GetModuleFileNameW"
        by_name["AddAtomA"] = "AddAtomA"
        by_name["FindAtomA"] = "FindAtomA"
        by_name["GetAtomNameA"] = "GetAtomNameA"
        by_name["CreateEventA"] = "CreateEventA"
        by_name["SetEvent"] = "SetEvent"
        by_name["ResetEvent"] = "ResetEvent"
        by_name["WaitForSingleObject"] = "WaitForSingleObject"
        by_name["WaitForMultipleObjects"] = "WaitForMultipleObjects"
        by_name["CreateMutexA"] = "CreateMutexA"
        by_name["ReleaseMutex"] = "ReleaseMutex"
        by_name["CreateSemaphoreA"] = "CreateSemaphoreA"
        by_name["ReleaseSemaphore"] = "ReleaseSemaphore"
        by_name["TlsAlloc"] = "TlsAlloc"
        by_name["TlsGetValue"] = "TlsGetValue"
        by_name["TlsSetValue"] = "TlsSetValue"
        for name in SYS_CRITICAL_SECTION:
            by_name[name] = name
        by_name["CloseHandle"] = "CloseHandle"
        for iat_rva, name in _imports(pe):
            uc.mem_write(IMAGE_BASE + iat_rva, struct.pack("<Q", STUB_PAGE + offsets[by_name[name]]))
        uc.hook_add(UC_HOOK_INTR, self.k.on_int)

    def run_program(self):
        ret = STUB_PAGE + self.off["ReturnToExit"]
        rsp = STACK_TOP - 40
        self.uc.mem_write(rsp, struct.pack("<Q", ret))
        self.uc.reg_write(UC_X86_REG_RSP, rsp)
        try:
            self.uc.emu_start(IMAGE_BASE + 0x1000, 0, count=20000)
        except UcError as e:
            return ("fault", str(e), self.uc.reg_read(UC_X86_REG_RIP))
        return ("exit", self.k.exit_code)

    def call_stub(self, name, rcx=0, rdx=0, r8=0, r9=0, stack_args=(), dirty_slot=None):
        """Call a stub like a Win64 caller would: RSP % 16 == 8 at entry,
        32-byte shadow space, args 5+ at [rsp+0x28]...
        Also verifies Win64 nonvolatile registers, RSP balance, DF == 0, and
        internal CALL alignment + 32-byte shadow space reservation.
        `dirty_slot`: pre-fill the 5th-arg slot (qword) before the call."""
        uc = self.uc
        frame = 0x40007DF8
        uc.mem_write(frame, b"\xCC" * 0x80)
        uc.mem_write(frame, struct.pack("<Q", SENTINEL))           # return address
        for i, v in enumerate(stack_args):
            uc.mem_write(frame + 0x28 + 8 * i, struct.pack("<Q", v))
        if dirty_slot is not None:
            uc.mem_write(frame + 0x28, struct.pack("<Q", dirty_slot))
        for reg, v in ((UC_X86_REG_RCX, rcx), (UC_X86_REG_RDX, rdx), (UC_X86_REG_R8, r8), (UC_X86_REG_R9, r9)):
            uc.reg_write(reg, v)
        nonvolatile = (
            ("rdi", UC_X86_REG_RDI, 0x1111),
            ("rsi", UC_X86_REG_RSI, 0x2222),
            ("rbx", UC_X86_REG_RBX, 0x3333),
            ("rbp", UC_X86_REG_RBP, 0x4444555566667777),
            ("r12", UC_X86_REG_R12, 0x1212121212121212),
            ("r13", UC_X86_REG_R13, 0x1313131313131313),
            ("r14", UC_X86_REG_R14, 0x1414141414141414),
            ("r15", UC_X86_REG_R15, 0x1515151515151515),
        )
        for _, reg, val in nonvolatile:
            uc.reg_write(reg, val)
        eflags = uc.reg_read(UC_X86_REG_EFLAGS) & ~(1 << 10)    # clear DF
        uc.reg_write(UC_X86_REG_EFLAGS, eflags)
        uc.reg_write(UC_X86_REG_RSP, frame)

        internal_calls = []
        call_violations = []

        def check_stub_call(emu, address, size, _):
            insn = bytes(emu.mem_read(address, min(size, 4)))
            is_call = bool(insn) and (
                insn[0] == 0xE8 or
                (len(insn) >= 2 and insn[0] == 0xFF and ((insn[1] >> 3) & 7) == 2)
            )
            if not is_call:
                return
            call_rsp = emu.reg_read(UC_X86_REG_RSP)
            internal_calls.append((address - STUB_PAGE, call_rsp))
            if (call_rsp & 0xF) != 0:
                call_violations.append(
                    f"{name}+{address - STUB_PAGE:#x}: RSP={call_rsp:#x} misaligned (mod16={call_rsp & 0xF})"
                )
            if call_rsp + 0x20 > frame:
                call_violations.append(
                    f"{name}+{address - STUB_PAGE:#x}: RSP={call_rsp:#x} lacks 32-byte shadow space below frame={frame:#x}"
                )

        hook = uc.hook_add(UC_HOOK_CODE, check_stub_call,
                           begin=STUB_PAGE, end=STUB_PAGE + 0xFFF)
        try:
            uc.emu_start(STUB_PAGE + self.off[name], SENTINEL)
        finally:
            uc.hook_del(hook)

        rax = uc.reg_read(UC_X86_REG_RAX)
        rdi = uc.reg_read(UC_X86_REG_RDI)
        rsi = uc.reg_read(UC_X86_REG_RSI)
        rsp_after = uc.reg_read(UC_X86_REG_RSP)
        df_after = (uc.reg_read(UC_X86_REG_EFLAGS) >> 10) & 1
        clobbered = [
            f"{rname}={uc.reg_read(reg):#x}!=expected {val:#x}"
            for rname, reg, val in nonvolatile
            if uc.reg_read(reg) != val
        ]
        self.last_abi = {
            "internal_calls": internal_calls,
            "call_violations": call_violations,
            "rsp_after": rsp_after,
            "expected_rsp": frame + 8,
            "clobbered": clobbered,
            "df_after": df_after,
        }
        if name != "ExitProcess" and uc.reg_read(UC_X86_REG_RIP) == SENTINEL:
            if call_violations:
                raise AssertionError(f"Win64 internal CALL ABI violation in {name}: {call_violations}")
            if clobbered:
                raise AssertionError(f"Win64 nonvolatile register clobbered in {name}: {clobbered}")
            if rsp_after != frame + 8:
                raise AssertionError(
                    f"Win64 RSP imbalance in {name}: got {rsp_after:#x}, expected {frame + 8:#x}"
                )
            if df_after != 0:
                raise AssertionError(f"Win64 direction flag left set in {name}")
        return (rax, rdi, rsi, rsp_after)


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

    def test_module_lookup_bounded_resolve_only_and_last_error(self):
        e = self.env()
        module_name = 0x40007500
        export_name = 0x40007600
        e.uc.mem_write(module_name, "KeRnEl32.DlL\0".encode("utf-16-le"))
        e.call_stub("SetLastError", rcx=0xA1B2C3D4)
        module = e.call_stub("GetModuleHandleW", rcx=module_name)[0]
        self.assertEqual(module, 0x0000400000000000 | (e.k.process_id << 8) | 1)
        self.assertEqual(e.k.last_error, 0xA1B2C3D4)

        e.uc.mem_write(export_name, b"GetTickCount64\0")
        self.assertEqual(e.call_stub("GetProcAddress", rcx=module,
                                     rdx=export_name)[0],
                         STUB_PAGE + e.off["GetTickCount64"])
        self.assertEqual(e.k.last_error, 0xA1B2C3D4)

        e.uc.mem_write(module_name, "MSVCRT.dll\0".encode("utf-16-le"))
        crt_module = e.call_stub("GetModuleHandleW", rcx=module_name)[0]
        e.uc.mem_write(export_name, b"memcpy\0")
        self.assertEqual(e.call_stub("GetProcAddress", rcx=crt_module,
                                     rdx=export_name)[0],
                         STUB_PAGE + e.off["memcpy"])
        e.uc.mem_write(export_name, b"GetTickCount64\0")
        self.assertEqual(e.call_stub("GetProcAddress", rcx=crt_module,
                                     rdx=export_name)[0], 0)
        self.assertEqual(e.k.last_error, ERROR_PROC_NOT_FOUND)

        e.uc.mem_write(module_name, "missing.dll\0".encode("utf-16-le"))
        self.assertEqual(e.call_stub("GetModuleHandleW", rcx=module_name)[0], 0)
        self.assertEqual(e.k.last_error, ERROR_MOD_NOT_FOUND)

        e.call_stub("SetLastError", rcx=0x55AA)
        e.uc.mem_write(export_name, b"NotAnExport\0")
        self.assertEqual(e.call_stub("GetProcAddress", rcx=module,
                                     rdx=export_name)[0], 0)
        self.assertEqual(e.k.last_error, ERROR_PROC_NOT_FOUND)
        self.assertEqual(e.call_stub("GetProcAddress", rcx=module,
                                     rdx=7)[0], 0)  # ordinal is not table-backed
        self.assertEqual(e.k.last_error, ERROR_PROC_NOT_FOUND)
        self.assertEqual(e.call_stub("GetProcAddress", rcx=module,
                                     rdx=0x900000)[0], 0)
        self.assertEqual(e.k.last_error, ERROR_NOACCESS)

        e.call_stub("SetLastError", rcx=0x1234)
        self.assertEqual(e.call_stub("GetProcAddress", rcx=0x1234,
                                     rdx=export_name)[0], 0)
        self.assertEqual(e.k.last_error, ERROR_MOD_NOT_FOUND)

        # The patched immediate for GetModuleHandleW must stay inside its stub,
        # and GetProcAddress must start after ReleaseMutex and before the next
        # fixed synchronization stub.
        self.assertEqual(self.stubs[self.off["GetModuleHandleW"]], 0xE3)
        self.assertEqual(self.stubs[self.off["GetModuleHandleW"] + 2], 0x57)
        self.assertEqual(self.stubs[self.off["GetProcAddress"]], 0x49)
        self.assertLess(self.off["GetProcAddress"] + 17,
                        self.off["CreateSemaphoreA"])

    def test_module_lookup_null_and_bad_utf16_pointer(self):
        e = self.env()
        self.assertEqual(e.call_stub("GetModuleHandleW")[0], IMAGE_BASE)
        e.call_stub("SetLastError", rcx=0xCAFE)
        self.assertEqual(e.call_stub("GetModuleHandleW", rcx=0x900000)[0], 0)
        self.assertEqual(e.k.last_error, ERROR_NOACCESS)
        e.uc.mem_write(0x40007500, struct.pack("<64H", *([ord("A")] * 64)))
        self.assertEqual(e.call_stub("GetModuleHandleW",
                                     rcx=0x40007500)[0], 0)
        self.assertEqual(e.k.last_error, 87)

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

    def test_win64_abi_dirty_upper_dwords_and_internal_call_paths(self):
        e = Env(self.pe, self.stubs, self.off, command_line_page=self.command_line_page)

        # WriteFile must zero-extend 32-bit DWORD nNumberOfBytesToWrite (r8d)
        # rather than passing dirty upper bits in R8.
        msg_ptr = 0x40007000
        written_ptr = 0x40007040
        e.uc.mem_write(msg_ptr, b"abi!")
        e.uc.mem_write(written_ptr, struct.pack("<I", 0xDEADBEEF))
        before = len(e.k.syscalls)
        rax, _, _, _ = e.call_stub(
            "WriteFile",
            rcx=0xCAFE0000FFFFFFF5,   # STD_OUTPUT_HANDLE (-11) with dirty upper bits
            rdx=msg_ptr,
            r8=0xDEADFACE00000004,    # nNumberOfBytesToWrite = 4 with dirty upper dword
            r9=written_ptr,
            stack_args=(0,),
        )
        self.assertEqual(rax, 1)
        self.assertEqual(e.k.out, b"abi!")
        self.assertEqual(struct.unpack("<I", bytes(e.uc.mem_read(written_ptr, 4)))[0], 4)
        self.assertEqual(len(e.k.syscalls[before:]), 1)
        self.assertEqual((e.k.syscalls[before][0], e.k.syscalls[before][1][:2]),
                         (SYS_WRITE, (msg_ptr, 4)))

        # GetModuleFileNameA invokes internal `call crt_strcpy` and must keep
        # RSP 16-byte aligned with 32-byte shadow space at the internal CALL.
        buf_a = 0x40007100
        e.uc.mem_write(buf_a, b"\xAA" * 32)
        rax, _, _, _ = e.call_stub("GetModuleFileNameA", rcx=0, rdx=buf_a, r8=0xDEAD00000000000F)
        self.assertEqual(rax, 14)
        self.assertEqual(len(e.last_abi["internal_calls"]), 1)
        self.assertEqual(bytes(e.uc.mem_read(buf_a, 15)), b"C:\\MEMTEST.EXE\0")

        # GetModuleFileNameA boundary fail (nSize == 14 cannot fit 14 chars + NUL).
        before = len(e.k.syscalls)
        e.uc.mem_write(buf_a, b"\xBB" * 32)
        rax, _, _, _ = e.call_stub("GetModuleFileNameA", rcx=0, rdx=buf_a, r8=14)
        self.assertEqual(rax, 0)
        self.assertEqual(e.k.syscalls[before:], [])

        # GetModuleFileNameW must NOT write the NUL terminator out of bounds when
        # nSize == 14 (14 UTF-16 chars without room for NUL).
        buf_w = 0x40007200
        canary = b"\x5A\xA5" * 16
        e.uc.mem_write(buf_w, canary)
        rax, _, _, _ = e.call_stub("GetModuleFileNameW", rcx=0, rdx=buf_w, r8=14)
        self.assertEqual(rax, 0)
        self.assertEqual(bytes(e.uc.mem_read(buf_w + 14 * 2, 2)), b"\x5A\xA5")

        # GetModuleFileNameW succeeds at nSize == 15 with dirty upper bits in R8.
        e.uc.mem_write(buf_w, canary)
        rax, _, _, _ = e.call_stub("GetModuleFileNameW", rcx=0, rdx=buf_w, r8=0xFFFF00000000000F)
        self.assertEqual(rax, 14)
        self.assertEqual(bytes(e.uc.mem_read(buf_w, 30)), "C:\\MEMTEST.EXE\0".encode("utf-16le"))

    def test_win64_abi_systematic_all_exports_and_return_trampoline(self):
        e = Env(self.pe, self.stubs, self.off, command_line_page=self.command_line_page)
        tmp_buf = 0x40007000
        tmp_buf2 = 0x40007080
        out_dword = 0x40007100
        out_qword = 0x40007120

        # Invalid-input branches must restore RSP, preserve all nonvolatile
        # registers, and trigger zero unintended syscalls.
        # Early stub-validated failure paths must restore RSP, preserve all
        # nonvolatile registers, and invoke NO underlying resource/VFS/memory
        # syscall (only SYS_SET_LAST_ERROR where documented).
        invalid_no_syscall = [
            ("GetStdHandle", (0xDEAD0000FFFFFFF4, 0, 0, 0, ())),        # -12 invalid handle
            ("VirtualAlloc", (0x1000, 4096, 0x3000, 0x04, ())),          # non-null lpAddress
            ("VirtualAlloc", (0, 0, 0x3000, 0x04, ())),                  # zero dwSize
            ("VirtualFree", (0, 0, 0x8000, 0, ())),                      # null lpAddress
            ("VirtualFree", (0x40000000, 4096, 0x8000, 0, ())),          # MEM_RELEASE with dwSize != 0
            ("VirtualFree", (0x40000000, 0, 0x1000, 0, ())),             # unsupported dwFreeType
            ("HeapAlloc", (0x999, 0, 16, 0, ())),                        # non-process heap handle
            ("HeapAlloc", (1, 0, 0, 0, ())),                             # zero dwBytes
            ("HeapFree", (0x999, 0, 0x40000000, 0, ())),                 # non-process heap handle
            ("CreateFileA", (0, 0x80000000, 0, 0, (3,))),                # null lpFileName
            ("CreateFileA", (tmp_buf, 0x40000000, 0, 0, (3,))),          # non-read dwDesiredAccess
            ("CreateFileA", (tmp_buf, 0x80000000, 0, 0, (2,))),          # CREATE_ALWAYS unsupported
            ("ReadFile", (3, tmp_buf, 4, out_dword, (1,))),              # non-null lpOverlapped
            ("SetFilePointer", (3, 0, out_dword, 3, ())),                # non-null high ptr
            ("SetFilePointer", (3, 0, 0, 3, ())),                        # invalid move method 3
            ("SetFilePointerEx", (3, 0, out_qword, 3, ())),              # null displacement ptr
            ("SetFilePointerEx", (3, tmp_buf, out_qword, 3, ())),        # invalid move method 3
            ("GetFileAttributesA", (0, 0, 0, 0, ())),                    # null path
            ("GetFileAttributesW", (0, 0, 0, 0, ())),                    # null path
            ("GetModuleHandleA", (tmp_buf, 0, 0, 0, ())),                # non-null unsupported
            ("GetModuleFileNameA", (0x1234, tmp_buf, 32, 0, ())),        # non-null hModule
            ("GetModuleFileNameA", (0, 0, 32, 0, ())),                   # null lpFilename
            ("GetModuleFileNameW", (0x1234, tmp_buf, 32, 0, ())),        # non-null hModule
            ("GetModuleFileNameW", (0, 0, 32, 0, ())),                   # null lpFilename
        ]
        # Write a clean ASCII string at tmp_buf for path/handle checks.
        e.uc.mem_write(tmp_buf, b"/HELLO.TXT\0")
        for name, (rcx, rdx, r8, r9, st) in invalid_no_syscall:
            before = len(e.k.syscalls)
            e.call_stub(name, rcx=rcx, rdx=rdx, r8=r8, r9=r9, stack_args=st)
            non_err = [sc for sc in e.k.syscalls[before:] if sc[0] != SYS_SET_LAST_ERROR]
            self.assertEqual(non_err, [],
                             f"{name} issued unintended syscall on invalid args")

        # Exercise every non-exiting export systematically on valid/failure paths
        # while call_stub asserts full Win64 ABI compliance on each invocation.
        covered = set()

        e.uc.mem_write(tmp_buf, b"/HELLO.TXT\0")
        fd, _, _, _ = e.call_stub("CreateFileA", rcx=tmp_buf, rdx=0x80000000, stack_args=(3,))
        self.assertGreaterEqual(fd, FIRST_FD)
        covered.add("CreateFileA")

        self.assertEqual(e.call_stub("GetFileType", rcx=fd)[0], 1)
        covered.add("GetFileType")
        self.assertEqual(e.call_stub("GetFileSize", rcx=fd, rdx=out_dword)[0], len(HELLO_TXT))
        covered.add("GetFileSize")
        self.assertEqual(e.call_stub("GetFileSizeEx", rcx=fd, rdx=out_qword)[0], 1)
        covered.add("GetFileSizeEx")
        self.assertEqual(e.call_stub("SetFilePointer", rcx=fd, rdx=1, r8=0, r9=0)[0], 1)
        covered.add("SetFilePointer")
        e.uc.mem_write(tmp_buf2, struct.pack("<q", 0))
        self.assertEqual(e.call_stub("SetFilePointerEx", rcx=fd, rdx=tmp_buf2, r8=out_qword, r9=0)[0], 1)
        covered.add("SetFilePointerEx")
        e.uc.mem_write(out_dword, struct.pack("<I", 0))
        self.assertEqual(e.call_stub("ReadFile", rcx=fd, rdx=tmp_buf2, r8=5, r9=out_dword, stack_args=(0,))[0], 1)
        covered.add("ReadFile")
        self.assertEqual(e.call_stub("CloseHandle", rcx=fd)[0], 1)
        covered.add("CloseHandle")

        # Failure tail paths calling set_last_error_from_errno (exercise internal CALL thunks).
        e.uc.mem_write(tmp_buf2, struct.pack("<q", 0))
        for fail_call in (
            ("CreateFileA", dict(rcx=tmp_buf, rdx=0x80000000, stack_args=(3,))),  # after /MISSING write below
            ("ReadFile", dict(rcx=99, rdx=tmp_buf2, r8=4, r9=out_dword, stack_args=(0,))),
            ("CloseHandle", dict(rcx=99)),
            ("SetFilePointer", dict(rcx=99, rdx=0, r8=0, r9=0)),
            ("SetFilePointerEx", dict(rcx=99, rdx=tmp_buf2, r8=out_qword, r9=0)),
            ("GetFileSize", dict(rcx=99, rdx=0)),
            ("GetFileSizeEx", dict(rcx=99, rdx=out_qword)),
            ("GetFileAttributesA", dict(rcx=tmp_buf)),
        ):
            e.uc.mem_write(tmp_buf, b"/MISSING\0")
            e.call_stub(fail_call[0], **fail_call[1])
            self.assertGreaterEqual(len(e.last_abi["internal_calls"]), 1, fail_call[0])

        e.uc.mem_write(tmp_buf, "/MISSING\0".encode("utf-16le"))
        e.call_stub("GetFileAttributesW", rcx=tmp_buf)
        self.assertGreaterEqual(len(e.last_abi["internal_calls"]), 1, "GetFileAttributesW")
        covered.update(("GetFileAttributesA", "GetFileAttributesW"))

        self.assertEqual(e.call_stub("GetStdHandle", rcx=0xFFFFFFFFFFFFFFF5)[0], 1)
        covered.add("GetStdHandle")
        e.uc.mem_write(tmp_buf, b"ok")
        self.assertEqual(e.call_stub("WriteFile", rcx=1, rdx=tmp_buf, r8=2, r9=out_dword, stack_args=(0,))[0], 1)
        covered.add("WriteFile")

        e.call_stub("SetLastError", rcx=0x12345678)
        self.assertEqual(e.call_stub("GetLastError")[0], 0x12345678)
        covered.update(("SetLastError", "GetLastError"))

        heap_h = e.call_stub("GetProcessHeap")[0]
        self.assertEqual(heap_h, 0x1)
        covered.add("GetProcessHeap")
        va = e.call_stub("VirtualAlloc", rcx=0, rdx=4096, r8=0x3000, r9=0x04)[0]
        self.assertNotEqual(va, 0)
        self.assertEqual(e.call_stub("VirtualFree", rcx=va, rdx=0, r8=0x8000)[0], 1)
        covered.update(("VirtualAlloc", "VirtualFree"))
        ha = e.call_stub("HeapAlloc", rcx=heap_h, rdx=8, r8=64)[0]
        self.assertNotEqual(ha, 0)
        self.assertEqual(e.call_stub("HeapFree", rcx=heap_h, rdx=0, r8=ha)[0], 1)
        covered.update(("HeapAlloc", "HeapFree"))

        ma = e.call_stub("malloc", rcx=32)[0]
        self.assertNotEqual(ma, 0)
        e.call_stub("free", rcx=ma)
        ca = e.call_stub("calloc", rcx=4, rdx=16)[0]
        self.assertNotEqual(ca, 0)
        ca2 = e.call_stub("realloc", rcx=ca, rdx=96)[0]
        self.assertNotEqual(ca2, 0)
        e.call_stub("free", rcx=ca2)
        covered.update(("malloc", "calloc", "realloc", "free"))

        e.uc.mem_write(tmp_buf, b"hello\0")
        e.uc.mem_write(tmp_buf2, b"world!\0")
        self.assertEqual(e.call_stub("strlen", rcx=tmp_buf)[0], 5)
        self.assertEqual(e.call_stub("strcmp", rcx=tmp_buf, rdx=tmp_buf)[0], 0)
        self.assertEqual(e.call_stub("strcpy", rcx=tmp_buf2, rdx=tmp_buf)[0], tmp_buf2)
        self.assertEqual(e.call_stub("memset", rcx=tmp_buf, rdx=0x41, r8=3)[0], tmp_buf)
        self.assertEqual(e.call_stub("memcpy", rcx=tmp_buf2, rdx=tmp_buf, r8=3)[0], tmp_buf2)
        self.assertEqual(e.call_stub("memmove", rcx=tmp_buf + 1, rdx=tmp_buf, r8=3)[0], tmp_buf + 1)
        self.assertEqual(e.call_stub("memcmp", rcx=tmp_buf, rdx=tmp_buf, r8=3)[0], 0)
        covered.update(("strlen", "strcmp", "strcpy", "memset", "memcpy", "memmove", "memcmp"))

        e.uc.mem_write(tmp_buf, b"\x80x\0")
        self.assertEqual(e.call_stub("memchr", rcx=tmp_buf, rdx=0x80,
                                     r8=3)[0], tmp_buf)
        e.uc.mem_write(tmp_buf2, b"same\0")
        self.assertEqual(e.call_stub("strncmp", rcx=tmp_buf2, rdx=tmp_buf2,
                                     r8=4)[0], 0)
        e.uc.mem_write(tmp_buf, struct.pack("<3H", 0x41, 0x03A9, 0))
        self.assertEqual(e.call_stub("wcslen", rcx=tmp_buf)[0], 2)
        e.uc.mem_write(tmp_buf, b"AbC\0")
        e.uc.mem_write(tmp_buf2, b"aBc\0")
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=tmp_buf, rdx=tmp_buf2, r8=3)[0], 0)
        before = len(e.k.syscalls)
        e.k.last_error = 0x12345678
        for value in range(256):
            expected = 8 if value in (9, 10, 11, 12, 13, 32) else 0
            self.assertEqual(e.call_stub("isspace", rcx=0xDEAD000000000000 | value)[0], expected)
        for value in (0xFFFFFFFF, 256, 0x80000000, 0x80000009):
            self.assertEqual(e.call_stub("isspace", rcx=value)[0], 0)
        self.assertEqual(e.k.syscalls[before:], [])
        self.assertEqual(e.k.last_error, 0x12345678)
        covered.update(("memchr", "strncmp", "_strnicmp", "wcslen", "isspace"))

        self.assertEqual(e.call_stub("GetTickCount")[0], (e.k.ticks * 10) & 0xFFFFFFFF)
        self.assertEqual(e.call_stub("GetTickCount64")[0], e.k.ticks * 10)
        startup_info = 0x40007700
        e.uc.mem_write(startup_info, b"\xA5" * 104)
        e.call_stub("GetStartupInfoA", rcx=startup_info)
        self.assertEqual(
            struct.unpack("<I", bytes(e.uc.mem_read(startup_info, 4)))[0],
            104)
        covered.add("GetStartupInfoA")
        self.assertEqual(e.call_stub("GetCurrentProcessId")[0], e.k.process_id)
        self.assertEqual(e.call_stub("GetCurrentProcess")[0], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(e.call_stub("GetCurrentThreadId")[0], e.k.thread_id)
        self.assertEqual(e.call_stub("GetCurrentThread")[0],
                         0xFFFFFFFFFFFFFFFE)
        self.assertEqual(e.call_stub(
            "GetThreadPriority", rcx=0xFFFFFFFFFFFFFFFE)[0], 0)
        self.assertEqual(e.call_stub(
            "GetProcessAffinityMask", rcx=0xFFFFFFFFFFFFFFFF,
            rdx=out_qword, r8=out_qword + 8)[0], 1)
        self.assertEqual(struct.unpack("<QQ", bytes(
            e.uc.mem_read(out_qword, 16))), (1, 1))
        affinity_last_error = 0xA1B2C3D4
        e.call_stub("SetLastError", rcx=affinity_last_error)
        self.assertEqual(e.call_stub(
            "SetProcessAffinityMask", rcx=0xFFFFFFFFFFFFFFFF,
            rdx=1)[0], 1)
        self.assertEqual(self._last_error(e), affinity_last_error)
        dbcs_last_error = 0xD1B2C3D4
        e.call_stub("SetLastError", rcx=dbcs_last_error)
        self.assertEqual(e.call_stub(
            "IsDBCSLeadByteEx", rcx=932, rdx=0x81)[0], 1)
        self.assertEqual(self._last_error(e), dbcs_last_error)
        e.call_stub("Sleep", rcx=1)
        self.assertEqual(e.call_stub("QueryPerformanceCounter", rcx=out_qword)[0], 1)
        self.assertEqual(e.call_stub("QueryPerformanceFrequency", rcx=out_qword)[0], 1)
        covered.update((
            "GetTickCount", "GetTickCount64", "GetCurrentProcessId",
            "GetCurrentProcess", "GetCurrentThreadId", "GetCurrentThread",
            "GetThreadPriority", "GetProcessAffinityMask",
            "SetProcessAffinityMask", "IsDBCSLeadByteEx", "Sleep",
            "QueryPerformanceCounter", "QueryPerformanceFrequency",
        ))

        self.assertNotEqual(e.call_stub("GetCommandLineA")[0], 0)
        self.assertNotEqual(e.call_stub("GetCommandLineW")[0], 0)
        self.assertEqual(e.call_stub("GetModuleHandleA", rcx=0)[0], IMAGE_BASE)
        self.assertEqual(e.call_stub("GetModuleHandleW", rcx=0)[0], IMAGE_BASE)
        self.assertEqual(e.call_stub("GetModuleFileNameA", rcx=0, rdx=tmp_buf, r8=32)[0], 14)
        self.assertEqual(e.call_stub("GetModuleFileNameW", rcx=0, rdx=tmp_buf, r8=32)[0], 14)
        covered.update((
            "GetCommandLineA", "GetCommandLineW", "GetModuleHandleA",
            "GetModuleHandleW", "GetModuleFileNameA", "GetModuleFileNameW",
        ))

        e.uc.mem_write(tmp_buf, b"SysAtom\0")
        a_sys = e.call_stub("AddAtomA", rcx=tmp_buf)[0]
        self.assertEqual(a_sys, FIRST_LOCAL_ATOM)
        self.assertEqual(e.call_stub("FindAtomA", rcx=tmp_buf)[0], a_sys)
        self.assertEqual(e.call_stub("GetAtomNameA", rcx=a_sys, rdx=tmp_buf2, r8=32)[0], 7)
        self.assertEqual(bytes(e.uc.mem_read(tmp_buf2, 8)), b"SysAtom\0")
        covered.update(("AddAtomA", "FindAtomA", "GetAtomNameA"))

        event = e.call_stub("CreateEventA", rcx=0, rdx=1, r8=0, r9=0)[0]
        self.assertEqual(e.call_stub("SetEvent", rcx=event)[0], 1)
        multi_handles = 0x40007400
        e.uc.mem_write(multi_handles, struct.pack("<Q", event))
        self.assertEqual(e.call_stub(
            "WaitForMultipleObjects", rcx=1, rdx=multi_handles,
            r8=0, r9=0)[0], 0)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=event, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ResetEvent", rcx=event)[0], 1)
        self.assertEqual(e.call_stub("SetEvent", rcx=event)[0], 1)
        flags = out_dword
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=event, rdx=flags)[0], 1)
        self.assertEqual(struct.unpack("<I", bytes(e.uc.mem_read(flags, 4)))[0],
                         0)
        duplicate_out = out_qword
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=event,
            r8=0xFFFFFFFFFFFFFFFF, r9=duplicate_out,
            stack_args=(0, 0, 2))[0], 1)
        duplicate = struct.unpack(
            "<Q", bytes(e.uc.mem_read(duplicate_out, 8)))[0]
        self.assertEqual(e.call_stub("CloseHandle", rcx=event)[0], 1)
        self.assertEqual(e.call_stub(
            "WaitForSingleObject", rcx=duplicate, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("CloseHandle", rcx=duplicate)[0], 1)
        covered.update(("GetHandleInformation", "DuplicateHandle",
                        "CloseHandle"))
        mutex = e.call_stub("CreateMutexA", rcx=0, rdx=1, r8=0, r9=0)[0]
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=mutex, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=mutex)[0], 1)
        sem = e.call_stub("CreateSemaphoreA", rcx=0, rdx=1, r8=3, r9=0)[0]
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=sem, rdx=0)[0], 0)
        prev = 0x40007500
        self.assertEqual(e.call_stub("ReleaseSemaphore", rcx=sem, rdx=1, r8=prev)[0], 1)
        covered.update(("CreateEventA", "SetEvent", "WaitForSingleObject", "ResetEvent",
                        "WaitForMultipleObjects",
                        "CreateMutexA", "ReleaseMutex", "CreateSemaphoreA",
                        "ReleaseSemaphore"))

        wide_source = 0x40007700
        wide_output = 0x40007780
        used_default = 0x400077F0
        utf8 = b"A\xC3\xA9\xE2\x82\xAC"
        e.uc.mem_write(wide_source, utf8)
        self.assertEqual(e.call_stub(
            "MultiByteToWideChar", rcx=65001, rdx=0, r8=wide_source, r9=len(utf8),
            stack_args=(wide_output, 16))[0], 3)
        self.assertEqual(struct.unpack(
            "<3H", bytes(e.uc.mem_read(wide_output, 6))), (0x41, 0xE9, 0x20AC))
        self.assertEqual(e.call_stub(
            "MultiByteToWideChar", rcx=65001, rdx=0, r8=wide_source, r9=len(utf8),
            stack_args=(0, 0))[0], 3)
        self.assertEqual(e.call_stub(
            "MultiByteToWideChar", rcx=65001, rdx=0, r8=wide_source, r9=len(utf8),
            stack_args=(wide_output, 2))[0], 0)
        self.assertEqual(self._last_error(e), 122)
        self.assertEqual(e.call_stub(
            "WideCharToMultiByte", rcx=65001, rdx=0, r8=wide_output, r9=3,
            stack_args=(wide_source, 16, 0, used_default))[0], len(utf8))
        self.assertEqual(bytes(e.uc.mem_read(wide_source, len(utf8))), utf8)
        self.assertEqual(struct.unpack(
            "<I", bytes(e.uc.mem_read(used_default, 4)))[0], 0)
        e.uc.mem_write(wide_source, b"\x00\x01")
        self.assertEqual(e.call_stub(
            "WideCharToMultiByte", rcx=1252, rdx=0, r8=wide_source, r9=1,
            stack_args=(wide_output, 4, 0, used_default))[0], 1)
        self.assertEqual(bytes(e.uc.mem_read(wide_output, 1)), b"?")
        self.assertEqual(struct.unpack(
            "<I", bytes(e.uc.mem_read(used_default, 4)))[0], 1)
        covered.update(("MultiByteToWideChar", "WideCharToMultiByte"))

        tls_index = e.call_stub("TlsAlloc")[0]
        self.assertEqual(tls_index, 0)
        self.assertEqual(e.call_stub("TlsSetValue", rcx=tls_index,
                                     rdx=0x1234567887654321)[0], 1)
        self.assertEqual(e.call_stub("TlsGetValue", rcx=tls_index)[0],
                         0x1234567887654321)
        covered.update(("TlsAlloc", "TlsGetValue", "TlsSetValue"))

        critical_section = 0x40007600
        e.uc.mem_write(critical_section, b"\0" * 40)
        critical_args = {"rcx": critical_section}
        critical_last_error = self._seed(e, 0x5A5AA5A5)
        self.assertEqual(e.call_stub(
            "InitializeCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "InitializeCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "TryEnterCriticalSection", **critical_args)[0], 1)
        self.assertEqual(e.call_stub(
            "EnterCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "SetCriticalSectionSpinCount", rcx=critical_section,
            rdx=0xFFFFFFFE)[0], 0)
        self.assertEqual(e.call_stub(
            "SetCriticalSectionSpinCount", rcx=critical_section,
            rdx=7)[0], 0xFFFFFFFE)
        self.assertEqual(e.call_stub(
            "LeaveCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "LeaveCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "TryEnterCriticalSection", **critical_args)[0], 1)
        self.assertEqual(e.call_stub(
            "LeaveCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "DeleteCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "InitializeCriticalSection", **critical_args)[0], 0)
        self.assertEqual(e.call_stub(
            "DeleteCriticalSection", **critical_args)[0], 0)
        self.assertEqual(self._last_error(e), critical_last_error)
        covered.update(SYS_CRITICAL_SECTION)

        vq_buffer = 0x40007100
        virtualquery_last_error = self._seed(e, 0xA55A1234)
        self.assertEqual(e.call_stub(
            "VirtualQuery", rcx=IMAGE_BASE + 0x1000, rdx=vq_buffer,
            r8=48)[0], 48)
        vq = bytes(e.uc.mem_read(vq_buffer, 48))
        self.assertEqual(struct.unpack_from("<Q", vq, 0)[0], IMAGE_BASE + 0x1000)
        self.assertEqual(struct.unpack_from("<Q", vq, 8)[0], IMAGE_BASE)
        self.assertEqual(struct.unpack_from("<I", vq, 32)[0], 0x1000)
        self.assertEqual(struct.unpack_from("<I", vq, 36)[0], 0x20)
        self.assertEqual(struct.unpack_from("<I", vq, 40)[0], 0x1000000)
        self.assertEqual(self._last_error(e), virtualquery_last_error)
        covered.add("VirtualQuery")

        # Verify ExitProcess forwards 32-bit exit code even with dirty upper RAX.
        e_exit = Env(self.pe, self.stubs, self.off, command_line_page=self.command_line_page)
        e_exit.call_stub("ExitProcess", rcx=0xDEAD00000000004D)
        self.assertEqual(e_exit.k.exit_code, 0x4D)
        covered.add("ExitProcess")

        # Verify ReturnToExit forwards 32-bit EAX exit code (ignoring upper bits
        # of RAX) into ExitProcess(ecx) on PE entry return.
        e_ret = Env(self.pe, self.stubs, self.off, command_line_page=self.command_line_page)
        e_ret.uc.reg_write(UC_X86_REG_RAX, 0xCAFEBABE0000002A)
        e_ret.uc.reg_write(UC_X86_REG_RSP, STACK_TOP - 32)
        e_ret.uc.emu_start(STUB_PAGE + self.off["ReturnToExit"], 0, count=64)
        self.assertEqual(e_ret.k.exit_code, 0x2A)
        covered.add("ReturnToExit")

        # GetProcAddress is exercised in the dedicated bounded module-lookup
        # tests above because it requires a valid pseudo-module handle.
        covered.add("GetProcAddress")
        self.assertEqual(covered, set(self.off.keys()) - {"StubPageSize"})

    def test_crt_string_stub_edges_and_unsigned_results(self):
        e = self.env()
        buffer = 0x40007000
        e.uc.mem_write(buffer, b"\x80\x01\x7F\x80")
        self.assertEqual(e.call_stub("memchr", rcx=buffer, rdx=0x80,
                                     r8=4)[0], buffer)
        self.assertEqual(e.call_stub("memchr", rcx=buffer + 1, rdx=0x180,
                                     r8=3)[0], buffer + 3)
        self.assertEqual(e.call_stub("memchr", rcx=buffer, rdx=0x55,
                                     r8=4)[0], 0)
        self.assertEqual(e.call_stub("memchr", rcx=0, rdx=0x55,
                                     r8=0)[0], 0)

        self.assertEqual(e.call_stub("strncmp", rcx=0, rdx=0, r8=0)[0], 0)
        left, right = buffer + 0x20, buffer + 0x40
        e.uc.mem_write(left, b"same\0")
        e.uc.mem_write(right, b"same\0")
        self.assertEqual(e.call_stub("strncmp", rcx=left, rdx=right,
                                     r8=5)[0], 0)
        e.uc.mem_write(left, b"\x80x\0")
        e.uc.mem_write(right, b"\x7Fx\0")
        self.assertEqual(e.call_stub("strncmp", rcx=left, rdx=right,
                                     r8=1)[0], 1)
        self.assertEqual(e.call_stub("strncmp", rcx=right, rdx=left,
                                     r8=1)[0], 0xFFFFFFFF)
        e.uc.mem_write(left, b"abcd\0")
        e.uc.mem_write(right, b"abce\0")
        self.assertEqual(e.call_stub("strncmp", rcx=left, rdx=right,
                                     r8=4)[0], 0xFFFFFFFF)
        self.assertEqual(e.call_stub("strncmp", rcx=left, rdx=right,
                                     r8=3)[0], 0)

        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=0, rdx=0, r8=0)[0], 0)
        e.uc.mem_write(left, b"HeLLo\0")
        e.uc.mem_write(right, b"hEllO\0")
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=left, rdx=right, r8=5)[0], 0)

        e.uc.mem_write(left, b"A\0X")
        e.uc.mem_write(right, b"a\0Y")
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=left, rdx=right, r8=3)[0], 0)

        e.uc.mem_write(left, b"ABCDx")
        e.uc.mem_write(right, b"abcdY")
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=left, rdx=right, r8=4)[0], 0)
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=left, rdx=right, r8=5)[0], 0xFFFFFFFF)

        e.uc.mem_write(left, b"\x80x\0")
        e.uc.mem_write(right, b"\x7Fx\0")
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=left, rdx=right, r8=1)[0], 1)
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=right, rdx=left, r8=1)[0], 0xFFFFFFFF)

        e.uc.mem_write(left, b"@\0")
        e.uc.mem_write(right, b"`\0")
        self.assertEqual(e.call_stub(
            "_strnicmp", rcx=left, rdx=right, r8=1)[0], 0xFFFFFFE0)

        e.uc.mem_write(buffer + 0x60,
                       struct.pack("<5H", 0x41, 0x03A9, 0xD83D, 0xDE00, 0))
        self.assertEqual(e.call_stub("wcslen", rcx=buffer + 0x60)[0], 4)

    def test_strnicmp_bad_pointer_faults_only_in_guest(self):
        e = self.env()
        with self.assertRaises(UcError):
            e.call_stub("_strnicmp", rcx=0x50000000, rdx=0x40007000, r8=1)
        self.assertEqual(e.k.syscalls, [])

    def test_calloc_overflow_zero_and_oom_semantics(self):
        e = self.env()
        # Zero count or zero size -> NULL with zero syscalls.
        for count, size in ((0, 64), (64, 0), (0, 0)):
            before = len(e.k.syscalls)
            rax, *_ = e.call_stub("calloc", rcx=count, rdx=size)
            self.assertEqual(rax, 0)
            self.assertEqual(e.k.syscalls[before:], [])

        # Unsigned 64-bit multiplication overflows -> NULL with zero syscalls.
        for count, size in (
            (0x8000000000000001, 2),
            (0x1000000000000000, 16),
            (0x100000001, 0x100000001),
            (0xFFFFFFFFFFFFFFFF, 2),
        ):
            before = len(e.k.syscalls)
            rax, *_ = e.call_stub("calloc", rcx=count, rdx=size)
            self.assertEqual(rax, 0)
            self.assertEqual(e.k.syscalls[before:], [])

        # >16 MiB request fails gracefully -> NULL.
        self.assertEqual(e.call_stub("calloc", rcx=4097, rdx=4096)[0], 0)

        # Valid allocation returns zeroed pages and cleans up via free.
        p, *_ = e.call_stub("calloc", rcx=8, rdx=16)
        self.assertNotEqual(p, 0)
        self.assertEqual(bytes(e.uc.mem_read(p, 128)), b"\0" * 128)
        e.call_stub("free", rcx=p)
        self.assertEqual(e.k.heap, {})

    def test_realloc_semantics_and_failure_preservation(self):
        e = self.env()
        # realloc(NULL, 0) -> NULL, 0 syscalls.
        before = len(e.k.syscalls)
        self.assertEqual(e.call_stub("realloc", rcx=0, rdx=0)[0], 0)
        self.assertEqual(e.k.syscalls[before:], [])

        # realloc(NULL, 16) allocates cleanly (malloc semantics).
        p, *_ = e.call_stub("realloc", rcx=0, rdx=16)
        self.assertNotEqual(p, 0)
        e.uc.mem_write(p, b"0123456789ABCDEF" + b"\xEE" * 16)  # poison past requested 16

        # Grow 16 -> 5000: preserves exact 16 bytes, zeros tail (including old page tail).
        p2, *_ = e.call_stub("realloc", rcx=p, rdx=5000)
        self.assertNotEqual(p2, 0)
        self.assertEqual(bytes(e.uc.mem_read(p2, 32)), b"0123456789ABCDEF" + b"\0" * 16)
        e.uc.mem_write(p2 + 4990, b"TAIL5000!!")

        # Resize failure (>16 MiB cap) returns NULL and preserves p2 + contents.
        self.assertEqual(e.call_stub("realloc", rcx=p2, rdx=0x1001000)[0], 0)
        self.assertEqual(bytes(e.uc.mem_read(p2, 16)), b"0123456789ABCDEF")
        self.assertEqual(bytes(e.uc.mem_read(p2 + 4990, 10)), b"TAIL5000!!")

        # Shrink 5000 -> 10, then grow 10 -> 20: preserves only first 10 bytes.
        p3, *_ = e.call_stub("realloc", rcx=p2, rdx=10)
        self.assertNotEqual(p3, 0)
        p4, *_ = e.call_stub("realloc", rcx=p3, rdx=20)
        self.assertNotEqual(p4, 0)
        self.assertEqual(bytes(e.uc.mem_read(p4, 20)), b"0123456789" + b"\0" * 10)

        # Foreign / interior / invalid pointers fail safely without harming p4.
        self.assertEqual(e.call_stub("realloc", rcx=p4 + 4, rdx=32)[0], 0)
        self.assertEqual(e.call_stub("realloc", rcx=0x40001234, rdx=32)[0], 0)
        self.assertEqual(e.call_stub("realloc", rcx=0x40001234, rdx=0)[0], 0)
        self.assertEqual(bytes(e.uc.mem_read(p4, 10)), b"0123456789")

        # realloc(p4, 0) frees p4 and returns NULL; stale pointer then rejected.
        self.assertEqual(e.call_stub("realloc", rcx=p4, rdx=0)[0], 0)
        self.assertEqual(e.k.heap, {})
        self.assertEqual(e.call_stub("realloc", rcx=p4, rdx=16)[0], 0)

    def test_realloc_suite_pe_fixture_exits_zero(self):
        out = self.tmp / "REALLOC.EXE"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
             str(out), "--realloc-suite"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        pe = out.read_bytes()
        self.assertLessEqual(len(pe), 4096)
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertIn(b"CRT realloc passed.\r\n", bytes(e.k.out))
        self.assertEqual(e.k.heap, {})

    def test_local_atom_semantics_and_last_error(self):
        e = self.env()
        s_buf = 0x40007000
        out_buf = 0x40007200
        e.call_stub("SetLastError", rcx=0xCAFE0001)

        # Case-insensitive matching preserves initial case and LastError.
        e.uc.mem_write(s_buf, b"MixedAtom\0")
        a1, *_ = e.call_stub("AddAtomA", rcx=s_buf)
        self.assertEqual(a1, FIRST_LOCAL_ATOM)
        self.assertEqual(e.k.last_error, 0xCAFE0001)
        e.uc.mem_write(s_buf, b"MIXEDATOM\0")
        self.assertEqual(e.call_stub("AddAtomA", rcx=s_buf)[0], a1)
        self.assertEqual(e.call_stub("FindAtomA", rcx=s_buf)[0], a1)

        # Truncation vs full retrieval.
        self.assertEqual(e.call_stub("GetAtomNameA", rcx=a1, rdx=out_buf, r8=6)[0], 5)
        self.assertEqual(bytes(e.uc.mem_read(out_buf, 6)), b"Mixed\0")
        self.assertEqual(e.call_stub("GetAtomNameA", rcx=a1, rdx=out_buf, r8=1)[0], 0)
        self.assertEqual(bytes(e.uc.mem_read(out_buf, 1)), b"\0")
        self.assertEqual(e.call_stub("GetAtomNameA", rcx=a1, rdx=out_buf, r8=32)[0], 9)
        self.assertEqual(bytes(e.uc.mem_read(out_buf, 10)), b"MixedAtom\0")
        self.assertEqual(e.k.last_error, 0xCAFE0001)

        # Failure cases map errors cleanly.
        e.uc.mem_write(s_buf, b"UnknownAtom\0")
        self.assertEqual(e.call_stub("FindAtomA", rcx=s_buf)[0], 0)
        self.assertEqual(e.k.last_error, 2)  # ERROR_FILE_NOT_FOUND
        self.assertEqual(e.call_stub("AddAtomA", rcx=0)[0], 0)
        self.assertEqual(e.k.last_error, 87)  # ERROR_INVALID_PARAMETER
        self.assertEqual(e.call_stub("AddAtomA", rcx=0x50000000)[0], 0)
        self.assertEqual(e.k.last_error, 998)  # ERROR_NOACCESS
        self.assertEqual(e.call_stub("GetAtomNameA", rcx=0xC01F, rdx=out_buf, r8=16)[0], 0)
        self.assertEqual(e.k.last_error, 6)  # ERROR_INVALID_HANDLE
        self.assertEqual(e.call_stub("GetAtomNameA", rcx=a1, rdx=out_buf, r8=0xFFFFFFFF)[0], 0)
        self.assertEqual(e.k.last_error, 87)  # negative int nSize -> ERROR_INVALID_PARAMETER

        # Fill remaining 31 entries; 33rd fails ERROR_NOT_ENOUGH_MEMORY (8),
        # while existing duplicate continues to resolve.
        for i in range(1, MAX_LOCAL_ATOMS):
            e.uc.mem_write(s_buf, f"Slot_{i}\0".encode("ascii"))
            self.assertEqual(e.call_stub("AddAtomA", rcx=s_buf)[0],
                             FIRST_LOCAL_ATOM + i)
        e.uc.mem_write(s_buf, b"TooManyAtoms\0")
        self.assertEqual(e.call_stub("AddAtomA", rcx=s_buf)[0], 0)
        self.assertEqual(e.k.last_error, 8)  # ERROR_NOT_ENOUGH_MEMORY
        e.uc.mem_write(s_buf, b"mixedatom\0")
        self.assertEqual(e.call_stub("AddAtomA", rcx=s_buf)[0], a1)

    def test_atom_suite_pe_fixture_exits_zero(self):
        out = self.tmp / "ATOMTEST.EXE"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
             str(out), "--atom-suite"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        pe = out.read_bytes()
        self.assertLessEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        for name in ("CreateMutexA", "ReleaseMutex", "CreateSemaphoreA",
                     "ReleaseSemaphore", "WaitForMultipleObjects"):
            self.assertIn(name, imports)
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertIn(
            b"Win32 local atoms/events/mutexes/semaphores/multiple waits passed.\r\n",
            bytes(e.k.out))
        syscall_calls = {}
        for number, arguments in e.k.syscalls:
            syscall_calls.setdefault(number, []).append(arguments)
        self.assertEqual(len(syscall_calls[SYS_CREATE_MUTEX]), 3)
        self.assertEqual(syscall_calls[SYS_CREATE_MUTEX][0][0], 0)
        self.assertEqual(syscall_calls[SYS_CREATE_MUTEX][0][1], 0)
        self.assertNotEqual(syscall_calls[SYS_CREATE_MUTEX][0][2], 0)
        self.assertEqual(syscall_calls[SYS_CREATE_MUTEX][1],
                         syscall_calls[SYS_CREATE_MUTEX][0])
        self.assertEqual(syscall_calls[SYS_CREATE_MUTEX][2], (0, 1, 0))
        mutex_handles = {arguments[0]
                         for arguments in syscall_calls[SYS_RELEASE_MUTEX]}
        self.assertEqual(len(syscall_calls[SYS_RELEASE_MUTEX]), 4)
        self.assertEqual(len(mutex_handles), 1)
        mutex_handle = next(iter(mutex_handles))
        self.assertGreaterEqual(mutex_handle, 0x100)
        self.assertEqual(syscall_calls[SYS_CREATE_SEMAPHORE],
                         [(0, 2, 1), (0, 1, 2)])
        self.assertEqual(len(syscall_calls[SYS_RELEASE_SEMAPHORE]), 3)
        self.assertEqual(syscall_calls[SYS_RELEASE_SEMAPHORE][0][1], 1)
        semaphore_handle = syscall_calls[SYS_RELEASE_SEMAPHORE][0][0]
        self.assertGreaterEqual(semaphore_handle, 0x100)
        self.assertLess(semaphore_handle, 0x100 + MAX_LOCAL_OBJECTS)
        self.assertNotEqual(syscall_calls[SYS_RELEASE_SEMAPHORE][0][2], 0)
        self.assertEqual(syscall_calls[SYS_RELEASE_SEMAPHORE][0][2],
                         syscall_calls[SYS_RELEASE_SEMAPHORE][1][2])
        self.assertEqual(syscall_calls[SYS_RELEASE_SEMAPHORE][2],
                         (semaphore_handle, 1, 0))
        self.assertEqual(len(syscall_calls[SYS_WAIT_EVENT]), 13)
        self.assertEqual(len(syscall_calls[SYS_WAIT_MULTIPLE_OBJECTS]), 1)
        self.assertEqual(syscall_calls[SYS_WAIT_MULTIPLE_OBJECTS][0][0], 1)
        self.assertNotEqual(syscall_calls[SYS_WAIT_MULTIPLE_OBJECTS][0][1], 0)

    def test_tls_suite_pe_fixture_exits_zero(self):
        out = self.tmp / "TLSTEST.EXE"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_memory_api_pe64.py"),
             str(out), "--tls-suite"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        pe = out.read_bytes()
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        for name in ("TlsAlloc", "TlsGetValue", "TlsSetValue"):
            self.assertIn(name, imports)
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertEqual(
            bytes(e.k.out),
            b"Win32 process-private TLS APIs passed.\r\n")
        self.assertEqual(len([
            args for number, args in e.k.syscalls if number == SYS_TLS_ALLOC]),
            MAX_TLS_SLOTS + 1)
        self.assertTrue(any(number == SYS_TLS_GET_VALUE and
                            args[0] == MAX_TLS_SLOTS
                            for number, args in e.k.syscalls))
        self.assertTrue(any(number == SYS_TLS_SET_VALUE and
                            args[:2] == (MAX_TLS_SLOTS, 0x1234)
                            for number, args in e.k.syscalls))

    def test_critical_section_suite_pe_fixture_exits_zero(self):
        pe = _build_critical_section_fixture(self.tmp)
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        self.assertEqual(set(imports), {
            "ExitProcess", "GetStdHandle", "WriteFile",
            "InitializeCriticalSection", "DeleteCriticalSection",
            "EnterCriticalSection", "LeaveCriticalSection",
            "TryEnterCriticalSection", "SetCriticalSectionSpinCount",
        })
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertEqual(
            bytes(e.k.out),
            b"Win64 critical-section subset passed.\r\n")
        calls = {name: 0 for name in SYS_CRITICAL_SECTION}
        for number, _ in e.k.syscalls:
            for name, syscall in SYS_CRITICAL_SECTION.items():
                if number == syscall:
                    calls[name] += 1
        self.assertTrue(all(calls.values()), calls)

    def test_crt_string_suite_pe_fixture_exits_zero(self):
        pe = _build_crt_string_fixture(self.tmp)
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        self.assertEqual(set(imports), {
            "ExitProcess", "GetStdHandle", "WriteFile",
            "GetStartupInfoA", "GetCurrentProcess", "GetCurrentThread",
            "GetThreadPriority", "GetProcessAffinityMask",
            "SetProcessAffinityMask", "GetLastError", "SetLastError",
            "CreateEventA", "SetEvent", "WaitForSingleObject", "CloseHandle",
            "GetHandleInformation", "DuplicateHandle",
            "memchr", "strncmp", "_strnicmp", "wcslen", "isspace",
        })
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertEqual(
            bytes(e.k.out),
            b"Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.\r\n")

        marker = b"\xA5" * 104
        raw_offset = pe.find(marker, 0xA00)
        self.assertNotEqual(raw_offset, -1)
        startup_info = IMAGE_BASE + 0x2000 + raw_offset - 0xA00
        expected = bytearray(104)
        struct.pack_into("<I", expected, 0, 104)
        for offset in (80, 88, 96):
            struct.pack_into("<Q", expected, offset, 1)
        self.assertEqual(bytes(e.uc.mem_read(startup_info, 104)), expected)
        for standard_handle in (
                0xFFFFFFFFFFFFFFF6, 0xFFFFFFFFFFFFFFF5,
                0xFFFFFFFFFFFFFFF4):
            self.assertEqual(
                e.call_stub("GetStdHandle", rcx=standard_handle)[0], 1)

    def test_dbcs_suite_pe_fixture_exits_zero(self):
        pe = _build_dbcs_fixture(self.tmp)
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        self.assertEqual(set(imports), {
            "ExitProcess", "GetStdHandle", "WriteFile",
            "IsDBCSLeadByteEx", "SetLastError", "GetLastError",
        })
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertEqual(
            bytes(e.k.out),
            b"Win64 DBCS lead-byte query subset passed.\r\n")

    def test_wide_char_suite_pe_fixture_exits_zero(self):
        pe = _build_wide_char_fixture(self.tmp)
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        self.assertEqual(set(imports), {
            "ExitProcess", "GetStdHandle", "WriteFile",
            "MultiByteToWideChar", "WideCharToMultiByte", "SetLastError",
            "GetLastError",
        })
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0))
        self.assertEqual(
            bytes(e.k.out),
            b"Win64 UTF-8 and CP1252 codepage subset passed.\r\n")
        numbers = [number for number, _ in e.k.syscalls]
        self.assertIn(SYS_MULTIBYTE_TO_WIDECHAR, numbers)
        self.assertIn(SYS_WIDECHAR_TO_MULTIBYTE, numbers)

    def test_module_lookup_suite_pe_fixture_exercises_apis(self):
        pe = _build_module_fixture(self.tmp)
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        self.assertEqual(set(imports), {
            "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
            "SetLastError", "GetModuleHandleW", "GetProcAddress",
        })
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0), e.k.syscalls)
        self.assertEqual(bytes(e.k.out),
                         b"Win64 module lookup APIs passed.\r\n")
        numbers = [number for number, _ in e.k.syscalls]
        self.assertIn(76, numbers)  # GET_BUILTIN_MODULE_HANDLE
        self.assertIn(77, numbers)  # GET_BUILTIN_PROC_ADDRESS

    def test_virtualquery_suite_pe_fixture_exercises_real_stub_abi(self):
        pe = _build_virtualquery_fixture(self.tmp)
        self.assertEqual(len(pe), 4096)
        imports = [name for _, name in _imports(pe)]
        self.assertEqual(set(imports), {
            "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
            "SetLastError", "VirtualQuery",
        })
        e = self.env(pe)
        self.assertEqual(e.run_program(), ("exit", 0), e.k.syscalls)
        self.assertEqual(bytes(e.k.out),
                         b"Win64 VirtualQuery region query passed.\r\n")
        calls = [args for number, args in e.k.syscalls
                 if number == SYS_VIRTUALQUERY]
        self.assertEqual(len(calls), 3)
        self.assertEqual(e.k.last_error, 87)

    def test_is_dbcs_lead_byte_ex_ranges_and_error_policy(self):
        e = self.env(_build_crt_string_fixture(self.tmp))
        e.call_stub("SetLastError", rcx=0x2468)
        syscall_count = len(e.k.syscalls)
        checks = (
            (932, (0x81, 0x9F, 0xE0, 0xFC), 1),
            (932, (0x80, 0xA0, 0xDF, 0xFD), 0),
            (936, (0x81, 0xFE), 1),
            (936, (0x80, 0xFF), 0),
            (949, (0x81, 0xFE), 1),
            (949, (0x80, 0xFF), 0),
            (950, (0x81, 0xFE), 1),
            (950, (0x80, 0xFF), 0),
        )
        for code_page, values, expected in checks:
            for byte in values:
                self.assertEqual(e.call_stub(
                    "IsDBCSLeadByteEx", rcx=code_page, rdx=byte)[0],
                    expected, (code_page, byte))
                self.assertEqual(e.k.last_error, 0x2468)
        self.assertEqual(len(e.k.syscalls), syscall_count)

        self.assertEqual(e.call_stub(
            "IsDBCSLeadByteEx", rcx=0xAABBCCDD000003A8,
            rdx=0x1122334455667781)[0], 1)
        self.assertEqual(e.k.last_error, 0x2468)
        for unsupported in (0, 1252):
            e.call_stub("SetLastError", rcx=0x9876)
            self.assertEqual(e.call_stub(
                "IsDBCSLeadByteEx", rcx=unsupported, rdx=0x81)[0], 0)
            self.assertEqual(e.k.last_error, 87)

    def test_current_thread_priority_and_affinity_queries(self):
        pe = _build_crt_string_fixture(self.tmp)
        e = self.env(pe)

        rax, *_ = e.call_stub("GetCurrentThread")
        self.assertEqual(rax, 0xFFFFFFFFFFFFFFFE)
        self.assertEqual(e.k.syscalls, [])

        e.call_stub("SetLastError", rcx=0x12345678)
        self.assertEqual(
            e.call_stub("GetThreadPriority", rcx=0xFFFFFFFFFFFFFFFE)[0], 0)
        self.assertEqual(self._last_error(e), 0x12345678)

        self.assertEqual(e.call_stub("GetThreadPriority", rcx=0)[0],
                         0x7FFFFFFF)
        self.assertEqual(self._last_error(e), 6)

        process_mask, system_mask = 0x40007100, 0x40007108
        e.uc.mem_write(process_mask, b"\xAA" * 8)
        e.uc.mem_write(system_mask, b"\xBB" * 8)
        self.assertEqual(e.call_stub(
            "GetProcessAffinityMask", rcx=0, rdx=process_mask,
            r8=system_mask)[0], 0)
        self.assertEqual(self._last_error(e), 6)
        self.assertEqual(bytes(e.uc.mem_read(process_mask, 8)), b"\xAA" * 8)
        self.assertEqual(bytes(e.uc.mem_read(system_mask, 8)), b"\xBB" * 8)

        e.call_stub("SetLastError", rcx=0x87654321)
        self.assertEqual(e.call_stub(
            "GetProcessAffinityMask", rcx=0xFFFFFFFFFFFFFFFF,
            rdx=process_mask, r8=system_mask)[0], 1)
        self.assertEqual(struct.unpack("<Q", bytes(
            e.uc.mem_read(process_mask, 8)))[0], 1)
        self.assertEqual(struct.unpack("<Q", bytes(
            e.uc.mem_read(system_mask, 8)))[0], 1)
        self.assertEqual(self._last_error(e), 0x87654321)

        self.assertEqual(e.call_stub(
            "GetProcessAffinityMask", rcx=0xFFFFFFFFFFFFFFFF,
            rdx=0, r8=system_mask)[0], 0)
        self.assertEqual(self._last_error(e), 87)
        self.assertEqual(e.call_stub(
            "GetProcessAffinityMask", rcx=0xFFFFFFFFFFFFFFFF,
            rdx=process_mask, r8=0)[0], 0)
        self.assertEqual(self._last_error(e), 87)

    def test_set_process_affinity_mask_single_cpu_subset(self):
        e = self.env(_build_crt_string_fixture(self.tmp))
        e.call_stub("SetLastError", rcx=0xA1B2C3D4)
        self.assertEqual(e.call_stub(
            "SetProcessAffinityMask", rcx=0xFFFFFFFFFFFFFFFF,
            rdx=1)[0], 1)
        self.assertEqual(self._last_error(e), 0xA1B2C3D4)

        for handle, mask, error in (
                (0xFFFFFFFFFFFFFFFF, 0, 87),
                (0xFFFFFFFFFFFFFFFF, 2, 87),
                (0xFFFFFFFFFFFFFFFF, 0x100000001, 87),
                (0, 1, 6),
                (0x00000000FFFFFFFF, 1, 6)):
            e.call_stub("SetLastError", rcx=0x12345678)
            self.assertEqual(e.call_stub(
                "SetProcessAffinityMask", rcx=handle, rdx=mask)[0], 0)
            self.assertEqual(self._last_error(e), error)

    def test_affinity_bad_user_pointer_faults_only_in_guest(self):
        e = self.env(_build_crt_string_fixture(self.tmp))
        with self.assertRaises(UcError):
            e.call_stub("GetProcessAffinityMask",
                        rcx=0xFFFFFFFFFFFFFFFF,
                        rdx=0x50000000, r8=0x40007108)
        self.assertEqual(e.k.syscalls, [])

    def test_get_startup_info_bad_pointer_faults_in_user_stub(self):
        e = self.env()
        with self.assertRaises(UcError):
            e.call_stub("GetStartupInfoA", rcx=0x50000000)
        self.assertEqual(e.k.syscalls, [])

    def test_local_event_stub_semantics_and_last_error(self):
        e = self.env()
        e.call_stub("SetLastError", rcx=0xCAFE0001)
        manual = e.call_stub("CreateEventA", rcx=0, rdx=1, r8=0, r9=0)[0]
        self.assertEqual(manual, 0x100)
        self.assertEqual(e.k.last_error, 0xCAFE0001)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=manual, rdx=0)[0], 258)
        self.assertEqual(e.call_stub("SetEvent", rcx=manual)[0], 1)
        self.assertEqual(e.k.last_error, 0xCAFE0001)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=manual, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=manual, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ResetEvent", rcx=manual)[0], 1)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=manual, rdx=0)[0], 258)

        auto = e.call_stub("CreateEventA", rcx=0, rdx=0, r8=1, r9=0)[0]
        self.assertEqual(auto, 0x101)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=auto, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=auto, rdx=0)[0], 258)

        self.assertEqual(e.call_stub("CreateEventA", rcx=1, rdx=0, r8=0, r9=0)[0], 0)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub("CreateEventA", rcx=0, rdx=0, r8=0,
                                     r9=0x40005000)[0], 0)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub("SetEvent", rcx=0x1234)[0], 0)
        self.assertEqual(e.k.last_error, 6)
        self.assertEqual(e.call_stub("WaitForSingleObject", rcx=0x1234, rdx=0)[0],
                         0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 6)
        self.assertEqual(e.call_stub("CloseHandle", rcx=manual)[0], 1)
        self.assertEqual(e.call_stub("CloseHandle", rcx=manual)[0], 0)
        self.assertEqual(e.k.last_error, 6)

    def test_handle_information_and_duplicate_lifetime(self):
        e = self.env()
        flags = 0x40007100
        duplicate_out = 0x40007108
        e.call_stub("SetLastError", rcx=0xCAFE1234)
        source = e.call_stub("CreateEventA", rcx=0, rdx=1, r8=0, r9=0)[0]
        e.uc.mem_write(flags, b"\xAA" * 4)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=source, rdx=flags)[0], 1)
        self.assertEqual(bytes(e.uc.mem_read(flags, 4)), b"\0" * 4)
        self.assertEqual(self._last_error(e), 0xCAFE1234)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=1, rdx=flags)[0], 1)
        file_handle = self._open_hello(e)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=file_handle, rdx=flags)[0], 1)
        self.assertEqual(bytes(e.uc.mem_read(flags, 4)), b"\0" * 4)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=0x1234, rdx=flags)[0], 0)
        self.assertEqual(self._last_error(e), 6)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=source, rdx=0)[0], 0)
        self.assertEqual(self._last_error(e), 87)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=source, rdx=0x50000000)[0], 0)
        self.assertEqual(self._last_error(e), 998)

        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=source,
            r8=0xFFFFFFFFFFFFFFFF, r9=duplicate_out,
            stack_args=(0xDEADBEEF, 0, 2))[0], 1)
        duplicate = struct.unpack(
            "<Q", bytes(e.uc.mem_read(duplicate_out, 8)))[0]
        self.assertEqual(duplicate, 0x101)
        self.assertNotEqual(duplicate, source)
        self.assertEqual(self._last_error(e), 998)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=duplicate, rdx=flags)[0], 1)
        self.assertEqual(bytes(e.uc.mem_read(flags, 4)), b"\0" * 4)

        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=source,
            r8=0xFFFFFFFFFFFFFFFF, r9=duplicate_out,
            stack_args=(0, 1, 2))[0], 0)
        self.assertEqual(self._last_error(e), 87)
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=source,
            r8=0xFFFFFFFFFFFFFFFF, r9=duplicate_out,
            stack_args=(0, 0, 1))[0], 0)
        self.assertEqual(self._last_error(e), 87)
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0, rdx=source,
            r8=0xFFFFFFFFFFFFFFFF, r9=duplicate_out,
            stack_args=(0, 0, 2))[0], 0)
        self.assertEqual(self._last_error(e), 6)
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=source,
            r8=0xFFFFFFFFFFFFFFFF, r9=0x50000000,
            stack_args=(0, 0, 2))[0], 0)
        self.assertEqual(self._last_error(e), 998)
        self.assertEqual(len(e.k.events), 2)

        self.assertEqual(e.call_stub("SetEvent", rcx=source)[0], 1)
        self.assertEqual(e.call_stub("CloseHandle", rcx=source)[0], 1)
        self.assertEqual(e.call_stub(
            "WaitForSingleObject", rcx=duplicate, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("CloseHandle", rcx=duplicate)[0], 1)
        self.assertEqual(e.call_stub(
            "GetHandleInformation", rcx=duplicate, rdx=flags)[0], 0)
        self.assertEqual(self._last_error(e), 6)
        self.assertEqual(e.call_stub("CloseHandle", rcx=file_handle)[0], 1)

    def test_duplicate_handle_table_exhaustion_and_reuse(self):
        e = self.env()
        handles = [
            e.call_stub("CreateEventA", rcx=0, rdx=1, r8=0, r9=0)[0]
            for _ in range(MAX_LOCAL_OBJECTS - 1)
        ]
        self.assertEqual(handles, list(range(0x100, 0x100 + len(handles))))
        output = 0x40007100
        args = (0, 0, 2)
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=handles[0],
            r8=0xFFFFFFFFFFFFFFFF, r9=output, stack_args=args)[0], 1)
        self.assertEqual(struct.unpack(
            "<Q", bytes(e.uc.mem_read(output, 8)))[0], 0x10F)
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=handles[0],
            r8=0xFFFFFFFFFFFFFFFF, r9=output, stack_args=args)[0], 0)
        self.assertEqual(self._last_error(e), 8)
        self.assertEqual(e.call_stub("CloseHandle", rcx=0x10F)[0], 1)
        self.assertEqual(e.call_stub(
            "DuplicateHandle", rcx=0xFFFFFFFFFFFFFFFF, rdx=handles[0],
            r8=0xFFFFFFFFFFFFFFFF, r9=output, stack_args=args)[0], 1)
        self.assertEqual(struct.unpack(
            "<Q", bytes(e.uc.mem_read(output, 8)))[0], 0x10F)
        for handle in handles:
            self.assertEqual(e.call_stub("CloseHandle", rcx=handle)[0], 1)
        self.assertEqual(e.call_stub("CloseHandle", rcx=0x10F)[0], 1)

    def test_mutex_and_semaphore_stub_semantics_and_last_error(self):
        e = self.env()
        # Non-NULL security attributes remain rejected.
        self.assertEqual(e.call_stub("CreateMutexA", rcx=0x40007000, rdx=0,
                                     r8=0, r9=0)[0], 0)
        self.assertEqual(e.k.last_error, 87)
        # Named process-local mutex creation, aliasing, and ERROR_ALREADY_EXISTS.
        name_addr = 0x40007040
        e.uc.mem_write(name_addr, b"gcc-shmem-tdm2-test\0")
        e.k.last_error = 55
        named1 = e.call_stub("CreateMutexA", rcx=0, rdx=1,
                             r8=name_addr, r9=0xDEADBEEF)[0]
        self.assertEqual(named1, 0x100)
        self.assertEqual(e.k.last_error, 0)
        named2 = e.call_stub("CreateMutexA", rcx=0, rdx=0,
                             r8=name_addr, r9=0)[0]
        self.assertEqual(named2, 0x101)
        self.assertEqual(e.k.last_error, 183)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=named2, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=named1)[0], 1)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=named2)[0], 1)
        self.assertEqual(e.call_stub("CloseHandle", rcx=named1)[0], 1)
        self.assertEqual(e.call_stub("CloseHandle", rcx=named2)[0], 1)
        # R9 is not a CreateMutexA parameter and must not be inspected.
        mutex = e.call_stub("CreateMutexA", rcx=0, rdx=1,
                            r8=0, r9=0xDEADBEEF)[0]
        self.assertEqual(mutex, 0x100)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=mutex, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=mutex)[0], 1)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=mutex)[0], 1)

        sem = e.call_stub("CreateSemaphoreA", rcx=0, rdx=1, r8=3, r9=0)[0]
        self.assertEqual(sem, 0x101)
        self.assertEqual(e.call_stub("CreateSemaphoreA", rcx=0, rdx=1,
                                     r8=3, r9=0x40007000)[0], 0)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=sem, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=sem, rdx=0)[0], 258)
        previous = 0x40007400
        self.assertEqual(e.call_stub("ReleaseSemaphore",
                                     rcx=sem, rdx=2, r8=previous)[0], 1)
        self.assertEqual(struct.unpack("<I", bytes(e.uc.mem_read(previous, 4)))[0], 0)
        self.assertEqual(e.call_stub("ReleaseSemaphore",
                                     rcx=sem, rdx=3, r8=0)[0], 0)
        self.assertEqual(e.k.last_error, 87)

    def test_tls_stub_semantics_thread_values_and_errors(self):
        e = self.env()
        index = e.call_stub("TlsAlloc")[0]
        self.assertEqual(index, 0)

        e.call_stub("SetLastError", rcx=123)
        self.assertEqual(e.call_stub("TlsGetValue", rcx=index)[0], 0)
        self.assertEqual(e.k.last_error, 0)
        e.call_stub("SetLastError", rcx=55)
        self.assertEqual(e.call_stub("TlsSetValue", rcx=index, rdx=0)[0], 1)
        self.assertEqual(e.k.last_error, 55)
        self.assertEqual(e.call_stub("TlsGetValue", rcx=index)[0], 0)
        self.assertEqual(e.k.last_error, 0)

        value = 0xFEDCBA9876543210
        self.assertEqual(e.call_stub("TlsSetValue", rcx=index,
                                     rdx=value)[0], 1)
        self.assertEqual(e.call_stub("TlsGetValue", rcx=index)[0], value)
        self.assertEqual(e.k.last_error, 0)

        e.k.thread_id = 12
        self.assertEqual(e.call_stub("TlsGetValue", rcx=index)[0], 0)
        self.assertEqual(e.k.last_error, 0)
        self.assertEqual(e.call_stub("TlsSetValue", rcx=index,
                                     rdx=0x1234)[0], 1)
        e.k.thread_id = 11
        self.assertEqual(e.call_stub("TlsGetValue", rcx=index)[0], value)

        self.assertEqual(e.call_stub("TlsGetValue",
                                     rcx=MAX_TLS_SLOTS)[0], 0)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub("TlsSetValue", rcx=MAX_TLS_SLOTS,
                                     rdx=0xDEADBEEF)[0], 0)
        self.assertEqual(e.k.last_error, 87)

        other_process = self.env()
        self.assertEqual(other_process.call_stub("TlsAlloc")[0], 0)
        self.assertEqual(other_process.call_stub("TlsGetValue", rcx=0)[0], 0)

        for expected in range(1, MAX_TLS_SLOTS):
            self.assertEqual(e.call_stub("TlsAlloc")[0], expected)
        self.assertEqual(e.call_stub("TlsAlloc")[0], 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 8)

    def test_wait_multiple_objects_semantics_and_last_error(self):
        e = self.env()
        handles_ptr = 0x40007100

        def wait(handles, wait_all=False, timeout=0):
            e.uc.mem_write(
                handles_ptr,
                b"".join(struct.pack("<Q", handle) for handle in handles))
            return e.call_stub(
                "WaitForMultipleObjects", rcx=len(handles),
                rdx=handles_ptr, r8=int(wait_all), r9=timeout)[0]

        # Wait-any selects the lowest ready array index and consumes only it.
        first = e.call_stub("CreateEventA", rcx=0, rdx=0, r8=0, r9=0)[0]
        second = e.call_stub("CreateEventA", rcx=0, rdx=0, r8=0, r9=0)[0]
        e.call_stub("SetEvent", rcx=first)
        e.call_stub("SetEvent", rcx=second)
        self.assertEqual(wait((second, first)), 0)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=second, rdx=0)[0], 258)
        self.assertEqual(wait((second, first)), 1)

        # A failed wait-all does not consume a ready semaphore. A successful
        # wait-all consumes both the semaphore and auto-reset event.
        sem = e.call_stub("CreateSemaphoreA", rcx=0, rdx=1, r8=1, r9=0)[0]
        event = e.call_stub("CreateEventA", rcx=0, rdx=0, r8=0, r9=0)[0]
        self.assertEqual(wait((sem, event), wait_all=True), 258)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=sem, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ReleaseSemaphore",
                                     rcx=sem, rdx=1, r8=0)[0], 1)
        e.call_stub("SetEvent", rcx=event)
        self.assertEqual(wait((sem, event), wait_all=True), 0)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=sem, rdx=0)[0], 258)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=event, rdx=0)[0], 258)
        any_sem = e.call_stub(
            "CreateSemaphoreA", rcx=0, rdx=1, r8=1, r9=0)[0]
        self.assertEqual(wait((any_sem,)), 0)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=any_sem, rdx=0)[0], 258)

        # Manual-reset events stay signaled; auto-reset events are consumed.
        manual = e.call_stub("CreateEventA", rcx=0, rdx=1, r8=1, r9=0)[0]
        self.assertEqual(wait((manual,), wait_all=True), 0)
        self.assertEqual(wait((manual,)), 0)

        # Mutex acquisition through wait-all recurses for the current thread.
        mutex = e.call_stub("CreateMutexA", rcx=0, rdx=1, r8=0, r9=0)[0]
        self.assertEqual(wait((mutex,), wait_all=True), 0)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=mutex)[0], 1)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=mutex, rdx=0)[0], 0)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=mutex)[0], 1)
        self.assertEqual(e.call_stub("ReleaseMutex", rcx=mutex)[0], 1)

        # Zero/finite timeout behavior follows the 10 ms modeled PIT tick.
        unsignaled = e.call_stub("CreateEventA", rcx=0, rdx=0, r8=0, r9=0)[0]
        start_ticks = e.k.ticks
        self.assertEqual(wait((unsignaled,), timeout=0), 258)
        self.assertEqual(e.k.ticks, start_ticks)
        self.assertEqual(wait((unsignaled,), timeout=15), 258)
        self.assertEqual(e.k.ticks, start_ticks + 2)
        self.assertEqual(wait((manual,), timeout=0xFFFFFFFF), 0)

        # Count, handle, pointer, and duplicate failures set last-error. The
        # duplicate policy is ERROR_INVALID_PARAMETER, with no state change.
        self.assertEqual(wait((), timeout=0), 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub(
            "WaitForMultipleObjects", rcx=17, rdx=handles_ptr,
            r8=0, r9=0)[0], 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub(
            "WaitForMultipleObjects", rcx=1, rdx=0x50000000,
            r8=0, r9=0)[0], 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 998)
        self.assertEqual(e.call_stub(
            "WaitForMultipleObjects", rcx=1, rdx=STACK_TOP - 4,
            r8=0, r9=0)[0], 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 998)
        self.assertEqual(wait((0x1234,)), 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 6)
        self.assertEqual(wait((0x100000100,)), 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 6)

        duplicate_sem = e.call_stub(
            "CreateSemaphoreA", rcx=0, rdx=1, r8=1, r9=0)[0]
        self.assertEqual(wait((duplicate_sem, duplicate_sem)), 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 87)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=duplicate_sem, rdx=0)[0], 0)

        # Invalid handles are validated before any object can be consumed.
        untouched_sem = e.call_stub(
            "CreateSemaphoreA", rcx=0, rdx=1, r8=1, r9=0)[0]
        self.assertEqual(wait((untouched_sem, 0x1234)), 0xFFFFFFFF)
        self.assertEqual(e.k.last_error, 6)
        self.assertEqual(e.call_stub("WaitForSingleObject",
                                     rcx=untouched_sem, rdx=0)[0], 0)

        e.call_stub("SetLastError", rcx=0xCAFE0001)
        e.call_stub("SetEvent", rcx=manual)
        self.assertEqual(wait((manual,)), 0)
        self.assertEqual(e.k.last_error, 0xCAFE0001)


if __name__ == "__main__":
    unittest.main()
