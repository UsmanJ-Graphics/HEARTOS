#!/usr/bin/env python3
"""Build a deterministic 4096-byte PE32+ fixture for HeartOS's bounded
KERNEL32 VirtualProtect API.

The fixture imports VirtualProtect and VirtualQuery from KERNEL32.dll. It
toggles the writable image data page (the .idata section page at RVA 0x2000)
from PAGE_READWRITE to PAGE_READONLY, confirms the new protection with
VirtualQuery, restores PAGE_READWRITE, and then verifies that a W^X
(PAGE_EXECUTE_READWRITE) request is rejected with ERROR_INVALID_PARAMETER while
leaving the page and the old-protection buffer unchanged. Success preserves the
seed last-error and prints a marker before exiting zero.

The success/error message is stored in the read/execute .text page, not in the
page whose protection changes, and the old-protection buffer lives on the
read/write stack, so no output buffer is ever placed in a page the fixture
reprotects.
"""

import argparse
import pathlib
import struct
import sys

PAGE_READONLY = 2
PAGE_READWRITE = 4
PAGE_EXECUTE_READWRITE = 0x40
ERROR_INVALID_PARAMETER = 87

SUCCESS_MESSAGE = b"Win64 VirtualProtect page-protection passed.\r\n"

SEEDED_LAST_ERROR = 0x13579BDF
REJECTED_LAST_ERROR = 0x2468ACE0
UNWRITTEN_OLD_PROTECT = 0xDEADBEEF


def build_vprotect_suite(output_path: pathlib.Path) -> None:
    output = bytearray(0x1000)
    pe = 0x80
    optional = pe + 24
    section_table = optional + 0xF0

    output[:2] = b"MZ"
    struct.pack_into("<I", output, 0x3C, pe)
    struct.pack_into("<I", output, pe, 0x00004550)
    struct.pack_into("<HHIIIHH", output, pe + 4,
                     0x8664, 2, 0, 0, 0, 0xF0, 0x0022)
    struct.pack_into("<H", output, optional, 0x20B)
    output[optional + 2] = 14
    struct.pack_into("<I", output, optional + 4, 0x800)
    struct.pack_into("<I", output, optional + 16, 0x1000)
    struct.pack_into("<I", output, optional + 20, 0x1000)
    struct.pack_into("<Q", output, optional + 24, 0x140000000)
    struct.pack_into("<II", output, optional + 32, 0x1000, 0x200)
    struct.pack_into("<HH", output, optional + 40, 6, 0)
    struct.pack_into("<HH", output, optional + 48, 6, 0)
    struct.pack_into("<I", output, optional + 56, 0x3000)
    struct.pack_into("<I", output, optional + 60, 0x200)
    struct.pack_into("<H", output, optional + 68, 3)
    struct.pack_into("<I", output, optional + 108, 16)
    struct.pack_into("<II", output, optional + 112 + 8, 0x2000, 40)

    def section(offset: int, name: bytes, virtual_size: int, rva: int,
                raw_size: int, raw_offset: int, flags: int) -> None:
        output[offset:offset + len(name)] = name
        struct.pack_into("<IIII", output, offset + 8,
                         virtual_size, rva, raw_size, raw_offset)
        struct.pack_into("<I", output, offset + 36, flags)

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200, 0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00,
            0xC0000040)

    # Stack frame after `push rbx; sub rsp, 0x70`:
    #   [rsp+0x20] lpflOldProtect (4 bytes)
    #   [rsp+0x30] MEMORY_BASIC_INFORMATION64 (48 bytes, ends at 0x60)
    #   [rsp+0x68] lpNumberOfBytesWritten for the success WriteFile
    OLD_PROTECT = 0x20
    MBI = 0x30
    BYTES_WRITTEN = 0x68

    code = bytearray()
    iat_calls = {}
    leas = []
    fails = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        iat_calls.setdefault(name, []).append(
            emit(b"\xFF\x15\x00\x00\x00\x00"))

    def fail_jcc(opcode: int, code_val: int) -> None:
        fails.append((emit(bytes((0x0F, opcode, 0, 0, 0, 0))), code_val))

    def lea_rcx(label: str) -> None:
        leas.append((emit(bytes((0x48, 0x8D, 0x0D, 0, 0, 0, 0))), label))

    def lea_rdx(label: str) -> None:
        leas.append((emit(bytes((0x48, 0x8D, 0x15, 0, 0, 0, 0))), label))

    def mov_ecx(value: int) -> None:
        emit(b"\xB9" + struct.pack("<I", value & 0xFFFFFFFF))

    def mov_edx(value: int) -> None:
        emit(b"\xBA" + struct.pack("<I", value & 0xFFFFFFFF))

    def mov_r8d(value: int) -> None:
        emit(b"\x41\xB8" + struct.pack("<I", value & 0xFFFFFFFF))

    def lea_r9_old() -> None:
        emit(bytes((0x4C, 0x8D, 0x4C, 0x24, OLD_PROTECT)))

    # Preserve RBX; keep the stack 16-byte aligned at every call site.
    emit(b"\x53\x48\x83\xEC\x70")
    mov_ecx(SEEDED_LAST_ERROR)
    call_import("SetLastError")

    # 1. Toggle the writable image data page (.idata) PAGE_READWRITE ->
    #    PAGE_READONLY. A successful call returns 1, reports the previous
    #    PAGE_READWRITE, and preserves the seeded last-error.
    lea_rcx("idata")
    mov_edx(0x1000)
    mov_r8d(PAGE_READONLY)
    lea_r9_old()
    call_import("VirtualProtect")
    emit(b"\x85\xC0")                          # test eax, eax
    fail_jcc(0x84, 1)                          # jz fail(1)
    emit(bytes((0x83, 0x7C, 0x24, OLD_PROTECT, PAGE_READWRITE)))
    fail_jcc(0x85, 2)                          # oldProtect != PAGE_READWRITE
    call_import("GetLastError")
    emit(b"\x3D" + struct.pack("<I", SEEDED_LAST_ERROR))
    fail_jcc(0x85, 3)                          # success did not preserve error

    # 2. VirtualQuery confirms the data page now reports PAGE_READONLY while
    #    remaining a committed MEM_IMAGE region.
    lea_rcx("idata")
    emit(bytes((0x48, 0x8D, 0x54, 0x24, MBI)))
    mov_r8d(0x30)
    call_import("VirtualQuery")
    emit(b"\x83\xF8\x30")                      # cmp eax, 0x30
    fail_jcc(0x85, 4)
    emit(bytes((0x81, 0x7C, 0x24, MBI + 0x20,
                0x00, 0x10, 0x00, 0x00)))       # State == MEM_COMMIT
    fail_jcc(0x85, 5)
    emit(bytes((0x81, 0x7C, 0x24, MBI + 0x24,
                0x02, 0x00, 0x00, 0x00)))       # Protect == PAGE_READONLY
    fail_jcc(0x85, 6)
    emit(bytes((0x81, 0x7C, 0x24, MBI + 0x28,
                0x00, 0x00, 0x00, 0x01)))       # Type == MEM_IMAGE
    fail_jcc(0x85, 7)

    # 3. Restore PAGE_READWRITE and confirm the reported previous protection
    #    is the PAGE_READONLY the fixture just installed.
    lea_rcx("idata")
    mov_edx(0x1000)
    mov_r8d(PAGE_READWRITE)
    lea_r9_old()
    call_import("VirtualProtect")
    emit(b"\x85\xC0")
    fail_jcc(0x84, 8)
    emit(bytes((0x83, 0x7C, 0x24, OLD_PROTECT, PAGE_READONLY)))
    fail_jcc(0x85, 9)

    # 4. A W^X PAGE_EXECUTE_READWRITE request must fail without touching the
    #    page or writing the old-protection buffer.
    emit(bytes((0xC7, 0x44, 0x24, OLD_PROTECT)) +
         struct.pack("<I", UNWRITTEN_OLD_PROTECT))
    mov_ecx(REJECTED_LAST_ERROR)
    call_import("SetLastError")
    lea_rcx("idata")
    mov_edx(0x1000)
    mov_r8d(PAGE_EXECUTE_READWRITE)
    lea_r9_old()
    call_import("VirtualProtect")
    emit(b"\x85\xC0")                          # test eax, eax
    fail_jcc(0x85, 10)                         # jnz fail(10): must be 0
    call_import("GetLastError")
    emit(b"\x3D" + struct.pack("<I", ERROR_INVALID_PARAMETER))
    fail_jcc(0x85, 11)                         # wrong Win32 error
    emit(bytes((0x81, 0x7C, 0x24, OLD_PROTECT)) +
         struct.pack("<I", UNWRITTEN_OLD_PROTECT))
    fail_jcc(0x85, 12)                         # oldProtect written on failure
    lea_rcx("idata")
    emit(bytes((0x48, 0x8D, 0x54, 0x24, MBI)))
    mov_r8d(0x30)
    call_import("VirtualQuery")
    emit(b"\x83\xF8\x30")
    fail_jcc(0x85, 13)
    emit(bytes((0x81, 0x7C, 0x24, MBI + 0x24,
                PAGE_READWRITE, 0x00, 0x00, 0x00)))
    fail_jcc(0x85, 14)                         # rejection changed the page

    # Success: print the marker (message lives in .text, outside the page whose
    # protection changed) and ExitProcess(0).
    emit(b"\xB9\xF5\xFF\xFF\xFF")              # ecx = STD_OUTPUT_HANDLE (-11)
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")                      # mov rcx, rax
    lea_rdx("msg")
    emit(b"\x41\xB8" + struct.pack("<I", len(SUCCESS_MESSAGE)))
    emit(bytes((0x4C, 0x8D, 0x4C, 0x24, BYTES_WRITTEN)))
    emit(bytes((0x48, 0xC7, 0x44, 0x24, OLD_PROTECT, 0, 0, 0, 0)))
    call_import("WriteFile")
    emit(b"\x31\xC9")                          # ecx = 0
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    fail_exit = len(code)
    emit(b"\x89\xF9")                          # mov ecx, edi (fail code)
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    for jcc_at, code_val in fails:
        stub_at = len(code)
        emit(bytes((0xBF, code_val & 0xFF, 0, 0, 0)))  # mov edi, code
        jmp_at = emit(b"\xE9\x00\x00\x00\x00")
        struct.pack_into("<i", code, jcc_at + 2, stub_at - (jcc_at + 6))
        struct.pack_into("<i", code, jmp_at + 1, fail_exit - (jmp_at + 5))

    msg_at = len(code)
    code.extend(SUCCESS_MESSAGE)

    if len(code) > 0x800:
        raise SystemExit(f"VPROTECT.EXE .text exceeds 0x800 ({len(code)})")

    kernel_names = ("ExitProcess", "GetStdHandle", "WriteFile",
                    "GetLastError", "SetLastError", "VirtualProtect",
                    "VirtualQuery")
    ilt_rva = 0x2040
    iat_rva = 0x2100
    module_rva = 0x2200
    name_cursor = 0x2220
    name_rvas = {}
    iat_rvas = {}
    for index, name in enumerate(kernel_names):
        iat_rvas[name] = iat_rva + index * 8
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1

    target_rvas = {"idata": 0x2000, "msg": 0x1000 + msg_at}
    for lea, label in leas:
        struct.pack_into("<i", code, lea + 3,
                         target_rvas[label] - (0x1000 + lea + 7))
    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2,
                             iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    mod_off = idata_file + module_rva - 0x2000
    mod_bytes = b"KERNEL32.dll\0"
    output[mod_off:mod_off + len(mod_bytes)] = mod_bytes
    for index, name in enumerate(kernel_names):
        struct.pack_into("<Q", output,
                         idata_file + ilt_rva - 0x2000 + index * 8,
                         name_rvas[name])
        struct.pack_into("<Q", output,
                         idata_file + iat_rva - 0x2000 + index * 8,
                         name_rvas[name])
    for name, name_rva in name_rvas.items():
        off = idata_file + name_rva - 0x2000
        struct.pack_into("<H", output, off, 0)
        output[off + 2:off + 2 + len(name) + 1] = name.encode("ascii") + b"\0"
    if name_cursor > 0x2600:
        raise SystemExit("VPROTECT.EXE .idata exceeds 0x600")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build a HeartOS VPROTECT.EXE PE32+ fixture.")
    parser.add_argument("output", type=pathlib.Path,
                        help="Output PE file path.")
    parser.add_argument("--vprotect-suite", action="store_true",
                        help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.vprotect_suite:
        parser.error("use --vprotect-suite")
    build_vprotect_suite(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
