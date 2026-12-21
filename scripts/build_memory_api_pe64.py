#!/usr/bin/env python3
"""Build a PE32+ fixture for HeartOS's bounded memory and file APIs."""

import argparse
import pathlib
import struct

# Default contents of /HELLO.TXT that MEMTEST.EXE checks. Keep this equal to the
# HELLO.TXT that is placed on the boot/test disk, or pass --hello-file so the
# expected size is taken from that exact file.
DEFAULT_HELLO_TXT = b"HeartOS disk-backed FAT32 read works.\r\n" * 16
HELLO_SEEK_OFFSET = 1        # SetFilePointer target
HELLO_READ_LENGTH = 5        # ReadFile request after the seek
FNV1A64_OFFSET_BASIS = 0xCBF29CE484222325
FNV1A64_PRIME = 0x100000001B3
UINT64_MASK = (1 << 64) - 1


def fnv1a64(data: bytes) -> int:
    value = FNV1A64_OFFSET_BASIS
    for byte in data:
        value ^= byte
        value = (value * FNV1A64_PRIME) & UINT64_MASK
    return value


def fnv1a64_utf16(text: str) -> int:
    value = FNV1A64_OFFSET_BASIS
    for character in text:
        value ^= ord(character)
        value = (value * FNV1A64_PRIME) & UINT64_MASK
    return value


def build_error_suite(output_path: pathlib.Path) -> None:
    """Build a 4096-byte PE32+ fixture testing last-error for all 13 APIs."""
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
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00, 0xC0000040)

    code = bytearray()
    iat_calls = {}
    err_checks = []
    fail_branches = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        iat_calls.setdefault(name, []).append(
            emit(b"\xFF\x15\x00\x00\x00\x00")
        )

    def fail_if(opcode: int, code_val: int) -> None:
        # jcc +5; mov cl, code_val; jmp fail_exit
        fail_branches.append((emit(bytes((opcode, 0x00))), code_val))

    def expect_err(expected: int, code_val: int) -> None:
        emit(bytes((0xB1, expected & 0xFF, 0xB2, code_val & 0xFF)))
        err_checks.append(emit(b"\xE8\x00\x00\x00\x00"))

    def seed_err() -> None:
        emit(b"\xB9\xEF\xBE\xAD\xDE")
        call_import("SetLastError")

    def expect_preserved(code_val: int) -> None:
        emit(b"\xB2" + bytes((code_val & 0xFF,)))
        err_checks.append(("preserved", emit(b"\xE8\x00\x00\x00\x00")))

    emit(b"\x48\x83\xEC\x58")  # shadow space + locals

    # --- Success preserves last-error across ALL 13 APIs ---
    seed_err()
    # VirtualAlloc + VirtualFree
    emit(b"\x31\xC9\xBA\x10\x00\x00\x00\x41\xB8\x00\x30\x00\x00\x41\xB9\x04\x00\x00\x00")
    call_import("VirtualAlloc")
    emit(b"\x48\x85\xC0")
    j_va = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x89\xC1\x31\xD2\x41\xB8\x00\x80\x00\x00")
    call_import("VirtualFree")
    emit(b"\x84\xC0")
    j_vf = emit(b"\x0F\x84\x00\x00\x00\x00")
    # HeapAlloc + HeapFree
    call_import("GetProcessHeap")
    emit(b"\x48\x89\xC1\x31\xD2\x41\xB8\x10\x00\x00\x00")
    call_import("HeapAlloc")
    emit(b"\x48\x85\xC0")
    j_ha = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x49\x89\xC0\xB9\x01\x00\x00\x00\x31\xD2")
    call_import("HeapFree")
    emit(b"\x84\xC0")
    j_hf = emit(b"\x0F\x84\x00\x00\x00\x00")
    # GetFileAttributesA/W
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_hello_1 = len(code) - 7
    call_import("GetFileAttributesA")
    emit(b"\x3D\x80\x00\x00\x00")
    j_gaa = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_hello_w = len(code) - 7
    call_import("GetFileAttributesW")
    emit(b"\x3D\x80\x00\x00\x00")
    j_gaw = emit(b"\x0F\x85\x00\x00\x00\x00")
    # CreateFileA, GetFileSize, GetFileSizeEx, SetFilePointer, SetFilePointerEx, ReadFile, CloseHandle
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_hello_2 = len(code) - 7
    emit(b"\xBA\x00\x00\x00\x80\x45\x31\xC0\x45\x31\xC9\xC7\x44\x24\x20\x03\x00\x00\x00")
    call_import("CreateFileA")
    emit(b"\x48\x85\xC0")
    j_cf = emit(b"\x0F\x88\x00\x00\x00\x00")
    emit(b"\x48\x89\x44\x24\x40")  # save handle
    emit(b"\x48\x89\xC1\x31\xD2")
    call_import("GetFileSize")
    emit(b"\x83\xF8\xFF")
    j_gfs = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40\x48\x8D\x54\x24\x48")
    call_import("GetFileSizeEx")
    emit(b"\x84\xC0")
    j_gfse = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40\xBA\x01\x00\x00\x00\x45\x31\xC0\x45\x31\xC9")
    call_import("SetFilePointer")
    emit(b"\x83\xF8\x01")
    j_sfp = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\xC7\x44\x24\x48\x02\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40\x48\x8D\x54\x24\x48\x4C\x8D\x44\x24\x48\x45\x31\xC9")
    call_import("SetFilePointerEx")
    emit(b"\x84\xC0")
    j_sfpe = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40\x48\x8D\x54\x24\x28\x41\xB8\x04\x00\x00\x00\x45\x31\xC9")
    call_import("ReadFile")
    emit(b"\x84\xC0")
    j_rf = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40")
    call_import("CloseHandle")
    emit(b"\x84\xC0")
    j_ch = emit(b"\x0F\x84\x00\x00\x00\x00")
    expect_preserved(1)

    # --- Failure checks across ALL 13 APIs (alternating expected errors) ---
    # VirtualAlloc(NULL, 0, ...) -> 87
    emit(b"\x31\xC9\x31\xD2\x41\xB8\x00\x30\x00\x00\x41\xB9\x04\x00\x00\x00")
    call_import("VirtualAlloc")
    emit(b"\x48\x85\xC0")
    j_f1 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(87, 10)
    # GetFileAttributesA("/MISSING") -> 2
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_miss_1 = len(code) - 7
    call_import("GetFileAttributesA")
    emit(b"\x83\xF8\xFF")
    j_f2 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(2, 11)
    # VirtualFree(NULL, 0, MEM_RELEASE) -> 87
    emit(b"\x31\xC9\x31\xD2\x41\xB8\x00\x80\x00\x00")
    call_import("VirtualFree")
    emit(b"\x84\xC0")
    j_f3 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(87, 12)
    # CloseHandle(0xFFFFFFFF) -> 6
    emit(b"\xB9\xFF\xFF\xFF\xFF")
    call_import("CloseHandle")
    emit(b"\x84\xC0")
    j_f4 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(6, 13)
    # HeapAlloc(1, 0, 0) -> 87
    emit(b"\xB9\x01\x00\x00\x00\x31\xD2\x45\x31\xC0")
    call_import("HeapAlloc")
    emit(b"\x48\x85\xC0")
    j_f5 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(87, 14)
    # GetFileAttributesW("/MISSING") -> 2
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_miss_w = len(code) - 7
    call_import("GetFileAttributesW")
    emit(b"\x83\xF8\xFF")
    j_f6 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(2, 15)
    # HeapFree(1, 0, NULL) -> 87
    emit(b"\xB9\x01\x00\x00\x00\x31\xD2\x45\x31\xC0")
    call_import("HeapFree")
    emit(b"\x84\xC0")
    j_f7 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(87, 16)
    # ReadFile(0xFFFFFFFF, ...) -> 6
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00\xB9\xFF\xFF\xFF\xFF\x48\x8D\x54\x24\x28\x41\xB8\x04\x00\x00\x00\x45\x31\xC9")
    call_import("ReadFile")
    emit(b"\x84\xC0")
    j_f8 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(6, 17)
    # SetFilePointer(0xFFFFFFFF, 0, NULL, 99) -> 87
    emit(b"\xB9\xFF\xFF\xFF\xFF\x31\xD2\x45\x31\xC0\x41\xB9\x63\x00\x00\x00")
    call_import("SetFilePointer")
    emit(b"\x83\xF8\xFF")
    j_f9 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(87, 18)
    # CreateFileA("/MISSING", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, 0) -> 2
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_miss_2 = len(code) - 7
    emit(b"\xBA\x00\x00\x00\x80\x45\x31\xC0\x45\x31\xC9\xC7\x44\x24\x20\x03\x00\x00\x00")
    call_import("CreateFileA")
    emit(b"\x48\x83\xF8\xFF")
    j_f10 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(2, 19)
    # SetFilePointerEx(0xFFFFFFFF, NULL, NULL, 0) -> 87
    emit(b"\xB9\xFF\xFF\xFF\xFF\x31\xD2\x45\x31\xC0\x45\x31\xC9")
    call_import("SetFilePointerEx")
    emit(b"\x84\xC0")
    j_f11 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(87, 20)
    # GetFileSize(0xFFFFFFFF, NULL) -> 6
    emit(b"\xB9\xFF\xFF\xFF\xFF\x31\xD2")
    call_import("GetFileSize")
    emit(b"\x83\xF8\xFF")
    j_f12 = emit(b"\x0F\x85\x00\x00\x00\x00")
    expect_err(6, 21)
    # GetFileSizeEx(0xFFFFFFFF, NULL) -> 998 (0x3E6)
    emit(b"\xB9\xFF\xFF\xFF\xFF\x31\xD2")
    call_import("GetFileSizeEx")
    emit(b"\x84\xC0")
    j_f13 = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\xB9\xE6\x03\x00\x00\xB2\x16")  # ecx=998, dl=22
    call_last_error_998 = emit(b"\xE8\x00\x00\x00\x00")

    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    # Helpers: check_last_error_8 (cl=expected, dl=exit_code) and check_preserved (dl=exit_code)
    fn_check_pres = len(code)
    emit(b"\xB9\xEF\xBE\xAD\xDE")  # ecx = 0xDEADBEEF, falls through into fn_check_full!
    fn_check_full = len(code)
    emit(b"\x53\x57\x48\x83\xEC\x28\x89\xCB\x0F\xB6\xFA")  # push rbx; push rdi; sub rsp,0x28; mov ebx,ecx; movzx edi,dl
    call_import("GetLastError")
    emit(b"\x39\xD8\x75\x07\x48\x83\xC4\x28\x5F\x5B\xC3")
    emit(b"\x89\xF9")
    fail_exit = len(code)
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    fn_check_u8 = len(code)
    emit(b"\x0F\xB6\xC9\xEB\xDF")  # movzx ecx, cl; jmp fn_check_full (verified below)
    struct.pack_into("<b", code, fn_check_u8 + 4, fn_check_full - (fn_check_u8 + 5))

    # Shared result failure exit (exit code 2)
    res_fail = len(code)
    emit(b"\xB9\x02\x00\x00\x00\xEB\x00")
    struct.pack_into("<b", code, res_fail + 6, fail_exit - (res_fail + 7))

    for j in (j_va, j_vf, j_ha, j_hf, j_gaa, j_gaw, j_cf, j_gfs, j_gfse,
              j_sfp, j_sfpe, j_rf, j_ch,
              j_f1, j_f2, j_f3, j_f4, j_f5, j_f6, j_f7, j_f8, j_f9, j_f10, j_f11, j_f12, j_f13):
        struct.pack_into("<i", code, j + 2, res_fail - (j + 6))

    for item in err_checks:
        if isinstance(item, tuple):
            _, at = item
            struct.pack_into("<i", code, at + 1, fn_check_pres - (at + 5))
        else:
            struct.pack_into("<i", code, item + 1, fn_check_u8 - (item + 5))
    struct.pack_into("<i", code, call_last_error_998 + 1,
                     fn_check_full - (call_last_error_998 + 5))

    if len(code) > 0x800:
        raise SystemExit(f"Error-suite .text exceeds 0x800 ({len(code)})")

    kernel_names = (
        "VirtualAlloc", "VirtualFree", "GetProcessHeap", "HeapAlloc", "HeapFree",
        "CreateFileA", "ReadFile", "CloseHandle", "SetFilePointer", "SetFilePointerEx",
        "GetFileSize", "GetFileSizeEx", "GetFileAttributesA", "GetFileAttributesW",
        "GetLastError", "SetLastError", "ExitProcess",
    )
    ilt_rva = 0x2040
    iat_rva = 0x2180
    module_rva = 0x2300
    name_cursor = 0x2320
    name_rvas = {}
    iat_rvas = {}
    for index, name in enumerate(kernel_names):
        iat_rvas[name] = iat_rva + index * 8
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    extra_cursor = extra_base_rva
    extra_data = bytearray()

    def emit_idata(data: bytes) -> int:
        nonlocal extra_cursor
        at = extra_cursor
        extra_data.extend(data)
        extra_cursor += len(data)
        return at

    hello_a_rva = emit_idata(b"/HELLO.TXT\0")
    hello_w_rva = emit_idata("/HELLO.TXT".encode("utf-16le") + b"\0\0")
    miss_a_rva = emit_idata(b"/NO\0")
    miss_w_rva = emit_idata("/NO".encode("utf-16le") + b"\0\0")
    assert extra_cursor <= 0x2600

    for lea, target in ((lea_hello_1, hello_a_rva), (lea_hello_2, hello_a_rva),
                        (lea_hello_w, hello_w_rva), (lea_miss_1, miss_a_rva),
                        (lea_miss_2, miss_a_rva), (lea_miss_w, miss_w_rva)):
        struct.pack_into("<i", code, lea + 3, target - (0x1000 + lea + 7))

    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2, iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file, ilt_rva, 0, 0, module_rva, iat_rva)
    output[idata_file + module_rva - 0x2000:idata_file + module_rva - 0x2000 + 15] = b"KERNELBASE.dll\0"
    for index, name in enumerate(kernel_names):
        struct.pack_into("<Q", output, idata_file + ilt_rva - 0x2000 + index * 8, name_rvas[name])
        struct.pack_into("<Q", output, idata_file + iat_rva - 0x2000 + index * 8, name_rvas[name])
    for name, name_rva in name_rvas.items():
        off = idata_file + name_rva - 0x2000
        struct.pack_into("<H", output, off, 0)
        output[off + 2:off + 2 + len(name) + 1] = name.encode("ascii") + b"\0"
    output[idata_file + extra_base_rva - 0x2000:idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)


def build_realloc_suite(output_path: pathlib.Path) -> None:
    """Build a deterministic 4096-byte PE32+ fixture testing calloc and realloc."""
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
    struct.pack_into("<II", output, optional + 112 + 8, 0x2000, 60)

    def section(offset: int, name: bytes, virtual_size: int, rva: int,
                raw_size: int, raw_offset: int, flags: int) -> None:
        output[offset:offset + len(name)] = name
        struct.pack_into("<IIII", output, offset + 8,
                         virtual_size, rva, raw_size, raw_offset)
        struct.pack_into("<I", output, offset + 36, flags)

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200, 0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00, 0xC0000040)

    code = bytearray()
    iat_calls = {}
    fails = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        iat_calls.setdefault(name, []).append(
            emit(b"\xFF\x15\x00\x00\x00\x00")
        )

    def fail_jcc(opcode: int, code_val: int) -> None:
        fails.append((emit(bytes((0x0F, opcode, 0, 0, 0, 0))), code_val))

    emit(b"\x53\x41\x54\x48\x83\xEC\x38")  # push rbx; push r12; sub rsp, 0x38
    emit(b"\xB9\x78\x56\x34\x12")          # SetLastError(0x12345678)
    call_import("SetLastError")

    # 1. calloc(4, 16) -> 64 zeroed bytes, then fill with 0x41.
    emit(b"\xB9\x04\x00\x00\x00\xBA\x10\x00\x00\x00")
    call_import("calloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x84, 1)  # jz fail(1)
    emit(b"\x48\x89\xC3")  # mov rbx, rax
    emit(b"\x48\x89\xD9\x48\x8D\x15\x00\x00\x00\x00")
    lea_zero_1 = len(code) - 7
    emit(b"\x41\xB8\x10\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 2)  # jnz fail(2)
    emit(b"\x80\x7B\x3F\x00")  # cmp byte [rbx+63], 0
    fail_jcc(0x85, 2)
    emit(b"\x48\x89\xD9\xBA\x41\x00\x00\x00\x41\xB8\x40\x00\x00\x00")
    call_import("memset")

    # 2. Grow 64 -> 5000 (1 -> 2 pages); verify old 64 bytes and zero extension.
    emit(b"\x48\x89\xD9\xBA\x88\x13\x00\x00")  # edx = 5000
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x84, 3)
    emit(b"\x48\x89\xC3")
    emit(b"\x48\x89\xD9\x48\x8D\x15\x00\x00\x00\x00")
    lea_a16 = len(code) - 7
    emit(b"\x41\xB8\x10\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 4)
    emit(b"\x80\x7B\x3F\x41")  # cmp byte [rbx+63], 0x41
    fail_jcc(0x85, 4)
    emit(b"\x80\x7B\x40\x00")  # cmp byte [rbx+64], 0
    fail_jcc(0x85, 4)
    emit(b"\x80\xBB\x87\x13\x00\x00\x00")  # cmp byte [rbx+4999], 0
    fail_jcc(0x85, 4)
    emit(b"\x48\x89\xD9\xBA\x5A\x00\x00\x00\x41\xB8\x10\x00\x00\x00")
    call_import("memset")
    emit(b"\xC6\x83\x87\x13\x00\x00\x33")  # mov byte [rbx+4999], 0x33

    # 3. Failure preservation: realloc(p2, 0x1001000) -> NULL, p2 intact.
    emit(b"\x48\x89\xD9\xBA\x00\x10\x00\x01")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x85, 5)  # jnz fail(5)
    emit(b"\x48\x89\xD9\x48\x8D\x15\x00\x00\x00\x00")
    lea_5a_1 = len(code) - 7
    emit(b"\x41\xB8\x10\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 6)
    emit(b"\x80\xBB\x87\x13\x00\x00\x33")
    fail_jcc(0x85, 6)

    # 4. Shrink 5000 -> 12, then regrow 12 -> 32 verifying [12..27] is zeroed.
    emit(b"\x48\x89\xD9\xBA\x0C\x00\x00\x00")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x84, 7)
    emit(b"\x48\x89\xC3")
    emit(b"\x48\x89\xD9\x48\x8D\x15\x00\x00\x00\x00")
    lea_5a_2 = len(code) - 7
    emit(b"\x41\xB8\x0C\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 8)
    emit(b"\x48\x89\xD9\xBA\x20\x00\x00\x00")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x84, 8)
    emit(b"\x48\x89\xC3")
    emit(b"\x48\x8D\x4B\x0C\x48\x8D\x15\x00\x00\x00\x00")
    lea_zero_2 = len(code) - 7
    emit(b"\x41\xB8\x10\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 8)

    # 5. realloc(NULL, 0), realloc(NULL, 24), realloc(p_null, 0), realloc(bad, 0), free.
    emit(b"\x31\xC9\x31\xD2")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x85, 9)
    emit(b"\x31\xC9\xBA\x18\x00\x00\x00")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x84, 10)
    emit(b"\x49\x89\xC4\x41\xC6\x04\x24\x77")  # mov r12, rax; mov byte [r12], 0x77
    emit(b"\x4C\x89\xE1\x31\xD2")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x85, 11)
    emit(b"\xB9\x34\x12\x00\x40\x31\xD2")
    call_import("realloc")
    emit(b"\x48\x85\xC0")
    fail_jcc(0x85, 12)
    emit(b"\x48\x89\xD9")
    call_import("free")
    call_import("GetLastError")
    emit(b"\x3D\x78\x56\x34\x12")
    fail_jcc(0x85, 13)

    # Success message and exit 0
    emit(b"\xB9\xF5\xFF\xFF\xFF")
    call_import("GetStdHandle")
    msg = b"CRT realloc passed.\r\n"
    emit(b"\x48\x89\xC1\x48\x8D\x15\x00\x00\x00\x00")
    lea_msg = len(code) - 7
    emit(b"\x41\xB8" + struct.pack("<I", len(msg)))
    emit(b"\x4C\x8D\x4C\x24\x28\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    fail_exit = len(code)
    emit(b"\x89\xF9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    for jcc_at, code_val in fails:
        stub_at = len(code)
        emit(bytes((0xBF, code_val & 0xFF, 0, 0, 0)))  # mov edi, code_val
        jmp_at = emit(b"\xE9\x00\x00\x00\x00")
        struct.pack_into("<i", code, jcc_at + 2, stub_at - (jcc_at + 6))
        struct.pack_into("<i", code, jmp_at + 1, fail_exit - (jmp_at + 5))

    if len(code) > 0x800:
        raise SystemExit(f"REALLOC.EXE .text exceeds 0x800 ({len(code)})")

    kernel_names = ("ExitProcess", "GetStdHandle", "WriteFile",
                    "GetLastError", "SetLastError")
    crt_names = ("calloc", "realloc", "free", "memset", "memcmp")
    names_by_module = (
        ("KERNELBASE.dll", kernel_names, 0x2040, 0x2100, 0x2200),
        ("UCRTBASE.dll", crt_names, 0x20A0, 0x2160, 0x2210),
    )
    name_cursor = 0x2220
    name_rvas = {}
    iat_rvas = {}
    for _, names, ilt_rva, iat_rva, _ in names_by_module:
        for index, name in enumerate(names):
            iat_rvas[name] = iat_rva + index * 8
            name_rvas[name] = name_cursor
            name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    extra_cursor = extra_base_rva
    extra_data = bytearray()

    def emit_idata(data: bytes) -> int:
        nonlocal extra_cursor
        at = extra_cursor
        extra_data.extend(data)
        extra_cursor += len(data)
        return at

    zero16_rva = emit_idata(b"\x00" * 16)
    a16_rva = emit_idata(b"\x41" * 16)
    z5a16_rva = emit_idata(b"\x5A" * 16)
    msg_rva = emit_idata(msg)
    if extra_cursor > 0x2600:
        raise SystemExit("REALLOC.EXE .idata exceeds 0x600")

    for lea, target in ((lea_zero_1, zero16_rva), (lea_zero_2, zero16_rva),
                        (lea_a16, a16_rva), (lea_5a_1, z5a16_rva),
                        (lea_5a_2, z5a16_rva), (lea_msg, msg_rva)):
        struct.pack_into("<i", code, lea + 3, target - (0x1000 + lea + 7))
    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2,
                             iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xA00
    for module_index, (module_name, names, ilt_rva, iat_rva, module_rva) in enumerate(names_by_module):
        struct.pack_into("<IIIII", output, idata_file + module_index * 20,
                         ilt_rva, 0, 0, module_rva, iat_rva)
        mod_off = idata_file + module_rva - 0x2000
        mod_bytes = module_name.encode("ascii") + b"\0"
        output[mod_off:mod_off + len(mod_bytes)] = mod_bytes
        for index, name in enumerate(names):
            struct.pack_into("<Q", output, idata_file + ilt_rva - 0x2000 + index * 8,
                             name_rvas[name])
            struct.pack_into("<Q", output, idata_file + iat_rva - 0x2000 + index * 8,
                             name_rvas[name])
    for name, name_rva in name_rvas.items():
        off = idata_file + name_rva - 0x2000
        struct.pack_into("<H", output, off, 0)
        output[off + 2:off + 2 + len(name) + 1] = name.encode("ascii") + b"\0"
    output[idata_file + extra_base_rva - 0x2000:
           idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_atom_suite(output_path: pathlib.Path) -> None:
    """Build a 4096-byte PE fixture testing local atoms and unnamed events."""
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
    struct.pack_into("<I", output, optional + 4, 0xA00)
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

    section(section_table, b".text", 0xA00, 0x1000, 0xA00, 0x200, 0x60000020)
    section(section_table + 40, b".idata", 0x400, 0x2000, 0x400, 0xC00, 0xC0000040)

    code = bytearray()
    iat_calls = {}
    leas = []
    fails = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def lea_rcx(label: str) -> None:
        leas.append((emit(bytes((0x48, 0x8D, 0x0D, 0, 0, 0, 0))), label))

    def lea_rdx(label: str) -> None:
        leas.append((emit(bytes((0x48, 0x8D, 0x15, 0, 0, 0, 0))), label))

    def lea_r8(label: str) -> None:
        leas.append((emit(bytes((0x4C, 0x8D, 0x05, 0, 0, 0, 0))), label))

    def lea_r9(label: str) -> None:
        leas.append((emit(bytes((0x4C, 0x8D, 0x0D, 0, 0, 0, 0))), label))

    def call_import(name: str) -> None:
        iat_calls.setdefault(name, []).append(
            emit(bytes((0xFF, 0x15, 0, 0, 0, 0)))
        )

    def fail_jcc(opcode: int, code_val: int) -> None:
        fails.append((emit(bytes((0x0F, opcode, 0, 0, 0, 0))), code_val))

    # push rbx; sub rsp, 0x30
    emit(bytes((0x53, 0x48, 0x83, 0xEC, 0x30)))
    # SetLastError(0x11223344)
    emit(bytes((0xB9, 0x44, 0x33, 0x22, 0x11)))
    call_import("SetLastError")

    # 1. AddAtomA("HeartAtom") -> >= 0xC000 and preserves LastError
    lea_rcx("atom_mixed")
    call_import("AddAtomA")
    emit(bytes((0x3D, 0x00, 0xC0, 0x00, 0x00)))  # cmp eax, 0xC000
    fail_jcc(0x82, 1)  # jb fail(1)
    emit(bytes((0x89, 0xC3)))  # mov ebx, eax
    call_import("GetLastError")
    emit(bytes((0x3D, 0x44, 0x33, 0x22, 0x11)))
    fail_jcc(0x85, 2)

    # 2. Case-insensitive duplicate AddAtomA + FindAtomA return same atom ID
    lea_rcx("atom_lower")
    call_import("AddAtomA")
    emit(bytes((0x39, 0xD8)))  # cmp eax, ebx
    fail_jcc(0x85, 3)
    lea_rcx("atom_upper")
    call_import("FindAtomA")
    emit(bytes((0x39, 0xD8)))
    fail_jcc(0x85, 3)

    # 3. GetAtomNameA(bx, out_buf, 32) -> 9, original "HeartAtom\0"
    emit(bytes((0x89, 0xD9)))  # mov ecx, ebx
    lea_rdx("out_buf")
    emit(bytes((0x41, 0xB8, 32, 0, 0, 0)))  # mov r8d, 32
    call_import("GetAtomNameA")
    emit(bytes((0x83, 0xF8, 9)))
    fail_jcc(0x85, 4)
    lea_rdx("out_buf")
    # Check first 8 bytes == "HeartAto" and byte[8..9] == "m\0"
    emit(bytes((0x48, 0xB8)) + b"HeartAto")
    emit(bytes((0x48, 0x39, 0x02)))  # cmp [rdx], rax
    fail_jcc(0x85, 4)
    emit(bytes((0x66, 0x81, 0x7A, 8)) + b"m\0")  # cmp word [rdx+8], 'm\0'
    fail_jcc(0x85, 4)

    # 4. Small buffer truncation: GetAtomNameA(bx, out_buf, 4) -> 3, "Hea\0"
    emit(bytes((0x89, 0xD9)))
    lea_rdx("out_buf")
    emit(bytes((0x41, 0xB8, 4, 0, 0, 0)))
    call_import("GetAtomNameA")
    emit(bytes((0x83, 0xF8, 3)))
    fail_jcc(0x85, 5)
    lea_rdx("out_buf")
    emit(bytes((0x81, 0x3A)) + b"Hea\0")  # cmp dword [rdx], "Hea\0"
    fail_jcc(0x85, 5)

    # 5. Missing atom sets ERROR_FILE_NOT_FOUND (2); empty/invalid set 87 / 6
    lea_rcx("atom_missing")
    call_import("FindAtomA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 6)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 2)))
    fail_jcc(0x85, 6)

    lea_rcx("atom_empty")
    call_import("AddAtomA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 7)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 7)

    emit(bytes((0xB9, 0x1F, 0xC0, 0x00, 0x00)))  # invalid unused atom 0xC01F
    lea_rdx("out_buf")
    emit(bytes((0x41, 0xB8, 16, 0, 0, 0)))
    call_import("GetAtomNameA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 7)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 6)))
    fail_jcc(0x85, 7)

    # 6. Win64 unnamed events: manual reset, auto reset, timeout, invalid args,
    # and CloseHandle routing through the shared event/file handle syscall.
    emit(bytes((0x31, 0xC9, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0,
                0x45, 0x31, 0xC9)))                 # CreateEventA(NULL,TRUE,FALSE,NULL)
    call_import("CreateEventA")
    emit(bytes((0x3D, 0x00, 0x01, 0, 0)))          # cmp eax, 0x100
    fail_jcc(0x82, 8)
    emit(bytes((0x89, 0xC3)))                       # save event handle in EBX
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))          # handle, zero timeout
    call_import("WaitForSingleObject")
    emit(bytes((0x3D, 0x02, 0x01, 0, 0)))          # WAIT_TIMEOUT (258)
    fail_jcc(0x85, 8)
    emit(bytes((0x89, 0xD9)))
    call_import("SetEvent")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 8)
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 8)
    emit(bytes((0xB9, 1, 0, 0, 0)))
    lea_rdx("multi_wait_handle")
    emit(bytes((0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9)))
    call_import("WaitForMultipleObjects")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 8)
    emit(bytes((0x89, 0xD9)))
    call_import("ResetEvent")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 8)
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x3D, 0x02, 0x01, 0, 0)))
    fail_jcc(0x85, 8)
    emit(bytes((0x89, 0xD9)))
    call_import("CloseHandle")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 8)

    emit(bytes((0x31, 0xC9, 0x31, 0xD2, 0x41, 0xB8, 1, 0, 0, 0,
                0x45, 0x31, 0xC9)))                 # CreateEventA(NULL,FALSE,TRUE,NULL)
    call_import("CreateEventA")
    emit(bytes((0x3D, 0x00, 0x01, 0, 0)))
    fail_jcc(0x82, 9)
    emit(bytes((0x89, 0xC3, 0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 9)
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x3D, 0x02, 0x01, 0, 0)))
    fail_jcc(0x85, 9)
    emit(bytes((0x89, 0xD9)))
    call_import("CloseHandle")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 9)

    # 7. Mutexes: reject security attributes; named mutexes alias within the
    # process with ERROR_ALREADY_EXISTS; an initially-owned mutex is immediately
    # waitable, recursive waits require matching releases.
    emit(bytes((0xB9, 0x44, 0x33, 0x22, 0x11)))
    call_import("SetLastError")
    emit(bytes((0xB9, 1, 0, 0, 0, 0x31, 0xD2, 0x45, 0x31, 0xC0)))
    call_import("CreateMutexA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 11)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 11)

    emit(bytes((0xB9, 0x44, 0x33, 0x22, 0x11)))
    call_import("SetLastError")
    emit(bytes((0x31, 0xC9, 0x31, 0xD2)))
    lea_r8("atom_mixed")
    emit(bytes((0x45, 0x31, 0xC9)))
    call_import("CreateMutexA")
    emit(bytes((0x3D, 0x00, 0x01, 0, 0)))
    fail_jcc(0x82, 12)
    emit(bytes((0x89, 0xC3)))                       # save named handle 1
    call_import("GetLastError")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 12)
    emit(bytes((0x31, 0xC9, 0x31, 0xD2)))
    lea_r8("atom_mixed")
    emit(bytes((0x45, 0x31, 0xC9)))
    call_import("CreateMutexA")
    emit(bytes((0x3D, 0x00, 0x01, 0, 0)))
    fail_jcc(0x82, 12)
    emit(bytes((0x39, 0xD8)))                       # alias handle != handle 1
    fail_jcc(0x84, 12)
    emit(bytes((0x89, 0x44, 0x24, 0x28)))           # save alias handle
    call_import("GetLastError")
    emit(bytes((0x3D, 183, 0, 0, 0)))               # ERROR_ALREADY_EXISTS
    fail_jcc(0x85, 12)
    emit(bytes((0x8B, 0x4C, 0x24, 0x28)))           # CloseHandle(alias)
    call_import("CloseHandle")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 12)
    emit(bytes((0x89, 0xD9)))                       # CloseHandle(handle 1)
    call_import("CloseHandle")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 12)

    emit(bytes((0x31, 0xC9, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0,
                0x45, 0x31, 0xC9)))                 # CreateMutexA(NULL,TRUE,NULL)
    call_import("CreateMutexA")
    emit(bytes((0x3D, 0x00, 0x01, 0, 0)))
    fail_jcc(0x82, 13)
    emit(bytes((0x89, 0xC3)))                       # save mutex handle
    # Same-thread waits recurse while the initially-owned mutex remains owned.
    for _ in range(2):
        emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
        call_import("WaitForSingleObject")
        emit(bytes((0x85, 0xC0)))
        fail_jcc(0x85, 13)
    # Release the initial acquisition and both recursive acquisitions.
    for _ in range(3):
        emit(bytes((0x89, 0xD9)))
        call_import("ReleaseMutex")
        emit(bytes((0x83, 0xF8, 1)))
        fail_jcc(0x85, 13)
    # It is unowned after the third release, so a new wait/release succeeds.
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 13)
    emit(bytes((0x89, 0xD9)))
    call_import("ReleaseMutex")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 13)
    emit(bytes((0x89, 0xD9)))
    call_import("CloseHandle")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 13)

    # 8. Semaphores: reject initial > maximum, consume initial count, time out
    # at zero, report the old count, reach the maximum, and reject overflow.
    emit(bytes((0xB9, 0x44, 0x33, 0x22, 0x11)))
    call_import("SetLastError")
    emit(bytes((0x31, 0xC9, 0xBA, 2, 0, 0, 0, 0x41, 0xB8, 1, 0, 0, 0,
                0x45, 0x31, 0xC9)))                 # CreateSemaphoreA(NULL,2,1,NULL)
    call_import("CreateSemaphoreA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 14)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 14)

    emit(bytes((0xB9, 0x44, 0x33, 0x22, 0x11)))
    call_import("SetLastError")
    emit(bytes((0xB9, 1, 0, 0, 0, 0xBA, 1, 0, 0, 0,
                0x41, 0xB8, 2, 0, 0, 0, 0x45, 0x31, 0xC9)))
    call_import("CreateSemaphoreA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 14)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 14)

    emit(bytes((0xB9, 0x44, 0x33, 0x22, 0x11)))
    call_import("SetLastError")
    emit(bytes((0x31, 0xC9, 0xBA, 1, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0)))
    lea_r9("atom_mixed")
    call_import("CreateSemaphoreA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 14)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 14)

    emit(bytes((0x31, 0xC9, 0xBA, 1, 0, 0, 0, 0x41, 0xB8, 2, 0, 0, 0,
                0x45, 0x31, 0xC9)))                 # CreateSemaphoreA(NULL,1,2,NULL)
    call_import("CreateSemaphoreA")
    emit(bytes((0x3D, 0x00, 0x01, 0, 0)))
    fail_jcc(0x82, 15)
    emit(bytes((0x89, 0xC3)))                       # save semaphore handle
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 15)
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x3D, 0x02, 0x01, 0, 0)))          # WAIT_TIMEOUT
    fail_jcc(0x85, 15)
    # Release one and verify previous count 0; release another and verify 1.
    for previous_count in (0, 1):
        emit(bytes((0x89, 0xD9, 0xBA, 1, 0, 0, 0)))
        lea_r8("out_buf")
        call_import("ReleaseSemaphore")
        emit(bytes((0x83, 0xF8, 1)))
        fail_jcc(0x85, 15)
        lea_rcx("out_buf")
        emit(bytes((0x83, 0x39, previous_count)))
        fail_jcc(0x85, 15)
    # Count is now at max (2); adding one must fail without changing state.
    emit(bytes((0x89, 0xD9, 0xBA, 1, 0, 0, 0, 0x45, 0x31, 0xC0)))
    call_import("ReleaseSemaphore")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 16)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 16)
    for _ in range(2):
        emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
        call_import("WaitForSingleObject")
        emit(bytes((0x85, 0xC0)))
        fail_jcc(0x85, 16)
    emit(bytes((0x89, 0xD9, 0x31, 0xD2)))
    call_import("WaitForSingleObject")
    emit(bytes((0x3D, 0x02, 0x01, 0, 0)))
    fail_jcc(0x85, 16)
    emit(bytes((0x89, 0xD9)))
    call_import("CloseHandle")
    emit(bytes((0x83, 0xF8, 1)))
    fail_jcc(0x85, 16)

    # Unsupported security attributes fail with ERROR_INVALID_PARAMETER.
    emit(bytes((0xB9, 1, 0, 0, 0, 0x31, 0xD2, 0x45, 0x31, 0xC0,
                0x45, 0x31, 0xC9)))
    call_import("CreateEventA")
    emit(bytes((0x85, 0xC0)))
    fail_jcc(0x85, 10)
    call_import("GetLastError")
    emit(bytes((0x83, 0xF8, 87)))
    fail_jcc(0x85, 10)

    # Print success message and ExitProcess(0)
    emit(bytes((0xB9, 0xF5, 0xFF, 0xFF, 0xFF)))
    call_import("GetStdHandle")
    msg = b"Win32 local atoms/events/mutexes/semaphores/multiple waits passed.\r\n"
    emit(bytes((0x48, 0x89, 0xC1)))  # mov rcx, rax
    lea_rdx("msg")
    emit(bytes((0x41, 0xB8)) + struct.pack("<I", len(msg)))
    emit(bytes((0x4C, 0x8D, 0x4C, 0x24, 0x28)))        # lea r9, [rsp+0x28]
    emit(bytes((0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0)))
    call_import("WriteFile")
    emit(bytes((0x31, 0xC9)))
    call_import("ExitProcess")
    emit(bytes((0x0F, 0x0B)))

    fail_exit = len(code)
    emit(bytes((0x89, 0xF9)))
    call_import("ExitProcess")
    emit(bytes((0x0F, 0x0B)))
    for jcc_at, code_val in fails:
        stub_at = len(code)
        emit(bytes((0xBF, code_val & 0xFF, 0, 0, 0)))
        jmp_at = emit(bytes((0xE9, 0, 0, 0, 0)))
        struct.pack_into("<i", code, jcc_at + 2, stub_at - (jcc_at + 6))
        struct.pack_into("<i", code, jmp_at + 1, fail_exit - (jmp_at + 5))

    if len(code) > 0xA00:
        raise SystemExit(f"ATOMTEST.EXE .text exceeds 0xA00 ({len(code)})")

    names = ("ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
             "SetLastError", "AddAtomA", "FindAtomA", "GetAtomNameA",
             "CreateEventA", "SetEvent", "ResetEvent",
             "WaitForSingleObject", "WaitForMultipleObjects", "CloseHandle",
             "CreateMutexA",
             "ReleaseMutex", "CreateSemaphoreA", "ReleaseSemaphore")
    ilt_rva = 0x2040
    iat_rva = 0x20E0
    module_rva = 0x2180
    name_cursor = 0x21A0
    name_rvas = {}
    iat_rvas = {}
    for index, name in enumerate(names):
        iat_rvas[name] = iat_rva + index * 8
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    extra_cursor = extra_base_rva
    extra_data = bytearray()
    data_rvas = {}

    def emit_idata(label: str, data: bytes) -> None:
        nonlocal extra_cursor
        data_rvas[label] = extra_cursor
        extra_data.extend(data)
        extra_cursor += len(data)

    emit_idata("atom_mixed", b"HeartAtom\0")
    emit_idata("atom_lower", b"heartatom\0")
    emit_idata("atom_upper", b"HEARTATOM\0")
    emit_idata("atom_missing", b"Missing\0")
    emit_idata("atom_empty", b"\0")
    emit_idata("msg", msg)
    emit_idata("out_buf", b"\0" * 32)
    emit_idata("multi_wait_handle", struct.pack("<Q", 0x100))
    if extra_cursor > 0x2400:
        raise SystemExit("ATOMTEST.EXE .idata exceeds 0x400")

    for lea, label in leas:
        struct.pack_into("<i", code, lea + 3,
                         data_rvas[label] - (0x1000 + lea + 7))
    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2,
                             iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xC00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    mod_off = idata_file + module_rva - 0x2000
    mod_bytes = b"KERNELBASE.dll\0"
    output[mod_off:mod_off + len(mod_bytes)] = mod_bytes
    for index, name in enumerate(names):
        struct.pack_into("<Q", output, idata_file + ilt_rva - 0x2000 + index * 8,
                         name_rvas[name])
        struct.pack_into("<Q", output, idata_file + iat_rva - 0x2000 + index * 8,
                         name_rvas[name])
    for name, name_rva in name_rvas.items():
        off = idata_file + name_rva - 0x2000
        struct.pack_into("<H", output, off, 0)
        output[off + 2:off + 2 + len(name) + 1] = name.encode("ascii") + b"\0"
    output[idata_file + extra_base_rva - 0x2000:
           idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_tls_suite(output_path: pathlib.Path) -> None:
    """Build a deterministic 4096-byte PE fixture testing process-private TLS."""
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
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00, 0xC0000040)

    code = bytearray()
    iat_calls = {}
    leas = []
    failures = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        at = emit(b"\xFF\x15\x00\x00\x00\x00")
        iat_calls.setdefault(name, []).append(at)

    def fail_jcc(opcode: int, code_val: int) -> None:
        failures.append((emit(bytes((0x0F, opcode, 0, 0, 0, 0))),
                         code_val))

    def lea_rdx(label: str) -> None:
        leas.append((emit(b"\x48\x8D\x15\x00\x00\x00\x00"), label))

    emit(b"\x41\x54\x48\x83\xEC\x30")  # preserve r12; reserve Win64 call space

    # Allocate index zero, store/read an opaque noncanonical pointer value.
    call_import("TlsAlloc")
    emit(b"\x83\xF8\x00")
    fail_jcc(0x85, 1)
    emit(b"\xB9\x00\x00\x00\x00\xBA\x34\x12\x00\x00")
    call_import("TlsSetValue")
    emit(b"\x83\xF8\x01")
    fail_jcc(0x85, 2)
    emit(b"\xB9\x00\x00\x00\x00")
    call_import("TlsGetValue")
    emit(b"\x3D\x34\x12\x00\x00")
    fail_jcc(0x85, 3)
    call_import("GetLastError")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 4)

    # A successful null-valued read also clears last-error.
    emit(b"\xB9\x4D\x00\x00\x00")
    call_import("SetLastError")
    emit(b"\x31\xD2\x31\xC9")
    call_import("TlsSetValue")
    emit(b"\x83\xF8\x01")
    fail_jcc(0x85, 5)
    emit(b"\xB9\x00\x00\x00\x00")
    call_import("TlsGetValue")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 6)
    call_import("GetLastError")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 7)

    # Invalid indexes fail with ERROR_INVALID_PARAMETER for both operations.
    emit(b"\xB9\x40\x00\x00\x00")
    call_import("TlsGetValue")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 8)
    call_import("GetLastError")
    emit(b"\x83\xF8\x57")
    fail_jcc(0x85, 9)
    emit(b"\xB9\x40\x00\x00\x00\xBA\x34\x12\x00\x00")
    call_import("TlsSetValue")
    emit(b"\x85\xC0")
    fail_jcc(0x85, 10)
    call_import("GetLastError")
    emit(b"\x83\xF8\x57")
    fail_jcc(0x85, 11)

    # The first index is already allocated; allocate all remaining slots.
    emit(b"\x41\xBC\x3F\x00\x00\x00")  # mov r12d, 63
    loop_start = len(code)
    call_import("TlsAlloc")
    emit(b"\x83\xF8\xFF")
    fail_jcc(0x84, 12)
    emit(b"\x41\xFF\xCC")  # dec r12d
    loop_branch = emit(b"\x75\x00")
    code[loop_branch + 1] = (loop_start - (loop_branch + 2)) & 0xFF
    call_import("TlsAlloc")
    emit(b"\x83\xF8\xFF")
    fail_jcc(0x85, 13)
    call_import("GetLastError")
    emit(b"\x83\xF8\x08")
    fail_jcc(0x85, 14)

    # Print the success marker and return zero to the PE loader.
    emit(b"\xB9\xF5\xFF\xFF\xFF")
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")
    lea_rdx("message")
    message = b"Win32 process-private TLS APIs passed.\r\n"
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x85\xC0")
    fail_jcc(0x84, 15)
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    for jcc_at, code_val in failures:
        stub_at = len(code)
        emit(b"\xB9" + struct.pack("<I", code_val))
        call_import("ExitProcess")
        emit(b"\x0F\x0B")
        struct.pack_into("<i", code, jcc_at + 2, stub_at - (jcc_at + 6))

    if len(code) > 0x800:
        raise SystemExit(f"TLSTEST.EXE .text exceeds 0x800 ({len(code)})")

    names = ("ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
             "SetLastError", "TlsAlloc", "TlsGetValue", "TlsSetValue")
    ilt_rva = 0x2040
    iat_rva = 0x20A0
    module_rva = 0x2100
    name_cursor = 0x2120
    name_rvas = {}
    iat_rvas = {}
    for index, name in enumerate(names):
        iat_rvas[name] = iat_rva + index * 8
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    message_rva = extra_base_rva
    extra_data = message + b"\0"
    if extra_base_rva + len(extra_data) > 0x2600:
        raise SystemExit("TLSTEST.EXE .idata exceeds 0x600")

    for lea, label in leas:
        target_rva = message_rva if label == "message" else 0
        struct.pack_into("<i", code, lea + 3,
                         target_rva - (0x1000 + lea + 7))
    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2,
                             iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    mod_off = idata_file + module_rva - 0x2000
    module = b"KERNELBASE.dll\0"
    output[mod_off:mod_off + len(module)] = module
    for index, name in enumerate(names):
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
    output[idata_file + extra_base_rva - 0x2000:
           idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_critical_section_suite(output_path: pathlib.Path) -> None:
    """Build a deterministic 4096-byte PE fixture for the bounded Win64 subset."""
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
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00, 0xC0000040)

    code = bytearray()
    iat_calls = {}
    rip_references = []
    failures = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        at = emit(b"\xFF\x15\x00\x00\x00\x00")
        iat_calls.setdefault(name, []).append(at)

    def lea_rcx(label: str) -> None:
        at = emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
        rip_references.append((at, 7, label, 0, 3))

    def load_eax(label: str, member_offset: int) -> None:
        at = emit(b"\x8B\x05\x00\x00\x00\x00")
        rip_references.append((at, 6, label, member_offset, 2))

    def compare_eax(value: int, failure_code: int) -> None:
        emit(b"\x3D" + struct.pack("<I", value & 0xFFFFFFFF))
        failures.append((emit(b"\x0F\x85\x00\x00\x00\x00"), failure_code))

    emit(b"\x41\x54\x48\x83\xEC\x30")  # preserve r12; reserve Win64 call space

    # Initialize is idempotent, including while this single supported thread owns it.
    lea_rcx("critical_section")
    call_import("InitializeCriticalSection")
    lea_rcx("critical_section")
    call_import("InitializeCriticalSection")
    load_eax("critical_section", 8)
    compare_eax(0xFFFFFFFF, 1)  # Win64 LockCount starts at -1.

    # Spin counts are stored but never used for busy-waiting.
    lea_rcx("critical_section")
    emit(b"\xBA\x19\x00\x00\x00")
    call_import("SetCriticalSectionSpinCount")
    compare_eax(0, 2)
    lea_rcx("critical_section")
    emit(b"\xBA\x32\x00\x00\x00")
    call_import("SetCriticalSectionSpinCount")
    compare_eax(25, 3)

    # Same-thread acquisition is recursive; reinitialization does not unlock it.
    lea_rcx("critical_section")
    call_import("TryEnterCriticalSection")
    compare_eax(1, 4)
    for _ in range(2):
        lea_rcx("critical_section")
        call_import("EnterCriticalSection")
    lea_rcx("critical_section")
    call_import("InitializeCriticalSection")
    load_eax("critical_section", 8)
    compare_eax(2, 5)  # LockCount == recursion count - 1.
    load_eax("critical_section", 12)
    compare_eax(3, 6)
    lea_rcx("critical_section")
    call_import("TryEnterCriticalSection")
    compare_eax(1, 7)
    for _ in range(4):
        lea_rcx("critical_section")
        call_import("LeaveCriticalSection")
    load_eax("critical_section", 8)
    compare_eax(0xFFFFFFFF, 8)

    # Delete and reinitialize the same structure.
    lea_rcx("critical_section")
    call_import("DeleteCriticalSection")
    lea_rcx("critical_section")
    call_import("InitializeCriticalSection")
    lea_rcx("critical_section")
    call_import("TryEnterCriticalSection")
    compare_eax(1, 9)
    lea_rcx("critical_section")
    call_import("LeaveCriticalSection")
    lea_rcx("critical_section")
    call_import("DeleteCriticalSection")

    # Success output and normal process exit.
    emit(b"\xB9\xF5\xFF\xFF\xFF")
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")
    message = b"Win64 critical-section subset passed.\r\n"
    at = emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    rip_references.append((at, 7, "message", 0, 3))
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    for branch_at, code_value in failures:
        failure_at = len(code)
        emit(b"\xB9" + struct.pack("<I", code_value))
        call_import("ExitProcess")
        emit(b"\x0F\x0B")
        struct.pack_into("<i", code, branch_at + 2,
                         failure_at - (branch_at + 6))

    if len(code) > 0x800:
        raise SystemExit(
            f"CRITSECT.EXE .text exceeds 0x800 ({len(code)})")

    names = (
        "ExitProcess", "GetStdHandle", "WriteFile",
        "InitializeCriticalSection", "DeleteCriticalSection",
        "EnterCriticalSection", "LeaveCriticalSection",
        "TryEnterCriticalSection", "SetCriticalSectionSpinCount",
    )
    ilt_rva = 0x2040
    iat_rva = 0x20A0
    module_rva = 0x2100
    name_cursor = 0x2120
    name_rvas = {}
    iat_rvas = {}
    for index, name in enumerate(names):
        iat_rvas[name] = iat_rva + index * 8
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    data_rvas = {
        "critical_section": extra_base_rva,
        "message": extra_base_rva + 40,
    }
    extra_data = b"\0" * 40 + message + b"\0"
    if data_rvas["message"] + len(message) + 1 > 0x2600:
        raise SystemExit("CRITSECT.EXE .idata exceeds 0x600")

    for insn, length, label, addend, displacement_offset in rip_references:
        target = data_rvas[label] + addend
        struct.pack_into("<i", code, insn + displacement_offset,
                         target - (0x1000 + insn + length))
    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2,
                             iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    mod_off = idata_file + module_rva - 0x2000
    module = b"KERNELBASE.dll\0"
    output[mod_off:mod_off + len(module)] = module
    for index, name in enumerate(names):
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
    output[idata_file + extra_base_rva - 0x2000:
           idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_crt_string_suite(output_path: pathlib.Path) -> None:
    """Build deterministic CRT, startup-info, query, and handle fixtures."""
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
    struct.pack_into("<II", output, optional + 112 + 8, 0x2000, 80)

    def section(offset: int, name: bytes, virtual_size: int, rva: int,
                raw_size: int, raw_offset: int, flags: int) -> None:
        output[offset:offset + len(name)] = name
        struct.pack_into("<IIII", output, offset + 8,
                         virtual_size, rva, raw_size, raw_offset)
        struct.pack_into("<I", output, offset + 36, flags)

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200, 0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00,
            0xC0000040)

    code = bytearray()
    iat_calls = {}
    rip_references = []
    failures = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        at = emit(b"\xFF\x15\x00\x00\x00\x00")
        iat_calls.setdefault(name, []).append(at)

    def lea(reg: str, label: str, addend: int = 0) -> None:
        opcodes = {
            "rcx": b"\x48\x8D\x0D",
            "rdx": b"\x48\x8D\x15",
            "r8": b"\x4C\x8D\x05",
            "r9": b"\x4C\x8D\x0D",
        }
        at = emit(opcodes[reg] + b"\x00\x00\x00\x00")
        rip_references.append((at, label, addend))

    def fail_jne(code_value: int) -> None:
        failures.append((emit(b"\x0F\x85\x00\x00\x00\x00"), code_value))

    def compare_eax(value: int, code_value: int) -> None:
        emit(b"\x3D" + struct.pack("<I", value & 0xFFFFFFFF))
        fail_jne(code_value)

    # Entry RSP is 8 mod 16; reserve shadow space and align each call site.
    emit(b"\x48\x83\xEC\x38")

    # memchr: zero count, first and last matches, and no match.
    emit(b"\x31\xC9\xBA\x80\x00\x00\x00\x45\x31\xC0")
    call_import("memchr")
    emit(b"\x48\x85\xC0")
    failures.append((emit(b"\x0F\x85\x00\x00\x00\x00"), 1))

    lea("rcx", "bytes")
    emit(b"\xBA\x80\x00\x00\x00\x41\xB8\x04\x00\x00\x00")
    call_import("memchr")
    lea("rcx", "bytes")
    emit(b"\x48\x39\xC8")
    fail_jne(2)

    lea("rcx", "bytes", 1)
    emit(b"\xBA\x80\x00\x00\x00\x41\xB8\x03\x00\x00\x00")
    call_import("memchr")
    lea("rcx", "bytes", 3)
    emit(b"\x48\x39\xC8")
    fail_jne(3)

    lea("rcx", "bytes")
    emit(b"\xBA\x55\x00\x00\x00\x41\xB8\x04\x00\x00\x00")
    call_import("memchr")
    emit(b"\x48\x85\xC0")
    failures.append((emit(b"\x0F\x85\x00\x00\x00\x00"), 4))

    # strncmp: count zero must not touch NULL, then equal and unsigned cases.
    emit(b"\x31\xC9\x31\xD2\x45\x31\xC0")
    call_import("strncmp")
    compare_eax(0, 5)

    lea("rcx", "equal")
    lea("rdx", "equal")
    emit(b"\x41\xB8\x04\x00\x00\x00")
    call_import("strncmp")
    compare_eax(0, 6)

    lea("rcx", "high_left")
    lea("rdx", "high_right")
    emit(b"\x41\xB8\x01\x00\x00\x00")
    call_import("strncmp")
    compare_eax(1, 7)

    lea("rcx", "diff_left")
    lea("rdx", "diff_right")
    emit(b"\x41\xB8\x04\x00\x00\x00")
    call_import("strncmp")
    compare_eax(0xFFFFFFFF, 8)

    lea("rcx", "diff_left")
    lea("rdx", "diff_right")
    emit(b"\x41\xB8\x03\x00\x00\x00")
    call_import("strncmp")
    compare_eax(0, 9)

    # WCHAR is a 16-bit Windows code unit; the surrogate pair counts as two.
    lea("rcx", "wide")
    call_import("wcslen")
    compare_eax(4, 10)

    # _strnicmp: zero count avoids dereferences, ASCII case folding, NUL
    # termination, count bounds, and unsigned non-ASCII byte ordering.
    emit(b"\x31\xC9\x31\xD2\x45\x31\xC0")
    call_import("_strnicmp")
    compare_eax(0, 40)

    lea("rcx", "fold_left")
    lea("rdx", "fold_right")
    emit(b"\x41\xB8\x05\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(0, 41)

    lea("rcx", "nul_left")
    lea("rdx", "nul_right")
    emit(b"\x41\xB8\x03\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(0, 42)

    lea("rcx", "bound_left")
    lea("rdx", "bound_right")
    emit(b"\x41\xB8\x04\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(0, 43)
    lea("rcx", "bound_left")
    lea("rdx", "bound_right")
    emit(b"\x41\xB8\x05\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(0xFFFFFFFF, 44)

    lea("rcx", "high_left")
    lea("rdx", "high_right")
    emit(b"\x41\xB8\x01\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(1, 45)
    lea("rcx", "high_right")
    lea("rdx", "high_left")
    emit(b"\x41\xB8\x01\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(0xFFFFFFFF, 46)

    lea("rcx", "punct_left")
    lea("rdx", "punct_right")
    emit(b"\x41\xB8\x01\x00\x00\x00")
    call_import("_strnicmp")
    compare_eax(0xFFFFFFE0, 47)

    # GetStartupInfoA: its caller-owned 104-byte structure is checked by the
    # Unicorn test after this generated PE call returns.
    lea("rcx", "startup_info")
    call_import("GetStartupInfoA")

    # Current-thread pseudo-handle and normal priority, including last-error
    # preservation and the documented invalid-handle result.
    call_import("GetCurrentThread")
    emit(b"\x48\x83\xF8\xFE")
    fail_jne(12)
    emit(b"\xB9\x78\x56\x34\x12")
    call_import("SetLastError")
    # C-locale classification: six whitespace bytes, ordinary byte, EOF,
    # and high byte. Success must leave the per-thread last-error untouched.
    for value, expected in ((9, 8), (10, 8), (11, 8), (12, 8), (13, 8),
                            (32, 8), (33, 0), (255, 0), (-1, 0)):
        emit(b"\xB9" + struct.pack("<I", value & 0xFFFFFFFF))
        call_import("isspace")
        compare_eax(expected, 49)
    call_import("GetLastError")
    compare_eax(0x12345678, 49)
    call_import("GetCurrentThread")
    emit(b"\x48\x89\xC1")
    call_import("GetThreadPriority")
    compare_eax(0, 13)
    call_import("GetLastError")
    compare_eax(0x12345678, 14)

    emit(b"\x31\xC9")
    call_import("GetThreadPriority")
    compare_eax(0x7FFFFFFF, 15)
    call_import("GetLastError")
    compare_eax(6, 16)

    # The only active HeartOS processor is processor 0. Verify both masks,
    # success last-error preservation, invalid handles, and null outputs.
    emit(b"\xB9\x78\x56\x34\x12")
    call_import("SetLastError")
    call_import("GetCurrentProcess")
    emit(b"\x48\x89\xC1")
    lea("rdx", "affinity_process")
    lea("r8", "affinity_system")
    call_import("GetProcessAffinityMask")
    compare_eax(1, 17)
    emit(b"\x48\x83\x3A\x01")
    fail_jne(18)
    emit(b"\x49\x83\x38\x01")
    fail_jne(19)
    call_import("GetLastError")
    compare_eax(0x12345678, 20)

    emit(b"\x31\xC9")
    lea("rdx", "affinity_process")
    lea("r8", "affinity_system")
    call_import("GetProcessAffinityMask")
    compare_eax(0, 21)
    call_import("GetLastError")
    compare_eax(6, 22)
    lea("rdx", "affinity_process")
    emit(b"\x48\x83\x3A\x01")
    fail_jne(23)

    call_import("GetCurrentProcess")
    emit(b"\x48\x89\xC1\x31\xD2")
    lea("r8", "affinity_system")
    call_import("GetProcessAffinityMask")
    compare_eax(0, 24)
    call_import("GetLastError")
    compare_eax(87, 25)

    call_import("GetCurrentProcess")
    emit(b"\x48\x89\xC1")
    lea("rdx", "affinity_process")
    emit(b"\x45\x31\xC0")
    call_import("GetProcessAffinityMask")
    compare_eax(0, 26)
    call_import("GetLastError")
    compare_eax(87, 27)

    # SetProcessAffinityMask accepts only the current-process pseudo-handle
    # with HeartOS's single active CPU bit, and preserves last-error on success.
    emit(b"\xB9\x78\x56\x34\x12")
    call_import("SetLastError")
    emit(b"\x48\xC7\xC1\xFF\xFF\xFF\xFF\xBA\x01\x00\x00\x00")
    call_import("SetProcessAffinityMask")
    compare_eax(1, 48)
    call_import("GetLastError")
    compare_eax(0x12345678, 48)

    # GetHandleInformation reports only implemented flags. DuplicateHandle
    # creates a non-inheritable SAME_ACCESS alias whose state survives closing
    # the original handle.
    emit(b"\x31\xC9\xBA\x01\x00\x00\x00\x45\x31\xC0\x45\x31\xC9")
    call_import("CreateEventA")
    emit(b"\x49\x89\xC4")                       # r12 = original event
    emit(b"\x4C\x89\xE1")                       # rcx = original event
    lea("rdx", "handle_flags")
    call_import("GetHandleInformation")
    compare_eax(1, 28)
    emit(b"\x83\x3A\x00")                       # flags must be zero
    fail_jne(29)

    emit(b"\xC7\x44\x24\x20\x00\x00\x00\x00") # desired access (ignored)
    emit(b"\xC7\x44\x24\x28\x00\x00\x00\x00") # non-inheritable
    emit(b"\xC7\x44\x24\x30\x02\x00\x00\x00") # DUPLICATE_SAME_ACCESS
    emit(b"\x48\xC7\xC1\xFF\xFF\xFF\xFF")     # current process pseudo-handle
    emit(b"\x4C\x89\xE2")                       # rdx = original event
    emit(b"\x49\xC7\xC0\xFF\xFF\xFF\xFF")     # target process is current
    lea("r9", "duplicate_handle")
    call_import("DuplicateHandle")
    compare_eax(1, 30)
    duplicate_load = emit(b"\x4C\x8B\x2D\x00\x00\x00\x00")
    rip_references.append((duplicate_load, "duplicate_handle", 0))
    emit(b"\x4D\x39\xEC")                       # duplicate differs from source
    failures.append((emit(b"\x0F\x84\x00\x00\x00\x00"), 31))
    emit(b"\x4C\x89\xE9")                       # rcx = duplicate event
    lea("rdx", "handle_flags")
    call_import("GetHandleInformation")
    compare_eax(1, 32)
    emit(b"\x83\x3A\x00")
    fail_jne(33)

    emit(b"\x4C\x89\xE1")
    call_import("SetEvent")
    compare_eax(1, 34)
    emit(b"\x4C\x89\xE1")
    call_import("CloseHandle")
    compare_eax(1, 35)
    emit(b"\x4C\x89\xE9\x31\xD2")
    call_import("WaitForSingleObject")
    compare_eax(0, 36)
    emit(b"\x4C\x89\xE9")
    call_import("CloseHandle")
    compare_eax(1, 37)
    emit(b"\x4C\x89\xE9")
    lea("rdx", "handle_flags")
    call_import("GetHandleInformation")
    compare_eax(0, 38)
    call_import("GetLastError")
    compare_eax(6, 39)

    emit(b"\xB9\xF5\xFF\xFF\xFF")
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")
    at = emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    rip_references.append((at, "message", 0))
    message = b"Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.\r\n"
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x45\x31\xC9")
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x85\xC0")
    failures.append((emit(b"\x0F\x84\x00\x00\x00\x00"), 11))
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    failure_targets = {}
    failure_jumps = []
    for branch_at, code_value in failures:
        if code_value not in failure_targets:
            failure_at = len(code)
            failure_targets[code_value] = failure_at
            # Each positive failure code fits a signed byte. Share the exit
            # call so the extra test cases stay within the 4 KiB fixture cap.
            assert 0 < code_value < 128
            emit(bytes((0x6A, code_value, 0x59)))  # push imm8; pop rcx
            failure_jumps.append(emit(b"\xE9\x00\x00\x00\x00"))
    common_exit = len(code)
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    for jump in failure_jumps:
        struct.pack_into("<i", code, jump + 1, common_exit - (jump + 5))
    for branch_at, code_value in failures:
        failure_at = failure_targets[code_value]
        struct.pack_into("<i", code, branch_at + 2,
                         failure_at - (branch_at + 6))

    if len(code) > 0x800:
        raise SystemExit(f"STRTEST.EXE .text exceeds 0x800 ({len(code)})")

    modules = (
        ("KERNELBASE.dll",
         ("ExitProcess", "GetStdHandle", "WriteFile"), 0x2060, 0x2128,
         0x21F0),
        ("KERNEL32.dll",
         ("GetStartupInfoA", "GetCurrentProcess", "GetCurrentThread",
          "GetThreadPriority", "GetProcessAffinityMask",
          "SetProcessAffinityMask", "GetLastError", "SetLastError",
          "CreateEventA", "SetEvent", "WaitForSingleObject", "CloseHandle",
          "GetHandleInformation", "DuplicateHandle"),
         0x2080, 0x2148, 0x2200),
        ("MSVCRT.dll",
         ("memchr", "strncmp", "_strnicmp", "wcslen", "isspace"),
         0x20F8, 0x21C0, 0x2210),
    )
    name_cursor = 0x2220
    name_rvas = {}
    for _, names, _, _, _ in modules:
        for name in names:
            name_rvas[name] = name_cursor
            name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    extra_data = bytearray()
    data_rvas = {}

    def append_data(label: str, value: bytes, alignment: int = 1) -> None:
        while (extra_base_rva + len(extra_data)) % alignment:
            extra_data.append(0)
        data_rvas[label] = extra_base_rva + len(extra_data)
        extra_data.extend(value)

    append_data("bytes", b"\x80\x01\x7F\x80")
    append_data("equal", b"same\0")
    append_data("high_left", b"\x80x\0")
    append_data("high_right", b"\x7Fx\0")
    append_data("diff_left", b"abcd\0")
    append_data("diff_right", b"abce\0")
    append_data("fold_left", b"HeLLo\0")
    append_data("fold_right", b"hEllO\0")
    append_data("nul_left", b"A\0X")
    append_data("nul_right", b"a\0Y")
    append_data("bound_left", b"ABCDx")
    append_data("bound_right", b"abcdY")
    append_data("punct_left", b"@\0")
    append_data("punct_right", b"`\0")
    append_data("wide", struct.pack("<5H", 0x41, 0x03A9, 0xD83D, 0xDE00, 0),
                2)
    append_data("message", message + b"\0")
    append_data("startup_info", b"\xA5" * 104, 8)
    append_data("affinity_process", struct.pack("<Q", 0xAAAAAAAAAAAAAAAA), 8)
    append_data("affinity_system", struct.pack("<Q", 0xBBBBBBBBBBBBBBBB), 8)
    append_data("handle_flags", struct.pack("<I", 0xFFFFFFFF), 4)
    append_data("duplicate_handle", struct.pack("<Q", 0xAAAAAAAAAAAAAAAA), 8)
    if extra_base_rva + len(extra_data) > 0x2600:
        raise SystemExit("STRTEST.EXE .idata exceeds 0x600")

    for insn, label, addend in rip_references:
        target = data_rvas[label] + addend
        struct.pack_into("<i", code, insn + 3,
                         target - (0x1000 + insn + 7))
    iat_rvas = {}
    for _, names, _, iat_rva, _ in modules:
        for index, name in enumerate(names):
            iat_rvas[name] = iat_rva + index * 8
    for name, insns in iat_calls.items():
        for insn in insns:
            struct.pack_into("<i", code, insn + 2,
                             iat_rvas[name] - (0x1000 + insn + 6))

    output[0x200:0x200 + len(code)] = code
    idata_file = 0xA00
    for index, (module_name, names, ilt_rva, iat_rva,
                module_rva) in enumerate(modules):
        descriptor = idata_file + index * 20
        struct.pack_into("<IIIII", output, descriptor,
                         ilt_rva, 0, 0, module_rva, iat_rva)
        module_bytes = module_name.encode("ascii") + b"\0"
        module_file = idata_file + module_rva - 0x2000
        output[module_file:module_file + len(module_bytes)] = module_bytes
        for item, name in enumerate(names):
            name_rva = name_rvas[name]
            struct.pack_into("<Q", output,
                             idata_file + ilt_rva - 0x2000 + item * 8,
                             name_rva)
            struct.pack_into("<Q", output,
                             idata_file + iat_rva - 0x2000 + item * 8,
                             name_rva)
            name_file = idata_file + name_rva - 0x2000
            output[name_file:name_file + 2] = b"\0\0"
            output[name_file + 2:name_file + 2 + len(name) + 1] = (
                name.encode("ascii") + b"\0")
    output[idata_file + extra_base_rva - 0x2000:
           idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_dbcs_suite(output_path: pathlib.Path) -> None:
    """Build a deterministic PE fixture for the bounded DBCS lead-byte API."""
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

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200,
            0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00,
            0xC0000040)

    code = bytearray()
    imports = ("ExitProcess", "GetStdHandle", "WriteFile",
               "IsDBCSLeadByteEx", "SetLastError", "GetLastError")
    iat_calls = {}
    failures = []
    message = b"Win64 DBCS lead-byte query subset passed.\r\n"
    message_lea = None

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        at = emit(b"\xFF\x15\x00\x00\x00\x00")
        iat_calls.setdefault(name, []).append(at)

    def expect_eax(value: int) -> None:
        emit(b"\x3D" + struct.pack("<I", value & 0xFFFFFFFF))
        failures.append(emit(b"\x0F\x85\x00\x00\x00\x00"))

    def query(page: int, byte: int, expected: int,
              dirty_upper: bool = False) -> None:
        if dirty_upper:
            emit(b"\x48\xB9" +
                 struct.pack("<Q", 0xAABBCCDD00000000 | page))
            emit(b"\x48\xBA" +
                 struct.pack("<Q", 0x1122334455667700 | byte))
        else:
            emit(b"\xB9" + struct.pack("<I", page))
            emit(b"\xBA" + struct.pack("<I", byte))
        call_import("IsDBCSLeadByteEx")
        expect_eax(expected)

    emit(b"\x48\x83\xEC\x38")  # Win64 shadow space and aligned local area.
    emit(b"\xB9\x57\x13\x00\x00")
    call_import("SetLastError")
    for byte, expected in ((0x81, 1), (0x9F, 1), (0xE0, 1), (0xFC, 1),
                           (0x80, 0), (0xA0, 0), (0xDF, 0), (0xFD, 0)):
        query(932, byte, expected)
    for page in (936, 949, 950):
        for byte, expected in ((0x81, 1), (0xFE, 1), (0x80, 0), (0xFF, 0)):
            query(page, byte, expected)
    query(936, 0x81, 1, dirty_upper=True)
    call_import("GetLastError")
    expect_eax(0x1357)

    for page in (0, 1252):
        query(page, 0x81, 0)
        call_import("GetLastError")
        expect_eax(87)

    emit(b"\xB9\xF5\xFF\xFF\xFF")  # GetStdHandle(STD_OUTPUT_HANDLE).
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")
    message_lea = emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x84\xC0")
    failures.append(emit(b"\x0F\x84\x00\x00\x00\x00"))
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    failure_target = len(code)
    emit(b"\xB9\x01\x00\x00\x00")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    message_rva = 0x1000 + len(code)
    code.extend(message)
    for branch in failures:
        struct.pack_into("<i", code, branch + 2,
                         failure_target - (branch + 6))
    struct.pack_into("<i", code, message_lea + 3,
                     message_rva - (0x1000 + message_lea + 7))
    if len(code) > 0x800:
        raise SystemExit(f"DBCSTEST.EXE .text exceeds 0x800 ({len(code)})")

    module_name = "KERNEL32.dll"
    module_rva = 0x20C0
    ilt_rva = 0x2040
    iat_rva = 0x2080
    name_cursor = 0x20D0
    name_rvas = {}
    for name in imports:
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1
    if name_cursor > 0x2600:
        raise SystemExit("DBCSTEST.EXE import names exceed .idata")

    for name, calls in iat_calls.items():
        target = iat_rva + imports.index(name) * 8
        for call in calls:
            struct.pack_into("<i", code, call + 2,
                             target - (0x1000 + call + 6))
    output[0x200:0x200 + len(code)] = code

    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    module_bytes = module_name.encode("ascii") + b"\0"
    module_file = idata_file + module_rva - 0x2000
    output[module_file:module_file + len(module_bytes)] = module_bytes
    for index, name in enumerate(imports):
        name_rva = name_rvas[name]
        struct.pack_into("<Q", output,
                         idata_file + ilt_rva - 0x2000 + index * 8,
                         name_rva)
        struct.pack_into("<Q", output,
                         idata_file + iat_rva - 0x2000 + index * 8,
                         name_rva)
        name_file = idata_file + name_rva - 0x2000
        output[name_file:name_file + 2] = b"\0\0"
        output[name_file + 2:name_file + 2 + len(name) + 1] = (
            name.encode("ascii") + b"\0")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_wide_char_suite(output_path: pathlib.Path) -> None:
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

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200,
            0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00,
            0xC0000040)

    code = bytearray()
    imports = ("ExitProcess", "GetStdHandle", "WriteFile",
               "MultiByteToWideChar", "WideCharToMultiByte", "SetLastError",
               "GetLastError")
    iat_calls = {}
    failures = []
    source_patches = []
    message = b"Win64 UTF-8 and CP1252 codepage subset passed.\r\n"

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        at = emit(b"\xFF\x15\x00\x00\x00\x00")
        iat_calls.setdefault(name, []).append(at)

    def expect_eax(value: int) -> None:
        emit(b"\x3D" + struct.pack("<I", value & 0xFFFFFFFF))
        failures.append(emit(b"\x0F\x85\x00\x00\x00\x00"))

    def expect_used(value: int) -> None:
        emit(b"\x83\xBC\x24" + struct.pack("<I", 0xC0) + bytes([value]))
        failures.append(emit(b"\x0F\x85\x00\x00\x00\x00"))

    def lea_rax(offset: int) -> None:
        emit(b"\x48\x8D\x84\x24" + struct.pack("<I", offset))

    def store_rax(offset: int) -> None:
        emit(b"\x48\x89\x84\x24" + struct.pack("<I", offset))

    def store_qword(offset: int, value: int) -> None:
        emit(b"\x48\xC7\x84\x24" +
             struct.pack("<II", offset, value & 0xFFFFFFFF))

    def store_word(offset: int, value: int) -> None:
        emit(b"\x66\xC7\x84\x24" + struct.pack("<IH", offset,
                                               value & 0xFFFF))

    def load_source(data: bytes) -> None:
        at = emit(b"\x49\xB8" + b"\x00" * 8)
        source_patches.append((at + 2, data))

    def mb_to_wc(code_page: int, flags: int, source: bytes, cb: int,
                 dest: int, cch: int) -> None:
        emit(b"\xB9" + struct.pack("<I", code_page))
        if flags:
            emit(b"\xBA" + struct.pack("<I", flags))
        else:
            emit(b"\x31\xD2")
        load_source(source)
        emit(b"\x41\xB9" + struct.pack("<I", cb & 0xFFFFFFFF))
        if dest:
            lea_rax(dest)
            store_rax(0x20)
        else:
            store_qword(0x20, 0)
        store_qword(0x28, cch)
        call_import("MultiByteToWideChar")

    def wc_to_mb(code_page: int, flags: int, source_offset: int, cch: int,
                 dest_offset: int, cb: int, default_offset: int,
                 used_offset: int) -> None:
        emit(b"\xB9" + struct.pack("<I", code_page))
        if flags:
            emit(b"\xBA" + struct.pack("<I", flags))
        else:
            emit(b"\x31\xD2")
        lea_rax(source_offset)
        emit(b"\x49\x89\xC0")
        emit(b"\x41\xB9" + struct.pack("<I", cch & 0xFFFFFFFF))
        lea_rax(dest_offset)
        store_rax(0x20)
        store_qword(0x28, cb)
        if default_offset:
            lea_rax(default_offset)
            store_rax(0x30)
        else:
            store_qword(0x30, 0)
        lea_rax(used_offset)
        store_rax(0x38)
        call_import("WideCharToMultiByte")

    emit(b"\x48\x81\xEC\x38\x02\x00\x00")
    emit(b"\xB9\x57\x13\x00\x00")
    call_import("SetLastError")

    utf8 = b"A\xC3\xA9\xE2\x82\xAC"
    mb_to_wc(65001, 0, utf8, len(utf8), 0x40, 16)
    expect_eax(3)
    call_import("GetLastError")
    expect_eax(0x1357)

    mb_to_wc(65001, 0, utf8, len(utf8), 0, 0)
    expect_eax(3)

    mb_to_wc(65001, 0, utf8, len(utf8), 0x40, 2)
    expect_eax(0)
    call_import("GetLastError")
    expect_eax(122)

    mb_to_wc(65001, 8, b"\xC3\x28", 2, 0x40, 4)
    expect_eax(0)
    call_import("GetLastError")
    expect_eax(1113)

    mb_to_wc(65001, 0x10, utf8, len(utf8), 0x40, 16)
    expect_eax(0)
    call_import("GetLastError")
    expect_eax(1004)

    mb_to_wc(932, 0, utf8, len(utf8), 0x40, 16)
    expect_eax(0)
    call_import("GetLastError")
    expect_eax(87)

    mb_to_wc(65001, 0, utf8, len(utf8), 0x40, 16)
    expect_eax(3)
    wc_to_mb(65001, 0, 0x40, 3, 0x80, 16, 0, 0xC0)
    expect_eax(len(utf8))
    expect_used(0)

    mb_to_wc(1252, 0, b"\x80\x81\xE9", 3, 0x40, 8)
    expect_eax(3)
    store_word(0x40, 0x0100)
    wc_to_mb(1252, 0, 0x40, 1, 0x80, 4, 0, 0xC0)
    expect_eax(1)
    expect_used(1)
    emit(b"\x80\xBC\x24" + struct.pack("<I", 0x80) + b"\x3F")
    failures.append(emit(b"\x0F\x85\x00\x00\x00\x00"))

    emit(b"\xB9\xF5\xFF\xFF\xFF")
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")
    message_lea = emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x84\xC0")
    failures.append(emit(b"\x0F\x84\x00\x00\x00\x00"))
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    failure_target = len(code)
    emit(b"\xB9\x01\x00\x00\x00")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    for imm_offset, data in source_patches:
        rva = 0x1000 + len(code)
        struct.pack_into("<Q", code, imm_offset, 0x140000000 + rva)
        code.extend(data)
    message_rva = 0x1000 + len(code)
    code.extend(message)
    for branch in failures:
        struct.pack_into("<i", code, branch + 2,
                         failure_target - (branch + 6))
    struct.pack_into("<i", code, message_lea + 3,
                     message_rva - (0x1000 + message_lea + 7))
    if len(code) > 0x800:
        raise SystemExit(f"WIDETEST.EXE .text exceeds 0x800 ({len(code)})")

    module_name = "KERNEL32.dll"
    module_rva = 0x20C0
    ilt_rva = 0x2040
    iat_rva = 0x2080
    name_cursor = 0x20E0
    name_rvas = {}
    for name in imports:
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1
    if name_cursor > 0x2600:
        raise SystemExit("WIDETEST.EXE import names exceed .idata")

    for name, calls in iat_calls.items():
        target = iat_rva + imports.index(name) * 8
        for call in calls:
            struct.pack_into("<i", code, call + 2,
                             target - (0x1000 + call + 6))
    output[0x200:0x200 + len(code)] = code

    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    module_bytes = module_name.encode("ascii") + b"\0"
    module_file = idata_file + module_rva - 0x2000
    output[module_file:module_file + len(module_bytes)] = module_bytes
    for index, name in enumerate(imports):
        name_rva = name_rvas[name]
        struct.pack_into("<Q", output,
                         idata_file + ilt_rva - 0x2000 + index * 8,
                         name_rva)
        struct.pack_into("<Q", output,
                         idata_file + iat_rva - 0x2000 + index * 8,
                         name_rva)
        name_file = idata_file + name_rva - 0x2000
        output[name_file:name_file + 2] = b"\0\0"
        output[name_file + 2:name_file + 2 + len(name) + 1] = (
            name.encode("ascii") + b"\0")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def build_module_test_suite(output_path: pathlib.Path) -> None:
    """Build a PE fixture that exercises the bounded module lookup APIs."""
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

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200,
            0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00,
            0xC0000040)

    imports = ("ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
               "SetLastError", "GetModuleHandleW", "GetProcAddress")
    code = bytearray()
    iat_calls = {}
    data_refs = []
    failures = []

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        at = emit(b"\xFF\x15\x00\x00\x00\x00")
        iat_calls.setdefault(name, []).append(at)

    def lea_data(reg_opcode: int, rva: int) -> None:
        # lea rcx/r dx,[rip+disp32]; patch once final code length is known.
        at = emit(b"\x48\x8D" + bytes((reg_opcode,)) + b"\x00\x00\x00\x00")
        data_refs.append((at + 3, at + 7, rva))

    def fail_if(condition_opcode: bytes) -> None:
        failures.append(emit(condition_opcode + b"\x00\x00\x00\x00"))

    # Windows x64 entry alignment plus the required 32-byte shadow area.
    emit(b"\x48\x83\xEC\x38")

    # GetModuleHandleW(NULL) must return the running image base.
    emit(b"\x31\xC9")
    call_import("GetModuleHandleW")
    emit(b"\x48\x85\xC0")
    fail_if(b"\x0F\x84")

    # Successful calls must preserve the thread's last-error value.
    emit(b"\xB9\x78\x56\x34\x12")
    call_import("SetLastError")
    lea_data(0x0D, 0x2200)  # rcx = UTF-16 KERNEL32.dll
    call_import("GetModuleHandleW")
    emit(b"\x48\x85\xC0")
    fail_if(b"\x0F\x84")
    emit(b"\x48\x89\xC3")  # preserve HMODULE in nonvolatile RBX
    call_import("GetLastError")
    emit(b"\x3D\x78\x56\x34\x12")
    fail_if(b"\x0F\x85")

    # Resolve a real existing KERNEL32 stub and recheck success preservation.
    emit(b"\x48\x89\xD9")  # rcx = HMODULE
    lea_data(0x15, 0x2220)  # rdx = "GetTickCount64"
    call_import("GetProcAddress")
    emit(b"\x48\x85\xC0")
    fail_if(b"\x0F\x84")
    call_import("GetLastError")
    emit(b"\x3D\x78\x56\x34\x12")
    fail_if(b"\x0F\x85")

    # Unknown DLL must fail with ERROR_MOD_NOT_FOUND (126).
    lea_data(0x0D, 0x2240)  # rcx = UTF-16 missing.dll
    call_import("GetModuleHandleW")
    emit(b"\x48\x85\xC0")
    fail_if(b"\x0F\x85")
    call_import("GetLastError")
    emit(b"\x3D\x7E\x00\x00\x00")
    fail_if(b"\x0F\x85")

    # Unknown export and unsupported ordinal both report ERROR_PROC_NOT_FOUND.
    emit(b"\xB9\x78\x56\x34\x12")
    call_import("SetLastError")
    emit(b"\x48\x89\xD9")
    lea_data(0x15, 0x2260)  # rdx = "NoSuchExport"
    call_import("GetProcAddress")
    emit(b"\x48\x85\xC0")
    fail_if(b"\x0F\x85")
    call_import("GetLastError")
    emit(b"\x3D\x7F\x00\x00\x00")
    fail_if(b"\x0F\x85")
    emit(b"\x48\x89\xD9")
    emit(b"\xBA\x01\x00\x00\x00")  # MAKEINTRESOURCEA(1)
    call_import("GetProcAddress")
    emit(b"\x48\x85\xC0")
    fail_if(b"\x0F\x85")
    call_import("GetLastError")
    emit(b"\x3D\x7F\x00\x00\x00")
    fail_if(b"\x0F\x85")

    success = emit(b"\xB9\xF5\xFF\xFF\xFF")  # GetStdHandle(-11)
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")
    lea_data(0x15, 0x2280)  # rdx = success message
    message = b"Win64 module lookup APIs passed.\r\n"
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")  # r9 = bytes-written local
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x84\xC0")
    fail_if(b"\x0F\x84")
    emit(b"\x31\xC9")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    failure_target = len(code)
    emit(b"\xB9\x01\x00\x00\x00")
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    if len(code) > 0x800:
        raise SystemExit(f"MODULETEST.EXE .text exceeds 0x800 ({len(code)})")
    for branch in failures:
        struct.pack_into("<i", code, branch + 2,
                         failure_target - (branch + 6))
    for displacement_offset, next_rva_offset, target_rva in data_refs:
        struct.pack_into("<i", code, displacement_offset,
                         target_rva - (0x1000 + next_rva_offset))

    module_name = "KERNEL32.dll"
    ilt_rva, iat_rva, module_rva = 0x2040, 0x2080, 0x20C0
    name_cursor = 0x20E0
    name_rvas = {}
    for name in imports:
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1
    if name_cursor > 0x2200:
        raise SystemExit("MODULETEST.EXE import names overlap test strings")

    for name, calls in iat_calls.items():
        target = iat_rva + imports.index(name) * 8
        for call in calls:
            struct.pack_into("<i", code, call + 2,
                             target - (0x1000 + call + 6))
    output[0x200:0x200 + len(code)] = code

    idata_file = 0xA00
    struct.pack_into("<IIIII", output, idata_file,
                     ilt_rva, 0, 0, module_rva, iat_rva)
    module_bytes = module_name.encode("ascii") + b"\0"
    module_file = idata_file + module_rva - 0x2000
    output[module_file:module_file + len(module_bytes)] = module_bytes
    for index, name in enumerate(imports):
        name_rva = name_rvas[name]
        struct.pack_into("<Q", output,
                         idata_file + ilt_rva - 0x2000 + index * 8,
                         name_rva)
        struct.pack_into("<Q", output,
                         idata_file + iat_rva - 0x2000 + index * 8,
                         name_rva)
        name_file = idata_file + name_rva - 0x2000
        output[name_file:name_file + 2] = b"\0\0"
        output[name_file + 2:name_file + 2 + len(name) + 1] = (
            name.encode("ascii") + b"\0")
    for rva, value in (
            (0x2200, "KERNEL32.dll\0".encode("utf-16le")),
            (0x2240, "missing.dll\0".encode("utf-16le")),
            (0x2220, b"GetTickCount64\0"),
            (0x2260, b"NoSuchExport\0"),
            (0x2280, message)):
        file_offset = idata_file + rva - 0x2000
        output[file_offset:file_offset + len(value)] = value

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", metavar="OUTPUT.EXE")
    parser.add_argument("--hello-file", type=pathlib.Path,
                        help="the HELLO.TXT that ships on the disk image; its "
                             "size and byte at offset 1 are baked into the "
                             "fixture's checks")
    parser.add_argument("--expect-command-line", metavar="TEXT",
                        help="assert that GetCommandLineA/W return exactly "
                             "TEXT (printable ASCII, at most 320 chars)")
    parser.add_argument("--error-suite", action="store_true",
                        help="build a split 4096-byte PE fixture exercising "
                             "last-error preservation and failures across all "
                             "supported memory and file APIs")
    parser.add_argument("--realloc-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising calloc "
                             "and realloc grow/shrink/null/zero/oom semantics")
    parser.add_argument("--atom-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising local "
                             "atoms, events, mutexes, and semaphores")
    parser.add_argument("--tls-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising bounded "
                             "process-private TLS APIs")
    parser.add_argument("--critical-section-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising the "
                             "bounded Win64 critical-section subset")
    parser.add_argument("--crt-string-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising memchr, "
                             "strncmp, _strnicmp, wcslen, and GetStartupInfoA")
    parser.add_argument("--dbcs-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising the "
                             "bounded IsDBCSLeadByteEx subset")
    parser.add_argument("--module-test", action="store_true",
                        help="build a 4096-byte PE fixture exercising the "
                             "bounded GetModuleHandleW / GetProcAddress subset")
    parser.add_argument("--wide-char-suite", action="store_true",
                        help="build a 4096-byte PE fixture exercising the "
                             "bounded UTF-8 and CP1252 codepage subset")
    args = parser.parse_args()
    if args.error_suite:
        build_error_suite(pathlib.Path(args.output))
        return
    if args.realloc_suite:
        build_realloc_suite(pathlib.Path(args.output))
        return
    if args.atom_suite:
        build_atom_suite(pathlib.Path(args.output))
        return
    if args.tls_suite:
        build_tls_suite(pathlib.Path(args.output))
        return
    if args.critical_section_suite:
        build_critical_section_suite(pathlib.Path(args.output))
        return
    if args.crt_string_suite:
        build_crt_string_suite(pathlib.Path(args.output))
        return
    if args.dbcs_suite:
        build_dbcs_suite(pathlib.Path(args.output))
        return
    if args.module_test:
        build_module_test_suite(pathlib.Path(args.output))
        return
    if args.wide_char_suite:
        build_wide_char_suite(pathlib.Path(args.output))
        return
    expected_command_line = args.expect_command_line
    if expected_command_line is not None:
        if not expected_command_line:
            raise SystemExit("--expect-command-line must not be empty")
        if len(expected_command_line) > 320:
            raise SystemExit("--expect-command-line exceeds 320 characters")
        if any(ord(character) < 0x20 or ord(character) > 0x7E
               for character in expected_command_line):
            raise SystemExit("--expect-command-line must be printable ASCII")
        expected_command_line_a_hash = fnv1a64(
            expected_command_line.encode("ascii"))
        expected_command_line_w_hash = fnv1a64_utf16(expected_command_line)
    hello = (args.hello_file.read_bytes() if args.hello_file
             else DEFAULT_HELLO_TXT)
    if len(hello) < HELLO_SEEK_OFFSET + HELLO_READ_LENGTH:
        raise SystemExit("HELLO.TXT must hold at least "
                         f"{HELLO_SEEK_OFFSET + HELLO_READ_LENGTH} bytes")
    if len(hello) > 0x7FFFFFFF:
        raise SystemExit("HELLO.TXT size does not fit the imm32 size check")
    expected_size = len(hello)
    expected_byte = hello[HELLO_SEEK_OFFSET]
    expected_file_attributes = 0x80  # FILE_ATTRIBUTE_NORMAL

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
    struct.pack_into("<II", output, optional + 112 + 8, 0x2000, 60)

    def section(offset: int, name: bytes, virtual_size: int, rva: int,
                raw_size: int, raw_offset: int, flags: int) -> None:
        output[offset:offset + len(name)] = name
        struct.pack_into("<IIII", output, offset + 8,
                         virtual_size, rva, raw_size, raw_offset)
        struct.pack_into("<I", output, offset + 36, flags)

    section(section_table, b".text", 0x800, 0x1000, 0x800, 0x200,
            0x60000020)
    section(section_table + 40, b".idata", 0x600, 0x2000, 0x600, 0xA00,
            0xC0000040)

    code = bytearray()
    iat_calls = {}
    branches = {}

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    def call_import(name: str) -> None:
        iat_calls.setdefault(name, []).append(
            emit(b"\xFF\x15\x00\x00\x00\x00")
        )

    def emit_jump8(opcode: int) -> int:
        return emit(bytes((opcode, 0)))

    def patch_jump8(at: int, target: int) -> None:
        displacement = target - (at + 2)
        if not -128 <= displacement <= 127:
            raise SystemExit("MEMTEST.EXE command-line loop jump is too large")
        code[at + 1] = displacement & 0xFF

    emit(b"\x48\x83\xEC\x58")                 # shadow space plus local buffer

    emit(b"\x31\xC9")                         # GetModuleHandleA(NULL)
    call_import("GetModuleHandleA")
    emit(b"\x48\xB9\x00\x00\x00\x40\x01\x00\x00\x00")
    emit(b"\x48\x39\xC8")
    branches["wrong_module_handle_a"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x31\xC9")                         # GetModuleHandleW(NULL)
    call_import("GetModuleHandleW")
    emit(b"\x48\xB9\x00\x00\x00\x40\x01\x00\x00\x00")
    emit(b"\x48\x39\xC8")
    branches["wrong_module_handle_w"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    # GetModuleFileNameA/W must report the running fixture's DOS-style path.
    emit(b"\x31\xC9")
    emit(b"\x48\x8D\x54\x24\x28")
    emit(b"\x41\xB8\x0F\x00\x00\x00")
    call_import("GetModuleFileNameA")
    emit(b"\x83\xF8\x0E")
    branches["wrong_module_filename_a_length"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x28")
    emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    lea_module_filename_a = len(code) - 7
    emit(b"\x41\xB8\x03\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    branches["wrong_module_filename_a"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x80\x7C\x24\x36\x00")
    branches["module_filename_a_not_terminated"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    emit(b"\x31\xC9")
    emit(b"\x48\x8D\x54\x24\x28")
    emit(b"\x41\xB8\x0F\x00\x00\x00")
    call_import("GetModuleFileNameW")
    emit(b"\x83\xF8\x0E")
    branches["wrong_module_filename_w_length"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x28")
    emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    lea_module_filename_w = len(code) - 7
    emit(b"\x41\xB8\x06\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    branches["wrong_module_filename_w"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x66\x83\x7C\x24\x44\x00")
    branches["module_filename_w_not_terminated"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    if expected_command_line is None:
        call_import("GetCommandLineA")
        emit(b"\x48\x85\xC0")
        branches["command_line_a_null"] = emit(b"\x0F\x84\x00\x00\x00\x00")
        emit(b"\x48\x89\xC1")
        emit(b"\x48\x8D\x15\x00\x00\x00\x00")
        lea_command_line_a_prefix = len(code) - 7
        emit(b"\x41\xB8\x03\x00\x00\x00")
        call_import("memcmp")
        emit(b"\x85\xC0")
        branches["wrong_command_line_a"] = emit(b"\x0F\x85\x00\x00\x00\x00")

        call_import("GetCommandLineW")
        emit(b"\x48\x85\xC0")
        branches["command_line_w_null"] = emit(b"\x0F\x84\x00\x00\x00\x00")
        emit(b"\x48\x89\xC1")
        emit(b"\x48\x8D\x15\x00\x00\x00\x00")
        lea_command_line_w_prefix = len(code) - 7
        emit(b"\x41\xB8\x06\x00\x00\x00")
        call_import("memcmp")
        emit(b"\x85\xC0")
        branches["wrong_command_line_w"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    else:
        emit(b"\x49\xB9" + struct.pack("<Q", FNV1A64_PRIME))

        call_import("GetCommandLineA")
        emit(b"\x48\x85\xC0")
        branches["command_line_a_null"] = emit(b"\x0F\x84\x00\x00\x00\x00")
        emit(b"\x48\x89\xC1")
        emit(b"\x49\xB8" + struct.pack("<Q", FNV1A64_OFFSET_BASIS))
        loop_a = len(code)
        emit(b"\x0F\xB6\x01")                 # movzx eax, byte [rcx]
        emit(b"\x84\xC0")                     # test al, al
        jump_done_a = emit_jump8(0x74)
        emit(b"\x49\x31\xC0")                 # xor r8, rax
        emit(b"\x4D\x0F\xAF\xC1")             # imul r8, r9
        emit(b"\x48\xFF\xC1")                 # inc rcx
        jump_loop_a = emit_jump8(0xEB)
        done_a = len(code)
        patch_jump8(jump_done_a, done_a)
        patch_jump8(jump_loop_a, loop_a)
        emit(b"\x49\xBA" + struct.pack("<Q", expected_command_line_a_hash))
        emit(b"\x4D\x39\xD0")                 # cmp r8, r10
        branches["wrong_command_line_a"] = emit(b"\x0F\x85\x00\x00\x00\x00")

        call_import("GetCommandLineW")
        emit(b"\x48\x85\xC0")
        branches["command_line_w_null"] = emit(b"\x0F\x84\x00\x00\x00\x00")
        emit(b"\x48\x89\xC1")
        emit(b"\x49\xB8" + struct.pack("<Q", FNV1A64_OFFSET_BASIS))
        loop_w = len(code)
        emit(b"\x0F\xB7\x01")                 # movzx eax, word [rcx]
        emit(b"\x66\x85\xC0")                 # test ax, ax
        jump_done_w = emit_jump8(0x74)
        emit(b"\x49\x31\xC0")                 # xor r8, rax
        emit(b"\x4D\x0F\xAF\xC1")             # imul r8, r9
        emit(b"\x48\x83\xC1\x02")             # add rcx, 2
        jump_loop_w = emit_jump8(0xEB)
        done_w = len(code)
        patch_jump8(jump_done_w, done_w)
        patch_jump8(jump_loop_w, loop_w)
        emit(b"\x49\xBA" + struct.pack("<Q", expected_command_line_w_hash))
        emit(b"\x4D\x39\xD0")                 # cmp r8, r10
        branches["wrong_command_line_w"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    # Exercise UCRT memory/string calls against the known HELLO path.
    emit(b"\x48\x8D\x4C\x24\x28")
    emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    lea_crt_source = len(code) - 7
    emit(b"\x41\xB8\x0B\x00\x00\x00")
    call_import("memcpy")
    emit(b"\x48\x8D\x4C\x24\x28")
    emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    lea_crt_compare = len(code) - 7
    emit(b"\x41\xB8\x0B\x00\x00\x00")
    call_import("memcmp")
    emit(b"\x85\xC0")
    branches["crt_memcmp_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x28")
    call_import("strlen")
    emit(b"\x48\x83\xF8\x0A")
    branches["crt_strlen_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x28")
    emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    lea_crt_strcmp = len(code) - 7
    call_import("strcmp")
    emit(b"\x85\xC0")
    branches["crt_strcmp_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x40")
    emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    lea_crt_strcpy = len(code) - 7
    call_import("strcpy")
    emit(b"\x48\x8D\x4C\x24\x40")
    call_import("strlen")
    emit(b"\x48\x83\xF8\x0A")
    branches["crt_strcpy_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x29")
    emit(b"\x48\x8D\x54\x24\x28")
    emit(b"\x41\xB8\x0B\x00\x00\x00")
    call_import("memmove")
    emit(b"\x48\x8D\x4C\x24\x29")
    call_import("strlen")
    emit(b"\x48\x83\xF8\x0A")
    branches["crt_memmove_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x28")
    emit(b"\x31\xD2")
    emit(b"\x41\xB8\x0C\x00\x00\x00")
    call_import("memset")
    emit(b"\x48\x8D\x4C\x24\x28")
    call_import("strlen")
    emit(b"\x48\x85\xC0")
    branches["crt_memset_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\xB9\x10\x00\x00\x00")
    call_import("malloc")
    emit(b"\x48\x85\xC0")
    branches["crt_malloc_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x89\x44\x24\x50")
    emit(b"\xC6\x00\x5A")
    emit(b"\x48\x8B\x4C\x24\x50")
    call_import("free")

    # QPC exposes PIT ticks; QPF reports their units per second.
    emit(b"\x48\x8D\x4C\x24\x48")         # rcx = LARGE_INTEGER output
    call_import("QueryPerformanceFrequency")
    emit(b"\x84\xC0")                         # BOOL success
    branches["qpf_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x83\x7C\x24\x48\x64")   # frequency must be 100 Hz
    branches["wrong_qpf"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x48")
    call_import("QueryPerformanceCounter")
    emit(b"\x84\xC0")
    branches["qpc_initial_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x8B\x44\x24\x48")         # save initial counter
    emit(b"\x48\x89\x44\x24\x38")         # qword [rsp+38]

    # GetTickCount64 must be monotonic. Equality is valid at the PIT's 10 ms
    # resolution, including when both calls occur during one timer interval.
    call_import("GetTickCount64")
    emit(b"\x48\x89\x44\x24\x50")           # save first count
    call_import("GetTickCount64")
    emit(b"\x48\x3B\x44\x24\x50")           # compare second with first
    branches["ticks_went_backwards"] = emit(b"\x0F\x82\x00\x00\x00\x00")

    call_import("GetTickCount64")
    emit(b"\x48\x89\x44\x24\x40")           # save start time
    emit(b"\xB9\x01\x00\x00\x00")           # Sleep(1 ms)
    call_import("Sleep")
    call_import("GetTickCount64")
    emit(b"\x48\x2B\x44\x24\x40")           # elapsed milliseconds
    emit(b"\x48\x83\xF8\x0A")               # PIT resolution is 10 ms
    branches["sleep_too_short"] = emit(b"\x0F\x82\x00\x00\x00\x00")
    emit(b"\x48\x8D\x4C\x24\x48")
    call_import("QueryPerformanceCounter")
    emit(b"\x84\xC0")
    branches["qpc_after_sleep_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x8B\x44\x24\x48")         # load written counter (API returns BOOL)
    emit(b"\x48\x3B\x44\x24\x38")         # counter must advance after sleep
    branches["qpc_did_not_advance"] = emit(b"\x0F\x86\x00\x00\x00\x00")
    call_import("GetTickCount")
    emit(b"\x3B\x44\x24\x40")             # compare DWORD count with start
    branches["tick_count_did_not_advance"] = emit(b"\x0F\x86\x00\x00\x00\x00")

    emit(b"\xB9\x78\x56\x34\x12")           # SetLastError(0x12345678)
    call_import("SetLastError")
    call_import("GetLastError")
    emit(b"\x3D\x78\x56\x34\x12")           # preserve all 32 bits
    branches["last_error_mismatch"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x31\xC9")                         # clear last error
    call_import("SetLastError")
    call_import("GetLastError")
    emit(b"\x85\xC0")                         # confirm the cleared value
    branches["last_error_clear_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    call_import("GetCurrentProcessId")
    emit(b"\x85\xC0")                         # process ID must not be zero
    branches["process_id_zero"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x89\x44\x24\x54")                 # save process ID
    call_import("GetCurrentProcessId")
    emit(b"\x3B\x44\x24\x54")                 # same process keeps its ID
    branches["process_id_changed"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    call_import("GetCurrentProcess")
    emit(b"\x48\x83\xF8\xFF")                 # HANDLE(-1) pseudo-handle
    branches["wrong_current_process"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    call_import("GetCurrentThreadId")
    emit(b"\x85\xC0")                         # thread ID must not be zero
    branches["thread_id_zero"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x89\x44\x24\x54")                 # save thread ID
    call_import("GetCurrentThreadId")
    emit(b"\x3B\x44\x24\x54")                 # current thread ID is stable
    branches["thread_id_changed"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    err_checks = []
    def check_last_error(expected: int, exit_code: int) -> None:
        emit(bytes((0xB1, expected, 0xB2, exit_code)))
        err_checks.append(emit(b"\xE8\x00\x00\x00\x00"))

    def fail_if_nz(label: str) -> None:
        branches.setdefault(label, []).append(emit(b"\x0F\x85\x00\x00\x00\x00"))

    # Preserve last-error across memory, attribute, open, type, and file-size calls.
    emit(b"\xB9\xEF\xBE\xAD\xDE")           # SetLastError(0xDEADBEEF)
    call_import("SetLastError")

    call_import("GetProcessHeap")
    emit(b"\x48\x89\xC1")                     # rcx = heap handle
    emit(b"\x31\xD2")                         # flags = 0
    emit(b"\x41\xB8\x01\x00\x00\x00")       # size = 1 byte
    call_import("HeapAlloc")
    emit(b"\x48\x85\xC0")                     # test allocation
    branches["alloc_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x89\x44\x24\x20")           # save allocation base
    emit(b"\x80\x38\x00")                     # page is zero-filled
    branches["not_zeroed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\xC6\x00\x5A")                     # touch allocated memory
    emit(b"\xB9\x01\x00\x00\x00")           # heap handle = 1
    emit(b"\x31\xD2")                         # flags = 0
    emit(b"\x4C\x8B\x44\x24\x20")           # r8 = allocation base
    call_import("HeapFree")
    emit(b"\x84\xC0")                         # test free result
    branches["free_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")  # rcx = path
    lea_attributes_path = len(code) - 7
    call_import("GetFileAttributesA")
    emit(b"\x3D" + struct.pack("<I", expected_file_attributes))
    branches["wrong_attributes"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_attributes_w_path = len(code) - 7
    call_import("GetFileAttributesW")
    emit(b"\x3D" + struct.pack("<I", expected_file_attributes))
    branches["wrong_attributes_w"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")  # rcx = path for CreateFileA
    lea_path = len(code) - 7
    emit(b"\xBA\x00\x00\x00\x80")         # GENERIC_READ
    emit(b"\x45\x31\xC0")                   # share = 0
    emit(b"\x45\x31\xC9")                   # security attrs = NULL
    emit(b"\xC7\x44\x24\x20\x03\x00\x00\x00") # OPEN_EXISTING
    call_import("CreateFileA")
    emit(b"\x48\x85\xC0")                   # test handle
    branches["open_failed"] = emit(b"\x0F\x88\x00\x00\x00\x00")
    emit(b"\x48\x89\x44\x24\x40")         # save handle
    emit(b"\x48\x89\xC1")                     # rcx = file handle
    call_import("GetFileType")
    emit(b"\x83\xF8\x01")                   # FILE_TYPE_DISK?
    branches["wrong_file_type"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    # GetFileSizeEx(handle, &size) with size pre-filled to -1, so the check
    # below proves the kernel stored all 64 bits of the LARGE_INTEGER.
    emit(b"\x48\xC7\x44\x24\x48\xFF\xFF\xFF\xFF") # qword [rsp+48] = -1
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\x48\x8D\x54\x24\x48")         # rdx = &LARGE_INTEGER
    call_import("GetFileSizeEx")
    emit(b"\x84\xC0")                       # test BOOL
    branches["size_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x81\x7C\x24\x48" +         # cmp qword [rsp+48], size
         struct.pack("<I", expected_size))
    branches["wrong_size"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    # GetFileSize returns the low DWORD and safely stores the optional high
    # DWORD; this fixture file fits in 32 bits, so the high word must be zero.
    emit(b"\xC7\x44\x24\x38\xFF\xFF\xFF\xFF") # high = sentinel
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\x48\x8D\x54\x24\x38")         # rdx = &high DWORD
    call_import("GetFileSize")
    emit(b"\x3D" + struct.pack("<I", expected_size))
    branches["wrong_size_low"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x83\x7C\x24\x38\x00")         # high DWORD must be zero
    branches["wrong_size_high"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    call_import("GetLastError")
    emit(b"\x3D\xEF\xBE\xAD\xDE")
    branches["last_error_not_preserved_1"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    # Failures set a mapped Win32 error without disturbing a prior value on
    # success. Verify invalid-handle behavior for both size APIs.
    emit(b"\xB9\xEF\xBE\xAD\xDE")           # seed a stale last-error value
    call_import("SetLastError")
    emit(b"\xB9\xFF\xFF\xFF\xFF")           # invalid handle
    emit(b"\x31\xD2")                         # no high-word output
    call_import("GetFileSize")
    emit(b"\x83\xF8\xFF")                   # INVALID_FILE_SIZE
    branches["get_file_size_bad_handle_result"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    check_last_error(6, 26)

    emit(b"\xB9\xEF\xBE\xAD\xDE")           # seed again
    call_import("SetLastError")
    emit(b"\xB9\xFF\xFF\xFF\xFF")           # invalid 32-bit handle
    emit(b"\x48\x8D\x54\x24\x48")         # valid size output pointer
    call_import("GetFileSizeEx")
    branches["get_file_size_ex_bad_handle_result"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    check_last_error(6, 28)
    emit(b"\xB9\xEF\xBE\xAD\xDE")           # re-seed for seek/read/close preservation
    call_import("SetLastError")
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\xBA" + struct.pack("<I", HELLO_SEEK_OFFSET))  # seek offset
    emit(b"\x45\x31\xC0")                   # high offset = NULL
    emit(b"\x45\x31\xC9")                   # FILE_BEGIN
    call_import("SetFilePointer")
    emit(b"\x83\xF8" + bytes([HELLO_SEEK_OFFSET]))  # returned offset
    branches["seek_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    # FILE_CURRENT advances one byte and must return the new cursor position.
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\xBA\x01\x00\x00\x00")         # displacement = +1
    emit(b"\x45\x31\xC0")                   # high offset = NULL
    emit(b"\x41\xB9\x01\x00\x00\x00")   # FILE_CURRENT
    call_import("SetFilePointer")
    emit(b"\x83\xF8" + bytes([HELLO_SEEK_OFFSET + 1]))
    branches["seek_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    # SetFilePointerEx seeks to byte 1 from FILE_END using a negative signed
    # 64-bit displacement and writes the resulting cursor as a QWORD.
    emit(b"\x48\xC7\x44\x24\x48" +
         struct.pack("<i", HELLO_SEEK_OFFSET - expected_size))
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\x48\x8D\x54\x24\x48")         # rdx = &signed offset
    emit(b"\x4C\x8D\x44\x24\x48")         # r8 = &result (same LARGE_INTEGER)
    emit(b"\x41\xB9\x02\x00\x00\x00")   # FILE_END
    call_import("SetFilePointerEx")
    emit(b"\x84\xC0")
    branches["seek_ex_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x48\x83\x7C\x24\x48" + bytes([HELLO_SEEK_OFFSET]))
    branches["wrong_seek_ex"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    # This slot previously held a 64-bit heap pointer. Clear the whole Win64
    # stack argument; a dword store leaves its upper half nonzero.
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00") # lpOverlapped = NULL
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\x48\x8D\x54\x24\x28")         # rdx = local read buffer
    emit(b"\x41\xB8" + struct.pack("<I", HELLO_READ_LENGTH))  # request
    emit(b"\x4C\x8D\x4C\x24\x30")         # r9 = bytes-read output
    call_import("ReadFile")
    emit(b"\x84\xC0")                       # test BOOL
    branches["read_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x83\x7C\x24\x30" + bytes([HELLO_READ_LENGTH]))  # full read?
    branches["short_read"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x80\x7C\x24\x28" + bytes([expected_byte]))  # byte after seek
    branches["wrong_data"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    call_import("CloseHandle")
    emit(b"\x84\xC0")                       # test BOOL
    branches["close_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    call_import("GetLastError")
    emit(b"\x3D\xEF\xBE\xAD\xDE")
    branches["last_error_not_preserved_2"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    # Representative failure last-error checks (alternating expected codes so
    # each call proves it overwrote the previous error).
    # 1) HeapAlloc(0, 0, 16) -> NULL, ERROR_INVALID_PARAMETER (87)
    emit(b"\x31\xC9\x31\xD2\x41\xB8\x10\x00\x00\x00")
    call_import("HeapAlloc")
    emit(b"\x48\x85\xC0")
    fail_if_nz("last_error_api_result_failed")
    check_last_error(87, 59)

    # 2) GetFileAttributesA("/NO") -> -1, ERROR_FILE_NOT_FOUND (2)
    emit(b"\x48\x8D\x0D\x00\x00\x00\x00")
    lea_missing_path = len(code) - 7
    call_import("GetFileAttributesA")
    emit(b"\x83\xF8\xFF")
    fail_if_nz("last_error_api_result_failed")
    check_last_error(2, 60)

    # 3) ReadFile(99, ...) -> FALSE, ERROR_INVALID_HANDLE (6)
    emit(b"\x31\xC0\x48\x89\x44\x24\x20")  # lpOverlapped = NULL without third 48C744242000000000
    emit(b"\x6A\x63\x59\x48\x8D\x54\x24\x28\x41\xB8\x04\x00\x00\x00\x45\x31\xC9")
    call_import("ReadFile")
    emit(b"\x84\xC0")
    fail_if_nz("last_error_api_result_failed")
    check_last_error(6, 61)

    # 4) SetFilePointerEx(h, NULL, NULL, 0) -> FALSE, ERROR_INVALID_PARAMETER (87)
    emit(b"\x48\x8B\x4C\x24\x40\x31\xD2\x45\x31\xC0\x45\x31\xC9")
    call_import("SetFilePointerEx")
    emit(b"\x84\xC0")
    fail_if_nz("last_error_api_result_failed")
    check_last_error(87, 62)
    emit(b"\xB9\xF5\xFF\xFF\xFF")           # stdout handle request
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")                     # rcx = stdout
    message = b"Win64 CRT/time/file/seek APIs passed.\r\n"
    lea_message = emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")           # r9 = bytes written
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_import("WriteFile")
    emit(b"\x31\xC9")                         # exit code = 0
    call_import("ExitProcess")
    emit(b"\x0F\x0B")

    failure_codes = {
        "alloc_failed": 1,
        "not_zeroed": 2,
        "free_failed": 3,
        "open_failed": 4,
        "short_read": 6,
        "wrong_data": 7,
        "close_failed": 8,
        "seek_failed": 9,
        "read_failed": 5,      # ReadFile BOOL was FALSE
        "size_failed": 10,     # GetFileSizeEx returned FALSE
        "wrong_size": 11,      # GetFileSizeEx size != len(HELLO.TXT)
        "wrong_attributes": 12, # GetFileAttributesA did not report a normal file
        "wrong_attributes_w": 50,
        "ticks_went_backwards": 13, # GetTickCount64 must be monotonic
        "wrong_file_type": 14, # opened VFS file must be FILE_TYPE_DISK
        "process_id_zero": 15, # current process ID must be nonzero
        "process_id_changed": 16, # current process ID remains stable
        "wrong_current_process": 17, # pseudo-handle must be (HANDLE)-1
        "thread_id_zero": 18, # current thread ID must be nonzero
        "thread_id_changed": 19, # current thread ID remains stable
        "sleep_too_short": 20, # Sleep(1) waits at least one 100 Hz tick
        "wrong_size_low": 21, # GetFileSize low DWORD differs
        "wrong_size_high": 22, # optional high DWORD differs
        "last_error_mismatch": 23, # SetLastError/GetLastError round trip
        "last_error_clear_failed": 24, # zero last-error round trip
        "get_file_size_bad_handle_result": 25,
        "get_file_size_ex_bad_handle_result": 27,
        "tick_count_did_not_advance": 29,
        "qpf_failed": 30,
        "wrong_qpf": 31,
        "qpc_initial_failed": 32,
        "qpc_did_not_advance": 33,
        "qpc_after_sleep_failed": 34,
        "crt_memcmp_failed": 35,
        "crt_strlen_failed": 36,
        "crt_strcmp_failed": 37,
        "crt_strcpy_failed": 38,
        "crt_memmove_failed": 39,
        "crt_memset_failed": 40,
        "crt_malloc_failed": 41,
        "wrong_module_handle_a": 42,
        "wrong_module_handle_w": 43,
        "wrong_module_filename_a_length": 44,
        "wrong_module_filename_a": 45,
        "wrong_module_filename_w_length": 46,
        "wrong_module_filename_w": 47,
        "module_filename_a_not_terminated": 48,
        "module_filename_w_not_terminated": 49,
        "command_line_a_null": 51,
        "wrong_command_line_a": 52,
        "command_line_w_null": 53,
        "wrong_command_line_w": 54,
        "seek_ex_failed": 55,
        "last_error_not_preserved_1": 56,
        "last_error_not_preserved_2": 57,
        "last_error_api_result_failed": 58,
    }
    # check_last_error helper: cl = expected (0..255), dl = exit_code (0..255)
    check_last_error_fn = len(code)
    emit(b"\x53\x57\x48\x83\xEC\x28")         # push rbx; push rdi; sub rsp, 0x28
    emit(b"\x0F\xB6\xD9\x0F\xB6\xFA")         # movzx ebx, cl; movzx edi, dl
    call_import("GetLastError")
    emit(b"\x39\xD8")                         # cmp eax, ebx
    emit(b"\x75\x07")                         # jne .fail
    emit(b"\x48\x83\xC4\x28\x5F\x5B\xC3")     # add rsp, 0x28; pop rdi; pop rbx; ret
    emit(b"\x89\xF9")                         # .fail: mov ecx, edi
    emit(b"\xE9\x00\x00\x00\x00")             # jmp shared_exit_call
    check_err_exit_jmp = len(code) - 5

    # Place shared ExitProcess trampoline in the middle of the failure table so
    # nearby entries use compact 4-byte `push imm8; jmp rel8` stubs.
    failure_offsets = {}
    exit_jumps_8 = []
    exit_jumps_32 = []
    items = list(failure_codes.items())
    mid = len(items) // 2
    for label, exit_code in items[:mid]:
        failure_offsets[label] = len(code)
        emit(b"\x6A" + bytes((exit_code,)))
        if (mid - len(exit_jumps_8)) * 4 + 2 <= 127:
            exit_jumps_8.append(emit(b"\xEB\x00"))
        else:
            exit_jumps_32.append(emit(b"\xE9\x00\x00\x00\x00"))
    shared_exit = len(code)
    emit(b"\x59")  # pop rcx
    shared_exit_call = len(code)
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    for label, exit_code in items[mid:]:
        failure_offsets[label] = len(code)
        emit(b"\x6A" + bytes((exit_code,)))
        disp8 = shared_exit - (len(code) + 2)
        if disp8 >= -128:
            exit_jumps_8.append(emit(b"\xEB\x00"))
        else:
            exit_jumps_32.append(emit(b"\xE9\x00\x00\x00\x00"))
    for jump in exit_jumps_8:
        displacement = shared_exit - (jump + 2)
        assert -128 <= displacement <= 127
        code[jump + 1] = displacement & 0xFF
    for jump in exit_jumps_32:
        displacement = shared_exit - (jump + 5)
        struct.pack_into("<i", code, jump + 1, displacement)
    struct.pack_into("<i", code, check_err_exit_jmp + 1,
                     shared_exit_call - (check_err_exit_jmp + 5))
    for call_at in err_checks:
        struct.pack_into("<i", code, call_at + 1,
                         check_last_error_fn - (call_at + 5))
    path_rva = 0x1000 + len(code)
    code.extend(b"/HELLO.TXT\0")
    missing_path_rva = 0x1000 + len(code)
    code.extend(b"/NO\0")
    module_filename = b"C:\\"
    module_filename_wide = b"C\0:\0\\\0"
    if len(code) > 0x800:
        raise SystemExit(f"MEMTEST.EXE code and data exceed the .text section ({len(code)} > 2048)")

    def patch_rel32(instruction: int, displacement_offset: int,
                    instruction_length: int, target_rva: int) -> None:
        displacement = target_rva - (0x1000 + instruction + instruction_length)
        struct.pack_into("<i", code, instruction + displacement_offset,
                         displacement)

    for label, target in failure_offsets.items():
        branch = branches[label]
        if isinstance(branch, list):
            for insn in branch:
                patch_rel32(insn, 2, 6, 0x1000 + target)
        else:
            patch_rel32(branch, 2, 6, 0x1000 + target)
    patch_rel32(branches["wrong_seek_ex"], 2, 6,
                0x1000 + failure_offsets["seek_ex_failed"])

    kernel_names = ("GetProcessHeap", "HeapAlloc", "HeapFree", "GetStdHandle",
             "CreateFileA", "ReadFile", "CloseHandle", "SetFilePointer",
             "SetFilePointerEx",
             "WriteFile", "ExitProcess", "GetFileSizeEx", "GetFileAttributesA",
             "GetTickCount64", "GetFileType", "GetCurrentProcessId")
    kernel_names += ("GetCurrentProcess", "GetCurrentThreadId", "Sleep",
                     "GetFileSize", "GetLastError", "SetLastError",
                     "GetTickCount", "QueryPerformanceCounter",
                     "QueryPerformanceFrequency", "GetModuleHandleA",
                     "GetModuleHandleW", "GetModuleFileNameA",
                     "GetModuleFileNameW", "GetFileAttributesW",
                     "GetCommandLineA", "GetCommandLineW")
    crt_names = ("memcpy", "memmove", "memset", "memcmp", "strlen",
                 "strcmp", "strcpy", "malloc", "free")
    names_by_module = (("KERNELBASE.dll", kernel_names, 0x2040, 0x21B0, 0x2310),
                       ("UCRTBASE.dll", crt_names, 0x2150, 0x22C0, 0x2320))
    name_cursor = 0x2330
    name_rvas = {}
    iat_rvas = {}
    for module_index, (_, names, ilt_rva, iat_rva, _) in enumerate(names_by_module):
        table_end = ilt_rva + (len(names) + 1) * 8
        if module_index == 0 and table_end > 0x2150:
            raise SystemExit("MEMTEST.EXE KERNELBASE lookup table overlaps UCRT lookup table")
        if module_index == 1 and table_end > 0x21B0:
            raise SystemExit("MEMTEST.EXE UCRT lookup table overlaps KERNELBASE IAT")
        next_iat_rva = 0x22C0 if module_index == 0 else 0x2310
        if iat_rva + (len(names) + 1) * 8 > next_iat_rva:
            raise SystemExit("MEMTEST.EXE import address table overlaps next region")
        iat_rvas.update({name: iat_rva + index * 8
                         for index, name in enumerate(names)})
        for name in names:
            name_rvas[name] = name_cursor
            name_cursor += 2 + len(name) + 1

    extra_base_rva = (name_cursor + 7) & ~7
    extra_cursor = extra_base_rva
    extra_data = bytearray()

    def emit_idata(data: bytes) -> int:
        nonlocal extra_cursor
        at = extra_cursor
        extra_data.extend(data)
        extra_cursor += len(data)
        return at

    message_rva = emit_idata(message)
    path_wide_rva = emit_idata("/HELLO.TXT".encode("utf-16le") + b"\0\0")
    module_filename_rva = emit_idata(module_filename)
    module_filename_wide_rva = emit_idata(module_filename_wide)
    if extra_cursor > 0x2000 + 0x600:
        raise SystemExit("MEMTEST.EXE fixture data exceeds the .idata section")
    extra_file = 0xA00 + (extra_base_rva - 0x2000)
    output[extra_file:extra_file + len(extra_data)] = extra_data

    patch_rel32(lea_message, 3, 7, message_rva)
    patch_rel32(lea_attributes_path, 3, 7, path_rva)
    patch_rel32(lea_attributes_w_path, 3, 7, path_wide_rva)
    patch_rel32(lea_crt_source, 3, 7, path_rva)
    patch_rel32(lea_crt_compare, 3, 7, path_rva)
    patch_rel32(lea_crt_strcmp, 3, 7, path_rva)
    patch_rel32(lea_crt_strcpy, 3, 7, path_rva)
    patch_rel32(lea_module_filename_a, 3, 7, module_filename_rva)
    patch_rel32(lea_module_filename_w, 3, 7, module_filename_wide_rva)
    if expected_command_line is None:
        patch_rel32(lea_command_line_a_prefix, 3, 7, module_filename_rva)
        patch_rel32(lea_command_line_w_prefix, 3, 7, module_filename_wide_rva)
    patch_rel32(lea_path, 3, 7, path_rva)
    patch_rel32(lea_missing_path, 3, 7, missing_path_rva)

    for name, instructions in iat_calls.items():
        for instruction in instructions:
            patch_rel32(instruction, 2, 6, iat_rvas[name])
    output[0x200:0x200 + len(code)] = code

    idata_file = 0xA00
    for module_index, (module_name, names, ilt_rva, iat_rva, module_rva) in enumerate(names_by_module):
        descriptor = idata_file + module_index * 20
        struct.pack_into("<IIIII", output, descriptor,
                         ilt_rva, 0, 0, module_rva, iat_rva)
        module_at = idata_file + module_rva - 0x2000
        encoded_module = module_name.encode("ascii") + b"\0"
        output[module_at:module_at + len(encoded_module)] = encoded_module
        for index, name in enumerate(names):
            struct.pack_into("<Q", output, idata_file + ilt_rva - 0x2000 + index * 8,
                             name_rvas[name])
            struct.pack_into("<Q", output, idata_file + iat_rva - 0x2000 + index * 8,
                             name_rvas[name])
    for name, name_rva in name_rvas.items():
        file_offset = idata_file + name_rva - 0x2000
        struct.pack_into("<H", output, file_offset, 0)
        output[file_offset + 2:file_offset + 2 + len(name) + 1] = (
            name.encode("ascii") + b"\0"
        )
    if name_cursor > 0x2000 + 0x600:
        raise SystemExit("MEMTEST.EXE import names exceed the .idata section")

    path = pathlib.Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(output)
    print(f"Created {path} ({len(output)} bytes, expects HELLO.TXT "
          f"size {expected_size}).")


if __name__ == "__main__":
    main()
