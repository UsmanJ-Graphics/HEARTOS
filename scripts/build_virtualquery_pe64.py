#!/usr/bin/env python3
"""Build a deterministic 4096-byte PE32+ fixture for HeartOS's bounded
KERNEL32 VirtualQuery API.

The fixture imports VirtualQuery from KERNEL32.dll, queries the tracked image,
stack, and an unknown address, prints a success marker, and exits zero. It
exercises the syscall-78 argument marshalling, region isolation, permission
splits, and unknown-address failure paths.
"""

import argparse
import pathlib
import struct
import sys

UINT64_MASK = (1 << 64) - 1


def build_virtualquery_suite(output_path: pathlib.Path) -> None:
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

    def load_rcx(label: str) -> None:
        leas.append((emit(bytes((0x48, 0x8B, 0x0D, 0, 0, 0, 0))), label))

    # Preserve RBX; reserve shadow space + a 48-byte result and keep call alignment.
    emit(b"\x53\x48\x83\xEC\x50")
    # Seed last-error so success preserves it.
    emit(b"\xB9\x78\x56\x34\x12")
    call_import("SetLastError")

    # 1. Query .text at image+RVA 0x1000: MEM_IMAGE/PAGE_EXECUTE_READ;
    #    preserve the seeded last-error.
    load_rcx("addr_image")
    emit(b"\x48\x8D\x54\x24\x20")             # lea rdx, [rsp+0x20] (lpBuffer)
    emit(b"\x41\xB8\x30\x00\x00\x00")        # r8d = sizeof(MBI64)
    call_import("VirtualQuery")
    emit(b"\x83\xF8\x30")                    # cmp eax, 0x30
    fail_jcc(0x85, 1)                        # jnz fail(1)
    emit(b"\x48\x8D\x4C\x24\x20")            # lea rcx, [rsp+0x20]
    emit(b"\x81\x79\x20\x00\x10\x00\x00")    # State == MEM_COMMIT
    fail_jcc(0x85, 2)
    emit(b"\x81\x79\x28\x00\x00\x00\x01")    # Type == MEM_IMAGE
    fail_jcc(0x85, 3)
    emit(b"\x81\x79\x24\x20\x00\x00\x00")    # Protect == PAGE_EXECUTE_READ
    fail_jcc(0x85, 4)
    call_import("GetLastError")
    emit(b"\x3D\x78\x56\x34\x12")              # seeded last-error preserved
    fail_jcc(0x85, 10)

    # 2. Query the current RSP -> MEM_PRIVATE/PAGE_READWRITE.
    emit(b"\x48\x89\xE1")                      # mov rcx, rsp
    emit(b"\x48\x8D\x54\x24\x20")             # lea rdx, [rsp+0x20]
    emit(b"\x41\xB8\x30\x00\x00\x00")        # r8d = sizeof(MBI64)
    call_import("VirtualQuery")
    emit(b"\x83\xF8\x30")
    fail_jcc(0x85, 5)
    emit(b"\x48\x8D\x4C\x24\x20")
    emit(b"\x81\x79\x28\x00\x00\x02\x00")      # Type == MEM_PRIVATE
    fail_jcc(0x85, 6)
    emit(b"\x81\x79\x24\x04\x00\x00\x00")      # Protect == PAGE_READWRITE
    fail_jcc(0x85, 7)

    # 3. VirtualQuery(unknown address) -> 0, ERROR_INVALID_PARAMETER (87).
    emit(b"\x48\xB9\x00\x00\x00\x00\x50\x00\x00\x00") # mov rcx,0x5000000000
    emit(b"\x48\x8D\x54\x24\x20")             # lea rdx, [rsp+0x20]
    emit(b"\x41\xB8\x30\x00\x00\x00")        # r8d = sizeof(MBI64)
    call_import("VirtualQuery")
    emit(b"\x85\xC0")                          # test eax,eax
    fail_jcc(0x85, 8)                          # jnz fail(8)
    call_import("GetLastError")
    emit(b"\x3D\x57\x00\x00\x00")              # ERROR_INVALID_PARAMETER
    fail_jcc(0x85, 9)

    # Success: print marker and ExitProcess(0).
    emit(b"\xB9\xF5\xFF\xFF\xFF")              # ecx = (HANDLE)-1 (stdout)
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")                      # mov rcx, rax
    lea_rdx("msg")
    msg = b"Win64 VirtualQuery region query passed.\r\n"
    emit(b"\x41\xB8" + struct.pack("<I", len(msg)))
    emit(b"\x4C\x8D\x4C\x24\x28")              # lea r9, [rsp+0x28]
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")  # r8d = 0 (lpOverlapped)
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

    if len(code) > 0x800:
        raise SystemExit(f"VIRTUALQUERY.EXE .text exceeds 0x800 ({len(code)})")

    kernel_names = ("ExitProcess", "GetStdHandle", "WriteFile",
                    "GetLastError", "SetLastError", "VirtualQuery")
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

    extra_base_rva = (name_cursor + 7) & ~7
    extra_cursor = extra_base_rva
    extra_data = bytearray()

    def emit_idata(data: bytes) -> int:
        nonlocal extra_cursor
        at = extra_cursor
        extra_data.extend(data)
        extra_cursor += len(data)
        return at

    addr_image_rva = emit_idata(struct.pack("<Q", 0x140001000))
    msg_rva = emit_idata(msg + b"\0")
    if extra_cursor > 0x2600:
        raise SystemExit("VIRTUALQUERY.EXE .idata exceeds 0x600")

    for lea, label in leas:
        target_rva = {"addr_image": addr_image_rva, "msg": msg_rva}[label]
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
    output[idata_file + extra_base_rva - 0x2000:
           idata_file + extra_base_rva - 0x2000 + len(extra_data)] = extra_data
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(output)
    print(f"Created {output_path} ({len(output)} bytes).")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build a HeartOS VIRTUALQUERY.EXE PE32+ fixture.")
    parser.add_argument("output", type=pathlib.Path,
                        help="Output PE file path.")
    parser.add_argument("--virtualquery-suite", action="store_true",
                        help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.virtualquery_suite:
        parser.error("use --virtualquery-suite")
    build_virtualquery_suite(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
