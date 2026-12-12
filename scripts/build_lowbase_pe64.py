#!/usr/bin/env python3
"""Build a minimal deterministic non-relocatable PE32+ fixture based at 0x400000."""

import pathlib
import struct
import sys


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} OUTPUT.EXE")

    output = bytearray(0x600)
    pe = 0x80
    optional = pe + 24
    section_table = optional + 0xF0

    output[:2] = b"MZ"
    struct.pack_into("<I", output, 0x3C, pe)
    struct.pack_into("<I", output, pe, 0x00004550)
    # IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE |
    # IMAGE_FILE_RELOCS_STRIPPED (explicitly non-relocatable)
    struct.pack_into("<HHIIIHH", output, pe + 4,
                     0x8664, 2, 0, 0, 0, 0xF0, 0x0023)

    struct.pack_into("<H", output, optional, 0x20B)
    output[optional + 2] = 14
    struct.pack_into("<I", output, optional + 4, 0x200)
    struct.pack_into("<I", output, optional + 16, 0x1000)
    struct.pack_into("<I", output, optional + 20, 0x1000)
    struct.pack_into("<Q", output, optional + 24, 0x400000)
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

    section(section_table, b".text", 0x200, 0x1000, 0x200, 0x200,
            0x60000020)  # code, execute, read
    section(section_table + 40, b".idata", 0x200, 0x2000, 0x200, 0x400,
            0xC0000040)  # initialized data, read, write

    message = b"Hello from HeartOS 0x400000 PE32+ application!\r\n"
    code = bytearray()

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    emit(b"\x48\x83\xEC\x38")                 # Win64 shadow space + locals
    emit(b"\xB9\xF5\xFF\xFF\xFF")             # STD_OUTPUT_HANDLE
    call_get = emit(b"\xFF\x15\x00\x00\x00\x00")
    emit(b"\x48\x89\xC1")                     # rcx = stdout handle
    lea_message = emit(b"\x48\x8D\x15\x00\x00\x00\x00")
    emit(b"\x41\xB8" + struct.pack("<I", len(message)))
    emit(b"\x4C\x8D\x4C\x24\x28")             # r9 = &bytes_written
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    call_write = emit(b"\xFF\x15\x00\x00\x00\x00")
    emit(b"\x31\xC9")                         # exit code 0
    call_exit = emit(b"\xFF\x15\x00\x00\x00\x00")
    emit(b"\xF4")
    message_offset = len(code)
    code.extend(message)

    def patch_rel32(instruction: int, displacement_offset: int,
                    instruction_length: int, target_rva: int) -> None:
        displacement = target_rva - (0x1000 + instruction + instruction_length)
        struct.pack_into("<i", code, instruction + displacement_offset,
                         displacement)

    patch_rel32(call_get, 2, 6, 0x2060)
    patch_rel32(lea_message, 3, 7, 0x1000 + message_offset)
    patch_rel32(call_write, 2, 6, 0x2068)
    patch_rel32(call_exit, 2, 6, 0x2070)
    output[0x200:0x200 + len(code)] = code

    idata = 0x400
    struct.pack_into("<IIIII", output, idata, 0x2040, 0, 0, 0x2080, 0x2060)
    struct.pack_into("<QQQQ", output, idata + 0x40,
                     0x2092, 0x20A8, 0x20B8, 0)
    struct.pack_into("<QQQQ", output, idata + 0x60,
                     0x2092, 0x20A8, 0x20B8, 0)
    output[idata + 0x80:idata + 0x80 + 13] = b"KERNEL32.dll\0"
    struct.pack_into("<H", output, idata + 0x92, 0)
    output[idata + 0x94:idata + 0x94 + 13] = b"GetStdHandle\0"
    struct.pack_into("<H", output, idata + 0xA8, 0)
    output[idata + 0xAA:idata + 0xAA + 10] = b"WriteFile\0"
    struct.pack_into("<H", output, idata + 0xB8, 0)
    output[idata + 0xBA:idata + 0xBA + 12] = b"ExitProcess\0"

    pathlib.Path(sys.argv[1]).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(sys.argv[1]).write_bytes(output)
    print(f"Created {sys.argv[1]} ({len(output)} bytes).")


if __name__ == "__main__":
    main()
