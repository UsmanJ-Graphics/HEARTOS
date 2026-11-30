#!/usr/bin/env python3
"""Build a disposable QEMU ELF that tests Heart's syscall-probe response."""

import pathlib
import struct
import sys


USER_BASE = 0x0000004000000000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE_OFFSET = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
PROBE_COUNT = 8


def build_image() -> bytes:
    code = bytearray()
    for _ in range(PROBE_COUNT):
        code += b"\x48\xC7\xC0\xFF\xFF\xFF\xFF"  # mov rax, -1 (unknown syscall)
        code += b"\xCD\x80"                          # int 0x80
    code += b"\x48\xC7\xC7\x00\x00\x00\x00"      # exit code 0
    code += b"\x48\xC7\xC0\x02\x00\x00\x00"      # EXIT syscall
    code += b"\xCD\x80\xEB\xFE"                    # exit; halt if returned

    file_size = CODE_OFFSET + len(code)
    ident = b"\x7fELF" + bytes((2, 1, 1, 0, 0)) + bytes(7)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, 2, 0x3E, 1, USER_BASE + CODE_OFFSET,
        ELF_HEADER_SIZE, 0, 0, ELF_HEADER_SIZE, PROGRAM_HEADER_SIZE,
        1, 0, 0, 0,
    )
    program_header = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, USER_BASE, USER_BASE,
        file_size, file_size, 4096,
    )
    image = header + program_header + code
    if len(image) > 512:
        raise ValueError("probe fixture must fit in one FAT32 cluster")
    return image


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} OUTPUT.ELF")
    output = pathlib.Path(sys.argv[1])
    output.parent.mkdir(parents=True, exist_ok=True)
    image = build_image()
    output.write_bytes(image)
    print(f"Wrote {output} ({len(image)} bytes)")


if __name__ == "__main__":
    main()
