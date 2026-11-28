#!/usr/bin/env python3
"""Emit the tiny static ELF64 program used by the QEMU launcher fixture."""

import pathlib
import struct
import sys


USER_BASE = 0x0000004000000000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE_OFFSET = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
MESSAGE = b"Hello from a HeartOS user application!\r\n"


def build_image() -> bytes:
    # Raw x86-64 instructions using HeartOS's int 0x80 syscall ABI.
    code = bytearray(b"\x48\xC7\xC0\x01\x00\x00\x00")  # mov rax, WRITE
    code += b"\x48\x8D\x3D\x00\x00\x00\x00"          # lea rdi, [rip+msg]
    code += b"\x48\xC7\xC6" + struct.pack("<i", len(MESSAGE))
    code += b"\xCD\x80"
    # With an extra argument, echo argv[1]. The fixture test passes "alpha".
    code += b"\x48\x83\x3C\x24\x02\x72\x15"  # cmp [rsp],2; jb skip
    code += b"\x48\x8B\x7C\x24\x10"              # mov rdi,[rsp+16]
    code += b"\x48\xC7\xC6\x05\x00\x00\x00"  # mov rsi,5
    code += b"\x48\xC7\xC0\x01\x00\x00\x00"  # mov rax,WRITE
    code += b"\xCD\x80"
    # Return 41 + argc: 0x2A without extras, 0x2B with "alpha".
    code += b"\x48\x8B\x3C\x24"                  # mov rdi,[rsp]
    code += b"\x48\x83\xC7\x29"                  # add rdi,41
    code += b"\x48\xC7\xC0\x02\x00\x00\x00"          # mov rax, EXIT
    code += b"\xCD\x80\xEB\xFE"                       # exit; halt if returned

    message_offset = CODE_OFFSET + len(code)
    lea_end_offset = CODE_OFFSET + 14
    displacement = message_offset - lea_end_offset
    code[10:14] = struct.pack("<i", displacement)
    payload = bytes(code) + MESSAGE
    file_size = CODE_OFFSET + len(payload)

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
    image = header + program_header + payload
    if len(image) > 512:
        raise ValueError("launcher fixture must fit in one FAT32 cluster")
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
