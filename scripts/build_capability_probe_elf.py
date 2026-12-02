#!/usr/bin/env python3
"""Build a disposable ELF that verifies apps cannot mutate the test disk."""

import pathlib
import struct
import sys


USER_BASE = 0x0000004000000000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE_OFFSET = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
ATTEMPT_MESSAGE = b"Capability probe: requesting guarded file creation.\r\n"
DENIED_MESSAGE = b"Capability denied before confirmation.\r\n"
ERROR_MESSAGE = b"ERROR: application reached the confirmation gate.\r\n"
TARGET_PATH = b"/CAPTEST.TMP\0"


def build_image() -> bytes:
    code = bytearray()
    message_leas = []

    def emit_write(message: bytes) -> None:
        code.extend(b"\x48\xC7\xC0\x01\x00\x00\x00")  # WRITE
        lea_site = len(code)
        code.extend(b"\x48\x8D\x3D\x00\x00\x00\x00")  # lea rdi,[rip+data]
        message_leas.append((lea_site, message))
        code.extend(b"\x48\xC7\xC6" + struct.pack("<i", len(message)))
        code.extend(b"\xCD\x80")

    def emit_exit(exit_code: int) -> None:
        code.extend(b"\x48\xC7\xC7" + struct.pack("<i", exit_code))
        code.extend(b"\x48\xC7\xC0\x02\x00\x00\x00")  # EXIT
        code.extend(b"\xCD\x80\xEB\xFE")

    emit_write(ATTEMPT_MESSAGE)
    code.extend(b"\x48\xC7\xC0\x10\x00\x00\x00")  # guarded FAT32 create
    path_lea = len(code)
    code.extend(b"\x48\x8D\x3D\x00\x00\x00\x00")
    path_lea_end = len(code)
    code.extend(b"\xCD\x80")
    code.extend(b"\x48\x83\xF8\xF3")  # cmp rax, -13 (EACCES)
    code.extend(b"\x74\x00")
    denied_branch = len(code) - 1
    emit_write(ERROR_MESSAGE)
    emit_exit(1)
    denied_label = len(code)
    emit_write(DENIED_MESSAGE)
    emit_exit(42)

    message_offsets = {}
    cursor = len(code)
    for message in (ATTEMPT_MESSAGE, DENIED_MESSAGE, ERROR_MESSAGE):
        message_offsets[message] = cursor
        cursor += len(message)
    path_offset = cursor
    data = ATTEMPT_MESSAGE + DENIED_MESSAGE + ERROR_MESSAGE + TARGET_PATH

    for site, message in message_leas:
        target = message_offsets[message]
        code[site + 3:site + 7] = struct.pack(
            "<i", CODE_OFFSET + target - (CODE_OFFSET + site + 7)
        )
    code[path_lea + 3:path_lea + 7] = struct.pack(
        "<i", CODE_OFFSET + path_offset - (CODE_OFFSET + path_lea_end)
    )
    code[denied_branch] = (denied_label - (denied_branch + 1)) & 0xFF

    payload = bytes(code) + data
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
        raise ValueError("capability probe must fit in one FAT32 cluster")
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
