#!/usr/bin/env python3
"""Build a disposable ELF that verifies an app has no capabilities and cannot
mutate the test disk (exit 0 only if both hold)."""

import pathlib
import struct
import sys


USER_BASE = 0x0000004000000000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE_OFFSET = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
CAPABILITY_ZERO_MESSAGE = b"Capability mask is zero.\r\n"
ATTEMPT_MESSAGE = b"Capability probe: requesting guarded file creation.\r\n"
DENIED_MESSAGE = b"Capability denied before confirmation.\r\n"
ERROR_MESSAGE = b"ERROR: application reached the confirmation gate.\r\n"
CAPABILITY_ERROR_MESSAGE = b"ERROR: capability mask is nonzero.\r\n"
TARGET_PATH = b"/CAPTEST.TMP\0"
MESSAGES = (CAPABILITY_ZERO_MESSAGE, ATTEMPT_MESSAGE, DENIED_MESSAGE,
            ERROR_MESSAGE, CAPABILITY_ERROR_MESSAGE)

# Syscall numbers must match include/heartos_syscall.h.
SYSCALL_WRITE = 1
SYSCALL_EXIT = 2
SYSCALL_GUARDED_FAT32_CREATE = 16
SYSCALL_GET_CAPABILITIES = 25
EACCES_RESULT = -13

EXIT_SUCCESS = 0
EXIT_GATE_REACHED = 1
EXIT_CAPABILITIES_NONZERO = 2


def build_image() -> bytes:
    code = bytearray()
    message_leas = []

    def emit_syscall_number(number: int) -> None:
        code.extend(b"\x6A" + bytes((number,)) + b"\x58")  # push imm8; pop rax

    def emit_write(message: bytes) -> None:
        emit_syscall_number(SYSCALL_WRITE)
        lea_site = len(code)
        code.extend(b"\x48\x8D\x3D\x00\x00\x00\x00")  # lea rdi,[rip+data]
        message_leas.append((lea_site, message))
        code.extend(b"\xBE" + struct.pack("<I", len(message)))  # mov esi,len
        code.extend(b"\xCD\x80")

    def emit_exit(exit_code: int) -> None:
        code.extend(b"\xBF" + struct.pack("<I", exit_code))  # mov edi,code
        emit_syscall_number(SYSCALL_EXIT)
        code.extend(b"\xCD\x80\xEB\xFE")

    def emit_branch(opcode: int) -> int:
        code.extend(bytes((opcode, 0)))
        return len(code) - 1

    def patch_branch(site: int) -> None:
        distance = len(code) - (site + 1)
        if not 0 <= distance <= 127:
            raise ValueError("capability probe branch is out of rel8 range")
        code[site] = distance

    # 1. The application capability mask must be exactly zero (full 64 bits).
    emit_syscall_number(SYSCALL_GET_CAPABILITIES)
    code.extend(b"\xCD\x80")
    code.extend(b"\x48\x85\xC0")  # test rax, rax
    capabilities_zero_branch = emit_branch(0x74)  # jz
    emit_write(CAPABILITY_ERROR_MESSAGE)
    emit_exit(EXIT_CAPABILITIES_NONZERO)
    patch_branch(capabilities_zero_branch)
    emit_write(CAPABILITY_ZERO_MESSAGE)

    # 2. Guarded creation must be denied before any confirmation prompt.
    emit_write(ATTEMPT_MESSAGE)
    emit_syscall_number(SYSCALL_GUARDED_FAT32_CREATE)
    path_lea = len(code)
    code.extend(b"\x48\x8D\x3D\x00\x00\x00\x00")
    path_lea_end = len(code)
    code.extend(b"\xCD\x80")
    code.extend(b"\x48\x83\xF8" + struct.pack("<b", EACCES_RESULT))  # cmp rax,-13
    denied_branch = emit_branch(0x74)  # je
    emit_write(ERROR_MESSAGE)
    emit_exit(EXIT_GATE_REACHED)
    patch_branch(denied_branch)
    emit_write(DENIED_MESSAGE)
    emit_exit(EXIT_SUCCESS)

    message_offsets = {}
    cursor = len(code)
    for message in MESSAGES:
        message_offsets[message] = cursor
        cursor += len(message)
    path_offset = cursor
    data = b"".join(MESSAGES) + TARGET_PATH

    for site, message in message_leas:
        target = message_offsets[message]
        code[site + 3:site + 7] = struct.pack(
            "<i", CODE_OFFSET + target - (CODE_OFFSET + site + 7)
        )
    code[path_lea + 3:path_lea + 7] = struct.pack(
        "<i", CODE_OFFSET + path_offset - (CODE_OFFSET + path_lea_end)
    )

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
