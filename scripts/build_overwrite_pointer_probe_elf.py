#!/usr/bin/env python3
"""Build a disposable ELF that calls GUARDED_FAT32_OVERWRITE with a valid path
and length but an unmapped user data pointer.

Exit 0 only if the kernel returns exactly -EFAULT (-14). The pointer is never
dereferenced by this code; the kernel is only handed the address. An ELF
launched with `hrun` has no capabilities, so the expected -14 also shows the
buffer check runs before the authorization stage; it cannot show the order
relative to the operator confirmation prompt (that needs a capable caller).
"""

import pathlib
import struct
import sys


USER_BASE = 0x0000004000000000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE_OFFSET = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
MAX_IMAGE_SIZE = 512  # one FAT32 cluster on the disposable disk

# Canonical user-half address (bits 63:47 clear), 1 GiB above the image base.
# The fixture maps only one page at USER_BASE, so this page is not mapped.
UNMAPPED_DATA_ADDRESS = USER_BASE + 0x40000000
DATA_LENGTH = 16  # nonzero and well within HEARTOS_MAX_FAT32_WRITE_SIZE

ATTEMPT_MESSAGE = b"BADWRITE: bad overwrite buffer probe.\r\n"
SUCCESS_MESSAGE = b"BADWRITE: -EFAULT returned for bad buffer.\r\n"
AUTHORIZATION_MESSAGE = b"ERROR: authorization ran before buffer check.\r\n"
UNEXPECTED_MESSAGE = b"ERROR: unexpected overwrite result.\r\n"
TARGET_PATH = b"/BADWRITE.TMP\0"
MESSAGES = (ATTEMPT_MESSAGE, SUCCESS_MESSAGE, AUTHORIZATION_MESSAGE,
            UNEXPECTED_MESSAGE)

# Syscall numbers must match include/heartos_syscall.h.
SYSCALL_WRITE = 1
SYSCALL_EXIT = 2
SYSCALL_GUARDED_FAT32_OVERWRITE = 15
EFAULT_RESULT = -14
EACCES_RESULT = -13

EXIT_SUCCESS = 0
EXIT_UNEXPECTED_RESULT = 1
EXIT_AUTHORIZATION_REACHED = 2


def build_image() -> bytes:
    code = bytearray()
    message_leas = []

    def emit_syscall_number(number: int) -> None:
        code.extend(b"\x6A" + bytes((number,)) + b"\x58")  # push imm8; pop rax

    def emit_write(message: bytes) -> None:
        emit_syscall_number(SYSCALL_WRITE)
        message_leas.append((len(code), message))
        code.extend(b"\x48\x8D\x3D\x00\x00\x00\x00")  # lea rdi,[rip+data]
        code.extend(b"\xBE" + struct.pack("<I", len(message)))  # mov esi,len
        code.extend(b"\xCD\x80")

    def emit_set_exit_code(exit_code: int) -> None:
        code.extend(b"\xBF" + struct.pack("<I", exit_code))  # mov edi,code

    def emit_branch(opcode: int) -> int:
        code.extend(bytes((opcode, 0)))
        return len(code) - 1

    def patch_branch(site: int) -> None:
        distance = len(code) - (site + 1)
        if not 0 <= distance <= 127:
            raise ValueError("overwrite probe branch is out of rel8 range")
        code[site] = distance

    emit_write(ATTEMPT_MESSAGE)

    # GUARDED_FAT32_OVERWRITE(path = RDI, data = RSI, length = RDX).
    emit_syscall_number(SYSCALL_GUARDED_FAT32_OVERWRITE)
    path_lea = len(code)
    code.extend(b"\x48\x8D\x3D\x00\x00\x00\x00")  # lea rdi,[rip+path]
    code.extend(b"\x48\xBE" + struct.pack("<Q", UNMAPPED_DATA_ADDRESS))
    code.extend(b"\xBA" + struct.pack("<I", DATA_LENGTH))  # mov edx,length
    code.extend(b"\xCD\x80")

    # Full 64-bit comparisons; the kernel returns -14 sign-extended in RAX.
    code.extend(b"\x48\x83\xF8" + struct.pack("<b", EFAULT_RESULT))
    success_branch = emit_branch(0x74)  # je success
    code.extend(b"\x48\x83\xF8" + struct.pack("<b", EACCES_RESULT))
    authorization_branch = emit_branch(0x74)  # je authorization

    emit_write(UNEXPECTED_MESSAGE)
    emit_set_exit_code(EXIT_UNEXPECTED_RESULT)
    unexpected_exit_branch = emit_branch(0xEB)  # jmp exit

    patch_branch(authorization_branch)
    emit_write(AUTHORIZATION_MESSAGE)
    emit_set_exit_code(EXIT_AUTHORIZATION_REACHED)
    authorization_exit_branch = emit_branch(0xEB)  # jmp exit

    patch_branch(success_branch)
    emit_write(SUCCESS_MESSAGE)
    emit_set_exit_code(EXIT_SUCCESS)

    patch_branch(unexpected_exit_branch)
    patch_branch(authorization_exit_branch)
    emit_syscall_number(SYSCALL_EXIT)
    code.extend(b"\xCD\x80\xEB\xFE")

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
            "<i", target - (site + 7)
        )
    code[path_lea + 3:path_lea + 7] = struct.pack(
        "<i", path_offset - (path_lea + 7)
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
    if len(image) > MAX_IMAGE_SIZE:
        raise ValueError("overwrite probe must fit in one FAT32 cluster")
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
