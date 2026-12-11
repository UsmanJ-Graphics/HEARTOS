#!/usr/bin/env python3
"""Build a disposable ELF (BADPTR.ELF) that hands the kernel invalid user
buffers through the real int 0x80 syscall ABI and checks each documented result.

Three cases, in order; the first unexpected result exits nonzero immediately:
  1. WRITE            RDI = unmapped input pointer, RSI = small valid length
  2. GET_TELEMETRY    RDI = unmapped output pointer
  3. GET_HEART_RECORDS RDI = unmapped output pointer, RSI = valid capacity

The bad pointers are only passed to the kernel; this code never dereferences
them. The address is canonical, inside the user virtual-address window, and
on a page the one-page image does not map. With a nonempty Heart history,
GET_HEART_RECORDS rejects the pointer with -EFAULT. With an empty history it
returns 0 before reading or validating the unused output buffer; both outcomes
are safe and documented, and the fixture reports which one occurred.
"""

import pathlib
import struct
import sys


USER_BASE = 0x0000004000000000
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
CODE_OFFSET = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE
MAX_IMAGE_SIZE = 512  # one FAT32 cluster on the disposable disk

# Canonical user-half address, 1 GiB above the image base; the fixture maps
# only the page(s) at USER_BASE, so this page is not mapped.
UNMAPPED_ADDRESS = USER_BASE + 0x40000000
WRITE_LENGTH = 16       # nonzero and within the kernel's 256-byte WRITE limit
HEART_CAPACITY = 4      # valid: the kernel accepts 1 through 32

WRITE_OK_MESSAGE = b"BADPTR: WRITE -EFAULT ok.\r\n"
TELEMETRY_OK_MESSAGE = b"BADPTR: GET_TELEMETRY -EFAULT ok.\r\n"
RECORDS_OK_MESSAGE = b"BADPTR: GET_HEART_RECORDS -EFAULT ok.\r\n"
RECORDS_EMPTY_MESSAGE = b"BADPTR: GET_HEART_RECORDS empty history ok.\r\n"
FAILURE_MESSAGE = b"ERROR: unexpected bad-pointer result.\r\n"
MESSAGES = (WRITE_OK_MESSAGE, TELEMETRY_OK_MESSAGE, RECORDS_OK_MESSAGE,
            RECORDS_EMPTY_MESSAGE, FAILURE_MESSAGE)

# Syscall numbers must match include/heartos_syscall.h.
SYSCALL_WRITE = 1
SYSCALL_EXIT = 2
SYSCALL_GET_TELEMETRY = 23
SYSCALL_GET_HEART_RECORDS = 24
EFAULT_RESULT = -14

EXIT_SUCCESS = 0
EXIT_WRITE_FAILED = 1
EXIT_TELEMETRY_FAILED = 2
EXIT_RECORDS_FAILED = 3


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

    def emit_branch(opcode: int) -> int:
        code.extend(bytes((opcode, 0)))
        return len(code) - 1

    def patch_branch(site: int) -> None:
        distance = len(code) - (site + 1)
        if not 0 <= distance <= 127:
            raise ValueError("buffer probe branch is out of rel8 range")
        code[site] = distance

    def emit_failure_jump() -> int:
        code.append(0xE9)  # jmp rel32 to the shared failure path
        site = len(code)
        code.extend(bytes(4))
        return site

    def patch_failure_jump(site: int) -> None:
        distance = len(code) - (site + 4)
        if not -(1 << 31) <= distance < (1 << 31):
            raise ValueError("buffer probe failure jump is out of rel32 range")
        code[site:site + 4] = struct.pack("<i", distance)

    failure_jumps = []

    def emit_case(number, set_length, ok_message, failure_exit):
        emit_syscall_number(number)
        code.extend(b"\x48\xBF" + struct.pack("<Q", UNMAPPED_ADDRESS))  # movabs rdi
        if set_length is not None:
            code.extend(b"\xBE" + struct.pack("<I", set_length))  # mov esi,len
        code.extend(b"\xCD\x80")
        # Full 64-bit compare; the kernel returns -14 sign-extended in RAX.
        code.extend(b"\x48\x83\xF8" + struct.pack("<b", EFAULT_RESULT))
        ok_branch = emit_branch(0x74)  # je ok
        code.extend(b"\x6A" + bytes((failure_exit,)))  # push exit code
        failure_jumps.append(emit_failure_jump())
        patch_branch(ok_branch)
        emit_write(ok_message)

    emit_case(SYSCALL_WRITE, WRITE_LENGTH, WRITE_OK_MESSAGE, EXIT_WRITE_FAILED)
    emit_case(SYSCALL_GET_TELEMETRY, None, TELEMETRY_OK_MESSAGE,
              EXIT_TELEMETRY_FAILED)

    # GET_HEART_RECORDS has two safe results for this invalid buffer: -EFAULT
    # when records exist, or 0 when history is empty (it doesn't use the
    # output pointer in that case). Do not mislabel the empty result as a bug.
    emit_syscall_number(SYSCALL_GET_HEART_RECORDS)
    code.extend(b"\x48\xBF" + struct.pack("<Q", UNMAPPED_ADDRESS))
    code.extend(b"\xBE" + struct.pack("<I", HEART_CAPACITY))
    code.extend(b"\xCD\x80")
    code.extend(b"\x48\x83\xF8" + struct.pack("<b", EFAULT_RESULT))
    records_fault_branch = emit_branch(0x74)  # je records pointer rejected
    code.extend(b"\x48\x83\xF8\x00")  # cmp rax, 0 (empty history)
    records_empty_branch = emit_branch(0x74)  # je unused output buffer
    code.extend(b"\x6A" + bytes((EXIT_RECORDS_FAILED,)))
    failure_jumps.append(emit_failure_jump())
    patch_branch(records_fault_branch)
    emit_write(RECORDS_OK_MESSAGE)
    records_done_branch = emit_branch(0xEB)
    patch_branch(records_empty_branch)
    emit_write(RECORDS_EMPTY_MESSAGE)
    patch_branch(records_done_branch)

    code.extend(b"\xBF" + struct.pack("<I", EXIT_SUCCESS))  # mov edi,0
    success_exit = emit_branch(0xEB)  # jmp exit

    # Shared failure path: the exit code was pushed before the jump, and the
    # WRITE below uses RDI, so it is popped into RDI only afterwards.
    for site in failure_jumps:
        patch_failure_jump(site)
    emit_write(FAILURE_MESSAGE)
    code.extend(b"\x5F")  # pop rdi

    patch_branch(success_exit)
    emit_syscall_number(SYSCALL_EXIT)
    code.extend(b"\xCD\x80\xEB\xFE")

    message_offsets = {}
    cursor = len(code)
    for message in MESSAGES:
        message_offsets[message] = cursor
        cursor += len(message)
    data = b"".join(MESSAGES)

    for site, message in message_leas:
        code[site + 3:site + 7] = struct.pack(
            "<i", message_offsets[message] - (site + 7)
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
        raise ValueError("buffer probe must fit in one FAT32 cluster")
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
