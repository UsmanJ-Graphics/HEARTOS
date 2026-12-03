#!/usr/bin/env python3
"""Build a PE32+ fixture for HeartOS's bounded memory and file APIs."""

import pathlib
import struct
import sys


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} OUTPUT.EXE")

    output = bytearray(0x800)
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
    struct.pack_into("<I", output, optional + 4, 0x200)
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

    section(section_table, b".text", 0x200, 0x1000, 0x200, 0x200,
            0x60000020)
    section(section_table + 40, b".idata", 0x400, 0x2000, 0x400, 0x400,
            0xC0000040)

    code = bytearray()
    iat_calls = {}
    branches = {}

    def emit(data: bytes) -> int:
        at = len(code)
        code.extend(data)
        return at

    emit(b"\x48\x83\xEC\x58")                 # shadow space plus local buffer

    def call_import(name: str) -> None:
        iat_calls.setdefault(name, []).append(
            emit(b"\xFF\x15\x00\x00\x00\x00")
        )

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
    lea_path = len(code) - 7
    emit(b"\xBA\x00\x00\x00\x80")         # GENERIC_READ
    emit(b"\x45\x31\xC0")                   # share = 0
    emit(b"\x45\x31\xC9")                   # security attrs = NULL
    emit(b"\xC7\x44\x24\x20\x03\x00\x00\x00") # OPEN_EXISTING
    call_import("CreateFileA")
    emit(b"\x48\x85\xC0")                   # test handle
    branches["open_failed"] = emit(b"\x0F\x88\x00\x00\x00\x00")
    emit(b"\x48\x89\x44\x24\x40")         # save handle
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\xBA\x01\x00\x00\x00")         # seek to byte offset 1
    emit(b"\x45\x31\xC0")                   # high offset = NULL
    emit(b"\x45\x31\xC9")                   # FILE_BEGIN
    call_import("SetFilePointer")
    emit(b"\x83\xF8\x01")                   # returned offset must be 1
    branches["seek_failed"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    # This slot previously held a 64-bit heap pointer. Clear the whole Win64
    # stack argument; a dword store leaves its upper half nonzero.
    emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00") # lpOverlapped = NULL
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    emit(b"\x48\x8D\x54\x24\x28")         # rdx = local read buffer
    emit(b"\x41\xB8\x05\x00\x00\x00")   # request five bytes
    emit(b"\x4C\x8D\x4C\x24\x30")         # r9 = bytes-read output
    call_import("ReadFile")
    emit(b"\x84\xC0")                       # test BOOL
    branches["read_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\x83\x7C\x24\x30\x05")         # got five bytes?
    branches["short_read"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x80\x7C\x24\x28\x65")         # first byte after seek is e?
    branches["wrong_data"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    emit(b"\x48\x8B\x4C\x24\x40")         # rcx = handle
    call_import("CloseHandle")
    emit(b"\x84\xC0")                       # test BOOL
    branches["close_failed"] = emit(b"\x0F\x84\x00\x00\x00\x00")
    emit(b"\xB9\xF5\xFF\xFF\xFF")           # stdout handle request
    call_import("GetStdHandle")
    emit(b"\x48\x89\xC1")                     # rcx = stdout
    message = b"Win64 memory/file APIs passed.\r\n"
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
    }
    failure_offsets = {}
    for label, exit_code in failure_codes.items():
        failure_offsets[label] = len(code)
        emit(b"\xB9" + struct.pack("<I", exit_code))
        call_import("ExitProcess")
        emit(b"\x0F\x0B")
    failure_offsets["read_failed"] = len(code)
    emit(b"\xB9\x05\x00\x00\x00")         # ReadFile BOOL was FALSE
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    message_rva = 0x1000 + len(code)
    code.extend(message)
    path_rva = 0x1000 + len(code)
    code.extend(b"/HELLO.TXT\0")
    if len(code) > 0x200:
        raise SystemExit("MEMTEST.EXE code and data exceed the .text section")

    def patch_rel32(instruction: int, displacement_offset: int,
                    instruction_length: int, target_rva: int) -> None:
        displacement = target_rva - (0x1000 + instruction + instruction_length)
        struct.pack_into("<i", code, instruction + displacement_offset,
                         displacement)

    for label, target in failure_offsets.items():
        patch_rel32(branches[label], 2, 6, 0x1000 + target)
    patch_rel32(lea_message, 3, 7, message_rva)
    patch_rel32(lea_path, 3, 7, path_rva)

    names = ("GetProcessHeap", "HeapAlloc", "HeapFree", "GetStdHandle",
             "CreateFileA", "ReadFile", "CloseHandle", "SetFilePointer",
             "WriteFile", "ExitProcess")
    iat_rvas = {name: 0x20A0 + index * 8
                for index, name in enumerate(names)}
    for name, instructions in iat_calls.items():
        for instruction in instructions:
            patch_rel32(instruction, 2, 6, iat_rvas[name])
    output[0x200:0x200 + len(code)] = code

    idata_file = 0x400
    struct.pack_into("<IIIII", output, idata_file,
                     0x2040, 0, 0, 0x21C0, 0x20A0)
    name_rvas = {}
    name_cursor = 0x21D0
    for name in names:
        name_rvas[name] = name_cursor
        name_cursor += 2 + len(name) + 1
    for index, name in enumerate(names):
        struct.pack_into("<Q", output, idata_file + 0x40 + index * 8,
                         name_rvas[name])
        struct.pack_into("<Q", output, idata_file + 0xA0 + index * 8,
                         name_rvas[name])
        file_offset = idata_file + name_rvas[name] - 0x2000
        struct.pack_into("<H", output, file_offset, 0)
        output[file_offset + 2:file_offset + 2 + len(name) + 1] = (
            name.encode("ascii") + b"\0"
        )
    output[idata_file + 0x1C0:idata_file + 0x1C0 + 13] = b"KERNEL32.dll\0"

    path = pathlib.Path(sys.argv[1])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(output)
    print(f"Created {path} ({len(output)} bytes).")


if __name__ == "__main__":
    main()
