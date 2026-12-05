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
    args = parser.parse_args()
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
    emit(b"\xBA\x00\x00\x00\x00")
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

    # Failures set a mapped Win32 error without disturbing a prior value on
    # success. Verify invalid-handle behavior for both size APIs.
    emit(b"\xB9\xEF\xBE\xAD\xDE")           # seed a stale last-error value
    call_import("SetLastError")
    emit(b"\xB9\xFF\xFF\xFF\xFF")           # invalid handle
    emit(b"\x31\xD2")                         # no high-word output
    call_import("GetFileSize")
    emit(b"\x83\xF8\xFF")                   # INVALID_FILE_SIZE
    branches["get_file_size_bad_handle_result"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    call_import("GetLastError")
    emit(b"\x83\xF8\x06")                   # ERROR_INVALID_HANDLE
    branches["get_file_size_bad_handle_error"] = emit(b"\x0F\x85\x00\x00\x00\x00")

    emit(b"\xB9\xEF\xBE\xAD\xDE")           # seed again
    call_import("SetLastError")
    emit(b"\xB9\xFF\xFF\xFF\xFF")           # invalid handle
    emit(b"\x48\x8D\x54\x24\x48")         # valid size output pointer
    call_import("GetFileSizeEx")
    branches["get_file_size_ex_bad_handle_result"] = emit(b"\x0F\x85\x00\x00\x00\x00")
    call_import("GetLastError")
    emit(b"\x83\xF8\x06")                   # ERROR_INVALID_HANDLE
    branches["get_file_size_ex_bad_handle_error"] = emit(b"\x0F\x85\x00\x00\x00\x00")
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
        "get_file_size_bad_handle_error": 26,
        "get_file_size_ex_bad_handle_result": 27,
        "get_file_size_ex_bad_handle_error": 28,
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
    }
    # Each failure path loads its exit code and jumps to one shared
    # ExitProcess call shared by every failure path.
    failure_offsets = {}
    exit_jumps = []
    for label, exit_code in failure_codes.items():
        failure_offsets[label] = len(code)
        emit(b"\x6A" + bytes((exit_code,)) + b"\x59") # push imm8; pop rcx
        exit_jumps.append(emit(b"\xE9\x00\x00\x00\x00")) # jmp near .exit
    shared_exit = len(code)
    call_import("ExitProcess")
    emit(b"\x0F\x0B")
    for jump in exit_jumps:
        displacement = shared_exit - (jump + 5)
        struct.pack_into("<i", code, jump + 1, displacement)
    path_rva = 0x1000 + len(code)
    code.extend(b"/HELLO.TXT\0")
    module_filename = b"C:\\"
    module_filename_wide = b"C\0:\0\\\0"
    if len(code) > 0x800:
        raise SystemExit("MEMTEST.EXE code and data exceed the .text section")

    def patch_rel32(instruction: int, displacement_offset: int,
                    instruction_length: int, target_rva: int) -> None:
        displacement = target_rva - (0x1000 + instruction + instruction_length)
        struct.pack_into("<i", code, instruction + displacement_offset,
                         displacement)

    for label, target in failure_offsets.items():
        patch_rel32(branches[label], 2, 6, 0x1000 + target)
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
