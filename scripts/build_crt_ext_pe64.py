#!/usr/bin/env python3
"""Build deterministic 4096-byte EXTTEST.EXE for Phase 17-A.14/A.15 CRT ext."""
import struct
import sys
from pathlib import Path

BASE = 0x100000000
DATA_RVA = 0x2000


def build(path):
    data = bytearray()
    def alloc(b, align=1):
        pad = (-len(data)) % align
        data.extend(bytes(pad))
        rva = DATA_RVA + len(data)
        data.extend(b)
        return rva

    descs = alloc(bytes(60), 4)
    iats = {}
    modules = (
        ("KERNEL32.dll", ("ExitProcess",)),
        ("MSVCRT.dll", (
            "printf", "exit", "atexit", "_onexit", "__set_app_type",
            "__lconv_init", "strerror", "strnlen", "strchr", "strrchr",
            "strncpy", "isdigit", "isalpha", "isalnum", "isxdigit",
            "toupper", "tolower", "strtol", "strtoul", "strtoll", "atoi",
            "_atoi64", "_fstat64", "_setmode",
        )),
    )
    for i, (dll, names) in enumerate(modules):
        mod = alloc(dll.encode() + b"\0")
        ilt = alloc(bytes((len(names) + 1) * 8), 8)
        iat = alloc(bytes((len(names) + 1) * 8), 8)
        struct.pack_into("<5I", data, i * 20, ilt, 0, 0, mod, iat)
        for j, name in enumerate(names):
            hn = alloc(struct.pack("<H", 0) + name.encode() + b"\0", 2)
            struct.pack_into("<Q", data, ilt - DATA_RVA + j * 8, hn)
            struct.pack_into("<Q", data, iat - DATA_RVA + j * 8, hn)
            iats[name] = iat + j * 8

    # Static test buffers and expected strings.
    s_abca = alloc(b"abca\0")
    s_num = alloc(b" -42!\0")
    s_hex = alloc(b"0x1a\0")
    s_big = alloc(b"9000000000\0")
    s_einval = alloc(b"Invalid argument\0")
    s_dst = alloc(bytes(8), 8)
    s_end = alloc(bytes(8), 8)
    s_stat = alloc(bytes(56), 8)
    s_flag = alloc(bytes(4), 4)
    s_ok = alloc(b"Win64 CRT ext lifecycle, metadata, string, ctype and numeric checks passed.\n\0")

    code = bytearray()
    failures = []
    def emit(b): code.extend(b)
    def rel(op, rva): emit(op + struct.pack("<i", rva - (0x1000 + len(code) + len(op) + 4)))
    def call(name): rel(b"\xff\x15", iats[name])
    def imm(op, v): emit(op + struct.pack("<i", v))
    def branch(op=0x85):
        emit(bytes((0x0f, op)))
        failures.append(len(code))
        emit(b"\0\0\0\0")

    # Entry point: sub rsp, 0x28
    emit(b"\x48\x83\xec\x28")

    # __set_app_type(1); __lconv_init() == 0
    imm(b"\xb9", 1); call("__set_app_type")
    call("__lconv_init"); emit(b"\x85\xc0"); branch()

    # _setmode(1, 0x4000) == 0x4000
    imm(b"\xb9", 1); imm(b"\xba", 0x4000); call("_setmode")
    imm(b"\x3d", 0x4000); branch()

    # _fstat64(1, s_stat) == 0 and st_mode == 0x21b6
    imm(b"\xb9", 1); rel(b"\x48\x8d\x15", s_stat); call("_fstat64")
    emit(b"\x85\xc0"); branch()
    rel(b"\x48\x8d\x05", s_stat)
    emit(b"\x66\x81\x78\x06\xb6\x21"); branch()

    # strnlen("abca", 3) == 3; strchr("abca", 'c') == &s_abca[2]; strrchr("abca", 'a') == &s_abca[3]
    rel(b"\x48\x8d\x0d", s_abca); imm(b"\xba", 3); call("strnlen")
    emit(b"\x48\x83\xf8\x03"); branch()
    rel(b"\x48\x8d\x0d", s_abca); imm(b"\xba", ord("c")); call("strchr")
    rel(b"\x48\x8d\x15", s_abca + 2); emit(b"\x48\x39\xd0"); branch()
    rel(b"\x48\x8d\x0d", s_abca); imm(b"\xba", ord("a")); call("strrchr")
    rel(b"\x48\x8d\x15", s_abca + 3); emit(b"\x48\x39\xd0"); branch()

    # strncpy(s_dst, "abca", 2) -> "ab"
    rel(b"\x48\x8d\x0d", s_dst); rel(b"\x48\x8d\x15", s_abca); imm(b"\x41\xb8", 2)
    call("strncpy")
    emit(b"\x66\x81\x38\x61\x62"); branch()

    # ctype: isdigit('7')==1, isalpha('z')==1, isalnum('9')==1, isxdigit('f')==1, toupper('a')=='A', tolower('Z')=='z'
    imm(b"\xb9", ord("7")); call("isdigit"); emit(b"\x83\xf8\x01"); branch()
    imm(b"\xb9", ord("z")); call("isalpha"); emit(b"\x83\xf8\x01"); branch()
    imm(b"\xb9", ord("9")); call("isalnum"); emit(b"\x83\xf8\x01"); branch()
    imm(b"\xb9", ord("f")); call("isxdigit"); emit(b"\x83\xf8\x01"); branch()
    imm(b"\xb9", ord("a")); call("toupper"); emit(b"\x83\xf8\x41"); branch()
    imm(b"\xb9", ord("Z")); call("tolower"); emit(b"\x83\xf8\x7a"); branch()

    # strerror(22) starts with "Invalid" (matches "Inva" DWORD 0x61766e49)
    imm(b"\xb9", 22); call("strerror")
    emit(b"\x81\x38\x49\x6e\x76\x61"); branch()

    # strtol(" -42!", &end, 10) == -42 && *end == '!'
    rel(b"\x48\x8d\x0d", s_num); rel(b"\x48\x8d\x15", s_end); imm(b"\x41\xb8", 10)
    call("strtol"); emit(b"\x83\xf8\xd6"); branch()
    rel(b"\x48\x8d\x05", s_end); emit(b"\x48\x8b\x00\x80\x38\x21"); branch()

    # strtoul("0x1a", NULL, 0) == 26
    rel(b"\x48\x8d\x0d", s_hex); emit(b"\x31\xd2\x45\x31\xc0"); call("strtoul")
    emit(b"\x83\xf8\x1a"); branch()

    # strtoll("9000000000", NULL, 10) == _atoi64("9000000000")
    rel(b"\x48\x8d\x0d", s_big); emit(b"\x31\xd2"); imm(b"\x41\xb8", 10)
    call("strtoll"); emit(b"\x49\x89\xc4")
    rel(b"\x48\x8d\x0d", s_big); call("_atoi64")
    emit(b"\x4c\x39\xe0"); branch()

    # atoi(" -42!") == -42
    rel(b"\x48\x8d\x0d", s_num); call("atoi"); emit(b"\x83\xf8\xd6"); branch()

    # Register atexit callback that prints success line, then call exit(0)!
    cb_jmp = len(code)
    rel(b"\x48\x8d\x0d", 0)  # placeholder patched to callback RVA
    cb_lea_disp = len(code) - 4
    call("atexit"); emit(b"\x85\xc0"); branch()
    emit(b"\x31\xc9"); call("exit"); emit(b"\x0f\x0b")

    fail = len(code)
    imm(b"\xb9", 1); call("ExitProcess"); emit(b"\x0f\x0b")

    # atexit callback: prints success line and returns
    cb = len(code)
    struct.pack_into("<i", code, cb_lea_disp, (0x1000 + cb) - (0x1000 + cb_lea_disp + 4))
    emit(b"\x48\x83\xec\x28")
    rel(b"\x48\x8d\x0d", s_ok)
    call("printf")
    emit(b"\x48\x83\xc4\x28\xc3")

    for off in failures:
        struct.pack_into("<i", code, off, fail - (off + 4))

    assert len(code) <= 0x1000 and len(data) <= 0x1000
    pe_offset = 0x80
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20b)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, BASE)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<I", opt, 56, 0x3000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 8, DATA_RVA, 60)

    img = bytearray(0x1000)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3c, pe_offset)
    img[pe_offset:pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, pe_offset + 4, 0x8664, 2, 0, 0, 0, 240, 0x22)
    img[pe_offset + 24:pe_offset + 264] = opt
    struct.pack_into("<8sIIIIIIHHI", img, pe_offset + 264, b".text", len(code), 0x1000, 0x600, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", img, pe_offset + 304, b".data", len(data), DATA_RVA, 0x800, 0x800, 0, 0, 0, 0, 0xc0000040)
    assert len(code) <= 0x600 and len(data) <= 0x800
    img[0x200:0x200 + len(code)] = code
    img[0x800:0x800 + len(data)] = data
    Path(path).write_bytes(img)
    print(f"Created {path} ({len(img)} bytes, code={len(code)}, data={len(data)}).")


if __name__ == "__main__":
    assert len(sys.argv) == 2
    build(sys.argv[1])
