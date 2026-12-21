#!/usr/bin/env python3
"""Build deterministic 4096-byte P18TEST.EXE for Phase 18 Win64 runtime."""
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

    alloc(bytes(60), 4)
    iats = {}
    modules = (
        ("KERNEL32.dll", (
            "ExitProcess", "GetCurrentThread", "SetThreadPriority",
            "GetExitCodeThread", "RtlCaptureContext", "RtlLookupFunctionEntry",
            "SetUnhandledExceptionFilter", "UnhandledExceptionFilter",
            "GetThreadContext",
        )),
        ("MSVCRT.dll", (
            "printf", "_lock", "_unlock", "_setjmp", "longjmp", "signal",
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

    s_ctx = alloc(bytes(1232), 16)
    s_jb = alloc(bytes(256), 16)
    s_code = alloc(bytes(8), 8)
    s_ibase = alloc(bytes(8), 8)
    s_ok = alloc(b"Win64 Phase 18 runtime checks passed.\n\0")

    # Note: 1232 + 256 = 1488 bytes, plus IAT ~400 bytes -> keep data <= 0x800 (2048 bytes)!
    # Check total data size right after allocating; adjust if needed.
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

    # 1. RtlCaptureContext(&ctx) -> check ContextFlags == 0x100003 and Rip != 0
    rel(b"\x48\x8d\x0d", s_ctx); call("RtlCaptureContext")
    rel(b"\x48\x8d\x05", s_ctx)
    emit(b"\x81\x78\x30\x03\x00\x10\x00"); branch()
    emit(b"\x48\x83\xb8\xf8\x00\x00\x00\x00"); branch(0x84)

    # 2. _lock(1); _unlock(1)
    imm(b"\xb9", 1); call("_lock")
    imm(b"\xb9", 1); call("_unlock")

    # 3. GetCurrentThread() -> r12; SetThreadPriority(r12, 0) == 1
    call("GetCurrentThread"); emit(b"\x49\x89\xc4")
    emit(b"\x4c\x89\xe1\x31\xd2"); call("SetThreadPriority")
    emit(b"\x83\xf8\x01"); branch()

    # 4. GetExitCodeThread(r12, &s_code) == 1 && s_code == 259 (STILL_ACTIVE)
    emit(b"\x4c\x89\xe1"); rel(b"\x48\x8d\x15", s_code); call("GetExitCodeThread")
    emit(b"\x83\xf8\x01"); branch()
    rel(b"\x48\x8d\x05", s_code); emit(b"\x81\x38\x03\x01\x00\x00"); branch()

    # 5. GetThreadContext(r12, &ctx) with CONTEXT_CONTROL|CONTEXT_INTEGER (0x100003)
    rel(b"\x48\x8d\x05", s_ctx); emit(b"\xc7\x40\x30\x03\x00\x10\x00")
    emit(b"\x4c\x89\xe1"); rel(b"\x48\x8d\x15", s_ctx); call("GetThreadContext")
    emit(b"\x83\xf8\x01"); branch()

    # 6. RtlLookupFunctionEntry(0x1000, &s_ibase, NULL) == NULL (no .pdata in fixture)
    imm(b"\xb9", 0x1000); rel(b"\x48\x8d\x15", s_ibase); emit(b"\x45\x31\xc0")
    call("RtlLookupFunctionEntry"); emit(b"\x48\x85\xc0"); branch()

    # 7. signal(SIGINT=2, SIG_IGN=1) == 0; signal(2, 0) == 1; signal(999, 0) == -1
    imm(b"\xb9", 2); imm(b"\xba", 1); call("signal"); emit(b"\x48\x85\xc0"); branch()
    imm(b"\xb9", 2); emit(b"\x31\xd2"); call("signal"); emit(b"\x48\x83\xf8\x01"); branch()
    imm(b"\xb9", 999); emit(b"\x31\xd2"); call("signal"); emit(b"\x48\x83\xf8\xff"); branch()

    # 8. UnhandledExceptionFilter(NULL) == 1; SetUnhandledExceptionFilter(0) == 0
    emit(b"\x31\xc9"); call("UnhandledExceptionFilter"); emit(b"\x83\xf8\x01"); branch()
    emit(b"\x31\xc9"); call("SetUnhandledExceptionFilter"); emit(b"\x48\x85\xc0"); branch()

    # 9. _setjmp(&jb, NULL) -> longjmp(&jb, 55) -> returns 55
    rel(b"\x48\x8d\x0d", s_jb); emit(b"\x31\xd2"); call("_setjmp")
    emit(b"\x85\xc0")
    jmp_after_lj = len(code)
    emit(b"\x0f\x85\x00\x00\x00\x00")
    rel(b"\x48\x8d\x0d", s_jb); imm(b"\xba", 55); call("longjmp"); emit(b"\x0f\x0b")
    after_lj = len(code)
    struct.pack_into("<i", code, jmp_after_lj + 2, after_lj - (jmp_after_lj + 6))
    emit(b"\x83\xf8\x37"); branch()

    # Success!
    rel(b"\x48\x8d\x0d", s_ok); call("printf")
    emit(b"\x31\xc9"); call("ExitProcess"); emit(b"\x0f\x0b")

    fail = len(code)
    imm(b"\xb9", 1); call("ExitProcess"); emit(b"\x0f\x0b")

    for off in failures:
        struct.pack_into("<i", code, off, fail - (off + 4))

    assert len(code) <= 0x400 and len(data) <= 0xA00, f"code={len(code)} data={len(data)}"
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
    struct.pack_into("<8sIIIIIIHHI", img, pe_offset + 264, b".text", len(code), 0x1000, 0x400, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", img, pe_offset + 304, b".data", len(data), DATA_RVA, 0xA00, 0x600, 0, 0, 0, 0, 0xc0000040)
    img[0x200:0x200 + len(code)] = code
    img[0x600:0x600 + len(data)] = data
    Path(path).write_bytes(img)
    print(f"Created {path} ({len(img)} bytes, code={len(code)}, data={len(data)}).")


if __name__ == "__main__":
    assert len(sys.argv) == 2
    build(sys.argv[1])
