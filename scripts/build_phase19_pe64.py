#!/usr/bin/env python3
"""Build deterministic 4096-byte P19TEST.EXE exercising Phase 19 Win64 runtime."""
import struct
import sys
from pathlib import Path

BASE = 0x140000000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


class CodeBuilder:
    def __init__(self, rva):
        self.rva = rva
        self.buf = bytearray()
        self.fixups = []

    def pos(self):
        return self.rva + len(self.buf)

    def emit(self, data):
        self.buf.extend(data)

    def rel32_to(self, opcode, target_rva):
        self.buf.extend(opcode)
        self.fixups.append(("rel32", len(self.buf), target_rva))
        self.buf.extend(b"\x00\x00\x00\x00")

    def jmp_rva(self, target_rva):
        self.rel32_to(b"\xe9", target_rva)

    def call_rva(self, target_rva):
        self.rel32_to(b"\xe8", target_rva)

    def call_iat(self, iat_rva):
        self.rel32_to(b"\xff\x15", iat_rva)

    def lea_reg(self, rex, modrm, target_rva):
        self.rel32_to(bytes([rex, 0x8d, modrm]), target_rva)

    def mov_reg_iat(self, rex, modrm, iat_rva):
        self.rel32_to(bytes([rex, 0x8b, modrm]), iat_rva)

    def patch(self):
        for kind, off, target in self.fixups:
            if kind == "rel32":
                next_rva = self.rva + off + 4
                disp = target - next_rva
                struct.pack_into("<i", self.buf, off, disp)


def build(out_path: Path):
    # Layout data section: strings, tm struct, buffers, 3 import descriptors.
    data = bytearray()

    def alloc(b: bytes, align=8):
        while len(data) % align:
            data.append(0)
        rva = DATA_RVA + len(data)
        data.extend(b)
        return rva

    def alloc_cstr(s: str):
        return alloc(s.encode("ascii") + b"\x00", 1)

    def alloc_wstr(s: str):
        return alloc(s.encode("utf-16le") + b"\x00\x00", 2)

    msg_ok = b"Win64 Phase 19 runtime checks passed.\r\n"
    msg_ok_rva = alloc(msg_ok, 1)
    fmt_a_rva = alloc_cstr("%F %T")
    exp_a_rva = alloc_cstr("2026-12-21 15:30:45")
    fmt_w_rva = alloc_wstr("%Y")
    exp_w_rva = alloc_wstr("2026")
    reg_sub_rva = alloc_cstr("Software\\HeartOS")
    reg_val_rva = alloc_cstr("P19Val")

    # struct tm { sec=45, min=30, hour=15, mday=21, mon=11, year=126, wday=1, yday=354, isdst=0 }
    tm_rva = alloc(struct.pack("<9i", 45, 30, 15, 21, 11, 126, 1, 354, 0), 4)
    out_a_rva = alloc(b"\x00" * 32, 8)
    out_w_rva = alloc(b"\x00" * 16, 8)
    hmod_rva = alloc(b"\x00" * 8, 8)
    hkey_rva = alloc(b"\x00" * 8, 8)
    reg_in_rva = alloc(struct.pack("<I", 0x12345678), 4)
    reg_out_rva = alloc(b"\x00" * 4, 4)
    reg_sz_rva = alloc(struct.pack("<I", 4), 4)
    reg_ty_rva = alloc(b"\x00" * 4, 4)
    written_rva = alloc(b"\x00" * 4, 4)

    modules = [
        ("KERNEL32.dll", [
            "GetStdHandle", "WriteFile", "ExitProcess",
            "GetModuleHandleExA", "CreateFileMappingA",
            "MapViewOfFile", "UnmapViewOfFile", "CancelIo",
        ]),
        ("MSVCRT.dll", [
            "__pioinfo", "strftime", "wcsftime", "ungetwc", "getwc", "__iob_func",
        ]),
        ("ADVAPI32.dll", [
            "RegCreateKeyExA", "RegSetValueExA", "RegQueryValueExA", "RegCloseKey",
        ]),
    ]

    mod_name_rvas = [alloc_cstr(m) for m, _ in modules]
    hint_name_rvas = {}
    for m, funcs in modules:
        for fn in funcs:
            hint_name_rvas[(m, fn)] = alloc(b"\x00\x00" + fn.encode("ascii") + b"\x00", 2)

    iat_rvas = {}
    ilt_rvas = {}
    desc_bytes = bytearray()
    for mi, (m, funcs) in enumerate(modules):
        ilt_rva = alloc(b"\x00" * (8 * (len(funcs) + 1)), 8)
        iat_rva = alloc(b"\x00" * (8 * (len(funcs) + 1)), 8)
        for fi, fn in enumerate(funcs):
            hr = hint_name_rvas[(m, fn)]
            struct.pack_into("<Q", data, (ilt_rva - DATA_RVA) + fi * 8, hr)
            struct.pack_into("<Q", data, (iat_rva - DATA_RVA) + fi * 8, hr)
            iat_rvas[fn] = iat_rva + fi * 8
        ilt_rvas[m] = ilt_rva
        desc_bytes.extend(struct.pack("<IIIII", ilt_rva, 0, 0, mod_name_rvas[mi], iat_rva))
    desc_bytes.extend(b"\x00" * 20)
    imp_dir_rva = alloc(bytes(desc_bytes), 4)

    # Code section
    c = CodeBuilder(TEXT_RVA)
    c.emit(b"\x48\x83\xec\x58")  # sub rsp, 0x58 (aligned: 8+88=96)

    def fail(code):
        c.emit(b"\xb9" + struct.pack("<I", code))
        c.call_iat(iat_rvas["ExitProcess"])
        c.emit(b"\xcc")

    # 1. Verify __pioinfo data export points to open stdout slot (index 1).
    c.mov_reg_iat(0x48, 0x05, iat_rvas["__pioinfo"])  # mov rax, [rip+__imp___pioinfo]
    c.emit(b"\x48\x8b\x00")                            # mov rax, [rax] (__pioinfo[0])
    c.emit(b"\x48\x85\xc0\x75\x0c")                    # test rax,rax; jnz +12
    fail(10)
    c.emit(b"\x0f\xb6\x40\x40")                        # movzx eax, byte ptr [rax+56+8] (fd 1 osfile)
    c.emit(b"\xa8\x01\x75\x0c")                        # test al, 1; jnz +12
    fail(11)

    # 2. Verify strftime(out_a, 32, "%F %T", &tm) == 19 and starts with "2026-12-21 15:30:45"
    c.lea_reg(0x48, 0x0d, out_a_rva)                   # rcx
    c.emit(b"\xba\x20\x00\x00\x00")                    # edx = 32
    c.lea_reg(0x4c, 0x05, fmt_a_rva)                   # r8
    c.lea_reg(0x4c, 0x0d, tm_rva)                      # r9
    c.call_iat(iat_rvas["strftime"])
    c.emit(b"\x48\x83\xf8\x13\x74\x0c")                # cmp rax, 19; je +12
    fail(12)
    c.lea_reg(0x48, 0x15, out_a_rva)                   # rdx = out_a
    c.lea_reg(0x48, 0x0d, exp_a_rva)                   # rcx = exp_a
    c.emit(b"\x48\x8b\x02\x48\x3b\x01\x74\x0c")        # compare first 8 bytes
    fail(13)

    # 3. Verify wcsftime(out_w, 8, L"%Y", &tm) == 4 and matches L"2026"
    c.lea_reg(0x48, 0x0d, out_w_rva)                   # rcx
    c.emit(b"\xba\x08\x00\x00\x00")                    # edx = 8
    c.lea_reg(0x4c, 0x05, fmt_w_rva)                   # r8
    c.lea_reg(0x4c, 0x0d, tm_rva)                      # r9
    c.call_iat(iat_rvas["wcsftime"])
    c.emit(b"\x48\x83\xf8\x04\x74\x0c")                # cmp rax, 4; je +12
    fail(14)
    c.lea_reg(0x48, 0x15, out_w_rva)
    c.lea_reg(0x48, 0x0d, exp_w_rva)
    c.emit(b"\x48\x8b\x02\x48\x3b\x01\x74\x0c")
    fail(15)

    # 4. Verify ungetwc / getwc round trip on stdin (FILE* slot 0).
    c.call_iat(iat_rvas["__iob_func"])
    c.emit(b"\x49\x89\xc4")                            # r12 = stdin (preserved across calls)
    c.emit(b"\xb9\x5a\x00\x00\x00")                    # ecx = 'Z'
    c.emit(b"\x4c\x89\xe2")                            # rdx = stdin
    c.call_iat(iat_rvas["ungetwc"])
    c.emit(b"\x83\xf8\x5a\x74\x0c")
    fail(16)
    c.emit(b"\x4c\x89\xe1")                            # rcx = stdin
    c.call_iat(iat_rvas["getwc"])
    c.emit(b"\x83\xf8\x5a\x74\x0c")
    fail(17)

    # 5. Verify GetModuleHandleExA(0, NULL, &hmod)
    c.emit(b"\x31\xc9\x31\xd2")                        # rcx=0, rdx=0
    c.lea_reg(0x4c, 0x05, hmod_rva)                    # r8=&hmod
    c.call_iat(iat_rvas["GetModuleHandleExA"])
    c.emit(b"\x85\xc0\x75\x0c")
    fail(18)

    # 6. Verify anonymous CreateFileMappingA -> MapViewOfFile -> write/read -> UnmapViewOfFile
    c.emit(b"\x48\xc7\xc1\xff\xff\xff\xff")            # rcx = INVALID_HANDLE_VALUE (-1)
    c.emit(b"\x31\xd2")                                # rdx = NULL
    c.emit(b"\x41\xb8\x04\x00\x00\x00")                # r8d = PAGE_READWRITE (4)
    c.emit(b"\x45\x31\xc9")                            # r9d = 0 (maxHigh)
    c.emit(b"\xc7\x44\x24\x20\x00\x10\x00\x00")        # arg5 = 4096
    c.emit(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")    # arg6 = NULL
    c.call_iat(iat_rvas["CreateFileMappingA"])
    c.emit(b"\x48\x85\xc0\x75\x0c")
    fail(19)
    c.emit(b"\x48\x89\xc1")                            # rcx = hMap
    c.emit(b"\xba\x02\x00\x00\x00")                    # edx = FILE_MAP_WRITE (2)
    c.emit(b"\x45\x31\xc0\x45\x31\xc9")                # r8=0, r9=0
    c.emit(b"\x48\xc7\x44\x24\x20\x00\x10\x00\x00")    # arg5 = 4096
    c.call_iat(iat_rvas["MapViewOfFile"])
    c.emit(b"\x48\x85\xc0\x75\x0c")
    fail(20)
    c.emit(b"\xc7\x00\xef\xbe\xad\xde")                # *(uint32*)view = 0xDEADBEEF
    c.emit(b"\x81\x38\xef\xbe\xad\xde\x74\x0c")
    fail(21)
    c.emit(b"\x48\x89\xc1")                            # rcx = view
    c.call_iat(iat_rvas["UnmapViewOfFile"])
    c.emit(b"\x85\xc0\x75\x0c")
    fail(22)

    # 7. Verify RegCreateKeyExA -> RegSetValueExA -> RegQueryValueExA -> RegCloseKey
    c.emit(b"\xb9\x01\x00\x00\x80")                    # rcx = HKEY_CURRENT_USER
    c.lea_reg(0x48, 0x15, reg_sub_rva)                 # rdx = "Software\\HeartOS"
    c.emit(b"\x45\x31\xc0\x45\x31\xc9")                # r8=0, r9=0
    c.emit(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")    # arg5=0
    c.emit(b"\x48\xc7\x44\x24\x28\x00\x00\x00\x00")    # arg6=0
    c.emit(b"\x48\xc7\x44\x24\x30\x00\x00\x00\x00")    # arg7=0
    c.lea_reg(0x48, 0x05, hkey_rva)
    c.emit(b"\x48\x89\x44\x24\x38")                    # arg8=&hkey
    c.emit(b"\x48\xc7\x44\x24\x40\x00\x00\x00\x00")    # arg9=0
    c.call_iat(iat_rvas["RegCreateKeyExA"])
    c.emit(b"\x85\xc0\x74\x0c")
    fail(23)

    c.mov_reg_iat(0x48, 0x0d, hkey_rva)                # rcx = hkey
    c.lea_reg(0x48, 0x15, reg_val_rva)                 # rdx = "P19Val"
    c.emit(b"\x45\x31\xc0")                            # r8 = 0
    c.emit(b"\x41\xb9\x04\x00\x00\x00")                # r9 = REG_DWORD (4)
    c.lea_reg(0x48, 0x05, reg_in_rva)
    c.emit(b"\x48\x89\x44\x24\x20")                    # arg5 = &reg_in
    c.emit(b"\xc7\x44\x24\x28\x04\x00\x00\x00")        # arg6 = 4
    c.call_iat(iat_rvas["RegSetValueExA"])
    c.emit(b"\x85\xc0\x74\x0c")
    fail(24)

    c.mov_reg_iat(0x48, 0x0d, hkey_rva)                # rcx = hkey
    c.lea_reg(0x48, 0x15, reg_val_rva)                 # rdx = "P19Val"
    c.emit(b"\x45\x31\xc0")                            # r8 = 0
    c.lea_reg(0x4c, 0x0d, reg_ty_rva)                  # r9 = &type
    c.lea_reg(0x48, 0x05, reg_out_rva)
    c.emit(b"\x48\x89\x44\x24\x20")                    # arg5 = &reg_out
    c.lea_reg(0x48, 0x05, reg_sz_rva)
    c.emit(b"\x48\x89\x44\x24\x28")                    # arg6 = &reg_sz
    c.call_iat(iat_rvas["RegQueryValueExA"])
    c.emit(b"\x85\xc0\x74\x0c")
    fail(25)
    c.rel32_to(b"\x8b\x05", reg_out_rva)               # mov eax, dword ptr [rip+reg_out_rva]
    c.emit(b"\x3d\x78\x56\x34\x12\x74\x0c")
    fail(26)

    c.mov_reg_iat(0x48, 0x0d, hkey_rva)
    c.call_iat(iat_rvas["RegCloseKey"])
    c.emit(b"\x85\xc0\x74\x0c")
    fail(27)

    # 8. GetStdHandle(-11), CancelIo, WriteFile, ExitProcess(0)
    c.emit(b"\xb9\xf5\xff\xff\xff")                    # rcx = -11 (STDOUT)
    c.call_iat(iat_rvas["GetStdHandle"])
    c.emit(b"\x48\x89\xc3")                            # rbx = stdout
    c.emit(b"\x48\x89\xd9")                            # rcx = stdout
    c.call_iat(iat_rvas["CancelIo"])
    c.emit(b"\x85\xc0\x75\x0c")
    fail(28)
    c.emit(b"\x48\x89\xd9")                            # rcx = stdout
    c.lea_reg(0x48, 0x15, msg_ok_rva)                  # rdx = msg_ok
    c.emit(b"\x41\xb8" + struct.pack("<I", len(msg_ok)))
    c.lea_reg(0x4c, 0x0d, written_rva)
    c.emit(b"\x48\xc7\x44\x24\x20\x00\x00\x00\x00")
    c.call_iat(iat_rvas["WriteFile"])
    c.emit(b"\x31\xc9")
    c.call_iat(iat_rvas["ExitProcess"])

    c.patch()
    assert len(c.buf) <= 0x600, f"code too large: {len(c.buf)}"
    assert len(data) <= 0x800, f"data too large: {len(data)}"

    # Build PE32+ (exact 4096 bytes)
    pe = bytearray(4096)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x40)
    pe[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x44, 0x8664, 2, 0, 0, 0, 240, 0x22)
    opt = 0x58
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", pe, opt,
                     0x20B, 1, 0, 0x600, 0x800, 0, TEXT_RVA, TEXT_RVA,
                     BASE, SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0,
                     0x3000, 0x200, 0, 3, 0,
                     0x10000, 0x1000, 0x10000, 0x1000, 0, 16)
    # Import directory (index 1)
    struct.pack_into("<II", pe, opt + 112 + 8, imp_dir_rva, len(desc_bytes))
    sec = opt + 240
    pe[sec:sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", pe, sec + 8, len(c.buf), TEXT_RVA, 0x600, 0x200, 0, 0, 0, 0, 0x60000020)
    pe[sec + 40:sec + 48] = b".data\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", pe, sec + 48, len(data), DATA_RVA, 0x800, 0x800, 0, 0, 0, 0, 0xC0000040)

    pe[0x200:0x200 + len(c.buf)] = c.buf
    pe[0x800:0x800 + len(data)] = data
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(pe))
    print(f"Built {out_path}: {len(pe)} bytes (code={len(c.buf)}, data={len(data)}, imports={sum(len(f) for _, f in modules)})")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: build_phase19_pe64.py <output.exe>")
    build(Path(sys.argv[1]))
