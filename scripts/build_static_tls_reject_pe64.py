#!/usr/bin/env python3
"""Deterministic PE32+ static TLS preflight negative fixture; no host execution."""
import pathlib
import struct
import sys


def build(path: pathlib.Path) -> None:
    out = bytearray(0x600)
    pe = 0x80
    opt = pe + 24
    sections = opt + 0xF0
    base = 0x140000000
    out[:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe)
    struct.pack_into("<IHHIIIHH", out, pe, 0x4550, 0x8664, 2,
                     0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", out, opt, 0x20B)
    struct.pack_into("<II", out, opt + 4, 0x200, 0x200)
    struct.pack_into("<IIQ", out, opt + 16, 0x1000, 0x1000, base)
    struct.pack_into("<II", out, opt + 32, 0x1000, 0x200)
    struct.pack_into("<HH", out, opt + 40, 6, 0)
    struct.pack_into("<HH", out, opt + 48, 6, 0)
    struct.pack_into("<II", out, opt + 56, 0x3000, 0x200)
    struct.pack_into("<H", out, opt + 68, 3)
    struct.pack_into("<I", out, opt + 108, 16)
    struct.pack_into("<II", out, opt + 112 + 9 * 8, 0x2000, 40)
    for off, name, rva, raw, flags in (
        (sections, b".text", 0x1000, 0x200, 0x60000020),
        (sections + 40, b".data", 0x2000, 0x400, 0xC0000040),
    ):
        out[off:off + len(name)] = name
        struct.pack_into("<IIII", out, off + 8, 0x200, rva, 0x200, raw)
        struct.pack_into("<I", out, off + 36, flags)
    # If rejection regresses, this harmless entry returns zero. The callback
    # also only returns. Neither should execute in this increment.
    out[0x200:0x203] = b"\x31\xc0\xc3"
    out[0x210] = 0xC3
    struct.pack_into("<QQQQII", out, 0x400, base + 0x2040, base + 0x2048,
                     base + 0x2050, base + 0x2058, 8, 0)
    out[0x440:0x448] = b"TLSprobe"
    struct.pack_into("<QQ", out, 0x458, base + 0x1010, 0)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(out)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: build_static_tls_reject_pe64.py OUTPUT.EXE")
    build(pathlib.Path(sys.argv[1]))
