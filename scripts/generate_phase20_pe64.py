#!/usr/bin/env python3
"""Generate or check kernel/process/phase20_stubs.hpp from Phase 20 USER32/GDI32 assembly."""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def find_tool(name):
    path = shutil.which(name)
    if path:
        return path
    for ext in (".exe", ""):
        alt = shutil.which(os.path.splitext(name)[0] + ext)
        if alt:
            return alt
    raise SystemExit(f"Error: required tool '{name}' not found in PATH")


def reject_relocations(obj):
    if obj.startswith(b"\x7fELF"):
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        entsize, count = struct.unpack_from("<HH", obj, 58)
        for i in range(count):
            sec = shoff + i * entsize
            kind = struct.unpack_from("<I", obj, sec + 4)[0]
            size = struct.unpack_from("<Q", obj, sec + 32)[0]
            if kind in (4, 9) and size:
                raise SystemExit("Unresolved ELF relocations in Phase 20 stubs")
        return
    if len(obj) >= 20 and struct.unpack_from("<H", obj, 0)[0] == 0x8664:
        sc = struct.unpack_from("<H", obj, 2)[0]
        optsz = struct.unpack_from("<H", obj, 16)[0]
        st = 20 + optsz
        for i in range(sc):
            sec = st + i * 40
            rc = struct.unpack_from("<H", obj, sec + 32)[0]
            ch = struct.unpack_from("<I", obj, sec + 36)[0]
            if rc or (ch & 0x01000000):
                raise SystemExit("Unresolved COFF relocations in Phase 20 stubs")
        return
    raise SystemExit("Unsupported object format")


def assemble_page(as_path, objcopy_path, src):
    with tempfile.TemporaryDirectory() as td:
        o = Path(td) / "p20.o"
        b = Path(td) / "p20.bin"
        subprocess.check_call([as_path, "--64", str(src), "-o", str(o)])
        reject_relocations(o.read_bytes())
        subprocess.check_call([objcopy_path, "-O", "binary", "-j", ".text", str(o), str(b)])
        data = b.read_bytes()
    if len(data) != 4096:
        raise SystemExit(f"{src}: unexpected size {len(data)} (expected 4096)")
    return data


def fmt_array(name, data):
    lines = []
    for i in range(0, 4096, 16):
        lines.append("    " + ", ".join(f"0x{b:02x}" for b in data[i:i + 16]))
    return f"static constexpr uint8_t {name}[4096] = {{\n" + ",\n".join(lines) + "\n};\n"


def main():
    check = len(sys.argv) == 3 and sys.argv[1] == "--check"
    if len(sys.argv) != 2 and not check:
        raise SystemExit("Usage: generate_phase20_pe64.py [--check] <output_hpp>")
    out = Path(sys.argv[-1])
    as_path = find_tool("as")
    objcopy_path = find_tool("objcopy")
    u32 = assemble_page(as_path, objcopy_path, Path("scripts/phase20_user32_stubs.S"))
    g32 = assemble_page(as_path, objcopy_path, Path("scripts/phase20_gdi32_stubs.S"))
    combined = u32 + g32
    if check:
        actual = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})\b", out.read_text()))
        if actual != combined:
            raise SystemExit("Stale Phase 20 stub header")
        print("PASS: all 8192 production Phase 20 bytes match (USER32 4096 + GDI32 4096)")
        return 0
    content = (
        "#pragma once\n"
        "#include <stdint.h>\n\n"
        "namespace Process {\n"
        "namespace WinAPI {\n"
        + fmt_array("phase20_user32_stubs", u32)
        + "\n"
        + fmt_array("phase20_gdi32_stubs", g32)
        + "}}\n"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, newline="\n")
    print(f"Generated {out} (USER32 4096 + GDI32 4096 bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
