#!/usr/bin/env python3
"""Generate or check kernel/process/phase18_stubs.hpp from scripts/phase18_stubs.S."""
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


def reject_object_relocations(obj):
    if obj.startswith(b"\x7fELF"):
        if len(obj) < 64 or obj[4] != 2 or obj[5] != 1:
            raise SystemExit("Unsupported ELF object format")
        shoff = struct.unpack_from("<Q", obj, 40)[0]
        entsize, count = struct.unpack_from("<HH", obj, 58)
        if entsize < 64 or shoff > len(obj) or count > (len(obj) - shoff) // entsize:
            raise SystemExit("Malformed ELF section table")
        for i in range(count):
            sec = shoff + i * entsize
            kind = struct.unpack_from("<I", obj, sec + 4)[0]
            size = struct.unpack_from("<Q", obj, sec + 32)[0]
            if kind in (4, 9) and size:
                raise SystemExit("Unresolved assembly relocations")
        return
    if len(obj) >= 20 and struct.unpack_from("<H", obj, 0)[0] == 0x8664:
        section_count = struct.unpack_from("<H", obj, 2)[0]
        optional_size = struct.unpack_from("<H", obj, 16)[0]
        section_table = 20 + optional_size
        if section_table > len(obj) or section_count > (len(obj) - section_table) // 40:
            raise SystemExit("Malformed COFF section table")
        for i in range(section_count):
            sec = section_table + i * 40
            reloc_count = struct.unpack_from("<H", obj, sec + 32)[0]
            characteristics = struct.unpack_from("<I", obj, sec + 36)[0]
            if reloc_count or characteristics & 0x01000000:
                raise SystemExit("Unresolved assembly relocations")
        return
    raise SystemExit("Unsupported assembler object format")


def main():
    check = len(sys.argv) == 3 and sys.argv[1] == "--check"
    if len(sys.argv) != 2 and not check:
        raise SystemExit("Usage: generate_phase18_pe64.py [--check] <output_hpp>")
    output_hpp = Path(sys.argv[-1])
    as_path = find_tool("as")
    objcopy_path = find_tool("objcopy")
    src = Path("scripts/phase18_stubs.S")
    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "p18.o"
        bin_path = Path(td) / "p18.bin"
        subprocess.check_call([as_path, "--64", str(src), "-o", str(obj_path)])
        reject_object_relocations(obj_path.read_bytes())
        subprocess.check_call([objcopy_path, "-O", "binary", "-j", ".text",
                               str(obj_path), str(bin_path)])
        data = bin_path.read_bytes()
    if len(data) != 4096:
        raise SystemExit(f"Unexpected phase18_stubs .text size: {len(data)} (expected 4096)")
    if check:
        actual = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})\b",
                                                      output_hpp.read_text()))
        if actual != data:
            raise SystemExit("Stale Phase 18 stub header")
        print("PASS: all 4096 production Phase 18 bytes match")
        return 0
    lines = []
    for i in range(0, 4096, 16):
        lines.append("    " + ", ".join(f"0x{b:02x}" for b in data[i:i + 16]))
    content = (
        "#pragma once\n"
        "#include <stdint.h>\n\n"
        "namespace Process {\n"
        "namespace WinAPI {\n"
        "static constexpr uint8_t phase18_stubs[4096] = {\n"
        + ",\n".join(lines)
        + "\n};\n"
        "}}\n"
    )
    output_hpp.parent.mkdir(parents=True, exist_ok=True)
    output_hpp.write_text(content, newline="\n")
    print(f"Generated {output_hpp} (4096 bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
