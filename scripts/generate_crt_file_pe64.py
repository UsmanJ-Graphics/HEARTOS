#!/usr/bin/env python3
"""Generate or check the full CRT extension at page offsets 0x800–0xFFF."""
import os
import sys
import shutil
import subprocess
import tempfile
import re
import struct
from pathlib import Path


def find_tool(tool_name, allowed_paths=None):
    """Find a tool in the system PATH or allowed custom paths.

    Args:
        tool_name: Name of the executable to find.
        allowed_paths: Optional list of absolute paths that are permitted.

    Returns:
        Full path to the tool if found, otherwise raises SystemExit.

    Raises:
        SystemExit: If the tool is not found or not in allowed_paths.
    """
    # First, try the system PATH (supports both 'as' and 'as.exe')
    tool_path = shutil.which(tool_name)
    if tool_path is not None:
        return tool_path

    # If allowed_paths are specified, check those
    if allowed_paths:
        for path in allowed_paths:
            full_path = os.path.join(path, tool_name)
            if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
                return full_path

    # Try alternate extensions (.exe on Windows)
    base_name = os.path.splitext(tool_name)[0]
    for ext in ('.exe', '', '.cmd'):
        alt = base_name + ext
        tool_path = shutil.which(alt)
        if tool_path is not None:
            return tool_path

    # If allowed_paths are specified, check those with alternate extensions
    if allowed_paths:
        for path in allowed_paths:
            full_path = os.path.join(path, tool_name)
            if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
                return full_path
            base_name = os.path.splitext(tool_name)[0]
            for ext in ('.exe', '', '.cmd'):
                alt = base_name + ext
                full_alt = os.path.join(path, alt)
                if os.path.isfile(full_alt) and os.access(full_alt, os.X_OK):
                    return full_alt

    # Tool not found
    print(f"Error: required tool '{tool_name}' not found in PATH or allowed paths.",
          file=sys.stderr)
    print(f"  Searched PATH, and allowed paths: {allowed_paths}",
          file=sys.stderr)
    sys.exit(1)


ORG_MAP = {
    'fopen': 0x800,
    'fdopen': 0xb2c,
    'fclose': 0x920,
    'fread': 0x980,
    'fwrite': 0x990,
    'fseek': 0xb60,
    'ftell': 0xbe0,
    'lseeki64': 0xfa8,
}


def reject_object_relocations(obj):
    """Reject unresolved relocations in ELF64 or x86-64 COFF assembler output."""
    if obj.startswith(b"\x7fELF"):
        if len(obj) < 64 or obj[4] != 2 or obj[5] != 1:
            raise SystemExit("Unsupported ELF object format")
        shoff = struct.unpack_from('<Q', obj, 40)[0]
        entsize, count = struct.unpack_from('<HH', obj, 58)
        if entsize < 64 or shoff > len(obj) or count > (len(obj) - shoff) // entsize:
            raise SystemExit("Malformed ELF section table")
        for i in range(count):
            section = shoff + i * entsize
            kind = struct.unpack_from('<I', obj, section + 4)[0]
            size = struct.unpack_from('<Q', obj, section + 32)[0]
            if kind in (4, 9) and size:
                raise SystemExit("Unresolved assembly relocations")
        return

    # GNU as targeting MinGW emits COFF rather than ELF on Windows.
    if len(obj) >= 20 and struct.unpack_from('<H', obj, 0)[0] == 0x8664:
        section_count = struct.unpack_from('<H', obj, 2)[0]
        optional_size = struct.unpack_from('<H', obj, 16)[0]
        section_table = 20 + optional_size
        if section_table > len(obj) or section_count > (len(obj) - section_table) // 40:
            raise SystemExit("Malformed COFF section table")
        for i in range(section_count):
            section = section_table + i * 40
            relocation_count = struct.unpack_from('<H', obj, section + 32)[0]
            characteristics = struct.unpack_from('<I', obj, section + 36)[0]
            # IMAGE_SCN_LNK_NRELOC_OVFL means the true count is stored in
            # an overflow relocation record; any relocation is forbidden here.
            if relocation_count or characteristics & 0x01000000:
                raise SystemExit("Unresolved assembly relocations")
        return

    raise SystemExit("Unsupported assembler object format")


def main():
    check = len(sys.argv) == 3 and sys.argv[1] == "--check"
    if len(sys.argv) != 2 and not check:
        print("Usage: python3 generate_crt_file_pe64.py <output_hpp_path>",
              file=sys.stderr)
        sys.exit(1)

    output_hpp = sys.argv[-1]

    # ---- 1. Locate required tools ----
    # Prefer tools from PATH; allow overriding via ALLOWED_TOOL_PATHS env var
    # as space-separated "name=path" pairs, e.g. "as.exe=C:/msys64/ucrt64/bin/as.exe".
    allowed_paths = None
    env_paths = os.environ.get('ALLOWED_TOOL_PATHS', '')
    if env_paths:
        allowed_paths = []
        for pair in env_paths.split():
            if '=' in pair:
                name, path = pair.split('=', 1)
                allowed_paths.append(path)

    as_path = find_tool('as', allowed_paths=allowed_paths)
    objcopy_path = find_tool('objcopy', allowed_paths=allowed_paths)

    # ---- 2. Assemble the CRT file stubs ----
    src_asm = os.path.join(os.getcwd(), "scripts", "crt_file_stubs.S")
    tmp = tempfile.TemporaryDirectory()
    obj_o = os.path.join(tmp.name, "stubs.o")
    bin_bin = os.path.join(tmp.name, "stubs.bin")

    result = subprocess.run(
        [as_path, '--64', src_asm, '-o', obj_o],
        capture_output=True, text=True)
    if result.returncode != 0:
        print("Assembly failed:", result.stderr, file=sys.stderr)
        sys.exit(1)

    result = subprocess.run(
        [objcopy_path, '-O', 'binary', '-j', '.text',
         obj_o, bin_bin],
        capture_output=True, text=True)
    if result.returncode != 0:
        print("Objcopy failed:", result.stderr, file=sys.stderr)
        sys.exit(1)

    # Reject unresolved object relocations before extracting executable bytes.
    obj = Path(obj_o).read_bytes()
    reject_object_relocations(obj)

    # ---- 3. Read the binary ----
    with open(bin_bin, "rb") as f:
        data = f.read()
    if not 0xb2c < len(data) <= 4096:
        raise SystemExit("Unexpected production .text size")
    text_slice = data.ljust(4096, b"\0")[0x800:0x1000]
    if text_slice[0x32c] != 0x89:
        raise SystemExit("Unexpected _fdopen entry byte")
    if check:
        actual = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})\b", Path(output_hpp).read_text()))
        if actual != text_slice:
            raise SystemExit("Stale CRT file stub header")
        print("PASS: all 2048 production CRT bytes match")
        return 0

    # ---- 5. Write the header file ----
    # Generate valid C++: constexpr uint8_t crt_file_stubs[2048]
    # with hex initialisers inside namespace Process { namespace WinAPI { ... } }.

    hex_lines = []
    for i in range(0, 2048, 16):
        chunk = text_slice[i:i+16]
        hex_parts = [f"0x{b:02x}" for b in chunk]
        line = "    " + ", ".join(hex_parts)
        hex_lines.append(line)

    content = "#pragma once\n"
    content += "#include <stdint.h>\n"
    content += "\n"
    content += "namespace Process {\n"
    content += "namespace WinAPI {\n"
    content += "static constexpr uint8_t crt_file_stubs[2048] = {\n"
    content += ",\n".join(hex_lines)
    content += "\n"
    content += "};\n"
    content += "}}\n"

    # Ensure output directory exists
    out_dir = os.path.dirname(output_hpp)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with open(output_hpp, "w") as f:
        f.write(content)

    print(f"Generated {output_hpp} (2048 bytes)")

    # ---- 6. Verification: _fdopen at VA 0xb2c -> header index 812 -> byte 0x89 ----
    fdopen_va = 0xb2c
    header_idx = fdopen_va - 0x800  # = 812
    byte_val = text_slice[header_idx]  # should be 0x89
    print(f"  _fdopen at header index {header_idx} (VA 0x{fdopen_va:x}): 0x{byte_val:02x}")
    if byte_val == 0x89:
        print("  MATCH: Header correctly reflects assembly code")
    else:
        print(f"  MISMATCH: Expected 0x89, got 0x{byte_val:02x}")

    # Also verify the filelengthi64 at VA 0x7d0 - this is BEFORE 0x800,
    # so it's outside the header range (as expected from the original design)
    fl_va = 0x7d0
    if fl_va < 0x800:
        print(f"  filelengthi64 at VA 0x{fl_va:x} is BEFORE header base VA 0x800 (as expected)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
