#!/usr/bin/env python3
"""Ensure PE32+ import address tables reside in writable, non-executable sections.

GNU/MinGW linkers can merge .idata into a read-only output section. HeartOS
resolves imports while loading the image, so FirstThunk storage must be writable.
This narrowly changes IMAGE_SCN_MEM_WRITE on sections containing IAT slots; it
never adds execute permission and rejects an IAT in an executable section.
"""
from __future__ import annotations

import argparse
import pathlib
import struct

IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_DIRECTORY_ENTRY_IMPORT = 1


def _u16(data: bytearray, off: int) -> int:
    return struct.unpack_from('<H', data, off)[0]


def _u32(data: bytearray, off: int) -> int:
    return struct.unpack_from('<I', data, off)[0]


def _rva_offset(data: bytearray, sections, rva: int, size: int):
    matches = []
    for section in sections:
        name, va, vsize, raw_size, raw_off, chars, header = section
        span = max(vsize, raw_size)
        if va <= rva and size <= span - (rva - va):
            delta = rva - va
            if delta <= raw_size and size <= raw_size - delta:
                matches.append((section, raw_off + delta))
    if len(matches) != 1:
        raise ValueError(f'IAT/import RVA 0x{rva:x} is unmapped or ambiguous')
    return matches[0]


def normalize_iat_permissions(path: pathlib.Path) -> int:
    data = bytearray(path.read_bytes())
    if len(data) < 0x40 or data[:2] != b'MZ':
        raise ValueError('not a PE image (missing MZ)')
    pe = _u32(data, 0x3c)
    if pe + 24 > len(data) or data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('invalid PE signature')
    coff = pe + 4
    count = _u16(data, coff + 2)
    opt_size = _u16(data, coff + 16)
    opt = coff + 20
    if opt_size < 68:
        raise ValueError('truncated PE32+ optional header (missing checksum)')
    if _u16(data, opt) != 0x20b:
        raise ValueError('fixture must be PE32+')
    if count == 0 or count > 96 or opt + opt_size > len(data):
        raise ValueError('invalid PE section/optional header bounds')
    if opt_size < 112 + (IMAGE_DIRECTORY_ENTRY_IMPORT + 1) * 8:
        raise ValueError('PE optional header has no import directory entry')
    import_rva, import_size = struct.unpack_from('<II', data, opt + 112 + 8 * IMAGE_DIRECTORY_ENTRY_IMPORT)
    if not import_rva or import_size < 20:
        raise ValueError('fixture has no import descriptor table')
    section_table = opt + opt_size
    if section_table + count * 40 > len(data):
        raise ValueError('truncated PE section table')
    sections = []
    for i in range(count):
        h = section_table + i * 40
        vsize, va, raw_size, raw_off = struct.unpack_from('<IIII', data, h + 8)
        chars = _u32(data, h + 36)
        sections.append((bytes(data[h:h + 8]).rstrip(b'\0').decode('ascii', 'replace'),
                         va, vsize, raw_size, raw_off, chars, h))

    _, desc_off = _rva_offset(data, sections, import_rva, min(import_size, 20))
    touched = set()
    max_desc = min(import_size // 20, 4096)
    terminated = False
    for index in range(max_desc):
        off = desc_off + index * 20
        if off + 20 > len(data):
            raise ValueError('truncated import descriptor table')
        original, timestamp, forwarder, name_rva, first_thunk = struct.unpack_from('<IIIII', data, off)
        if not (original or timestamp or forwarder or name_rva or first_thunk):
            terminated = True
            break
        if not first_thunk:
            raise ValueError('import descriptor has no FirstThunk/IAT')
        for slot in range(65536):
            slot_rva = first_thunk + slot * 8
            section, slot_off = _rva_offset(data, sections, slot_rva, 8)
            value = struct.unpack_from('<Q', data, slot_off)[0]
            if section[5] & IMAGE_SCN_MEM_EXECUTE:
                raise ValueError(f'IAT in executable section {section[0]} violates W^X')
            touched.add(section[6])
            if value == 0:
                break
        else:
            raise ValueError('unterminated IAT thunk array')
    if not terminated:
        raise ValueError('unterminated import descriptor table')
    if not touched:
        raise ValueError('no IAT slots found')

    changed = 0
    for section in sections:
        if section[6] in touched and not (section[5] & IMAGE_SCN_MEM_WRITE):
            struct.pack_into('<I', data, section[6] + 36,
                             section[5] | IMAGE_SCN_MEM_WRITE)
            changed += 1
    # PE/COFF timestamp and OptionalHeader.CheckSum are linker-generated
    # metadata, not runtime inputs for these fixtures. Normalize both after
    # linking so independent builds are byte-identical. Keep this in the same
    # pass as IAT permissions so the final bytes are checked/written together.
    timestamp_off = coff + 4
    checksum_off = opt + 64
    metadata_changed = (_u32(data, timestamp_off) != 0 or
                        _u32(data, checksum_off) != 0)
    struct.pack_into('<I', data, timestamp_off, 0)
    struct.pack_into('<I', data, checksum_off, 0)

    if changed or metadata_changed:
        path.write_bytes(data)
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pe', type=pathlib.Path)
    args = parser.parse_args()
    try:
        changed = normalize_iat_permissions(args.pe)
    except (OSError, ValueError, struct.error) as exc:
        parser.error(str(exc))
    print(f'PASS: PE IAT sections writable and non-executable (updated {changed})')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
