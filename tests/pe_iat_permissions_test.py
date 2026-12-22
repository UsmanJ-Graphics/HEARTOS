#!/usr/bin/env python3
"""Synthetic PE tests for narrow writable-IAT normalization."""
import pathlib
import struct
import tempfile
import unittest
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from scripts.pe_iat_permissions import (
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, normalize_iat_permissions,
)


def make_pe(section_flags):
    data = bytearray(0x600)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, 0x8664, 1, 0x65ABCDEF, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into('<H', data, opt, 0x20B)
    struct.pack_into('<I', data, opt + 64, 0x12345678)
    struct.pack_into('<I', data, opt + 60, 0x200)
    struct.pack_into('<I', data, opt + 108, 16)
    struct.pack_into('<II', data, opt + 112 + 8, 0x1000, 40)
    sh = opt + 0xF0
    data[sh:sh + 8] = b'.rdata\0\0'
    struct.pack_into('<IIII', data, sh + 8, 0x400, 0x1000, 0x400, 0x200)
    struct.pack_into('<I', data, sh + 36, section_flags)
    # Import descriptor: OriginalFirstThunk=0, Name=0x1080, FirstThunk=0x1040.
    struct.pack_into('<IIIII', data, 0x200, 0, 0, 0, 0x1080, 0x1040)
    # Null descriptor follows at 0x214.
    struct.pack_into('<QQ', data, 0x240, 0x1090, 0)
    return data


class IatPermissionsTest(unittest.TestCase):
    def test_readonly_iat_section_becomes_writable_non_executable(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'fixture.exe'
            path.write_bytes(make_pe(0x40000040))
            self.assertEqual(normalize_iat_permissions(path), 1)
            flags = struct.unpack_from('<I', path.read_bytes(), 0x188 + 36)[0]
            self.assertTrue(flags & IMAGE_SCN_MEM_WRITE)
            self.assertFalse(flags & IMAGE_SCN_MEM_EXECUTE)
            self.assertEqual(normalize_iat_permissions(path), 0)

    def test_timestamp_and_checksum_are_zeroed_idempotently(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'fixture.exe'
            path.write_bytes(make_pe(0x40000040))
            original = path.read_bytes()
            self.assertNotEqual(struct.unpack_from('<I', original, 0x88)[0], 0)
            self.assertNotEqual(struct.unpack_from('<I', original, 0x98 + 64)[0], 0)

            normalize_iat_permissions(path)
            normalized = path.read_bytes()
            self.assertEqual(struct.unpack_from('<I', normalized, 0x88)[0], 0)
            self.assertEqual(struct.unpack_from('<I', normalized, 0x98 + 64)[0], 0)
            # Only timestamp, checksum, and the IAT section characteristics
            # may change; code, imports, relocations, and other headers remain.
            allowed = set(range(0x88, 0x8C)) | set(range(0x98 + 64, 0x98 + 68))
            allowed |= set(range(0x188 + 36, 0x188 + 40))
            changed = {i for i, (a, b) in enumerate(zip(original, normalized)) if a != b}
            self.assertTrue(changed.issubset(allowed), sorted(changed - allowed))

            # A second pass must not alter any byte.
            self.assertEqual(normalize_iat_permissions(path), 0)
            self.assertEqual(path.read_bytes(), normalized)

    def test_executable_iat_section_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'fixture.exe'
            path.write_bytes(make_pe(0x60000020))
            with self.assertRaisesRegex(ValueError, 'violates W\\^X'):
                normalize_iat_permissions(path)


if __name__ == '__main__':
    unittest.main()
