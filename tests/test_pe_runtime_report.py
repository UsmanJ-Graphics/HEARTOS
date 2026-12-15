#!/usr/bin/env python3
"""Independent, deterministic tests of the optional read-only PE metadata report."""
import pathlib
import struct
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import pe_import_report as report
import build_terminate_process_pe64 as fixture


class RuntimeReportTest(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'test.exe'
            fixture.build(path)
            self.data = bytearray(path.read_bytes())
        self.opt = 0x98
        self.base = 0x140000000

    def directory(self, index, rva, size):
        struct.pack_into('<II', self.data, self.opt + 112 + index * 8, rva, size)

    def with_metadata(self):
        self.directory(9, 0x2300, 40)
        struct.pack_into('<QQQQII', self.data, 0xb00,
                         self.base + 0x2328, self.base + 0x2330,
                         self.base + 0x2338, self.base + 0x2340, 4, 0)
        struct.pack_into('<QQQ', self.data, 0xb40,
                         self.base + 0x1000, self.base + 0x1010, 0)
        self.directory(3, 0x2380, 24)
        struct.pack_into('<IIIIII', self.data, 0xb80,
                         0x1000, 0x1010, 0x23a0, 0x1010, 0x1020, 0x23a4)
        self.data[0xba0:0xba8] = bytes([1, 0, 0, 0, 9, 0, 0, 0])

    def parse(self):
        return report.parse_bytes(self.data, runtime=True)

    def test_opt_in_preserves_imports(self):
        original = report.parse_bytes(self.data)
        self.assertNotIn('runtime', original)
        enhanced = self.parse()
        runtime = enhanced.pop('runtime')
        self.assertEqual(original, enhanced)
        self.assertIsNone(runtime['tls'])
        self.assertIsNone(runtime['exception'])
        self.assertEqual(runtime['subsystem'], 3)
        self.assertEqual(runtime['entry_va'], self.base + 0x1000)
        self.assertEqual(len(runtime['sections']), 2)

    def test_tls_and_unwind_inventory(self):
        self.with_metadata()
        before = bytes(self.data)
        runtime = self.parse()['runtime']
        self.assertEqual(runtime['tls']['template_size'], 8)
        self.assertEqual(runtime['tls']['zero_fill_size'], 4)
        self.assertEqual(runtime['tls']['callback_vas'],
                         [self.base + 0x1000, self.base + 0x1010])
        self.assertEqual(runtime['exception']['runtime_function_count'], 2)
        self.assertEqual(runtime['exception']['unwind_versions'], {1: 2})
        self.assertEqual(runtime['exception']['unwind_flags'], {0: 1, 1: 1})
        self.assertEqual(bytes(self.data), before)

    def test_short_tls(self):
        self.with_metadata()
        self.directory(9, 0x2300, 39)
        with self.assertRaisesRegex(report.PEFormatError, 'shorter'):
            self.parse()

    def test_reversed_template(self):
        self.with_metadata()
        struct.pack_into('<Q', self.data, 0xb08, self.base + 0x2320)
        with self.assertRaisesRegex(report.PEFormatError, 'template VA range'):
            self.parse()

    def test_out_of_image_callback(self):
        self.with_metadata()
        struct.pack_into('<Q', self.data, 0xb40, self.base + 0x3000)
        with self.assertRaisesRegex(report.PEFormatError, 'callback target'):
            self.parse()

    def test_unterminated_callbacks(self):
        self.with_metadata()
        struct.pack_into('<Q', self.data, 0xb18, self.base + 0x25f8)
        struct.pack_into('<Q', self.data, 0xdf8, self.base + 0x1000)
        with self.assertRaisesRegex(report.PEFormatError, 'callback entry'):
            self.parse()

    def test_bad_exception_size(self):
        self.with_metadata()
        self.directory(3, 0x2380, 23)
        with self.assertRaisesRegex(report.PEFormatError, 'multiple of 12'):
            self.parse()

    def test_bad_unwind_rva(self):
        self.with_metadata()
        struct.pack_into('<I', self.data, 0xb88, 0x3000)
        with self.assertRaisesRegex(report.PEFormatError, 'unwind RVA'):
            self.parse()

    def test_file_read_only_and_deterministic(self):
        self.with_metadata()
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / 'fixture.exe'
            path.write_bytes(self.data)
            self.assertEqual(report.parse_file(path, runtime=True), self.parse())
            self.assertEqual(report.parse_file(path, runtime=True), self.parse())
            self.assertEqual(path.read_bytes(), self.data)


if __name__ == '__main__':
    unittest.main(verbosity=2)
