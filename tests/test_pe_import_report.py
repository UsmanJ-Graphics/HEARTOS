"""Standard-library tests for the read-only PE import report parser."""

import json
import io
import struct
import unittest
from contextlib import redirect_stdout

from scripts.pe_import_report import (
    IMAGE_FILE_MACHINE_AMD64,
    MAX_FILE_SIZE,
    PEFormatError,
    UnsupportedPE,
    parse_bytes,
    parse_file,
    main,
)


FILE_SIZE = 0x600
PE_OFFSET = 0x80
OPTIONAL_OFFSET = PE_OFFSET + 24
SECTION_TABLE = OPTIONAL_OFFSET + 0xF0
RAW_OFFSET = 0x200
SECTION_RVA = 0x1000


def rva_to_offset(rva):
    return RAW_OFFSET + rva - SECTION_RVA


def build_pe(import_specs=(), machine=IMAGE_FILE_MACHINE_AMD64,
             optional_magic=0x20B, delay_directory=None):
    """Build a small PE32+ fixture with one raw-backed section."""
    data = bytearray(FILE_SIZE)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, PE_OFFSET)
    data[PE_OFFSET:PE_OFFSET + 4] = b"PE\0\0"
    coff = PE_OFFSET + 4
    struct.pack_into("<HHIIIHH", data, coff, machine, 1, 0, 0, 0, 0xF0, 0x0022)

    opt = OPTIONAL_OFFSET
    struct.pack_into("<H", data, opt, optional_magic)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<I", data, opt + 60, 0x200)
    struct.pack_into("<I", data, opt + 108, 16)
    if import_specs:
        descriptors = (len(import_specs) + 1) * 20
        struct.pack_into("<II", data, opt + 112 + 8, 0x1000, descriptors)
    if delay_directory:
        struct.pack_into("<II", data, opt + 112 + 13 * 8,
                         delay_directory[0], delay_directory[1])

    section = SECTION_TABLE
    data[section:section + 6] = b".rdata"
    struct.pack_into("<IIII", data, section + 8, 0x400, SECTION_RVA, 0x400,
                     RAW_OFFSET)

    next_dll_name = 0x1040
    next_thunk = 0x1080
    next_by_name = 0x1180
    for index, spec in enumerate(import_specs):
        desc_rva = SECTION_RVA + index * 20
        desc = rva_to_offset(desc_rva)
        dll_rva = next_dll_name
        dll_data = spec["dll"].encode("ascii") + b"\0"
        data[rva_to_offset(dll_rva):rva_to_offset(dll_rva) + len(dll_data)] = dll_data
        next_dll_name += len(dll_data) + 1

        thunk_rva = next_thunk
        next_thunk += 0x20
        struct.pack_into("<IIIII", data, desc, thunk_rva, 0, 0, dll_rva,
                         thunk_rva + 0x10)
        for thunk_index, item in enumerate(spec.get("imports", [])):
            if "ordinal" in item:
                value = (1 << 63) | item["ordinal"]
            else:
                value = next_by_name
                name_bytes = item["name"].encode("ascii") + b"\0"
                file_pos = rva_to_offset(next_by_name)
                struct.pack_into("<H", data, file_pos, item.get("hint", 0))
                data[file_pos + 2:file_pos + 2 + len(name_bytes)] = name_bytes
                next_by_name += 2 + len(name_bytes) + 1
            struct.pack_into("<Q", data, rva_to_offset(thunk_rva) + thunk_index * 8,
                             value)
        # Zero-initialized next thunk is the required terminator.
    return data


class PEImportReportTests(unittest.TestCase):
    def test_names_preserve_order_and_group_by_dll(self):
        report = parse_bytes(build_pe([
            {"dll": "KERNEL32.dll", "imports": [
                {"name": "WriteFile", "hint": 4}, {"name": "ExitProcess", "hint": 2}
            ]},
            {"dll": "USER32.dll", "imports": [{"name": "MessageBoxA", "hint": 1}]},
        ]))
        self.assertEqual(report["status"], "ok")
        self.assertEqual([dll["dll"] for dll in report["imports"]],
                         ["KERNEL32.dll", "USER32.dll"])
        self.assertEqual([entry["name"] for entry in report["imports"][0]["imports"]],
                         ["WriteFile", "ExitProcess"])
        self.assertIn("does not imply HeartOS supports", report["support_note"])

    def test_text_and_json_cli_outputs(self):
        report = parse_bytes(build_pe([
            {"dll": "KERNEL32.dll", "imports": [{"ordinal": 12}]}
        ]))
        from scripts.pe_import_report import text_report

        text = text_report(report)
        self.assertIn("KERNEL32.dll", text)
        self.assertIn("ordinal #12", text)
        self.assertIn("not a statement of HeartOS API support", text)

        # JSON is also produced through the CLI for automation consumers.
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp_dir:
            sample = Path(temp_dir) / "sample.exe"
            sample.write_bytes(build_pe())
            output = io.StringIO()
            with redirect_stdout(output):
                result = main(["--json", str(sample)])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "ok")

    def test_ordinal_imports_are_reported(self):
        report = parse_bytes(build_pe([
            {"dll": "ORDINALS.dll", "imports": [{"ordinal": 7}, {"ordinal": 65535}]}
        ]))
        self.assertEqual(report["imports"][0]["imports"],
                         [{"ordinal": 7}, {"ordinal": 65535}])

    def test_import_directory_may_cover_section_with_trailing_partial_bytes(self):
        data = build_pe([{
            "dll": "KERNEL32.dll",
            "imports": [{"name": "ExitProcess"}],
        }])
        # The import directory can describe a containing .idata range, rather
        # than only the 20-byte descriptor array. It still must contain a full
        # null descriptor before the bounded range ends.
        struct.pack_into("<I", data, OPTIONAL_OFFSET + 112 + 8 + 4, 41)

        report = parse_bytes(data)

        self.assertEqual(report["imports"][0]["dll"], "KERNEL32.dll")
        self.assertEqual(report["imports"][0]["imports"][0]["name"],
                         "ExitProcess")

    def test_import_directory_partial_tail_does_not_replace_required_terminator(self):
        data = build_pe([{
            "dll": "KERNEL32.dll",
            "imports": [{"name": "ExitProcess"}],
        }])
        # Only the first (non-null) descriptor fits completely; the partial
        # bytes cannot count as a null descriptor.
        struct.pack_into("<I", data, OPTIONAL_OFFSET + 112 + 8 + 4, 39)

        with self.assertRaisesRegex(PEFormatError, "lacks a null terminator"):
            parse_bytes(data)

    def test_no_import_directory_is_empty_and_delay_directory_is_parsed(self):
        report = parse_bytes(build_pe(delay_directory=(0x1080, 32)))
        self.assertEqual(report["imports"], [])
        self.assertEqual(report["delay_load_imports"]["status"], "parsed")
        self.assertTrue(report["delay_load_imports"]["directory_present"])
        self.assertEqual(report["delay_load_imports"]["imports"], [])

    def test_delay_load_names_and_ordinals_preserve_order(self):
        data = build_pe(delay_directory=(0x1000, 64))
        descriptor = rva_to_offset(0x1000)
        struct.pack_into("<IIIIIIII", data, descriptor,
                         1, 0x1040, 0, 0x1080, 0x10A0, 0, 0, 0)
        dll = b"KERNEL32.dll\0"
        data[rva_to_offset(0x1040):rva_to_offset(0x1040) + len(dll)] = dll
        name_rva = 0x1100
        struct.pack_into("<H", data, rva_to_offset(name_rva), 9)
        name = b"GetTickCount64\0"
        name_offset = rva_to_offset(name_rva) + 2
        data[name_offset:name_offset + len(name)] = name
        thunk_table = rva_to_offset(0x10A0)
        struct.pack_into("<QQQ", data, thunk_table,
                         name_rva, (1 << 63) | 12, 0)

        report = parse_bytes(data)

        self.assertEqual(report["delay_load_imports"]["status"], "parsed")
        self.assertEqual(report["delay_load_imports"]["imports"], [{
            "dll": "KERNEL32.dll",
            "imports": [
                {"name": "GetTickCount64", "hint": 9},
                {"ordinal": 12},
            ],
        }])

    def test_legacy_va_based_delay_load_is_explicitly_unsupported(self):
        data = build_pe(delay_directory=(0x1000, 64))
        descriptor = rva_to_offset(0x1000)
        struct.pack_into("<IIIIIIII", data, descriptor,
                         0, 0x1040, 0, 0x1080, 0x10A0, 0, 0, 0)

        report = parse_bytes(data)

        delay = report["delay_load_imports"]
        self.assertEqual(delay["status"], "unsupported")
        self.assertIn("VA-based", delay["message"])
        self.assertEqual(delay["imports"], [])

    def test_delay_load_reserved_attribute_bits_are_rejected(self):
        data = build_pe(delay_directory=(0x1000, 64))
        struct.pack_into("<I", data, rva_to_offset(0x1000), 3)
        with self.assertRaisesRegex(PEFormatError, "reserved bits"):
            parse_bytes(data)

    def test_delay_load_descriptor_must_have_null_terminator(self):
        data = build_pe(delay_directory=(0x1000, 32))
        descriptor = rva_to_offset(0x1000)
        struct.pack_into("<IIIIIIII", data, descriptor,
                         1, 0x1040, 0, 0x1080, 0x10A0, 0, 0, 0)
        dll = b"KERNEL32.dll\0"
        dll_offset = rva_to_offset(0x1040)
        data[dll_offset:dll_offset + len(dll)] = dll
        with self.assertRaisesRegex(PEFormatError, "descriptor table lacks"):
            parse_bytes(data)

    def test_truncated_headers_fail_cleanly(self):
        with self.assertRaises(PEFormatError):
            parse_bytes(b"MZ" + bytes(18))
        with self.assertRaises(PEFormatError):
            parse_bytes(build_pe()[:0x5FF])

    def test_invalid_import_directory_rva_is_rejected(self):
        data = build_pe([{"dll": "A.dll", "imports": []}])
        struct.pack_into("<I", data, OPTIONAL_OFFSET + 112 + 8, 0x90000000)
        with self.assertRaises(PEFormatError):
            parse_bytes(data)

    def test_section_boundary_dll_string_must_terminate_inside_raw_section(self):
        data = build_pe([{"dll": "x", "imports": []}])
        desc = rva_to_offset(SECTION_RVA)
        struct.pack_into("<I", data, desc + 12, 0x13FF)
        data[0x5FF] = ord("X")
        with self.assertRaisesRegex(PEFormatError, "unterminated"):
            parse_bytes(data)

    def test_section_boundary_function_string_must_terminate_inside_raw_section(self):
        data = build_pe([{"dll": "A.dll", "imports": [{"name": "x"}]}])
        thunk = rva_to_offset(0x1080)
        struct.pack_into("<Q", data, thunk, 0x13FA)
        hint_name = rva_to_offset(0x13FA)
        struct.pack_into("<H", data, hint_name, 0)
        data[hint_name + 2:hint_name + 6] = b"ABCD"
        with self.assertRaisesRegex(PEFormatError, "unterminated"):
            parse_bytes(data)

    def test_bad_thunk_rva_is_rejected(self):
        data = build_pe([{"dll": "A.dll", "imports": []}])
        struct.pack_into("<I", data, rva_to_offset(SECTION_RVA), 0x90000000)
        with self.assertRaises(PEFormatError):
            parse_bytes(data)

    def test_pe32_and_other_architectures_are_identified(self):
        with self.assertRaisesRegex(UnsupportedPE, "PE32 image"):
            parse_bytes(build_pe(optional_magic=0x10B))
        with self.assertRaisesRegex(UnsupportedPE, "ARM64"):
            parse_bytes(build_pe(machine=0xAA64))

    def test_malformed_delay_directory_length_is_rejected(self):
        with self.assertRaisesRegex(PEFormatError, "whole descriptor"):
            parse_bytes(build_pe(delay_directory=(0x1080, 33)))

    def test_report_is_json_serializable(self):
        report = parse_bytes(build_pe([{"dll": "A.dll", "imports": []}]))
        self.assertIn('"status": "ok"', json.dumps(report))

    def test_parse_file_memory_maps_executables_larger_than_old_limit(self):
        import tempfile
        from pathlib import Path

        old_limit = 128 * 1024 * 1024
        large_size = old_limit + 1
        with tempfile.TemporaryDirectory() as temp_dir:
            sample = Path(temp_dir) / "large.exe"
            sample.write_bytes(build_pe([
                {"dll": "KERNEL32.dll", "imports": [{"name": "ExitProcess"}]}
            ]))
            # Seeking creates a sparse tail on supported filesystems, so this
            # exercises a large file without allocating a similarly large
            # test fixture in RAM or consuming disk blocks for the zero tail.
            with sample.open("r+b") as stream:
                stream.seek(large_size - 1)
                stream.write(b"\0")

            report = parse_file(sample)

        self.assertGreater(large_size, old_limit)
        self.assertLessEqual(large_size, MAX_FILE_SIZE)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["imports"][0]["imports"][0]["name"],
                         "ExitProcess")

    def test_parse_file_enforces_size_limit_before_mapping(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as temp_dir:
            sample = Path(temp_dir) / "oversized.exe"
            sample.write_bytes(build_pe())
            with sample.open("r+b") as stream:
                stream.seek(2048)
                stream.write(b"\0")

            with patch("scripts.pe_import_report.MAX_FILE_SIZE", 1024):
                with self.assertRaisesRegex(PEFormatError, "safety limit"):
                    parse_file(sample)


if __name__ == "__main__":
    unittest.main()
