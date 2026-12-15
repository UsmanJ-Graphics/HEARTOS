#!/usr/bin/env python3
"""Report imports from a PE32+ x86-64 executable without executing it.

Example::

    python3 scripts/pe_import_report.py path/to/program.exe
    python3 scripts/pe_import_report.py --json path/to/program.exe

By default the report describes imports only. Use --runtime for static PE
metadata. It does not indicate that HeartOS supports
any listed API. RVA-based delay-load imports are parsed; legacy VA-based
delay-load tables are explicitly reported as unsupported.
"""

from __future__ import annotations

import argparse
import json
import mmap
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


# Large desktop executables can contain substantial resources. Keep a strict
# cap while mapping the file read-only instead of copying it into Python heap.
MAX_FILE_SIZE = 1024 * 1024 * 1024
MAX_SECTIONS = 96
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS_PER_DLL = 65536
MAX_TOTAL_IMPORTS = 65536
MAX_STRING_BYTES = 4096
MAX_DIRECTORY_SIZE = 1024 * 1024
MAX_TLS_CALLBACKS = 256
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_ARMNT = 0x01C4
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10B
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B
IMAGE_ORDINAL_FLAG64 = 1 << 63
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13
IMAGE_DELAYLOAD_ATTRIBUTE_RVA = 1


class PEFormatError(ValueError):
    """Raised when the input is truncated, malformed, or internally unsafe."""


class UnsupportedPE(ValueError):
    """Raised for structurally identifiable PE files outside the supported ABI."""


@dataclass(frozen=True)
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


class PEImage:
    def __init__(self, data: bytes):
        self.data = data
        self.sections: list[Section] = []
        self.size_of_headers = 0
        self.directories: list[tuple[int, int]] = []
        self.machine = 0
        self.image_base = 0
        self._parse_headers()

    def _require(self, offset: int, size: int, what: str) -> None:
        if offset < 0 or size < 0 or offset > len(self.data) or size > len(self.data) - offset:
            raise PEFormatError(f"truncated or out-of-range {what}")

    def _u16(self, offset: int, what: str) -> int:
        self._require(offset, 2, what)
        return struct.unpack_from("<H", self.data, offset)[0]

    def _u32(self, offset: int, what: str) -> int:
        self._require(offset, 4, what)
        return struct.unpack_from("<I", self.data, offset)[0]

    def _parse_headers(self) -> None:
        self._require(0, 64, "DOS header")
        if self.data[:2] != b"MZ":
            raise PEFormatError("missing MZ DOS signature")
        pe_offset = self._u32(0x3C, "e_lfanew")
        self._require(pe_offset, 24, "PE signature and COFF header")
        if self.data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise PEFormatError("missing PE signature")

        coff = pe_offset + 4
        self.machine = self._u16(coff, "COFF machine")
        section_count = self._u16(coff + 2, "COFF section count")
        optional_size = self._u16(coff + 16, "optional-header size")
        if section_count == 0 or section_count > MAX_SECTIONS:
            raise PEFormatError(f"invalid section count {section_count}")
        optional = coff + 20
        self._require(optional, optional_size, "optional header")
        if optional_size < 2:
            raise PEFormatError("optional header is too short")
        magic = self._u16(optional, "optional-header magic")
        if self.machine != IMAGE_FILE_MACHINE_AMD64:
            machine_name = machine_description(self.machine)
            if magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC:
                machine_name += " (PE32 image)"
            raise UnsupportedPE(f"unsupported architecture: {machine_name}")
        if magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC:
            raise UnsupportedPE("unsupported PE32 image; PE32+ x86-64 is required")
        if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
            raise PEFormatError(f"unsupported optional-header magic 0x{magic:04X}")
        if optional_size < 112:
            raise PEFormatError("PE32+ optional header is shorter than its fixed fields")

        self.optional_offset = optional
        self.coff_offset = coff
        self.section_table_offset = optional + optional_size
        self.image_base = struct.unpack_from("<Q", self.data, optional + 24)[0]
        self.size_of_headers = self._u32(optional + 60, "SizeOfHeaders")
        directory_count = self._u32(optional + 108, "NumberOfRvaAndSizes")
        directory_capacity = (optional_size - 112) // 8
        if directory_count > directory_capacity:
            raise PEFormatError("data-directory count exceeds optional-header length")
        if directory_count > 4096:
            raise PEFormatError("unreasonable data-directory count")
        for index in range(directory_count):
            entry = optional + 112 + index * 8
            self.directories.append((self._u32(entry, "data-directory RVA"),
                                     self._u32(entry + 4, "data-directory size")))

        section_table = optional + optional_size
        section_table_size = section_count * 40
        self._require(section_table, section_table_size, "section table")
        if self.size_of_headers == 0 or self.size_of_headers > len(self.data):
            raise PEFormatError("invalid SizeOfHeaders")
        if section_table + section_table_size > self.size_of_headers:
            raise PEFormatError("section table lies outside SizeOfHeaders")

        for index in range(section_count):
            entry = section_table + index * 40
            raw_name = self.data[entry:entry + 8].split(b"\0", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", self.data, entry + 8
            )
            if raw_size:
                self._require(raw_offset, raw_size, f"raw data for section {name!r}")
            if virtual_address + max(virtual_size, raw_size) > 0x100000000:
                raise PEFormatError(f"RVA range overflows in section {name!r}")
            self.sections.append(Section(name, virtual_address, virtual_size,
                                         raw_offset, raw_size))

    def rva_slice(self, rva: int, size: int, what: str) -> bytes:
        if rva < 0 or size < 0 or rva > 0xFFFFFFFF or size > 0x100000000 - rva:
            raise PEFormatError(f"invalid RVA range for {what}")
        if rva < self.size_of_headers and rva + size <= self.size_of_headers:
            self._require(rva, size, what)
            return self.data[rva:rva + size]

        matches = []
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva and rva + size <= section.virtual_address + span:
                matches.append(section)
        if len(matches) != 1:
            raise PEFormatError(f"RVA for {what} is unmapped or ambiguous")
        section = matches[0]
        delta = rva - section.virtual_address
        if delta > section.raw_size or size > section.raw_size - delta:
            raise PEFormatError(f"RVA for {what} points outside section raw data")
        offset = section.raw_offset + delta
        self._require(offset, size, what)
        return self.data[offset:offset + size]

    def rva_available(self, rva: int, what: str) -> int:
        if rva < self.size_of_headers:
            return self.size_of_headers - rva
        matches = []
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                matches.append(section)
        if len(matches) != 1:
            raise PEFormatError(f"RVA for {what} is unmapped or ambiguous")
        section = matches[0]
        delta = rva - section.virtual_address
        if delta >= section.raw_size:
            raise PEFormatError(f"RVA for {what} points outside section raw data")
        return section.raw_size - delta

    def c_string(self, rva: int, what: str) -> str:
        available = min(self.rva_available(rva, what), MAX_STRING_BYTES)
        raw = self.rva_slice(rva, available, what)
        terminator = raw.find(b"\0")
        if terminator < 0:
            raise PEFormatError(f"unterminated or overlong {what}")
        try:
            value = raw[:terminator].decode("ascii", errors="strict")
        except UnicodeDecodeError as exc:
            raise PEFormatError(f"non-ASCII byte in {what}") from exc
        if not value:
            raise PEFormatError(f"empty {what}")
        return value

    def directory(self, index: int, name: str) -> tuple[int, int] | None:
        if index >= len(self.directories):
            return None
        rva, size = self.directories[index]
        if rva == 0 and size == 0:
            return None
        if rva == 0 or size == 0:
            raise PEFormatError(f"incomplete {name} data-directory entry")
        if size > MAX_DIRECTORY_SIZE:
            raise PEFormatError(f"{name} data-directory exceeds safety limit")
        return rva, size


def machine_description(machine: int) -> str:
    known = {
        IMAGE_FILE_MACHINE_I386: "Intel 386",
        IMAGE_FILE_MACHINE_ARM: "ARM",
        IMAGE_FILE_MACHINE_ARMNT: "ARM Thumb-2",
        IMAGE_FILE_MACHINE_AMD64: "AMD64 x86-64",
        IMAGE_FILE_MACHINE_ARM64: "ARM64",
    }
    return known.get(machine, f"machine 0x{machine:04X}")


def runtime_report(image: PEImage) -> dict[str, Any]:
    """Bounded metadata inventory, not a loader or unwind validator."""
    o = image.optional_offset
    image_size = image._u32(o + 56, "SizeOfImage")
    entry_rva = image._u32(o + 16, "entry point")
    def image_va(va: int, length: int, what: str) -> int:
        rva = va - image.image_base
        if rva < 0 or rva > 0xFFFFFFFF or rva > image_size or length > image_size - rva:
            raise PEFormatError(f"{what} is outside SizeOfImage")
        return rva

    tls = None
    directory = image.directory(9, "TLS")
    if directory:
        rva, size = directory
        if size < 40:
            raise PEFormatError("TLS directory is shorter than IMAGE_TLS_DIRECTORY64")
        start, end, index, callbacks, zero_fill, flags = struct.unpack(
            "<QQQQII", image.rva_slice(rva, 40, "TLS directory"))
        if end < start or bool(start) != bool(end):
            raise PEFormatError("invalid TLS template VA range")
        if start:
            image_va(start, end - start, "TLS template")
        if not index:
            raise PEFormatError("missing TLS index address")
        # The index can legitimately reside in virtual-only .bss.
        image_va(index, 4, "TLS index")
        callback_vas = []
        if callbacks:
            table = image_va(callbacks, 8, "TLS callback table")
            for i in range(MAX_TLS_CALLBACKS + 1):
                image_va(callbacks + i * 8, 8, "TLS callback entry")
                callback = struct.unpack("<Q", image.rva_slice(
                    table + i * 8, 8, "TLS callback entry"))[0]
                if not callback:
                    break
                if i == MAX_TLS_CALLBACKS:
                    raise PEFormatError("TLS callback list exceeds safety limit")
                image_va(callback, 1, "TLS callback target")
                callback_vas.append(callback)
        tls = {"directory_rva": rva, "directory_size": size,
               "template_start_va": start, "template_end_va": end,
               "template_size": end - start, "index_va": index,
               "callback_table_va": callbacks, "callback_vas": callback_vas,
               "zero_fill_size": zero_fill, "characteristics": flags}

    exception = None
    directory = image.directory(3, "exception")
    if directory:
        rva, size = directory
        if size % 12:
            raise PEFormatError("AMD64 exception directory size is not a multiple of 12")
        records = image.rva_slice(rva, size, "exception directory")
        versions: dict[int, int] = {}
        flag_counts: dict[int, int] = {}
        unwind_rvas = set()
        for begin, end, unwind in struct.iter_unpack("<III", records):
            if not begin < end <= image_size or unwind >= image_size or not unwind:
                raise PEFormatError("invalid AMD64 runtime function range or unwind RVA")
            header = image.rva_slice(unwind, 4, "unwind header")
            version, flags = header[0] & 7, header[0] >> 3
            versions[version] = versions.get(version, 0) + 1
            flag_counts[flags] = flag_counts.get(flags, 0) + 1
            unwind_rvas.add(unwind)
            # Only count header fields; do not interpret version-specific opcodes,
            # handler data, or chained unwind records as executable semantics.
        exception = {"directory_rva": rva, "directory_size": size,
                     "runtime_function_count": size // 12,
                     "unique_unwind_rvas": len(unwind_rvas),
                     "unwind_versions": versions, "unwind_flags": flag_counts}

    sections = [{"name": sec.name, "rva": sec.virtual_address,
                 "virtual_size": sec.virtual_size, "raw_offset": sec.raw_offset,
                 "raw_size": sec.raw_size,
                 "characteristics": image._u32(image.section_table_offset + i * 40 + 36,
                                                 "section characteristics")}
                for i, sec in enumerate(image.sections)]
    stack_reserve, stack_commit, heap_reserve, heap_commit = struct.unpack_from(
        "<QQQQ", image.data, o + 72)
    return {"file_size": len(image.data), "entry_rva": entry_rva,
            "entry_va": image.image_base + entry_rva, "image_size": image_size,
            "coff_characteristics": image._u16(image.coff_offset + 18, "COFF characteristics"),
            "dll_characteristics": image._u16(o + 70, "DLL characteristics"),
            "subsystem": image._u16(o + 68, "subsystem"),
            "section_alignment": image._u32(o + 32, "SectionAlignment"),
            "file_alignment": image._u32(o + 36, "FileAlignment"),
            "stack_reserve": stack_reserve, "stack_commit": stack_commit,
            "heap_reserve": heap_reserve, "heap_commit": heap_commit,
            "sections": sections,
            "directories": [{"index": i, "address": rva, "size": size,
                             "address_kind": "file_offset" if i == 4 else "rva"}
                            for i, (rva, size) in enumerate(image.directories)],
            "tls": tls, "exception": exception,
            "note": "Static metadata only; no validation of runtime behavior, unwind opcodes or callbacks."}


def parse_bytes(data: bytes | bytearray | mmap.mmap, *,
                runtime: bool = False) -> dict[str, Any]:
    """Parse a PE file into a JSON-ready import report."""
    if len(data) > MAX_FILE_SIZE:
        raise PEFormatError(f"file exceeds {MAX_FILE_SIZE}-byte safety limit")
    image = PEImage(data)
    imports: list[dict[str, Any]] = []
    directory = image.directory(IMAGE_DIRECTORY_ENTRY_IMPORT, "import")
    if directory:
        rva, size = directory
        if size < 20:
            raise PEFormatError("import directory is too small for a descriptor")
        table = image.rva_slice(rva, size, "import descriptor table")
        groups: dict[str, dict[str, Any]] = {}
        terminated = False
        total_imports = 0
        descriptors = min(size // 20, MAX_IMPORT_DESCRIPTORS)
        for index in range(descriptors):
            fields = struct.unpack_from("<IIIII", table, index * 20)
            if not any(fields):
                terminated = True
                break
            original_thunk, timestamp, forwarder_chain, name_rva, first_thunk = fields
            if not name_rva or not first_thunk:
                raise PEFormatError("import descriptor is missing a required RVA")
            dll = image.c_string(name_rva, "import DLL name")
            lookup_rva = original_thunk or first_thunk
            if lookup_rva == 0:
                raise PEFormatError("import descriptor has no thunk table")
            functions: list[dict[str, Any]] = []
            thunk_terminated = False
            for thunk_index in range(MAX_THUNKS_PER_DLL):
                thunk_rva = lookup_rva + thunk_index * 8
                if thunk_rva > 0xFFFFFFFF:
                    raise PEFormatError("import thunk table RVA overflows")
                thunk = struct.unpack("<Q", image.rva_slice(thunk_rva, 8,
                                                              "import thunk"))[0]
                if thunk == 0:
                    thunk_terminated = True
                    break
                if thunk & IMAGE_ORDINAL_FLAG64:
                    if thunk & ~(IMAGE_ORDINAL_FLAG64 | 0xFFFF):
                        raise PEFormatError("invalid reserved bits in ordinal import")
                    functions.append({"ordinal": thunk & 0xFFFF})
                else:
                    if thunk > 0xFFFFFFFF:
                        raise PEFormatError("import-by-name RVA exceeds 32 bits")
                    hint = image.rva_slice(thunk, 2, "import hint")
                    name = image.c_string(thunk + 2, "import function name")
                    functions.append({"name": name, "hint": struct.unpack("<H", hint)[0]})
                total_imports += 1
                if total_imports > MAX_TOTAL_IMPORTS:
                    raise PEFormatError("total import count exceeds safety limit")
            if not thunk_terminated:
                raise PEFormatError("import thunk table exceeds safety limit or lacks terminator")
            if dll not in groups:
                groups[dll] = {"dll": dll, "imports": []}
                imports.append(groups[dll])
            groups[dll]["imports"].extend(functions)
        if not terminated:
            raise PEFormatError("import descriptor table lacks a null terminator")

    delay_directory = image.directory(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,
                                      "delay-load import")
    delay_status = parse_delay_imports(image, delay_directory)
    report = {
        "status": "ok",
        "format": "PE32+",
        "architecture": machine_description(image.machine),
        "machine": f"0x{image.machine:04X}",
        "image_base": f"0x{image.image_base:016X}",
        "imports": imports,
        "delay_load_imports": delay_status,
        "support_note": "This report lists imports; it does not imply HeartOS supports them.",
    }

    if runtime:
        report["runtime"] = runtime_report(image)
    return report


def parse_delay_imports(
    image: PEImage,
    directory: tuple[int, int] | None,
) -> dict[str, Any]:
    """Parse bounded RVA-based PE32+ delay-load import descriptors."""
    if directory is None:
        return {"status": "parsed", "directory_present": False, "imports": []}

    rva, size = directory
    if size < 32 or size % 32:
        raise PEFormatError(
            "delay-load import directory size is not a whole descriptor table")
    table = image.rva_slice(rva, size, "delay-load descriptor table")
    descriptor_limit = min(size // 32, MAX_IMPORT_DESCRIPTORS)
    groups: dict[str, dict[str, Any]] = {}
    total_imports = 0
    descriptor_terminated = False

    for descriptor_index in range(descriptor_limit):
        fields = struct.unpack_from("<IIIIIIII", table, descriptor_index * 32)
        if not any(fields):
            descriptor_terminated = True
            break

        (attributes, name_rva, _module_handle_rva, iat_rva, int_rva,
         _bound_iat_rva, _unload_iat_rva, _timestamp) = fields
        if attributes & ~IMAGE_DELAYLOAD_ATTRIBUTE_RVA:
            raise PEFormatError("reserved bits are set in delay-load attributes")
        if not attributes & IMAGE_DELAYLOAD_ATTRIBUTE_RVA:
            return {
                "status": "unsupported",
                "directory_present": True,
                "imports": [],
                "message": "legacy VA-based delay-load descriptors are unsupported",
            }
        if not name_rva or not iat_rva:
            raise PEFormatError("delay-load descriptor is missing a required RVA")

        dll = image.c_string(name_rva, "delay-load DLL name")
        lookup_rva = int_rva or iat_rva
        functions: list[dict[str, Any]] = []
        thunk_terminated = False
        for thunk_index in range(MAX_THUNKS_PER_DLL):
            thunk_rva = lookup_rva + thunk_index * 8
            if thunk_rva > 0xFFFFFFFF:
                raise PEFormatError("delay-load thunk table RVA overflows")
            thunk = struct.unpack(
                "<Q", image.rva_slice(thunk_rva, 8, "delay-load thunk")
            )[0]
            if thunk == 0:
                thunk_terminated = True
                break
            if thunk & IMAGE_ORDINAL_FLAG64:
                if thunk & ~(IMAGE_ORDINAL_FLAG64 | 0xFFFF):
                    raise PEFormatError(
                        "invalid reserved bits in delay-load ordinal import")
                functions.append({"ordinal": thunk & 0xFFFF})
            else:
                if thunk > 0xFFFFFFFF:
                    raise PEFormatError(
                        "delay-load import-by-name RVA exceeds 32 bits")
                hint = image.rva_slice(thunk, 2, "delay-load import hint")
                name = image.c_string(thunk + 2, "delay-load import function name")
                functions.append({"name": name, "hint": struct.unpack("<H", hint)[0]})

            total_imports += 1
            if total_imports > MAX_TOTAL_IMPORTS:
                raise PEFormatError("delay-load import count exceeds safety limit")

        if not thunk_terminated:
            raise PEFormatError(
                "delay-load thunk table exceeds safety limit or lacks terminator")
        if dll not in groups:
            groups[dll] = {"dll": dll, "imports": []}
        groups[dll]["imports"].extend(functions)

    if not descriptor_terminated:
        raise PEFormatError("delay-load descriptor table lacks a null terminator")

    return {
        "status": "parsed",
        "directory_present": True,
        "imports": list(groups.values()),
    }


def parse_file(path: Path, *, runtime: bool = False) -> dict[str, Any]:
    try:
        size = path.stat().st_size
    except OSError:
        raise
    if size > MAX_FILE_SIZE:
        raise PEFormatError(f"file exceeds {MAX_FILE_SIZE}-byte safety limit")
    if size == 0:
        return parse_bytes(b"", runtime=runtime)
    with path.open("rb") as stream:
        # ACCESS_READ keeps the input untouched. mmap reserves virtual address
        # space for the file but faults in only the header/import ranges that
        # the bounded parser actually reads.
        with mmap.mmap(stream.fileno(), length=size, access=mmap.ACCESS_READ) as data:
            if len(data) > MAX_FILE_SIZE:
                raise PEFormatError(
                    f"file exceeds {MAX_FILE_SIZE}-byte safety limit")
            return parse_bytes(data, runtime=runtime)


def unsupported_report(error: UnsupportedPE) -> dict[str, Any]:
    return {
        "status": "unsupported",
        "reason": str(error),
        "imports": [],
        "delay_load_imports": {
            "status": "unsupported",
            "message": "not parsed for unsupported images",
        },
    }


def text_report(report: dict[str, Any]) -> str:
    if report["status"] == "unsupported":
        return f"Unsupported PE image: {report['reason']}\n"
    lines = [f"Format: {report['format']}",
             f"Architecture: {report['architecture']} ({report['machine']})",
             f"Image base: {report['image_base']}",
             "Normal imports:"]
    if not report["imports"]:
        lines.append("  (none)")
    for group in report["imports"]:
        lines.append(f"  {group['dll']}:")
        if not group["imports"]:
            lines.append("    (none)")
        for function in group["imports"]:
            if "ordinal" in function:
                lines.append(f"    ordinal #{function['ordinal']}")
            else:
                lines.append(f"    {function['name']} (hint {function['hint']})")
    delay = report["delay_load_imports"]
    if delay["status"] == "unsupported":
        lines.append(f"Delay-load imports: unsupported ({delay['message']})")
    else:
        lines.append("Delay-load imports:")
        if not delay["imports"]:
            lines.append("  (none)")
        for group in delay["imports"]:
            lines.append(f"  {group['dll']}:")
            for function in group["imports"]:
                if "ordinal" in function:
                    lines.append(f"    ordinal #{function['ordinal']}")
                else:
                    lines.append(f"    {function['name']} (hint {function['hint']})")
    if "runtime" in report:
        lines.append("Runtime metadata (JSON):")
        lines.append(json.dumps(report["runtime"], indent=2))
    lines.append("Note: listed imports are not a statement of HeartOS API support.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only import report for PE32+ x86-64 files. Does not execute the input.")
    parser.add_argument("--json", action="store_true", help="write JSON for automation")
    parser.add_argument("--runtime", action="store_true",
                        help="also inspect bounded PE runtime metadata")
    parser.add_argument("pe_file", type=Path, help="PE file to inspect (never executed)")
    args = parser.parse_args(argv)
    try:
        report = parse_file(args.pe_file, runtime=args.runtime)
    except UnsupportedPE as exc:
        report = unsupported_report(exc)
    except (PEFormatError, OSError) as exc:
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
