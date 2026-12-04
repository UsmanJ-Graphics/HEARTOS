#!/usr/bin/env python3
"""Check that HeartOS's generated launcher fixtures are byte-reproducible."""

import hashlib
import pathlib
import struct
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE_SCRIPTS = (
    ("build_hello_elf.py", "HELLO.ELF"),
    ("build_syscall_probe_elf.py", "PROBE.ELF"),
    ("build_capability_probe_elf.py", "CAPTEST.ELF"),
    ("build_hello_pe64.py", "HELLO.EXE"),
    ("build_memory_api_pe64.py", "MEMTEST.EXE"),
)


def digest(path: pathlib.Path) -> bytes:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            result.update(chunk)
    return result.digest()


def build_fixture_set(directory):
    directory.mkdir(parents=True)
    outputs = {
        "HELLO.ELF": directory / "HELLO.ELF",
        "PROBE.ELF": directory / "PROBE.ELF",
        "CAPTEST.ELF": directory / "CAPTEST.ELF",
        "HELLO.EXE": directory / "HELLO.EXE",
        "MEMTEST.EXE": directory / "MEMTEST.EXE",
    }
    for script, name in FIXTURE_SCRIPTS:
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script), str(outputs[name])],
            cwd=ROOT,
            check=True,
            stdout=subprocess.DEVNULL,
        )

    disk_image = directory / "launcher-test.img"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "create_ahci_test_disk.py"),
            str(disk_image),
            str(outputs["HELLO.ELF"]),
            str(outputs["PROBE.ELF"]),
            str(outputs["CAPTEST.ELF"]),
            str(outputs["HELLO.EXE"]),
            str(outputs["MEMTEST.EXE"]),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    outputs["launcher-test.img"] = disk_image
    return outputs


def memory_fixture_import_calls(path: pathlib.Path):
    image = path.read_bytes()
    text = image[0x200:0x800]
    if b"/HELLO.TXT\0" not in text:
        return False
    expected_targets = {
        0x20F0 + index * 8
        for index in range(24)
    }
    calls = []
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        calls.append(target)
    expected_calls = [
        0x2150, 0x2150, 0x2150, 0x2150, 0x2178, 0x2190,
        0x2188, 0x2190, 0x2188, 0x2160,
        0x2160, 0x2168, 0x2170, 0x2170, 0x20F0, 0x20F8,
        0x2100, 0x2148, 0x2110, 0x2158, 0x2140, 0x2180, 0x2128,
        0x2128, 0x2128, 0x2118, 0x2120, 0x2108, 0x2130,
        0x2138, 0x2138, 0x2140, 0x2180, 0x2188, 0x2188, 0x2190, 0x2190,
        0x2198, 0x21A8, 0x21A0, 0x21A0
    ]
    return sorted(calls) == sorted(expected_calls)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="heartos-repro-") as temporary:
        root = pathlib.Path(temporary)
        first = build_fixture_set(root / "first")
        second = build_fixture_set(root / "second")

        if not memory_fixture_import_calls(first["MEMTEST.EXE"]):
            print("FAIL: MEMTEST.EXE has an unpatched or unexpected import call")
            return 1

        for name in first:
            if digest(first[name]) != digest(second[name]):
                print(f"FAIL: generated {name} differs between identical builds")
                return 1

    print("PASS: launcher ELF/PE fixtures and GPT/FAT32 image are byte-reproducible")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
