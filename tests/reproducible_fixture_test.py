#!/usr/bin/env python3
"""Check that HeartOS's generated launcher fixtures are byte-reproducible."""

import hashlib
import pathlib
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


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="heartos-repro-") as temporary:
        root = pathlib.Path(temporary)
        first = build_fixture_set(root / "first")
        second = build_fixture_set(root / "second")

        for name in first:
            if digest(first[name]) != digest(second[name]):
                print(f"FAIL: generated {name} differs between identical builds")
                return 1

    print("PASS: launcher ELF/PE fixtures and GPT/FAT32 image are byte-reproducible")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
