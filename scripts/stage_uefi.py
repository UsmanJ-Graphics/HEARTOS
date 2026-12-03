#!/usr/bin/env python3
"""Copy UEFI boot files and verify their bytes, including on shared folders."""

import hashlib
import os
import pathlib
import sys


def digest(path: pathlib.Path) -> tuple[int, bytes]:
    total = 0
    value = hashlib.sha256()
    with path.open("rb") as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            value.update(chunk)
    return total, value.digest()


def copy_verified(source: pathlib.Path, destination: pathlib.Path) -> None:
    if not source.is_file():
        raise OSError(f"source file is missing: {source}")
    if source.resolve() == destination.resolve():
        raise OSError(f"source and destination are the same file: {source}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    copied = 0
    source_hash = hashlib.sha256()
    with source.open("rb") as input_file, destination.open("wb") as output_file:
        while True:
            chunk = input_file.read(1024 * 1024)
            if not chunk:
                break
            output_file.write(chunk)
            source_hash.update(chunk)
            copied += len(chunk)
        output_file.flush()
        os.fsync(output_file.fileno())

    destination_size, destination_hash = digest(destination)
    if copied == 0 or destination_size != copied or \
            destination_hash != source_hash.digest():
        raise OSError(
            f"staged copy verification failed: {destination} "
            f"({destination_size} bytes; expected {copied})"
        )
    print(f"Staged {destination} ({destination_size} bytes; verified).")


def main() -> int:
    if len(sys.argv) != 5:
        print(f"usage: {sys.argv[0]} APP_SOURCE APP_DEST KERNEL_SOURCE KERNEL_DEST")
        return 2
    try:
        copy_verified(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
        copy_verified(pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]))
    except OSError as error:
        print(f"UEFI staging failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
