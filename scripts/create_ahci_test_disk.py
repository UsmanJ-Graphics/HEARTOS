#!/usr/bin/env python3
"""Create a disposable 16 MiB raw disk with a small, valid GPT test layout."""

import pathlib
import struct
import sys
import uuid
import zlib


SECTOR_SIZE = 512
DISK_SECTORS = 16 * 1024 * 1024 // SECTOR_SIZE
ENTRY_COUNT = 128
ENTRY_SIZE = 128
ENTRY_ARRAY_SECTORS = ENTRY_COUNT * ENTRY_SIZE // SECTOR_SIZE
PARTITION_START = 2048
PARTITION_END = 4095


def make_header(current_lba: int, backup_lba: int, entries_lba: int,
                entries_crc: int, disk_guid: bytes) -> bytes:
    header = bytearray(SECTOR_SIZE)
    struct.pack_into(
        "<8sIIIIQQQQ",
        header,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        current_lba,
        backup_lba,
        34,
        DISK_SECTORS - 34,
    )
    header[56:72] = disk_guid
    struct.pack_into(
        "<QIII", header, 72, entries_lba, ENTRY_COUNT, ENTRY_SIZE, entries_crc
    )
    header_crc = zlib.crc32(header[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", header, 16, header_crc)
    return bytes(header)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} OUTPUT.img")

    image_path = pathlib.Path(sys.argv[1])
    image_path.parent.mkdir(parents=True, exist_ok=True)

    entries = bytearray(ENTRY_COUNT * ENTRY_SIZE)
    entry = memoryview(entries)[:ENTRY_SIZE]
    entry[0:16] = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
    entry[16:32] = uuid.UUID("51c92d8f-8ed2-4dd5-b53e-74f24539b4f2").bytes_le
    struct.pack_into("<QQQ", entry, 32, PARTITION_START, PARTITION_END, 0)
    entry[56:56 + len("HEARTOS_TEST".encode("utf-16le"))] = "HEARTOS_TEST".encode("utf-16le")
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    backup_entries_lba = DISK_SECTORS - 1 - ENTRY_ARRAY_SECTORS
    disk_guid = uuid.UUID("b5e10d57-772f-4bfa-91c1-68f7db706c41").bytes_le

    mbr = bytearray(SECTOR_SIZE)
    mbr[446:462] = struct.pack(
        "<B3sB3sII", 0, b"\x00\x02\x00", 0xEE,
        b"\xff\xff\xff", 1, DISK_SECTORS - 1
    )
    mbr[510:512] = b"\x55\xaa"

    with image_path.open("wb") as image:
        image.truncate(DISK_SECTORS * SECTOR_SIZE)
        image.seek(0)
        image.write(mbr)
        image.seek(SECTOR_SIZE)
        image.write(make_header(1, DISK_SECTORS - 1, 2,
                                entries_crc, disk_guid))
        image.seek(2 * SECTOR_SIZE)
        image.write(entries)
        image.seek(backup_entries_lba * SECTOR_SIZE)
        image.write(entries)
        image.seek((DISK_SECTORS - 1) * SECTOR_SIZE)
        image.write(make_header(DISK_SECTORS - 1, 1,
                                backup_entries_lba, entries_crc, disk_guid))

    print(f"Created {image_path} with one GPT test partition.")


if __name__ == "__main__":
    main()
