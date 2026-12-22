#!/usr/bin/env python3
"""Create a disposable GPT/FAT32 disk image used by the QEMU storage tests."""

import pathlib
import struct
import sys
import uuid
import zlib


SECTOR_SIZE = 512
DISK_SECTORS = 64 * 1024 * 1024 // SECTOR_SIZE
ENTRY_COUNT = 128
ENTRY_SIZE = 128
ENTRY_ARRAY_SECTORS = ENTRY_COUNT * ENTRY_SIZE // SECTOR_SIZE
PARTITION_START = 2048
PARTITION_END = DISK_SECTORS - 34
AHCI_WRITE_TEST_LBA = 40
AHCI_WRITE_TEST_MARKER = b"HEARTOS AHCI WRITE TEST V1"
FAT32_RESERVED_SECTORS = 32
FAT32_COUNT = 2
FAT32_SIZE_SECTORS = 1024
TEST_FILE_PHRASE = b"HeartOS disk-backed FAT32 read works.\r\n"
TEST_FILE_CONTENT = TEST_FILE_PHRASE * 16
NESTED_FILE_CONTENT = b"HeartOS nested FAT32 path read works.\r\n"
LONG_NAME_CONTENT = b"HeartOS FAT32 long filename read works.\r\n"
FAT32_WRITE_ORIGINAL = b"HeartOS write test fixture: ORIGINAL.\r\n"
FAT32_WRITE_MODIFIED = b"HeartOS write test fixture: MODIFIED.\r\n"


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


def make_directory_entry(name: bytes, attributes: int,
                         first_cluster: int = 0, size: int = 0) -> bytes:
    entry = bytearray(32)
    entry[0:11] = name
    entry[11] = attributes
    struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def make_long_name_entries(name: str, short_name: bytes):
    if len(short_name) != 11:
        raise ValueError("short FAT alias must contain exactly 11 bytes")
    characters = list(name.encode("utf-16le"))
    units = [characters[index] | (characters[index + 1] << 8)
             for index in range(0, len(characters), 2)]
    if len(units) > 255:
        raise ValueError("FAT32 long filename exceeds 255 UTF-16 units")
    if len(units) % 13:
        units.append(0)
    units.extend([0xFFFF] * ((13 - len(units) % 13) % 13))
    count = len(units) // 13

    checksum = 0
    for character in short_name:
        checksum = (((checksum & 1) << 7) + (checksum >> 1) + character) & 0xFF

    offsets = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
    entries = []
    for ordinal in range(count, 0, -1):
        entry = bytearray(32)
        entry[0] = ordinal | (0x40 if ordinal == count else 0)
        entry[11] = 0x0F
        entry[12] = 0
        entry[13] = checksum
        for index, offset in enumerate(offsets):
            unit = units[(ordinal - 1) * 13 + index]
            struct.pack_into("<H", entry, offset, unit)
        entries.append(bytes(entry))
    return entries


def main() -> None:
    if len(sys.argv) < 2 or len(sys.argv) > 44:
        raise SystemExit(
            f"usage: {sys.argv[0]} OUTPUT.img [HELLO.ELF ... [P18TEST.EXE [P19TEST.EXE [P20TEST.EXE ... WINPAD.EXE]]]]"
        )

    image_path = pathlib.Path(sys.argv[1])
    hello_elf = pathlib.Path(sys.argv[2]).read_bytes() if len(sys.argv) >= 3 else None
    probe_elf = pathlib.Path(sys.argv[3]).read_bytes() if len(sys.argv) >= 4 else None
    capability_elf = pathlib.Path(sys.argv[4]).read_bytes() if len(sys.argv) >= 5 else None
    hello_pe = pathlib.Path(sys.argv[5]).read_bytes() if len(sys.argv) >= 6 else None
    memory_pe = pathlib.Path(sys.argv[6]).read_bytes() if len(sys.argv) >= 7 else None
    badwrite_elf = pathlib.Path(sys.argv[7]).read_bytes() if len(sys.argv) >= 8 else None
    badptr_elf = pathlib.Path(sys.argv[8]).read_bytes() if len(sys.argv) >= 9 else None
    lowbase_pe = pathlib.Path(sys.argv[9]).read_bytes() if len(sys.argv) >= 10 else None
    realloc_pe = pathlib.Path(sys.argv[10]).read_bytes() if len(sys.argv) >= 11 else None
    atom_pe = pathlib.Path(sys.argv[11]).read_bytes() if len(sys.argv) >= 12 else None
    tls_pe = pathlib.Path(sys.argv[12]).read_bytes() if len(sys.argv) >= 13 else None
    critical_section_pe = pathlib.Path(sys.argv[13]).read_bytes() if len(sys.argv) >= 14 else None
    crt_string_pe = pathlib.Path(sys.argv[14]).read_bytes() if len(sys.argv) >= 15 else None
    dbcs_pe = pathlib.Path(sys.argv[15]).read_bytes() if len(sys.argv) >= 16 else None
    wide_pe = pathlib.Path(sys.argv[16]).read_bytes() if len(sys.argv) >= 17 else None
    module_pe = pathlib.Path(sys.argv[17]).read_bytes() if len(sys.argv) >= 18 else None
    virtualquery_pe = pathlib.Path(sys.argv[18]).read_bytes() if len(sys.argv) >= 19 else None
    vprotect_pe = pathlib.Path(sys.argv[19]).read_bytes() if len(sys.argv) >= 20 else None
    terminate_pe = pathlib.Path(sys.argv[20]).read_bytes() if len(sys.argv) >= 21 else None
    tls_reject_pe = pathlib.Path(sys.argv[21]).read_bytes() if len(sys.argv) >= 22 else None
    locale_pe = pathlib.Path(sys.argv[22]).read_bytes() if len(sys.argv) >= 23 else None
    tls_init_pe = pathlib.Path(sys.argv[23]).read_bytes() if len(sys.argv) >= 24 else None
    clock_pe = pathlib.Path(sys.argv[24]).read_bytes() if len(sys.argv) >= 25 else None
    crt_pe = pathlib.Path(sys.argv[25]).read_bytes() if len(sys.argv) >= 26 else None
    console_pe = pathlib.Path(sys.argv[26]).read_bytes() if len(sys.argv) >= 27 else None
    input_pe = pathlib.Path(sys.argv[27]).read_bytes() if len(sys.argv) >= 28 else None
    if input_pe is not None and (not input_pe or len(input_pe) > 4096):
        raise SystemExit("CINTEST.EXE must fit within the 4096-byte VFS file limit")
    line_pe = pathlib.Path(sys.argv[28]).read_bytes() if len(sys.argv) >= 29 else None
    if line_pe is not None and (not line_pe or len(line_pe) > 4096):
        raise SystemExit("LINETEST.EXE must fit within the 4096-byte VFS file limit")
    file_pe = pathlib.Path(sys.argv[29]).read_bytes() if len(sys.argv) >= 30 else None
    if file_pe is not None and (not file_pe or len(file_pe) > 4096):
        raise SystemExit("FILETEST.EXE must fit within the 4096-byte VFS file limit")
    ext_pe = pathlib.Path(sys.argv[30]).read_bytes() if len(sys.argv) >= 31 else None
    if ext_pe is not None and (not ext_pe or len(ext_pe) > 4096):
        raise SystemExit("EXTTEST.EXE must fit within the 4096-byte VFS file limit")
    p18_pe = pathlib.Path(sys.argv[31]).read_bytes() if len(sys.argv) >= 32 else None
    if p18_pe is not None and (not p18_pe or len(p18_pe) > 4096):
        raise SystemExit("P18TEST.EXE must fit within the 4096-byte VFS file limit")
    p19_pe = pathlib.Path(sys.argv[32]).read_bytes() if len(sys.argv) >= 33 else None
    if p19_pe is not None and (not p19_pe or len(p19_pe) > 4096):
        raise SystemExit("P19TEST.EXE must fit within the 4096-byte VFS file limit")
    phase20_names = ("P20TEST", "WINTST", "MSGTEST", "INPUTGUI", "GDITEST",
                     "TEXTGUI", "CTRLTEST", "DLGTEST", "CLIPTEST",
                     "MULTIWIN", "WINPAD")
    phase20_pes = []
    for index, name in enumerate(phase20_names, start=33):
        data = pathlib.Path(sys.argv[index]).read_bytes() if len(sys.argv) > index else None
        if data is not None and (not data or len(data) > 65536):
            raise SystemExit(f"{name}.EXE must fit within the 65536-byte VFS file limit")
        phase20_pes.append(data)
    if console_pe is not None and (not console_pe or len(console_pe) > 4096):
        raise SystemExit("COUTTEST.EXE must fit within the 4096-byte VFS file limit")
    if crt_pe is not None and (not crt_pe or len(crt_pe) > 4096):
        raise SystemExit("CRTTEST.EXE must fit within the 4096-byte VFS file limit")
    if clock_pe is not None and (not clock_pe or len(clock_pe) > 4096):
        raise SystemExit("CLOCKTST.EXE must fit within the 4096-byte VFS file limit")
    if tls_init_pe is not None and (not tls_init_pe or len(tls_init_pe) > 4096):
        raise SystemExit("TLSINIT.EXE must fit within the 4096-byte VFS file limit")
    for name, elf in (("HELLO.ELF", hello_elf), ("PROBE.ELF", probe_elf),
                      ("CAPABILITY.ELF", capability_elf),
                      ("BADWRITE.ELF", badwrite_elf),
                      ("BADPTR.ELF", badptr_elf)):
        if elf is not None and (not elf or len(elf) > SECTOR_SIZE):
            raise SystemExit(f"{name} must fit within one 512-byte FAT32 cluster")
    if hello_pe is not None and (not hello_pe or len(hello_pe) > 4096):
        raise SystemExit("HELLO.EXE must fit within the 4096-byte VFS file limit")
    if memory_pe is not None and (not memory_pe or len(memory_pe) > 4096):
        raise SystemExit("MEMTEST.EXE must fit within the 4096-byte VFS file limit")
    if lowbase_pe is not None and (not lowbase_pe or len(lowbase_pe) > 4096):
        raise SystemExit("LOWBASE.EXE must fit within the 4096-byte VFS file limit")
    if realloc_pe is not None and (not realloc_pe or len(realloc_pe) > 4096):
        raise SystemExit("REALLOC.EXE must fit within the 4096-byte VFS file limit")
    if atom_pe is not None and (not atom_pe or len(atom_pe) > 4096):
        raise SystemExit("ATOMTEST.EXE must fit within the 4096-byte VFS file limit")
    if tls_pe is not None and (not tls_pe or len(tls_pe) > 4096):
        raise SystemExit("TLSTEST.EXE must fit within the 4096-byte VFS file limit")
    if critical_section_pe is not None and (
            not critical_section_pe or len(critical_section_pe) > 4096):
        raise SystemExit("CRITSECT.EXE must fit within the 4096-byte VFS file limit")
    if crt_string_pe is not None and (
            not crt_string_pe or len(crt_string_pe) > 4096):
        raise SystemExit("STRTEST.EXE must fit within the 4096-byte VFS file limit")
    if dbcs_pe is not None and (not dbcs_pe or len(dbcs_pe) > 4096):
        raise SystemExit("DBCSTEST.EXE must fit within the 4096-byte VFS file limit")
    if wide_pe is not None and (not wide_pe or len(wide_pe) > 4096):
        raise SystemExit("WIDETEST.EXE must fit within the 4096-byte VFS file limit")
    if module_pe is not None and (not module_pe or len(module_pe) > 4096):
        raise SystemExit("MODULETEST.EXE must fit within the 4096-byte VFS file limit")
    if virtualquery_pe is not None and (
            not virtualquery_pe or len(virtualquery_pe) > 4096):
        raise SystemExit("VIRTUALQUERY.EXE must fit within the 4096-byte VFS file limit")
    if vprotect_pe is not None and (
            not vprotect_pe or len(vprotect_pe) > 4096):
        raise SystemExit("VPROTECT.EXE must fit within the 4096-byte VFS file limit")
    if terminate_pe is not None and (not terminate_pe or len(terminate_pe) > 4096):
        raise SystemExit("TERMTEST.EXE must fit within the 4096-byte VFS file limit")
    if tls_reject_pe is not None and (not tls_reject_pe or len(tls_reject_pe) > 4096):
        raise SystemExit("TLSREJ.EXE must fit within the 4096-byte VFS file limit")
    hello_pe_cluster_count = (
        (len(hello_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if hello_pe is not None else 0
    )
    memory_pe_first_cluster = 12 + hello_pe_cluster_count
    memory_pe_cluster_count = (
        (len(memory_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if memory_pe is not None else 0
    )
    # BADWRITE.ELF (one cluster) follows the last PE fixture cluster.
    badwrite_first_cluster = memory_pe_first_cluster + memory_pe_cluster_count
    # BADPTR.ELF (one cluster) follows BADWRITE.ELF.
    badptr_first_cluster = badwrite_first_cluster + 1
    lowbase_pe_first_cluster = badptr_first_cluster + (1 if badptr_elf is not None else 0)
    lowbase_pe_cluster_count = (
        (len(lowbase_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if lowbase_pe is not None else 0
    )
    realloc_pe_first_cluster = lowbase_pe_first_cluster + lowbase_pe_cluster_count
    realloc_pe_cluster_count = (
        (len(realloc_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if realloc_pe is not None else 0
    )
    atom_pe_first_cluster = realloc_pe_first_cluster + realloc_pe_cluster_count
    atom_pe_cluster_count = (
        (len(atom_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if atom_pe is not None else 0
    )
    tls_pe_first_cluster = atom_pe_first_cluster + atom_pe_cluster_count
    tls_pe_cluster_count = (
        (len(tls_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if tls_pe is not None else 0
    )
    critical_section_pe_first_cluster = (
        tls_pe_first_cluster + tls_pe_cluster_count
    )
    critical_section_pe_cluster_count = (
        (len(critical_section_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if critical_section_pe is not None else 0
    )
    crt_string_pe_first_cluster = (
        critical_section_pe_first_cluster + critical_section_pe_cluster_count
    )
    crt_string_pe_cluster_count = (
        (len(crt_string_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if crt_string_pe is not None else 0
    )
    dbcs_pe_first_cluster = (
        crt_string_pe_first_cluster + crt_string_pe_cluster_count
    )
    dbcs_pe_cluster_count = (
        (len(dbcs_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if dbcs_pe is not None else 0
    )
    wide_pe_first_cluster = dbcs_pe_first_cluster + dbcs_pe_cluster_count
    wide_pe_cluster_count = (
        (len(wide_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if wide_pe is not None else 0
    )
    module_pe_first_cluster = wide_pe_first_cluster + wide_pe_cluster_count
    module_pe_cluster_count = (
        (len(module_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if module_pe is not None else 0
    )
    virtualquery_pe_first_cluster = (
        module_pe_first_cluster + module_pe_cluster_count
    )
    virtualquery_pe_cluster_count = (
        (len(virtualquery_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if virtualquery_pe is not None else 0
    )
    vprotect_pe_first_cluster = (
        virtualquery_pe_first_cluster + virtualquery_pe_cluster_count
    )
    vprotect_pe_cluster_count = (
        (len(vprotect_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if vprotect_pe is not None else 0
    )
    terminate_pe_first_cluster = vprotect_pe_first_cluster + vprotect_pe_cluster_count
    terminate_pe_cluster_count = ((len(terminate_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
                                  if terminate_pe is not None else 0)
    tls_reject_first_cluster = terminate_pe_first_cluster + terminate_pe_cluster_count
    tls_reject_cluster_count = ((len(tls_reject_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
                                if tls_reject_pe is not None else 0)
    locale_first_cluster = tls_reject_first_cluster + tls_reject_cluster_count
    if locale_pe is not None and (not locale_pe or len(locale_pe) > 4096):
        raise SystemExit("LOCTEST.EXE must fit within the 4096-byte VFS file limit")
    locale_cluster_count = ((len(locale_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
                            if locale_pe is not None else 0)
    tls_init_first_cluster = locale_first_cluster + locale_cluster_count
    tls_init_cluster_count = ((len(tls_init_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE
                              if tls_init_pe is not None else 0)
    clock_first_cluster = tls_init_first_cluster + tls_init_cluster_count
    clock_cluster_count = ((len(clock_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if clock_pe is not None else 0)
    crt_first_cluster = clock_first_cluster + clock_cluster_count
    crt_cluster_count = ((len(crt_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if crt_pe is not None else 0)
    console_first_cluster = crt_first_cluster + crt_cluster_count
    console_cluster_count = ((len(console_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if console_pe is not None else 0)
    input_first_cluster = console_first_cluster + console_cluster_count
    input_cluster_count = ((len(input_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if input_pe is not None else 0)
    line_first_cluster = input_first_cluster + input_cluster_count
    line_cluster_count = ((len(line_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if line_pe is not None else 0)
    file_first_cluster = line_first_cluster + line_cluster_count
    file_cluster_count = (len(file_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if file_pe is not None else 0
    ext_first_cluster = file_first_cluster + file_cluster_count
    ext_cluster_count = (len(ext_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if ext_pe is not None else 0
    p18_first_cluster = ext_first_cluster + ext_cluster_count
    p18_cluster_count = (len(p18_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if p18_pe is not None else 0
    p19_first_cluster = p18_first_cluster + p18_cluster_count
    p19_cluster_count = (len(p19_pe) + SECTOR_SIZE - 1) // SECTOR_SIZE if p19_pe is not None else 0
    phase20_layout = []
    next_fixture_cluster = p19_first_cluster + p19_cluster_count
    for name, data in zip(phase20_names, phase20_pes):
        count = (len(data) + SECTOR_SIZE - 1) // SECTOR_SIZE if data is not None else 0
        phase20_layout.append((name, data, next_fixture_cluster, count))
        next_fixture_cluster += count
    extra_entry_count = sum(data is not None for data in (
        dbcs_pe, wide_pe, vprotect_pe, terminate_pe, tls_reject_pe, locale_pe,
        tls_init_pe, clock_pe, crt_pe, console_pe, input_pe, line_pe, file_pe,
        ext_pe, p18_pe, p19_pe))
    if module_pe is not None:
        extra_entry_count += 1 + len(make_long_name_entries("MODULETEST.EXE", b"MODTEST EXE"))
    if virtualquery_pe is not None:
        extra_entry_count += 1 + len(make_long_name_entries("VIRTUALQUERY.EXE", b"VIRTUA~1EXE"))
    extra_entry_count += sum(data is not None for data in phase20_pes)
    root_extra_directory_clusters = ((extra_entry_count + 1) * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE
    root_extra_cluster = next_fixture_cluster
    image_path.parent.mkdir(parents=True, exist_ok=True)

    entries = bytearray(ENTRY_COUNT * ENTRY_SIZE)
    entry = memoryview(entries)[:ENTRY_SIZE]
    entry[0:16] = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
    entry[16:32] = uuid.UUID("51c92d8f-8ed2-4dd5-b53e-74f24539b4f2").bytes_le
    struct.pack_into("<QQQ", entry, 32, PARTITION_START, PARTITION_END, 0)
    partition_name = "HEARTOS_TEST".encode("utf-16le")
    entry[56:56 + len(partition_name)] = partition_name
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    backup_entries_lba = DISK_SECTORS - 1 - ENTRY_ARRAY_SECTORS
    disk_guid = uuid.UUID("b5e10d57-772f-4bfa-91c1-68f7db706c41").bytes_le

    mbr = bytearray(SECTOR_SIZE)
    mbr[446:462] = struct.pack(
        "<B3sB3sII", 0, b"\x00\x02\x00", 0xEE,
        b"\xff\xff\xff", 1, DISK_SECTORS - 1
    )
    mbr[510:512] = b"\x55\xaa"

    partition_sectors = PARTITION_END - PARTITION_START + 1
    data_sectors = partition_sectors - FAT32_RESERVED_SECTORS - (
        FAT32_COUNT * FAT32_SIZE_SECTORS
    )
    cluster_count = data_sectors
    if cluster_count < 65525 or cluster_count + 2 > FAT32_SIZE_SECTORS * SECTOR_SIZE // 4:
        raise SystemExit("test image geometry does not fit a FAT32 volume")

    boot_sector = bytearray(SECTOR_SIZE)
    boot_sector[0:3] = b"\xEB\x58\x90"
    boot_sector[3:11] = b"HEARTOS "
    struct.pack_into("<H", boot_sector, 11, SECTOR_SIZE)
    boot_sector[13] = 1
    struct.pack_into("<H", boot_sector, 14, FAT32_RESERVED_SECTORS)
    boot_sector[16] = FAT32_COUNT
    struct.pack_into("<H", boot_sector, 17, 0)
    struct.pack_into("<H", boot_sector, 19, 0)
    boot_sector[21] = 0xF8
    struct.pack_into("<H", boot_sector, 22, 0)
    struct.pack_into("<H", boot_sector, 24, 63)
    struct.pack_into("<H", boot_sector, 26, 255)
    struct.pack_into("<I", boot_sector, 28, PARTITION_START)
    struct.pack_into("<I", boot_sector, 32, partition_sectors)
    struct.pack_into("<I", boot_sector, 36, FAT32_SIZE_SECTORS)
    struct.pack_into("<H", boot_sector, 40, 0)
    struct.pack_into("<H", boot_sector, 42, 0)
    struct.pack_into("<I", boot_sector, 44, 2)
    struct.pack_into("<H", boot_sector, 48, 1)
    struct.pack_into("<H", boot_sector, 50, 6)
    boot_sector[64] = 0x80
    boot_sector[66] = 0x29
    struct.pack_into("<I", boot_sector, 67, 0x484F5331)
    boot_sector[71:82] = b"HEARTOSVOL "
    boot_sector[82:90] = b"FAT32   "
    boot_sector[510:512] = b"\x55\xaa"

    fsinfo = bytearray(SECTOR_SIZE)
    struct.pack_into("<I", fsinfo, 0, 0x41615252)
    struct.pack_into("<I", fsinfo, 484, 0x61417272)
    struct.pack_into("<I", fsinfo, 488, cluster_count - 3)
    struct.pack_into("<I", fsinfo, 492, 5)
    struct.pack_into("<I", fsinfo, 508, 0xAA550000)

    fat = bytearray(FAT32_SIZE_SECTORS * SECTOR_SIZE)
    struct.pack_into("<I", fat, 0 * 4, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 1 * 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 2 * 4,
                     root_extra_cluster if root_extra_directory_clusters else 0x0FFFFFFF)
    struct.pack_into("<I", fat, 3 * 4, 4)
    struct.pack_into("<I", fat, 4 * 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 5 * 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 6 * 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 7 * 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 8 * 4, 0x0FFFFFFF)
    if hello_elf is not None:
        struct.pack_into("<I", fat, 9 * 4, 0x0FFFFFFF)
    if probe_elf is not None:
        struct.pack_into("<I", fat, 10 * 4, 0x0FFFFFFF)
    if capability_elf is not None:
        struct.pack_into("<I", fat, 11 * 4, 0x0FFFFFFF)
    if hello_pe is not None:
        for index in range(hello_pe_cluster_count):
            next_cluster = 12 + index + 1 if index + 1 < hello_pe_cluster_count else 0x0FFFFFFF
            struct.pack_into("<I", fat, (12 + index) * 4, next_cluster)
    if memory_pe is not None:
        for index in range(memory_pe_cluster_count):
            next_cluster = memory_pe_first_cluster + index + 1 if index + 1 < memory_pe_cluster_count else 0x0FFFFFFF
            struct.pack_into("<I", fat, (memory_pe_first_cluster + index) * 4, next_cluster)
    if badwrite_elf is not None:
        struct.pack_into("<I", fat, badwrite_first_cluster * 4, 0x0FFFFFFF)
    if badptr_elf is not None:
        struct.pack_into("<I", fat, badptr_first_cluster * 4, 0x0FFFFFFF)
    if lowbase_pe is not None:
        for index in range(lowbase_pe_cluster_count):
            next_cluster = (lowbase_pe_first_cluster + index + 1
                            if index + 1 < lowbase_pe_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (lowbase_pe_first_cluster + index) * 4, next_cluster)
    if realloc_pe is not None:
        for index in range(realloc_pe_cluster_count):
            next_cluster = (realloc_pe_first_cluster + index + 1
                            if index + 1 < realloc_pe_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (realloc_pe_first_cluster + index) * 4, next_cluster)
    if atom_pe is not None:
        for index in range(atom_pe_cluster_count):
            next_cluster = (atom_pe_first_cluster + index + 1
                            if index + 1 < atom_pe_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (atom_pe_first_cluster + index) * 4, next_cluster)
    if tls_pe is not None:
        for index in range(tls_pe_cluster_count):
            next_cluster = (tls_pe_first_cluster + index + 1
                            if index + 1 < tls_pe_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (tls_pe_first_cluster + index) * 4, next_cluster)
    if critical_section_pe is not None:
        for index in range(critical_section_pe_cluster_count):
            next_cluster = (critical_section_pe_first_cluster + index + 1
                            if index + 1 < critical_section_pe_cluster_count
                            else 0x0FFFFFFF)
            struct.pack_into(
                "<I", fat,
                (critical_section_pe_first_cluster + index) * 4,
                next_cluster)
    if crt_string_pe is not None:
        for index in range(crt_string_pe_cluster_count):
            next_cluster = (crt_string_pe_first_cluster + index + 1
                            if index + 1 < crt_string_pe_cluster_count
                            else 0x0FFFFFFF)
            struct.pack_into(
                "<I", fat,
                (crt_string_pe_first_cluster + index) * 4,
                next_cluster)
    if dbcs_pe is not None:
        for index in range(dbcs_pe_cluster_count):
            next_cluster = (
                dbcs_pe_first_cluster + index + 1
                if index + 1 < dbcs_pe_cluster_count else 0x0FFFFFFF
            )
            struct.pack_into(
                "<I", fat, (dbcs_pe_first_cluster + index) * 4,
                next_cluster)
    if wide_pe is not None:
        for index in range(wide_pe_cluster_count):
            next_cluster = (
                wide_pe_first_cluster + index + 1
                if index + 1 < wide_pe_cluster_count else 0x0FFFFFFF
            )
            struct.pack_into(
                "<I", fat, (wide_pe_first_cluster + index) * 4,
                next_cluster)
    if module_pe is not None:
        for index in range(module_pe_cluster_count):
            next_cluster = (
                module_pe_first_cluster + index + 1
                if index + 1 < module_pe_cluster_count else 0x0FFFFFFF
            )
            struct.pack_into("<I", fat,
                             (module_pe_first_cluster + index) * 4,
                             next_cluster)
    if virtualquery_pe is not None:
        for index in range(virtualquery_pe_cluster_count):
            next_cluster = (
                virtualquery_pe_first_cluster + index + 1
                if index + 1 < virtualquery_pe_cluster_count else 0x0FFFFFFF
            )
            struct.pack_into("<I", fat,
                             (virtualquery_pe_first_cluster + index) * 4,
                             next_cluster)
    if vprotect_pe is not None:
        for index in range(vprotect_pe_cluster_count):
            next_cluster = (
                vprotect_pe_first_cluster + index + 1
                if index + 1 < vprotect_pe_cluster_count else 0x0FFFFFFF
            )
            struct.pack_into("<I", fat,
                             (vprotect_pe_first_cluster + index) * 4,
                             next_cluster)
    if terminate_pe is not None:
        for index in range(terminate_pe_cluster_count):
            next_cluster = (terminate_pe_first_cluster + index + 1
                            if index + 1 < terminate_pe_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (terminate_pe_first_cluster + index) * 4, next_cluster)
    if tls_reject_pe is not None:
        for index in range(tls_reject_cluster_count):
            next_cluster = (tls_reject_first_cluster + index + 1
                            if index + 1 < tls_reject_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (tls_reject_first_cluster + index) * 4, next_cluster)
    if locale_pe is not None:
        for index in range(locale_cluster_count):
            next_cluster = (locale_first_cluster + index + 1
                            if index + 1 < locale_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (locale_first_cluster + index) * 4, next_cluster)
    if tls_init_pe is not None:
        for index in range(tls_init_cluster_count):
            next_cluster = (tls_init_first_cluster + index + 1
                            if index + 1 < tls_init_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (tls_init_first_cluster + index) * 4, next_cluster)
    if clock_pe is not None:
        for index in range(clock_cluster_count):
            next_cluster = (clock_first_cluster + index + 1
                            if index + 1 < clock_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (clock_first_cluster + index) * 4, next_cluster)
    if crt_pe is not None:
        for index in range(crt_cluster_count):
            next_cluster = (crt_first_cluster + index + 1
                            if index + 1 < crt_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (crt_first_cluster + index) * 4, next_cluster)
    if console_pe is not None:
        for index in range(console_cluster_count):
            next_cluster = (console_first_cluster + index + 1
                            if index + 1 < console_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (console_first_cluster + index) * 4, next_cluster)
    for index in range(root_extra_directory_clusters):
        next_cluster = (root_extra_cluster + index + 1
                        if index + 1 < root_extra_directory_clusters else 0x0FFFFFFF)
        struct.pack_into("<I", fat, (root_extra_cluster + index) * 4, next_cluster)
    if input_pe is not None:
        for index in range(input_cluster_count):
            next_cluster = (input_first_cluster + index + 1
                            if index + 1 < input_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (input_first_cluster + index) * 4, next_cluster)

    if file_pe is not None:
        for index in range(file_cluster_count):
            nxt = file_first_cluster + index + 1 if index + 1 < file_cluster_count else 0x0FFFFFFF
            struct.pack_into("<I", fat, (file_first_cluster + index) * 4, nxt)
    if ext_pe is not None:
        for index in range(ext_cluster_count):
            nxt = ext_first_cluster + index + 1 if index + 1 < ext_cluster_count else 0x0FFFFFFF
            struct.pack_into("<I", fat, (ext_first_cluster + index) * 4, nxt)
    if p18_pe is not None:
        for index in range(p18_cluster_count):
            nxt = p18_first_cluster + index + 1 if index + 1 < p18_cluster_count else 0x0FFFFFFF
            struct.pack_into("<I", fat, (p18_first_cluster + index) * 4, nxt)
    if p19_pe is not None:
        for index in range(p19_cluster_count):
            nxt = p19_first_cluster + index + 1 if index + 1 < p19_cluster_count else 0x0FFFFFFF
            struct.pack_into("<I", fat, (p19_first_cluster + index) * 4, nxt)
    for _, data, first_cluster, count in phase20_layout:
        if data is not None:
            for index in range(count):
                nxt = first_cluster + index + 1 if index + 1 < count else 0x0FFFFFFF
                struct.pack_into("<I", fat, (first_cluster + index) * 4, nxt)
    if line_pe is not None:
        for index in range(line_cluster_count):
            next_cluster = (line_first_cluster + index + 1
                            if index + 1 < line_cluster_count else 0x0FFFFFFF)
            struct.pack_into("<I", fat, (line_first_cluster + index) * 4, next_cluster)

    root_directory = bytearray(SECTOR_SIZE)
    root_directory[0:32] = make_directory_entry(
        b"HELLO   TXT", 0x20, 3, len(TEST_FILE_CONTENT)
    )
    root_directory[32:64] = make_directory_entry(b"DOCS       ", 0x10, 5)
    root_directory[64:96] = make_directory_entry(
        b"RWTEST  TXT", 0x20, 8, len(FAT32_WRITE_ORIGINAL)
    )
    if hello_elf is not None:
        root_directory[96:128] = make_directory_entry(
            b"HELLO   ELF", 0x20, 9, len(hello_elf)
        )
    if probe_elf is not None:
        root_directory[128:160] = make_directory_entry(
            b"PROBE   ELF", 0x20, 10, len(probe_elf)
        )
    if capability_elf is not None:
        root_directory[160:192] = make_directory_entry(
            b"CAPTEST ELF", 0x20, 11, len(capability_elf)
        )
    if hello_pe is not None:
        root_directory[192:224] = make_directory_entry(
            b"HELLO   EXE", 0x20, 12, len(hello_pe)
        )
    if memory_pe is not None:
        root_directory[224:256] = make_directory_entry(
            b"MEMTEST EXE", 0x20, memory_pe_first_cluster, len(memory_pe)
        )
    if badwrite_elf is not None:
        root_directory[256:288] = make_directory_entry(
            b"BADWRITEELF", 0x20, badwrite_first_cluster, len(badwrite_elf)
        )
    if badptr_elf is not None:
        root_directory[288:320] = make_directory_entry(
            b"BADPTR  ELF", 0x20, badptr_first_cluster, len(badptr_elf)
        )
    if lowbase_pe is not None:
        root_directory[320:352] = make_directory_entry(
            b"LOWBASE EXE", 0x20, lowbase_pe_first_cluster, len(lowbase_pe)
        )
    if realloc_pe is not None:
        root_directory[352:384] = make_directory_entry(
            b"REALLOC EXE", 0x20, realloc_pe_first_cluster, len(realloc_pe)
        )
    if atom_pe is not None:
        root_directory[384:416] = make_directory_entry(
            b"ATOMTESTEXE", 0x20, atom_pe_first_cluster, len(atom_pe)
        )
    if tls_pe is not None:
        root_directory[416:448] = make_directory_entry(
            b"TLSTEST EXE", 0x20, tls_pe_first_cluster, len(tls_pe)
        )
    if critical_section_pe is not None:
        root_directory[448:480] = make_directory_entry(
            b"CRITSECTEXE", 0x20, critical_section_pe_first_cluster,
            len(critical_section_pe)
        )
    if crt_string_pe is not None:
        root_directory[480:512] = make_directory_entry(
            b"STRTEST EXE", 0x20, crt_string_pe_first_cluster,
            len(crt_string_pe)
        )
    root_extra_directory = None
    if root_extra_directory_clusters:
        root_extra_directory = bytearray(SECTOR_SIZE * root_extra_directory_clusters)
        directory_slot = 0
        if dbcs_pe is not None:
            root_extra_directory[directory_slot * 32:(directory_slot + 1) * 32] = make_directory_entry(
                b"DBCSTESTEXE", 0x20, dbcs_pe_first_cluster, len(dbcs_pe)
            )
            directory_slot += 1
        if wide_pe is not None:
            root_extra_directory[directory_slot * 32:(directory_slot + 1) * 32] = make_directory_entry(
                b"WIDETESTEXE", 0x20, wide_pe_first_cluster, len(wide_pe)
            )
            directory_slot += 1
        if module_pe is not None:
            alias = b"MODTEST EXE"
            lfn_entries = make_long_name_entries("MODULETEST.EXE", alias)
            for lfn_entry in lfn_entries:
                start = directory_slot * 32
                root_extra_directory[start:start + 32] = lfn_entry
                directory_slot += 1
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                alias, 0x20, module_pe_first_cluster, len(module_pe)
            )
            directory_slot += 1
        if virtualquery_pe is not None:
            alias = b"VIRTUA~1EXE"
            lfn_entries = make_long_name_entries("VIRTUALQUERY.EXE", alias)
            for lfn_entry in lfn_entries:
                start = directory_slot * 32
                root_extra_directory[start:start + 32] = lfn_entry
                directory_slot += 1
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                alias, 0x20, virtualquery_pe_first_cluster,
                len(virtualquery_pe)
            )
            directory_slot += 1
        if vprotect_pe is not None:
            # VPROTECT.EXE is a valid 8.3 name, so no long-name entries.
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"VPROTECTEXE", 0x20, vprotect_pe_first_cluster,
                len(vprotect_pe)
            )
            directory_slot += 1
        if terminate_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"TERMTESTEXE", 0x20, terminate_pe_first_cluster, len(terminate_pe))
            directory_slot += 1
        if tls_reject_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"TLSREJ  EXE", 0x20, tls_reject_first_cluster, len(tls_reject_pe))
            directory_slot += 1
        if locale_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"LOCTEST EXE", 0x20, locale_first_cluster, len(locale_pe))
            directory_slot += 1
        if tls_init_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"TLSINIT EXE", 0x20, tls_init_first_cluster, len(tls_init_pe))
            directory_slot += 1
        if clock_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"CLOCKTSTEXE", 0x20, clock_first_cluster, len(clock_pe))
            directory_slot += 1
        if crt_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"CRTTEST EXE", 0x20, crt_first_cluster, len(crt_pe))
            directory_slot += 1
        if console_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"COUTTESTEXE", 0x20, console_first_cluster, len(console_pe))
            directory_slot += 1
        if input_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"CINTEST EXE", 0x20, input_first_cluster, len(input_pe))
            directory_slot += 1
        if line_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"LINETESTEXE", 0x20, line_first_cluster, len(line_pe))
            directory_slot += 1
        if file_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"FILETESTEXE", 0x20, file_first_cluster, len(file_pe))
            directory_slot += 1
        if ext_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"EXTTEST EXE", 0x20, ext_first_cluster, len(ext_pe))
            directory_slot += 1
        if p18_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"P18TEST EXE", 0x20, p18_first_cluster, len(p18_pe))
            directory_slot += 1
        if p19_pe is not None:
            start = directory_slot * 32
            root_extra_directory[start:start + 32] = make_directory_entry(
                b"P19TEST EXE", 0x20, p19_first_cluster, len(p19_pe))
            directory_slot += 1
        for name, data, first_cluster, _ in phase20_layout:
            if data is not None:
                short_name = name.encode("ascii").ljust(8, b" ") + b"EXE"
                start = directory_slot * 32
                root_extra_directory[start:start + 32] = make_directory_entry(
                    short_name, 0x20, first_cluster, len(data))
                directory_slot += 1
        if (directory_slot + 1) * 32 > len(root_extra_directory):
            raise SystemExit("extra root directory entries exceed allocated clusters")

    docs_directory = bytearray(SECTOR_SIZE)
    docs_directory[0:32] = make_directory_entry(b".          ", 0x10, 5)
    docs_directory[32:64] = make_directory_entry(b"..         ", 0x10, 2)
    docs_directory[64:96] = make_directory_entry(
        b"README  TXT", 0x20, 6, len(NESTED_FILE_CONTENT)
    )
    long_name = "Long Notes File.txt"
    long_short_name = b"LONGNO~1TXT"
    lfn_entries = make_long_name_entries(long_name, long_short_name)
    offset = 96
    for lfn_entry in lfn_entries:
        docs_directory[offset:offset + 32] = lfn_entry
        offset += 32
    docs_directory[offset:offset + 32] = make_directory_entry(
        long_short_name, 0x20, 7, len(LONG_NAME_CONTENT)
    )
    offset += 32
    bad_long_short_name = b"BADCHE~1TXT"
    bad_lfn_entries = make_long_name_entries(
        "Bad Checksum.txt", bad_long_short_name
    )
    bad_lfn_entries[0] = bytearray(bad_lfn_entries[0])
    bad_lfn_entries[0][13] ^= 0x55
    for lfn_entry in bad_lfn_entries:
        docs_directory[offset:offset + 32] = lfn_entry
        offset += 32
    docs_directory[offset:offset + 32] = make_directory_entry(
        bad_long_short_name, 0x20, 7, len(LONG_NAME_CONTENT)
    )

    first_fat_lba = PARTITION_START + FAT32_RESERVED_SECTORS
    second_fat_lba = first_fat_lba + FAT32_SIZE_SECTORS
    first_data_lba = second_fat_lba + FAT32_SIZE_SECTORS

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

        image.seek(PARTITION_START * SECTOR_SIZE)
        image.write(boot_sector)
        image.seek((PARTITION_START + 1) * SECTOR_SIZE)
        image.write(fsinfo)
        image.seek((PARTITION_START + 6) * SECTOR_SIZE)
        image.write(boot_sector)
        image.seek((PARTITION_START + 7) * SECTOR_SIZE)
        image.write(fsinfo)
        image.seek(first_fat_lba * SECTOR_SIZE)
        image.write(fat)
        image.seek(second_fat_lba * SECTOR_SIZE)
        image.write(fat)
        image.seek(first_data_lba * SECTOR_SIZE)
        image.write(root_directory)
        image.seek((first_data_lba + 6) * SECTOR_SIZE)
        image.write(FAT32_WRITE_ORIGINAL)
        if hello_elf is not None:
            image.seek((first_data_lba + 7) * SECTOR_SIZE)
            image.write(hello_elf)
        if probe_elf is not None:
            image.seek((first_data_lba + 8) * SECTOR_SIZE)
            image.write(probe_elf)
        if capability_elf is not None:
            image.seek((first_data_lba + 9) * SECTOR_SIZE)
            image.write(capability_elf)
        if hello_pe is not None:
            image.seek((first_data_lba + 10) * SECTOR_SIZE)
            image.write(hello_pe)
        if memory_pe is not None:
            image.seek((first_data_lba + memory_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(memory_pe)
        if badwrite_elf is not None:
            image.seek((first_data_lba + badwrite_first_cluster - 2) * SECTOR_SIZE)
            image.write(badwrite_elf)
        if badptr_elf is not None:
            image.seek((first_data_lba + badptr_first_cluster - 2) * SECTOR_SIZE)
            image.write(badptr_elf)
        if lowbase_pe is not None:
            image.seek((first_data_lba + lowbase_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(lowbase_pe)
        if realloc_pe is not None:
            image.seek((first_data_lba + realloc_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(realloc_pe)
        if atom_pe is not None:
            image.seek((first_data_lba + atom_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(atom_pe)
        if tls_pe is not None:
            image.seek((first_data_lba + tls_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(tls_pe)
        if critical_section_pe is not None:
            image.seek((first_data_lba +
                        critical_section_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(critical_section_pe)
        if crt_string_pe is not None:
            image.seek((first_data_lba +
                        crt_string_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(crt_string_pe)
        if dbcs_pe is not None:
            image.seek((first_data_lba +
                        dbcs_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(dbcs_pe)
        if wide_pe is not None:
            image.seek((first_data_lba +
                        wide_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(wide_pe)
        if module_pe is not None:
            image.seek((first_data_lba +
                        module_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(module_pe)
        if virtualquery_pe is not None:
            image.seek((first_data_lba +
                        virtualquery_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(virtualquery_pe)
        if vprotect_pe is not None:
            image.seek((first_data_lba +
                        vprotect_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(vprotect_pe)
        if terminate_pe is not None:
            image.seek((first_data_lba + terminate_pe_first_cluster - 2) * SECTOR_SIZE)
            image.write(terminate_pe)
        if tls_reject_pe is not None:
            image.seek((first_data_lba + tls_reject_first_cluster - 2) * SECTOR_SIZE)
            image.write(tls_reject_pe)
        if locale_pe is not None:
            image.seek((first_data_lba + locale_first_cluster - 2) * SECTOR_SIZE)
            image.write(locale_pe)
        if tls_init_pe is not None:
            image.seek((first_data_lba + tls_init_first_cluster - 2) * SECTOR_SIZE)
            image.write(tls_init_pe)
        if clock_pe is not None:
            image.seek((first_data_lba + clock_first_cluster - 2) * SECTOR_SIZE)
            image.write(clock_pe)
        if crt_pe is not None:
            image.seek((first_data_lba + crt_first_cluster - 2) * SECTOR_SIZE)
            image.write(crt_pe)
        if console_pe is not None:
            image.seek((first_data_lba + console_first_cluster - 2) * SECTOR_SIZE)
            image.write(console_pe)
        if input_pe is not None:
            image.seek((first_data_lba + input_first_cluster - 2) * SECTOR_SIZE)
            image.write(input_pe)
        if file_pe is not None:
            image.seek((first_data_lba + file_first_cluster - 2) * SECTOR_SIZE)
            image.write(file_pe)
        if ext_pe is not None:
            image.seek((first_data_lba + ext_first_cluster - 2) * SECTOR_SIZE)
            image.write(ext_pe)
        if p18_pe is not None:
            image.seek((first_data_lba + p18_first_cluster - 2) * SECTOR_SIZE)
            image.write(p18_pe)
        if p19_pe is not None:
            image.seek((first_data_lba + p19_first_cluster - 2) * SECTOR_SIZE)
            image.write(p19_pe)
        for _, data, first_cluster, _ in phase20_layout:
            if data is not None:
                image.seek((first_data_lba + first_cluster - 2) * SECTOR_SIZE)
                image.write(data)
        if line_pe is not None:
            image.seek((first_data_lba + line_first_cluster - 2) * SECTOR_SIZE)
            image.write(line_pe)
        if root_extra_directory is not None:
            image.seek((first_data_lba + root_extra_cluster - 2) *
                       SECTOR_SIZE)
            image.write(root_extra_directory)
        image.seek((first_data_lba + 3) * SECTOR_SIZE)
        image.write(docs_directory)
        image.seek((first_data_lba + 4) * SECTOR_SIZE)
        image.write(NESTED_FILE_CONTENT)
        image.seek((first_data_lba + 5) * SECTOR_SIZE)
        image.write(LONG_NAME_CONTENT)
        image.seek((first_data_lba + 1) * SECTOR_SIZE)
        image.write(TEST_FILE_CONTENT[:SECTOR_SIZE])
        image.write(TEST_FILE_CONTENT[SECTOR_SIZE:])
        # LBA 40 is unpartitioned; an opt-in kernel self-test writes and restores it.
        image.seek(AHCI_WRITE_TEST_LBA * SECTOR_SIZE)
        image.write(AHCI_WRITE_TEST_MARKER.ljust(SECTOR_SIZE, b"\0"))

    suffix = ""
    if hello_elf is not None:
        suffix += " and HELLO.ELF launcher fixture"
    if probe_elf is not None:
        suffix += " and PROBE.ELF syscall-protection fixture"
    if capability_elf is not None:
        suffix += " and CAPTEST.ELF capability fixture"
    if hello_pe is not None:
        suffix += " and HELLO.EXE Win64 launcher fixture"
    if memory_pe is not None:
        suffix += " and MEMTEST.EXE Win64 memory API fixture"
    if badwrite_elf is not None:
        suffix += " and BADWRITE.ELF invalid overwrite-pointer fixture"
    if badptr_elf is not None:
        suffix += " and BADPTR.ELF invalid syscall-buffer fixture"
    if lowbase_pe is not None:
        suffix += " and LOWBASE.EXE 0x500000 non-relocatable Win64 fixture"
    if realloc_pe is not None:
        suffix += " and REALLOC.EXE Win64 CRT realloc fixture"
    if atom_pe is not None:
        suffix += (
            " and ATOMTEST.EXE Win64 local atom/event/mutex/semaphore/"
            "multiple-wait fixture"
        )
    if tls_pe is not None:
        suffix += " and TLSTEST.EXE Win64 process-private TLS fixture"
    if critical_section_pe is not None:
        suffix += " and CRITSECT.EXE bounded Win64 critical-section fixture"
    if crt_string_pe is not None:
        suffix += " and STRTEST.EXE bounded Win64 CRT string fixture"
    if dbcs_pe is not None:
        suffix += " and DBCSTEST.EXE bounded Win64 DBCS query fixture"
    if wide_pe is not None:
        suffix += " and WIDETEST.EXE bounded Win64 codepage fixture"
    if module_pe is not None:
        suffix += " and MODULETEST.EXE bounded Win64 module lookup fixture"
    if virtualquery_pe is not None:
        suffix += " and VIRTUALQUERY.EXE bounded Win64 VirtualQuery fixture"
    if vprotect_pe is not None:
        suffix += " and VPROTECT.EXE bounded Win64 VirtualProtect fixture"
    if terminate_pe is not None:
        suffix += " and TERMTEST.EXE bounded Win64 TerminateProcess fixture"
    if tls_reject_pe is not None:
        suffix += " and TLSREJ.EXE static TLS negative preflight fixture"
    if locale_pe is not None:
        suffix += " and LOCTEST.EXE C-locale CRT fixture"
    if tls_init_pe is not None:
        suffix += " and TLSINIT.EXE static TLS initial-thread fixture"
    if clock_pe is not None:
        suffix += " and CLOCKTST.EXE UTC FILETIME fixture"
    if crt_pe is not None:
        suffix += " and CRTTEST.EXE CRT startup fixture"
    if console_pe is not None:
        suffix += " and COUTTEST.EXE CRT console fixture"
    if input_pe is not None:
        suffix += " and CINTEST.EXE CRT raw console input fixture"
    if line_pe is not None:
        suffix += " and LINETEST.EXE CRT cooked console fixture"
    for name, data, _, _ in phase20_layout:
        if data is not None:
            suffix += f" and {name}.EXE Phase 20 GUI fixture"
    print(f"Created {image_path} with FAT32 read/write fixtures{suffix}.")


if __name__ == "__main__":
    main()
