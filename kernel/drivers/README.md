# Drivers

The kernel currently has serial, PS/2 keyboard, PIT timer, and GOP/VGA console
drivers. PCI configuration mechanism #1 enumerates devices and follows
PCI-to-PCI bridges during startup. It reports mass-storage, AHCI, USB, and
xHCI controller counts for later storage-driver work.

PCI enumeration does not yet route PCI interrupts. The AHCI driver enables
the controller, identifies the first SATA disk, and supports single-sector
512-byte DMA reads and writes plus ATA cache flush. Normal boots only read the
disk; VFS and shell writes to FAT32 remain disabled. An opt-in QEMU self-test
writes a guarded scratch sector, flushes and verifies it, then restores and
verifies its original marker. A second opt-in test overwrites the disposable
volume's existing `RWTEST.TXT` with a 1300-byte payload, allocating clusters,
verifying both FAT copies, and restoring the original contents. Shrinking frees
the unused tail clusters and invalidates FAT32 FSInfo free-space hints.
The user shell can create an empty root-level 8.3 file on the disposable disk
with `Hcreate`; `Htouch` remains RAM-only.
`Hrm` removes a root-level 8.3 file on the guarded disk and frees its FAT chain.
`make run-uefi` creates a disposable 64 MiB SATA image
containing a GPT partition formatted with a small FAT32 test volume. HeartOS
validates the primary GPT, mounts the FAT32 volume read-only, and exposes root
and nested short-name and printable-ASCII long-name paths through VFS. `Hls [path]` lists
the selected directory and `Hcat path` reads a file; directory entries end in
`/`. LFN order and alias checksums are validated, with fallback to the 8.3
alias for unsupported or invalid long names. The first VFS read caches a file
in RAM; attempts to open a disk-backed file for writing are rejected. New VFS
files are still RAM-only.

Run the AHCI sector write and FAT32 file overwrite tests with:

```sh
make clean
make FAT32_WRITE_SELF_TEST=1 uefi
make FAT32_WRITE_SELF_TEST=1 run-uefi
```

The tests check a unique marker at unpartitioned LBA 40 before writing, then
flush and read back the pattern before restoring, flushing, and verifying the
original sector. The FAT32 test is allowed only after that scratch-sector guard
passes and the expected disposable GPT layout is found. In this opt-in build,
`Hwrite RWTEST.TXT <text>` can then rewrite an existing test-volume
file; `Hcat RWTEST.TXT` sees the refreshed contents. Both write paths are
disabled in ordinary builds.
