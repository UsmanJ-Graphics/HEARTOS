# Drivers

The kernel currently has serial, PS/2 keyboard, PIT timer, and GOP/VGA console
drivers. PCI configuration mechanism #1 enumerates devices and follows
PCI-to-PCI bridges during startup. It reports mass-storage, AHCI, USB, and
xHCI controller counts for later storage-driver work.

PCI enumeration does not yet route PCI interrupts. The AHCI driver enables
the controller, identifies the first SATA disk, and reads one 512-byte sector
using DMA. `make run-uefi` creates a disposable 64 MiB SATA image containing a
GPT partition formatted with a small FAT32 test volume. HeartOS validates the
primary GPT, mounts the FAT32 volume read-only, and exposes root and nested
short-name and printable-ASCII long-name paths through VFS. `Hls [path]` lists
the selected directory and `Hcat path` reads a file; directory entries end in
`/`. LFN order and alias checksums are validated, with fallback to the 8.3
alias for unsupported or invalid long names. The first VFS read caches a file
in RAM; attempts to open a disk-backed file for writing are rejected. New VFS
files are still RAM-only, and the kernel does not write disk sectors.
