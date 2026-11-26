# Drivers

The kernel currently has serial, PS/2 keyboard, PIT timer, and GOP/VGA console
drivers. PCI configuration mechanism #1 enumerates devices and follows
PCI-to-PCI bridges during startup. It reports mass-storage, AHCI, USB, and
xHCI controller counts for later storage-driver work.

PCI enumeration does not yet route PCI interrupts. The AHCI driver enables
the controller, identifies the first SATA disk, and reads one 512-byte sector
using DMA. `make run-uefi` attaches a disposable 16 MiB SATA image and clears
its first sector before each run; the startup self-test verifies that sector
can be read as zero. HeartOS does not write disk sectors, and the current VFS
remains memory-only.
