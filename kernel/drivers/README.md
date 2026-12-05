# Drivers

The kernel currently has serial, PS/2 keyboard, PIT timer, and GOP/VGA console
drivers. PCI configuration mechanism #1 enumerates devices and follows
PCI-to-PCI bridges during startup. It reports mass-storage, AHCI, USB, and
xHCI controller counts for later storage-driver work.

`PCI::query_capabilities()` walks a function's standard capability list
(configuration space only, read-only) and reports whether it advertises MSI or
MSI-X, with validated layouts. A malformed list yields a diagnostic result for
that device only; enumeration is unaffected. Host test (no kernel build
needed):

```sh
g++ -std=c++17 -Wall -Wextra -Wpedantic -Werror -O2 \
    tests/pci_capabilities_host_test.cpp -o /tmp/pci_capabilities_host_test \
    && /tmp/pci_capabilities_host_test
```

`PCI::enable_msi()` / `PCI::disable_msi()` are the only code that writes MSI
state. `enable_msi()` validates the parsed capability (`PCI::Msi::select`),
handles the 32/64-bit and per-vector-mask layouts, programs ONE fixed-delivery
vector to a physical APIC ID, verifies the registers by readback, sets the PCI
Command INTx Disable bit so legacy INTx is not also active, and only then sets
the MSI enable bit; any failure rolls everything back. MSI-X is never modified
(and an already-enabled MSI-X function is refused). The pure parts (layout
offsets, vector validation, message address/data) have a host test that does
not and cannot validate APIC hardware delivery:

```sh
g++ -std=c++17 -Wall -Wextra -Wpedantic -Werror -O2 \
    tests/msi_setup_host_test.cpp -o /tmp/msi_setup_host_test \
    && /tmp/msi_setup_host_test
```

The AHCI driver has one optional MSI path, used only by
`AHCI::msi_read_self_test()` at boot (after the PIT starts). It reads sector 0
with the completion delivered by MSI through the local APIC, with a 1 s
bounded wait, compares the data with a polled read, and then always disables
the AHCI interrupt enables and MSI again. Serial output is either "AHCI MSI
completion self-test passed; the AHCI completion ISR ran." (reported only if
the handler actually ran) or an explicit "polling fallback retained" line
with the reason (no MSI capability, x2APIC active, LAPIC not usable, readback
mismatch, or no interrupt within the timeout). All other disk I/O, including
every write path, keeps polling. Build with
`-DHEARTOS_DISABLE_AHCI_MSI_SELF_TEST` to skip the self-test.

There is no general PCI interrupt routing: no INTx/IOAPIC routing, no MSI-X,
and no SMP. The AHCI driver enables
the controller, identifies the first SATA disk, and supports single-sector
512-byte DMA reads and writes plus ATA cache flush. Normal boots only read the
disk; VFS and shell writes to FAT32 remain disabled. An opt-in QEMU self-test
writes a guarded scratch sector, flushes and verifies it, then restores and
verifies its original marker. A second opt-in test overwrites the disposable
volume's existing `RWTEST.TXT` with a 1300-byte payload, allocating clusters,
verifying both FAT copies, and restoring the original contents. Shrinking frees
the unused tail clusters and invalidates FAT32 FSInfo free-space hints.
The user shell can create an empty 8.3 file in an existing directory on the
disposable disk with `Hcreate`; `Htouch` remains RAM-only. `Hrm` removes an 8.3
file and frees its FAT chain.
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

`make run-uefi` regenerates the disposable image on every run. To relaunch
against the image that already exists (for example, to confirm a saved
`/HSHELL.CFG` after a restart), use `make run-uefi-existing-test-disk` with the
same `BUILD=` and `*_WRITE_SELF_TEST=` values; it fails if the image is missing
and never regenerates it. `make clean` still deletes the image.

The tests check a unique marker at unpartitioned LBA 40 before writing, then
flush and read back the pattern before restoring, flushing, and verifying the
original sector. The FAT32 test is allowed only after that scratch-sector guard
passes and the expected disposable GPT layout is found. In this opt-in build,
`Hwrite RWTEST.TXT <text>` can then rewrite an existing test-volume
file; `Hcat RWTEST.TXT` sees the refreshed contents. Both write paths are
disabled in ordinary builds.
