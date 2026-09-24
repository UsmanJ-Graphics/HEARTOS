# HeartOS ARM64 UEFI target

The UEFI removable-media filename for AArch64 is:

    EFI/BOOT/BOOTAA64.EFI

The ARM64 loader will be added after the x86_64 UEFI loader and kernel handoff are validated. The shared UEFI boot protocol is already represented by `include/heartos_boot.h`; ARM64 will have its own entry assembly and architecture layer.
