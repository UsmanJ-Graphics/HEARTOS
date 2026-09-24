# HeartOS UEFI Architecture

## Boot paths

### Legacy compatibility path

BIOS -> Stage 1 -> Stage 2 -> x86_64 kernel

### New UEFI path

UEFI firmware -> `EFI/BOOT/BOOTX64.EFI` -> HeartBoot UEFI loader -> ELF kernel -> shared `_start` -> existing `kmain` -> HeartKernel

### Future ARM64 path

UEFI ARM64 firmware -> `EFI/BOOT/BOOTAA64.EFI` -> HeartBoot ARM64 loader -> ARM64 kernel -> ARM64 entry point

## Why this removes the Legacy-mode switching problem

The Dell can stay in UEFI boot mode. A properly formatted FAT EFI System Partition containing the standard removable-media boot path can be discovered directly by UEFI firmware. The current legacy BIOS stage-1 code is no longer involved.

## Target removable USB layout

    EFI/
      BOOT/
        BOOTX64.EFI
        BOOTAA64.EFI        # future ARM64 build
      HEARTOS/
        kernel.elf

    HEARTOS/
      config/

The same USB can carry both architecture-specific EFI executables because UEFI defines different default filenames for x64 and AArch64 removable media.

## Kernel handoff

The loader passes a `HeartOSBootInfo` structure containing:

- protocol/version, framebuffer base/size/resolution/pitch/pixel format
- UEFI memory map address, byte size, descriptor size and descriptor version
- ACPI RSDP/revision, kernel load range/entry point and allocated stack
- bootloader name/version

`include/heartos_boot.h` documents ABI v2. The memory-map pointer addresses the
raw firmware descriptors and must be stepped using the reported descriptor
size. After `ExitBootServices`, the kernel owns the machine and must not call
UEFI boot services. The shared kernel entry installs HeartOS flat long-mode
descriptors, selects the UEFI-provided stack or existing BIOS stack, and calls
the existing `kernel/core/kernel_main.cpp` implementation. BIOS Stage 2 passes
a null register value; the shared entry supplies a BIOS-protocol record with
the known kernel and stack ranges. The BIOS loader does not yet provide a
firmware memory map or ACPI pointer, and its existing VGA and serial paths stay
active.

The early display driver accepts GOP RGB/BGR 32-bit framebuffers, clears the
screen and renders its compact boot log there. Unsupported GOP formats disable
the VGA text-memory path safely; COM1 serial logging remains available.

## Ubuntu build and QEMU test

Install the build tools in Ubuntu:

```bash
sudo apt update
sudo apt install build-essential gcc g++ binutils nasm make gnu-efi qemu-system-x86 ovmf mtools gdisk dosfstools
```

Build both boot paths or select one explicitly:

```bash
make                 # BIOS and UEFI
make bios            # existing BIOS image only
make uefi            # EFI app, common kernel ELF, and build/esp/
make run              # BIOS QEMU
make run-uefi         # OVMF boots build/esp/
```

If the OVMF firmware file is in a different location, set it explicitly, for
example `make run-uefi OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd`.
`make usb-image` creates `build/heartos-uefi-usb.img`, a GPT disk with a FAT32
EFI System Partition. It refuses to overwrite an existing image and never
writes to a physical disk. To copy it to a USB, identify the device by model,
size and stable by-id path first:

```bash
lsblk -o NAME,MODEL,SIZE,TRAN,MOUNTPOINTS
ls -l /dev/disk/by-id/usb-*
sudo dd if=build/heartos-uefi-usb.img of=/dev/disk/by-id/REPLACE_WITH_THE_VERIFIED_USB_ID bs=4M status=progress conv=fsync
```

Replace the destination with the verified whole USB device, not a partition.
No image target writes to a physical disk automatically.

For a Dell Latitude 5480, use `make usb-image`, write that image to a USB with
an explicitly selected removable device, then choose the entry prefixed
`UEFI:` from the F12 menu. Legacy/CSM mode is not used by this boot path.

The QEMU and hardware boot steps still need to be executed in Ubuntu/OVMF and on
the laptop before either is considered verified.

## Migration rule

Do not delete the working BIOS loader until the UEFI path has booted successfully on the Dell and in QEMU. Keep both paths during the transition.
