<p align="center"><img src="assets/banner.svg" alt="HeartOS" width="100%"></p>

# HeartOS

**A from-scratch x86-64 operating system — dual BIOS/UEFI boot, a GUI desktop, an AI safety layer, and bounded Windows-program compatibility.**

![C++](https://img.shields.io/badge/C%2B%2B-informational?style=flat-square) ![x86-64 Assembly](https://img.shields.io/badge/x86-64_Assembly-informational?style=flat-square) ![UEFI](https://img.shields.io/badge/UEFI-informational?style=flat-square) ![BIOS](https://img.shields.io/badge/BIOS-informational?style=flat-square) ![QEMU](https://img.shields.io/badge/QEMU-informational?style=flat-square)

## Overview

HeartOS is a substantial from-scratch operating-system project, not a tutorial kernel. It boots through both a classic BIOS path and a UEFI path into a shared 64-bit kernel, manages its own memory, schedules processes, talks to real storage hardware, separates ring-3 user space from the kernel, and renders a composited desktop GUI on a GOP framebuffer. On top of that sit two signature systems: **HeartAI**, a policy/safety layer that gates what programs may do, and a **bounded Windows compatibility layer** that loads and runs small PE32+ console programs.

## Features

- **Dual boot paths** — BIOS: 512-byte Stage 1 → Stage 2 → A20 → Protected Mode → PAE → 4-level paging → Long Mode → 64-bit kernel. UEFI: firmware loads `EFI/BOOT/BOOTX64.EFI`, which loads the kernel ELF and hands off framebuffer, memory map, ACPI RSDP and stack via a `HeartOSBootInfo` structure.
- **Memory management** — bitmap physical frame allocator, page-frame manager, VMM with 4 KiB map/unmap/translate and NX gating, first-fit kernel heap, isolated user address spaces with per-page permissions and W^X.
- **Processes & syscalls** — process/thread structures, context switching, scheduler, synchronization, a defined syscall ABI, and ring-3 user/kernel separation.
- **Drivers & storage** — PS/2 keyboard/mouse, PIT timer, serial logging, PCI, AHCI storage with DMA, GPT validation, VFS and a read-only FAT32 mount, file descriptors.
- **User space** — HeartShell and utilities, a restricted static ELF64 launcher with `argc`/`argv`, and the **HDesktop GUI**: GOP framebuffer compositor with Files and HeartMonitor windows, drag/focus/minimize/close, dock, Terminal and Settings.
- **HeartAI safety layer** — ValveManager policy evaluator (SAFE / CONFIRM / BLOCK) gating syscalls and program launches, a Heart state machine (NORMAL / ALERT / PROTECT / RECOVERY), an Instinct Engine monitoring syscall probes, low memory and run-queue pressure, and fixed-point neural inference with an offline training pipeline.
- **Windows compatibility (bounded)** — PE32+ loader with relocations, TLS, threads, SEH/unwind and a dynamic DLL loader, bridging a KERNEL32/MSVCRT subset plus USER32/GDI32 exports. The target-program import matrix reached **145/145**, and an unmodified `BAAP.EXE` ran interactively in QEMU with rendered output and a clean exit.
- **Testing** — host regression tests (`make test`), QEMU + OVMF UEFI boots, clean-disk boot with zero boot errors/warnings, reproducible fixtures, and fault injection for invalid user pointers.

## Architecture

![HeartOS architecture](assets/architecture.svg)

## Tech stack

- C++
- x86-64 Assembly
- UEFI
- BIOS
- QEMU

## Build & run

Build on Ubuntu with NASM, GCC/G++, binutils and QEMU. For UEFI you also need GNU-EFI and OVMF (see `docs/UEFI_ARCHITECTURE.md`).

```bash
make bios        # BIOS image
make run         # boot it in QEMU

make uefi        # UEFI image
make run-uefi    # boot under OVMF

make test        # host regression tests
make usb-image   # GPT + FAT32 USB image (never writes a physical disk)
```

## Project structure

```text
boot/      BIOS Stage 1/2 and UEFI loader
kernel/    core kernel: memory, scheduler, syscalls
include/   shared headers
gui/       HDesktop compositor and windows
user/      HeartShell, utilities, ELF launcher
ai/ heart/ brain/ valve/   HeartAI safety systems
docs/      architecture, build & test, UEFI notes
tests/     host regression tests
```

## Status

Actively developed research/learning OS. Honest limits: single CPU, memory below 4 GiB, no demand paging/swapping/copy-on-write/ASLR, no networking, no SMP, no user authentication yet (no entropy source/secure credential store), and Windows compatibility is a bounded subset — it does not run large applications such as Office or browsers. See `ROADMAP.md` and `PROGRESS.md` for the full phase history.

---

Built by [Usman Javed](https://github.com/UsmanJ-Graphics) · Graphics programmer & systems developer
