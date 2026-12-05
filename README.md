# HeartOS

HeartOS is a from-scratch x86-64 operating-system project.

## Current boot architecture

BIOS -> Stage 1 (512-byte boot sector) -> Stage 2 -> A20 -> Protected Mode -> PAE -> 4-level paging -> Long Mode -> 64-bit kernel

The x86_64 UEFI path runs alongside BIOS: UEFI firmware loads
`EFI/BOOT/BOOTX64.EFI`, which loads the kernel ELF from the active build
directory and enters the shared
kernel entry point with the `HeartOSBootInfo` handoff. The UEFI kernel embeds
and starts a small ring-3 user shell; the BIOS image keeps the kernel shell.

The first milestone deliberately keeps the system small and testable:

- Stage 1 is exactly 512 bytes.
- Stage 1 loads 32 sectors of Stage 2 to physical `0x8000`.
- Stage 2 loads up to 32 sectors of the kernel to physical `0x10000`.
- Stage 2 builds an identity map for the first 2 MiB using a 2 MiB page.
- The kernel starts in 64-bit Long Mode at `0x10000`.
- VGA text memory is at `0xB8000`.
- The initial stack is at `0x1F0000`.

## Disk layout

Sector numbers below are BIOS/CHS-style 1-based sector numbers; LBA is zero-based.

- Sector 1: Stage 1
- Sectors 2-33: Stage 2
- Sectors 34-65: kernel image area

The Makefile pads Stage 2 and the kernel to fixed sector ranges.

## Build environment

Run the BIOS build inside Ubuntu with NASM, GCC/G++, binutils and QEMU:

```bash
make bios
make run
```

For UEFI, install GNU-EFI and OVMF as described in
[`docs/UEFI_ARCHITECTURE.md`](docs/UEFI_ARCHITECTURE.md), then use:

```bash
make uefi         # build BOOTX64.EFI, kernel ELF, and the platform ESP
make run-uefi     # boot the ESP directory with OVMF in QEMU
make usb-image    # create a GPT + FAT32 image under the platform build dir
```

If you are using the VirtualBox shared folder, keep the project in
`/media/sf_HEART_OS` and run the commands from Ubuntu. The Makefile includes
the compiler target triple in its default build directory (for example,
`build-x86_64-linux-gnu/` or `build-x86_64-w64-mingw32/`) so Linux and Windows
toolchains cannot mix object files in the shared folder. Set `BUILD=build` (or
another directory) to override this choice.

## Important

This is a working architecture scaffold, not a finished general-purpose operating system. The boot chain is implemented first; kernel subsystems are added one milestone at a time.

## Win64 application compatibility

HeartOS can currently load and run small PE32+ x86-64 console programs. Its
import bridge supports a bounded set of KERNEL32/KERNELBASE and Windows API-set
calls, plus these MSVCRT/UCRT memory, string, and allocation exports:
`memcpy`, `memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `strcpy`, `malloc`,
and `free`. `malloc`/`free` use HeartOS's page-backed user memory syscalls; they
are minimal compatibility shims, not a general-purpose Windows heap. The
`GetModuleHandleA/W(NULL)` subset returns the current executable's actual image
base; looking up named DLLs is not implemented. The
`GetModuleFileNameA/W(NULL)` subset returns the running executable's VFS path
in `C:\` form for ASCII paths; callers must provide a buffer large enough for
the full path. `GetFileAttributesW` accepts bounded ASCII-only UTF-16 paths
and reports the same file/directory attributes as `GetFileAttributesA`.
`GetCommandLineA/W` return immutable ASCII/UTF-16 command-line strings with the
current executable path (quoted when it contains spaces) followed by the
arguments passed to `hrun`.
Argument text is currently limited to 256 printable ASCII bytes, and the whole
command line to 320 characters; full Windows quoting/Unicode rules are not
implemented. The `MEMTEST.EXE` fixture asserts exact A/W content for quoted
paths, multiple arguments, and the supported limit; host C++ tests cover
rejection of overlong input.
`SetFilePointerEx` validates its 64-bit displacement and optional result
pointer through the kernel, though current VFS positions remain limited to
32 bits.
The runtime does not yet provide CRT startup, stdio, locale, exceptions, C++ ABI,
graphics, networking, or arbitrary DLL support. This is an incremental
compatibility layer and does not run large desktop applications such as Office,
browsers, Steam, or games yet.

## Real-hardware Stage 1 fix

The current version includes a hardened BIOS Stage 1 for the Dell Latitude 5480:
EDD detection, LBA/CHS fallback, retries, BIOS status reporting, and safe boot-drive
preservation. See `docs/BOOT_STAGE1.md`.
