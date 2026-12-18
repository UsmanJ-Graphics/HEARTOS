# Phase 17 C6 — file characters and lines

MSVCRT getc/fgetc, ungetc, putc/fputc, fgets and fputs now support the
bounded C4 file streams. Standard streams continue through the existing
console shims. File streams have one byte of pushback, shared with fread.
A successful seek discards pushback. ftell and SEEK_CUR account for it.

File fgets accepts capacities 1–256. File fputs accepts up to 4096 bytes.
Transfers remain binary and use the existing VFS limits. FAT32 remains
read-only. File-backed fflush and append/update modes remain unsupported.

Run `make BUILD=build-c6 test-crt-file test-crt-line test-crt-input test-crt-console test-elf64-disk test-reproducible-fixtures`.
Boot the launcher disk and run `hrun filetest.exe`. The fixture checks
file character I/O, line I/O, pushback and positioning.

QEMU acceptance passed in the supplied guest log: boot reported zero errors
and warnings; after Valve approval, `hrun filetest.exe` printed
`Win64 CRT file stream round trip passed.` and exited with code 0. The guest
run complements the host checks for the bounded FILETEST fixture; it does not
establish general C runtime or Windows application compatibility.
