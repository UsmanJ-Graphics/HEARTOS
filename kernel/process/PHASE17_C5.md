# Phase 17 C5 — file positioning and status

MSVCRT fseek, ftell, rewind, feof, ferror and clearerr operate on the
bounded C4 file streams. fseek accepts signed 32-bit offsets and origins
0 (begin), 1 (current), and 2 (end). ftell returns -1 if the position
exceeds the signed 32-bit range. Successful seeks clear EOF. Rewind
clears both status flags. Reads that reach EOF set the EOF flag, and
failed file transfers set the error flag.

The existing VFS seek limits and read-only FAT32 restrictions remain
in effect. File positioning on standard streams is unsupported.

Run `make BUILD=build-c5 test-crt-file test-elf64-disk test-reproducible-fixtures`.
The FILETEST.EXE fixture now also checks positioning and status.

QEMU acceptance passed in the supplied guest log: boot completed with zero
errors and warnings; after approving `hrun filetest.exe`, the guest printed
`Win64 CRT file stream round trip passed.` and exited with code 0. The fixture
exercises seeking, position reporting, EOF/error status, and clearing status.
This verifies those calls in the bounded test fixture, not general MSVCRT
compatibility.
