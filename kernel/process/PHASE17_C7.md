# Phase 17 C7 — stream flushing and lifecycle

File-backed fflush validates a live stream and returns success. File writes
already complete synchronously through the unbuffered RAM VFS. fflush(NULL)
and standard output/error retain the existing console behavior. There is
no disk durability or fsync guarantee. FAT32 remains read-only.

Closing a file clears its pushback and status when the descriptor closes
successfully. If close fails, the slot remains available for retry.

Run `make BUILD=build-c7 test-crt-file test-crt-console test-elf64-disk test-reproducible-fixtures`.
The FILETEST fixture checks flushing live and closed streams.

QEMU acceptance passed in the supplied guest log: boot reported zero errors
and warnings; after Valve approval, `hrun filetest.exe` printed
`Win64 CRT file stream round trip passed.` and exited with code 0. This is
guest verification of the bounded fixture, not a disk durability guarantee
or general MSVCRT compatibility.
