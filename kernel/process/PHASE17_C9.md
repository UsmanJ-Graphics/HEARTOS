# Phase 17 C9 — position snapshots

MSVCRT fgetpos and fsetpos save and restore file-stream positions using
8-byte position storage. This implementation supports positions from zero
through INT32_MAX, matching the existing ftell/fseek subset. Invalid
positions and null position pointers return a nonzero result.

A successful restore clears EOF and discards pushback. A snapshot
accounts for a pending pushed-back byte as the logical position.

Run `make BUILD=build-c9 test-crt-file test-elf64-disk test-reproducible-fixtures`.
Boot the launcher disk and run `hrun filetest.exe` for the position
save/restore round trip.

QEMU acceptance passed in the supplied guest log: boot completed with zero
errors and warnings; after Valve approval, `hrun filetest.exe` printed
`Win64 CRT file stream round trip passed.` and exited with code 0. The fixture
includes the position snapshot and restore round trip. This does not verify
the separate C10 dynamic resolver path in a guest.
