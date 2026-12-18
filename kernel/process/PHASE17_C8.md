# Phase 17 C8 — append and update streams

fopen accepts r, w, a and their + and b modifiers in either order.
Text modes currently use binary byte transfers. Update streams allow
reading and writing. Append writes always target the current end of
the file, including after a seek. The VFS enforces append while holding
its existing write critical section. Each VFS write is atomic within
that critical section; a larger fwrite may use multiple writes.

For a, the initial position is EOF. For a+, the initial position is
the beginning. Existing VFS capacity limits and read-only FAT32
restrictions still apply. Append and truncate cannot be combined.

Run `make BUILD=build-c8 test-crt-file test-vfs-seek test-elf64-disk test-reproducible-fixtures`.
Boot the launcher disk and run `hrun filetest.exe` to verify append
after seeking.

QEMU acceptance passed in the supplied guest log: boot reported zero errors
and warnings; after Valve approval, `hrun filetest.exe` printed
`Win64 CRT file stream round trip passed.` and exited with code 0. The
fixture exercises append-after-seek, while the host tests separately cover
append mode semantics and VFS handle behavior.
