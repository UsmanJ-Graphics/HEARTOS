# Phase 17 C4 — bounded CRT file streams

MSVCRT imports fopen, fclose, fread and fwrite use eight process-private
FILE slots. fopen accepts r, rb, w and wb. All modes transfer bytes without
newline conversion. Each fread/fwrite call is limited to 4096 bytes and
uses VFS requests of at most 256 bytes. The return value counts complete
elements. Existing stdout/stderr fwrite behavior is retained.

Files created with w live in the RAM VFS. The mounted FAT32 volume remains
read-only. Existing disk files cannot be overwritten through these streams.
Append, update, text conversion, file-backed fflush, fseek, fgetc, and
concurrent stream synchronization are outside this increment. FILE pointers
are private implementation details. Closing a stream releases its VFS
descriptor. Process teardown closes remaining descriptors.

Run `make BUILD=build-c4 test-crt-file test-elf64-disk test-reproducible-fixtures`.
In the HeartOS shell run `hrun filetest.exe` and approve the launch.
Expected output is the file round-trip success message and exit code zero.
The test writes CRTFILE.TXT in RAM.

QEMU acceptance passed in the supplied guest log: boot errors and warnings were
zero; after Valve approval, `hrun filetest.exe` printed
`Win64 CRT file stream round trip passed.` and exited with code 0. This verifies
the fixture's RAM-VFS file round trip in the guest; it does not make the mounted
FAT32 volume writable. The MSI completion ISR self-test also passed during boot.
