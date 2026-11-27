# Filesystem foundation

`VFS` provides a fixed-capacity root filesystem with up to eight files of 4 KiB
each and sixteen open handles. Paths must be simple root paths such as
`/notes.txt`; nested directories are not supported.

The FAT32 driver mounts the disposable QEMU test partition read-only and exposes
root-level 8.3 files to VFS on demand. VFS caches each disk file in RAM, so the
ring-3 shell can use `Hcat HELLO.TXT`; writes and truncation of a disk-backed
file are rejected. Newly created VFS files remain RAM-only, and the kernel does
not write to disk. `Hls` lists root-level FAT32 files together with RAM VFS
files, without duplicating disk files that have already been cached. Nested
directories are not listed.

The kernel API supports create/open, bounded read and write, seek, truncate,
and close. Handles include a generation so using one after close is rejected.
Each process receives a private table of eight file descriptors, starting at
descriptor 3, and open files are closed automatically when the process exits.
User syscalls expose these operations; the ring-3 shell provides `Hls`,
`Htouch`, `write`, and `Hcat` commands (command names ignore letter case). Each
file syscall transfers at most 256 bytes per call. Operations disable local
interrupts while updating shared filesystem state; this is intended for the
current single-core kernel and is not an SMP lock. Disk reads happen outside
that critical section and the loaded contents are cached in RAM. Errors use
negative errno-style values. RAM file contents are lost on reboot. Persistent
disk writes and nested directories are future work.

Boot self-tests check create/write/read including a zero byte, independent
open offsets, EOF behavior, access errors, invalid paths, stale handles,
seeking, truncation, process descriptor privacy, close-on-exit, and descriptor
cleanup. They reset the filesystem after the tests so it starts empty for the
user shell.
