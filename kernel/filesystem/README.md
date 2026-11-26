# Filesystem foundation

`VFS` currently provides a fixed-capacity, volatile root filesystem. It keeps
up to eight files of 4 KiB each and sixteen open handles. Paths must be simple
root paths such as `/notes.txt`; nested directories and disk-backed storage are
not implemented.

The kernel API supports create/open, bounded read and write, seek, truncate,
and close. Handles include a generation so using one after close is rejected.
Each process receives a private table of eight file descriptors, starting at
descriptor 3, and open files are closed automatically when the process exits.
User syscalls expose these operations; the ring-3 shell provides `Htouch`,
`write`, and `Hcat` commands (command names ignore letter case). Each file
syscall transfers at most 256 bytes per call. Operations disable local
interrupts while updating shared filesystem
state; this is intended for the current single-core kernel and is not an SMP
lock. Errors use negative errno-style values. File contents live only in RAM
and are lost on reboot. Directory listing and persistent storage are future
work.

Boot self-tests check create/write/read including a zero byte, independent
open offsets, EOF behavior, access errors, invalid paths, stale handles,
seeking, truncation, process descriptor privacy, close-on-exit, and descriptor
cleanup. They reset the filesystem after the tests so it starts empty for the
user shell.
