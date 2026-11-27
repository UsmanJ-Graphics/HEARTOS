# Filesystem foundation

`VFS` provides a fixed-capacity RAM filesystem with up to eight files of 4 KiB
each and sixteen open handles. RAM-created files stay at the root. Paths may
contain multiple simple components, but creating files below the root is not
supported yet.

The FAT32 driver mounts the disposable QEMU test partition read-only and exposes
root and nested 8.3 files to VFS on demand. Path lookup is case-insensitive.
`Hls` lists the root; `Hls DOCS` lists a directory; and `Hcat DOCS/README.TXT`
reads a nested file. Directory names end in `/`. VFS caches disk reads in RAM
without duplicating them in listings. Writes to disk-backed files are rejected,
and new RAM files are still root-only. The kernel does not write disk sectors.
Long file names are skipped; paths use short 8.3 names.

The kernel API supports create/open, bounded read and write, seek, truncate,
and close. Handles include a generation so using one after close is rejected.
Each process receives a private table of eight file descriptors, starting at
descriptor 3, and open files are closed automatically when the process exits.
User syscalls expose these operations; the ring-3 shell provides `Hls [path]`,
`Htouch`, `write`, and `Hcat path` commands (command names ignore letter case). Each
file syscall transfers at most 256 bytes per call. Operations disable local
interrupts while updating shared filesystem state; this is intended for the
current single-core kernel and is not an SMP lock. Disk reads happen outside
that critical section and the loaded contents are cached in RAM. Errors use
negative errno-style values. RAM file contents are lost on reboot. Persistent
disk writes, creating directories, and long file names are future work.

Boot self-tests check create/write/read including a zero byte, independent
open offsets, EOF behavior, access errors, invalid paths, stale handles,
seeking, truncation, process descriptor privacy, close-on-exit, and descriptor
cleanup. They reset the filesystem after the tests so it starts empty for the
user shell.
