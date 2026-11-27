# Filesystem foundation

`VFS` provides a fixed-capacity RAM filesystem with up to eight files of 4 KiB
each and sixteen open handles. RAM-created files stay at the root. Paths may
contain multiple simple components, but creating files below the root is not
supported yet.

The FAT32 driver mounts the disposable QEMU test partition read-only and exposes
root and nested files to VFS on demand. A separate low-level test API can
rewrite an existing, non-read-only file when both its old and new sizes fit
within 512 bytes. It updates the data and directory sectors, flushes and verifies
them, and tries to restore both originals on failure. It does not allocate or
free clusters, and the VFS remains read-only for disk-backed files. In the opt-in guarded
QEMU build, `Hwrite path text` exposes this operation through a
separate syscall after the disposable disk marker and FAT32 fixture tests pass.
It can change an existing file's size as long as both old and new contents fit
in one 512-byte sector. It rejects missing files, read-only files, empty writes,
and payloads over 512 bytes. Host tests and the opt-in disposable-image boot test
exercise this API. The driver updates only the file data sector and directory
entry; it does not allocate or free clusters.
Path lookup is case-insensitive and
supports validated printable-ASCII FAT long names as well as 8.3 aliases.
`Hls` lists the root; `Hls DOCS` lists a directory; and `Hcat DOCS/README.TXT`
reads a nested file. Long names with spaces can be listed and opened, for
example `Hcat DOCS/Long Notes File.txt`. The LFN sequence order and short-name
checksum must validate; otherwise the driver falls back to the 8.3 alias.
Directory names end in `/`. VFS caches disk reads in RAM
without duplicating them in listings. Writes to disk-backed files are rejected
through VFS, and new RAM files are still root-only. Normal boots do not write
disk sectors.
Unicode LFN characters are not decoded yet; names that exceed the current
31-byte path limit or contain unsupported characters remain accessible by
their 8.3 alias.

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
disk writes and creating directories are future work. Unicode long names and
names longer than the current path limit are not yet exposed through the shell.

Boot self-tests check create/write/read including a zero byte, independent
open offsets, EOF behavior, access errors, invalid paths, stale handles,
seeking, truncation, process descriptor privacy, close-on-exit, and descriptor
cleanup. They reset the filesystem after the tests so it starts empty for the
user shell.
