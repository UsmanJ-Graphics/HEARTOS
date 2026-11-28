# Filesystem foundation

`VFS` provides a fixed-capacity RAM filesystem with up to eight files of 4 KiB
each and sixteen open handles. RAM-created files stay at the root. Paths may
contain multiple simple components, but creating files below the root is not
supported yet.

The FAT32 driver mounts the disposable QEMU test partition read-only and exposes
root and nested files to VFS on demand. A separate low-level test API can
rewrite an existing, non-read-only file up to 4096 bytes. It allocates and links
clusters when needed, mirrors FAT updates when enabled, invalidates primary and
backup FSInfo free-space hints, flushes and verifies changed sectors, and
attempts to restore originals after I/O failure. Shrinking frees unused clusters
and terminates the retained chain. The VFS remains read-only for disk-backed
files. In the opt-in guarded QEMU build, `Hwrite path text` exposes this
operation through a separate syscall after the disposable disk marker and
multi-cluster FAT32 fixture tests pass. It rejects missing files, read-only
files, empty writes, and payloads over 4096 bytes. Host tests and the opt-in
disposable-image boot test exercise this API. There is no write journal, so
power loss during a multi-sector update can leave partial metadata.
`Hcreate PATH/NAME` creates an empty 8.3 or printable-ASCII long-name file in
the root or an existing directory through the same guarded write path. Long
names receive a collision-checked generated 8.3 alias and validated LFN entries;
the LFN entries and short entry are committed together and must fit in one
directory sector. If the directory is full, `Hcreate` allocates and links one
zeroed cluster transactionally; this is limited to clusters of at most eight
sectors. `Hmkdir PATH/NAME` creates an 8.3 or printable-ASCII long-name
subdirectory in the root or an existing directory, allocating one cluster and
initializing its `.` and `..` entries. Long names receive a collision-checked
8.3 alias and LFN entries; the entries and directory short entry must fit in
one directory sector. If the parent is full, `Hmkdir` allocates a second
cluster for the parent and includes it in the same guarded transaction. Both
commands reject name collisions and unsupported names. `Hrmdir PATH/NAME`
removes an empty 8.3 or validated printable-ASCII LFN directory by either its
long name or short alias. It deletes the associated same-sector LFN entries,
releases the directory's cluster chain (up to eight clusters), and updates
FSInfo in the guarded transaction. Non-empty directories, malformed LFN groups,
and longer chains are rejected.
`Htouch` continues to create RAM-only files. `Hrm PATH/NAME` deletes an 8.3 or
validated printable-ASCII long-name disk file by either its long name or short
alias, removes its associated LFN entries, frees its cluster chain, and
invalidates the VFS cache. The LFN group must be valid and fit in the same
directory sector as its short entry. It rejects directories, read-only files,
and malformed or unsupported LFN groups. Open files must be closed before
deletion.
`Hrename OLD => NEW` renames or moves a regular disk file between existing
directories, accepting its long name or 8.3 alias and writing a validated LFN
group when needed. It preserves file data and metadata, invalidates cached path
aliases, and rolls back a failed directory-sector update. The destination name
must be unused and its entry group must fit in a contiguous free run within one
existing directory sector; it does not grow a full destination directory.
`Hcopy SOURCE => NEW` copies a regular file of up to 4096 bytes to a new path
on the guarded test volume. It supports nested paths and long names, rejects
existing destinations and missing/oversized sources, and attempts to remove a
new destination if its data write fails. It is not crash-atomic across the
create and data-write transactions.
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
User syscalls expose these operations; the ring-3 shell provides `Hpwd`,
`Hcd path`, `Hls [path]`,
`Htouch`, `Hcreate`, `Hmkdir`, `Hrmdir`, `Hrename`, `Hrm`, `write`, `Hwrite`,
and `Hcat`
commands (command names ignore letter case). Each file syscall transfers at
most 256 bytes per call. Operations disable local
interrupts while updating shared filesystem state; this is intended for the
current single-core kernel and is not an SMP lock. Disk reads happen outside
that critical section and the loaded contents are cached in RAM. Errors use
negative errno-style values. RAM file contents are lost on reboot. Persistent
general-purpose disk storage is future work. Unicode long names and
names longer than the current path limit are not yet exposed through the shell.

Boot self-tests check create/write/read including a zero byte, independent
open offsets, EOF behavior, access errors, invalid paths, stale handles,
seeking, truncation, process descriptor privacy, close-on-exit, and descriptor
cleanup. They reset the filesystem after the tests so it starts empty for the
user shell.
