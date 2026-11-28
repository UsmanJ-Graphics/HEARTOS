# User space

The current x86-64 user program is the UEFI ring-3 HeartOS shell embedded in
the kernel image. It uses the `int 0x80` syscall ABI for keyboard input,
console output, ticks, free memory, and per-process RAM-file descriptors.
Available file commands are `Htouch <name>`, `write <name> <text>`,
`Hcat <path>`, and `Hls [directory]`. `Hcd <directory>` changes the current
directory and `Hpwd` prints it. Relative disk paths use the current directory;
absolute paths start at `/`, and `.`/`..` path components are normalized.
`Htree [path]` prints a bounded recursive listing with full paths and depth
indentation; it stops after 32 directories or 8 levels.
The FAT32 test volume can be browsed and read using root or nested 8.3 aliases
and printable-ASCII long filenames, such as `Hcat DOCS/Long Notes File.txt`.
Guarded disk commands include `Hcreate`, `Hwrite`, `Hrm`, `Hmkdir`, `Hrmdir`,
and `Hrename <old path> => <new path>`; they are limited to the disposable
test volume. `Hcopy <source path> => <new path>` copies an existing disk file
up to 4096 bytes to an unused destination on that volume. Unicode long
names are not yet supported by the path interface. Files created by `Htouch`
and `write` remain in RAM until reboot; those two RAM-file commands still
create files at the root.

There is no ELF program loader or general application launcher yet. User
programs must currently be linked and embedded as part of the kernel build.

The GOP text console renders upper- and lowercase characters. The interactive
shell waits for keyboard input through the blocking `WAIT_CHAR` syscall, so it
does not continuously poll while idle.
