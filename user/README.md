# User space

The current x86-64 user program is the UEFI ring-3 HeartOS shell embedded in
the kernel image. It uses the `int 0x80` syscall ABI for keyboard input,
console output, ticks, free memory, and per-process RAM-file descriptors.
Available file commands are `Htouch <name>`, `write <name> <text>`,
`Hcat <path>`, and `Hls [directory]`. The FAT32 test volume can be browsed and
read using root or nested 8.3 aliases and printable-ASCII long filenames, such
as `Hcat DOCS/Long Notes File.txt`; disk writes are refused. Unicode long names
are not yet supported by the path interface. Files created by
`Htouch` and `write` remain in RAM until reboot.

There is no ELF program loader or general application launcher yet. User
programs must currently be linked and embedded as part of the kernel build.

The GOP text console renders upper- and lowercase characters. The interactive
shell waits for keyboard input through the blocking `WAIT_CHAR` syscall, so it
does not continuously poll while idle.
