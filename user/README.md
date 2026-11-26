# User space

The current x86-64 user program is the UEFI ring-3 HeartOS shell embedded in
the kernel image. It uses the `int 0x80` syscall ABI for keyboard input,
console output, ticks, free memory, and per-process RAM-file descriptors.
Available file commands are `touch <name>`, `write <name> <text>`, and
`cat <name>`. Files remain in memory only until reboot.

There is no ELF program loader or general application launcher yet. User
programs must currently be linked and embedded as part of the kernel build.

The interactive shell waits for keyboard input through the blocking
`WAIT_CHAR` syscall, so it does not continuously poll while idle.
