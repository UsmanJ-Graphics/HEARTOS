# Initial kernel shell

The UEFI boot path starts a small polling shell after the IDT, physical page
allocator, heap, virtual-page test, PIT timer, and PS/2 keyboard are initialized.
It accepts `help`, `ticks`, `mem`, and `echo <text>` over the PS/2 keyboard and
prints input and results through COM1. Input is buffered in interrupt context;
command parsing and serial output happen in the shell thread. On UEFI, the shell
blocks when its input queue is empty and the keyboard interrupt wakes it. BIOS
still uses the direct shell loop.
