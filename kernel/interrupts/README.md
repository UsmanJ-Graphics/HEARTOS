# Interrupt subsystem

The kernel installs its own 256-entry IDT after initializing COM1. CPU
exceptions 0-31 have dedicated stubs that normalize the stack frame and report
the vector, error code, RIP, CS, and RFLAGS over serial. Page faults also report
CR2. The 8259 PIC is remapped to vectors 32-47, and PIT channel 0 can deliver a
100 Hz timer interrupt on vector 32. Its initial handler only increments a
tick counter and acknowledges the PIC; task scheduling and APIC routing remain
future work. IRQ1 can deliver PS/2 keyboard scancodes into a small ring buffer;
the kernel's main loop translates and echoes basic US-layout characters over
serial rather than printing from interrupt context.

To verify the exception path in QEMU, run a clean build with
`make clean && make IDT_SELF_TEST=1 run-uefi`. It deliberately executes `ud2`
after installing the IDT, so serial output should report exception vector 6.
Rebuild normally with `make clean && make run-uefi` afterward. The normal boot
also waits for five PIT ticks and reports whether the timer interrupt test
passed.

The IDT reserves vector `0x80` for a temporary DPL3 privilege-transition test.
Its handler accepts only the test's user-mode marker and returns to a kernel
continuation. It is not a general system-call interface.
