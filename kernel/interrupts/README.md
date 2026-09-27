# Interrupt subsystem

The kernel installs its own 256-entry IDT after initializing COM1. CPU
exceptions 0-31 have dedicated stubs that normalize the stack frame and report
the vector, error code, RIP, CS, and RFLAGS over serial. Page faults also report
CR2. Other vectors currently use a fatal default stub; PIC/APIC routing and
timer interrupts are not implemented yet.

To verify the exception path in QEMU, run a clean build with
`make clean && make IDT_SELF_TEST=1 run-uefi`. It deliberately executes `ud2`
after installing the IDT, so serial output should report exception vector 6.
Rebuild normally with `make clean && make run-uefi` afterward.
