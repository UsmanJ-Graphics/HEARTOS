# Interrupt subsystem

The kernel installs its own 256-entry IDT after initializing COM1. CPU
exceptions 0-31 have dedicated stubs that normalize the stack frame and report
the vector, error code, RIP, CS, and RFLAGS over serial. Page faults also report
CR2. A ring-3 fault from a kernel startup self-test process reports that it is an
expected self-test fault; faults from other processes keep the original text.
The 8259 PIC is remapped to vectors 32-47, and PIT channel 0 can deliver a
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

Two vectors belong to the local APIC rather than the 8259 PIC: `0x50`
(`AHCI_MSI_VECTOR`, the AHCI MSI completion vector) and `0xEF`
(`LAPIC_SPURIOUS_VECTOR`, which returns with a bare `iretq` and no EOI). The
MSI stub uses the same saved-register frame as the IRQ stubs and calls
`msi_dispatch`, which runs the registered handler (interrupt context: no
logging, allocation, blocking or scheduler calls) and issues a LAPIC EOI. It
never acknowledges the PIC. The PIC vectors 32-47, vector `0x80`, ring-3 fault
handling and the timer path are unchanged.

`Interrupts::local_apic_initialize()` is optional and runs after the timer
starts. It requires CPUID APIC support, a globally enabled LAPIC in xAPIC mode
(x2APIC is refused), the base at `0xFEE00000`, and that page identity-mapped in
the active page tables. It enables the LAPIC software-enable bit, programs the
spurious vector, and confirms PIT ticks still arrive; otherwise it restores the
original LAPIC registers and reports a reason, and callers keep polling. No
IOAPIC, INTx routing, LAPIC timer or SMP support exists.
