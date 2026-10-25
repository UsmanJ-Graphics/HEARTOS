# CPU subsystem

The shared kernel entry installs an initial flat long-mode GDT. Early kernel
initialization replaces it with a HeartOS GDT containing kernel and user code / data
segments plus a 64-bit TSS. The TSS supplies a dedicated ring-0 stack for a
privilege transition; its I/O bitmap is disabled. A boot self-test enters a
small mapped user routine, calls `GET_TICKS` and `WRITE` through `int 0x80`,
returns to ring 3 after each call, then exits through a private test completion
call.
The syscall ABI is documented in `../syscall/README.md`; user-process launching,
IST exception stacks, CPUID, MSR support, and AP startup remain future work.
