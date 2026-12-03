# CPU subsystem

The shared kernel entry installs an initial flat long-mode GDT. Early kernel
initialization replaces it with a HeartOS GDT containing kernel and user code / data
segments plus a 64-bit TSS. The TSS supplies a dedicated ring-0 stack for a
privilege transition; its I/O bitmap is disabled. A boot self-test enters a
small mapped user routine, calls syscalls through `int 0x80`, and returns to
ring 3 after each call. It injects unmapped pointers into `WRITE`,
`GET_TELEMETRY`, `OPEN_FILE`, and IPC calls and checks that the kernel returns
`EFAULT` without taking a CPU exception. It then exits through a private test
completion call.
The syscall ABI is documented in `../syscall/README.md`; user-process launching,
IST exception stacks, CPUID, MSR support, and AP startup remain future work.
