# CPU subsystem

The shared kernel entry installs an initial flat long-mode GDT. Early kernel
initialization replaces it with a HeartOS GDT containing kernel and user code / data
segments plus a 64-bit TSS. The TSS supplies a dedicated ring-0 stack for a
privilege transition; its I/O bitmap is disabled. A boot self-test enters a
small mapped user routine, verifies a DPL3 software interrupt arrived from
CPL3, then returns to the saved kernel continuation. This test does not yet
provide a syscall ABI or user-process launcher. IST exception stacks, CPUID,
MSR support, and AP startup remain future work.
