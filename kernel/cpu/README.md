# CPU subsystem

The shared kernel entry installs an initial flat long-mode GDT. Early kernel
initialization replaces it with a HeartOS GDT containing kernel and user code / data
segments plus a 64-bit TSS. The TSS supplies a dedicated ring-0 stack for a
future privilege transition; its I/O bitmap is disabled. The startup check
verifies the active kernel code selector, task-register selector, and aligned
ring-0 stack pointer. No code enters ring 3 yet. IST exception stacks, CPUID,
MSR support, and AP startup remain future work.
