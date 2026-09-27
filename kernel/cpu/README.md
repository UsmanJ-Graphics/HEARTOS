# CPU subsystem

The shared kernel entry installs a flat long-mode GDT. The interrupt subsystem
installs the kernel IDT and fatal CPU exception handlers. CPUID, MSR support,
TSS/IST stacks, and AP startup remain future work.
