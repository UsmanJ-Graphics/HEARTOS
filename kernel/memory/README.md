# Memory subsystem

The initial physical page allocator reads the UEFI memory map, returns only
`EfiConventionalMemory` pages below 4 GiB, and reserves the kernel, boot stack,
boot info, memory map, framebuffer, and the first MiB. Allocated pages are zeroed
and can be returned with `Memory::Physical::free_page`. A first-fit kernel heap
uses one physical page for each 4 KiB arena, splits and coalesces blocks, and
returns empty arenas to the physical allocator. Its current maximum request is
4032 bytes. The allocator, heap, and the page-table mutators in `virtual.cpp`
(`map_page`, `unmap_page`, `create/activate/destroy_address_space`,
`map_user_page`, `unmap_user_page`) run inside `Memory::IrqGuard`
(`critical_section.hpp`), which saves RFLAGS and disables interrupts, so a
timer-driven context switch or interrupt handler cannot interleave with them.
Guards nest. This is single-CPU protection only, not an SMP lock. BIOS memory-map support and general virtual memory management
remain future work. The initial x86_64 virtual-memory layer walks the active
UEFI page tables, translates addresses, and maps or unmaps 4 KiB pages in
previously unused virtual ranges. It preserves existing 2 MiB and 1 GiB mappings
and reclaims its own empty page-table pages. It can also create a private page-
table root by copying the kernel PML4 and cloning its low-address PDPT, switch
CR3 to that root, and destroy the clone. Existing lower-level kernel mappings
remain shared. User pages can be mapped above 4 GiB and below 512 GiB within
the isolated PML4 entry, then unmapped. User mappings carry the x86 user
permission bit while shared kernel mappings remain supervisor-only. User-page
permissions enforce read/write/execute policy with x86 NX. Initialization
checks CPUID extended leaf `0x80000001`, EDX bit 20, then sets EFER.NXE only
when the CPU advertises NX. If NX is unavailable, virtual-memory initialization
fails and user mappings/process launches are refused; writable user data is
never silently left executable. User permissions require read access; the PTE
writable bit controls writes and NX is set for every non-executable page.
Writable+executable permission requests are rejected. The PE loader derives
permissions from section characteristics and rejects a page-level W+X union,
including section-boundary conflicts. The ELF loader uses each PT_LOAD's flags;
its parser rejects W+X segments and page-overlapping loads. Stacks, user heaps
and ordinary writable data are RW/NX. Image bytes, imports, and relocations are
copied through kernel physical aliases while user PTEs already have their final
permissions, before the process enters ring 3. The embedded shell has a
linker-generated layout header so code, read-only data, and writable data
occupy distinct page ranges.

Boot-time tests query actual user PTEs and verify writable data is NX, code is
executable and read-only, W+X requests fail, and kernel mappings remain
supervisor-only. The `test-nx-permissions` host test covers permission
validation and NX capability/EFER bit logic; PE and ELF host tests cover their
loader permission plans.

Host tests (`make test-memory`) run the real allocator and heap on a simulated
16 MiB of RAM (`phys_access.hpp` translates physical addresses) with
exhaustion, reuse, double-free, invalid-free, coalescing, randomized-model, and
critical-section-balance checks. Paging code is covered by the boot self-tests,
not the host tests. Still open: SMP locking and general-purpose virtual-memory
management. The IRQ guard is single-CPU protection only and does not provide
SMP safety.
