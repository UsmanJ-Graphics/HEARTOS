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
permission bit while shared kernel mappings remain supervisor-only. This does
not yet enforce NX/W^X permissions. The PE and ELF loaders use these address
spaces for ring-3 processes. Boot-time tests check kernel identity mapping
across a CR3 switch, user-page visibility only in the cloned address space,
mapped-memory aliasing, and page reclamation.

Host tests (`make test-memory`) run the real allocator and heap on a simulated
16 MiB of RAM (`phys_access.hpp` translates physical addresses) with
exhaustion, reuse, double-free, invalid-free, coalescing, randomized-model, and
critical-section-balance checks. Paging code is covered by the boot self-tests,
not the host tests. Still open: NX/W^X page policy, SMP locking, and
general-purpose virtual-memory management.
