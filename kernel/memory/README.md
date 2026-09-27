# Memory subsystem

The initial physical page allocator reads the UEFI memory map, returns only
`EfiConventionalMemory` pages below 4 GiB, and reserves the kernel, boot stack,
boot info, memory map, framebuffer, and the first MiB. Allocated pages are zeroed
and can be returned with `Memory::Physical::free_page`. A first-fit kernel heap
uses one physical page for each 4 KiB arena, splits and coalesces blocks, and
returns empty arenas to the physical allocator. Its current maximum request is
4032 bytes. The allocator and heap currently assume a single CPU and are not
thread-safe. BIOS memory-map support and general virtual memory management
remain future work.
