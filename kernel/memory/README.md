# Memory subsystem

The initial physical page allocator reads the UEFI memory map, returns only
`EfiConventionalMemory` pages below 4 GiB, and reserves the kernel, boot stack,
boot info, memory map, framebuffer, and the first MiB. Allocated pages are zeroed
and can be returned with `Memory::Physical::free_page`. A first-fit kernel heap
uses one physical page for each 4 KiB arena, splits and coalesces blocks, and
returns empty arenas to the physical allocator. Its current maximum request is
4032 bytes. The allocator, heap, and page-table operations use IRQ-save
spinlocks from `critical_section.hpp`. The guards disable local interrupts
while acquiring the atomic lock, preventing same-CPU interrupt deadlock and
concurrent mutation of protected metadata. This is not an end-to-end SMP claim;
see the concurrency and limits sections below. BIOS memory-map support remains
future work. The initial x86_64 virtual-memory layer walks the active
UEFI page tables, translates addresses, and maps or unmaps 4 KiB pages in
previously unused virtual ranges. It preserves existing 2 MiB and 1 GiB mappings
and reclaims its own empty page-table pages. It can also create a private page-
table root by copying the kernel PML4 and cloning its low-address PDPT, switch
CR3 to that root, and destroy the clone. Existing lower-level kernel mappings
remain shared. User pages can be mapped either in the verified-safe low
user window `[0x400000, 0x40000000)` (preserving the null and first-4 MiB
kernel guard and splitting shared `2 MiB` large pages into private,
supervisor-protected `4 KiB` subtrees inside the child address space) or above
4 GiB and below 512 GiB within the isolated PML4 entry, then unmapped and
reclaimed. To prevent low `0x400000` user mappings from shadowing kernel
physical dereferences when a child CR3 is active, `Virtual::initialize()`
installs a supervisor-only 4 GiB direct-map alias at `PML4[510]`
(`PHYS_DIRECT_MAP_BASE = 0xFFFFFF0000000000ULL`), which `Memory::phys_to_ptr`
uses for physical access while leaving kernel mappings supervisor-only (rolling
back `PML4[510]` if direct-map self-verification fails). `Physical::initialize()`
and `is_low_user_range_safe` reject any page overlapped by a non-conventional UEFI
descriptor even when an `EfiConventionalMemory` entry also covers it,
`Virtual::map_user_page` independently enforces `is_low_user_range_reserved` on
`< 1 GiB` mappings, and `unmap_user_page` invalidates the target `virtual_address`
only when the edited address space is active (including when split `4 KiB`/`2 MiB`
subtrees collapse back to the shared leaf). User mappings carry the x86 user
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
validation and NX capability/EFER bit logic; `test-virtual-memory` runs the
real page-table routines on simulated RAM (see "Host test seam for page-table
code" below); PE and ELF host tests cover their loader permission plans.

Host tests (`make test-memory`) run the real allocator and heap on a simulated
16 MiB of RAM (`phys_access.hpp` translates physical addresses) with
exhaustion, reuse, double-free, invalid-free, coalescing, randomized-model,
critical-section-balance, reserved-range, memory-map edge-case, spinlock
contention, and concurrent allocator checks. `make test-virtual-memory` runs
the real `virtual.cpp` page-table routines on simulated RAM; real paging
hardware behavior is still covered only by the boot self-tests. The bounded
anonymous demand-zero manager is covered by the ring-3 `VirtualAlloc` path and
needs QEMU verification. File mapping, swap, COW, ASLR, full SMP startup, and
TLB shootdown remain open.

## Phase 3 scope and evidence (compact roadmap)

The compact roadmap's Phase 3 checklist is implemented for the current scope:
single CPU, UEFI memory map, physical memory below 4 GiB. Each item maps to
source, host tests, and a boot-time check as follows. Boot messages appear only
on a UEFI boot (`make run-uefi`); the BIOS image skips them with "Physical page
allocator requires a UEFI memory map."

| Roadmap item | Implementation | Host tests | Boot-time check |
|---|---|---|---|
| Physical frame allocator | `physical.cpp`: bitmap with one bit per 4 KiB frame below 4 GiB (128 KiB), built from `EfiConventionalMemory`. Pages are zeroed on allocation. Free rejects unaligned, out-of-range, reserved, non-conventional, and already-free frames. | `make test-memory`: exhaustion, reuse, zeroing, invalid and double free, 300000-step randomized model against the counters | `Physical page allocate/free self-test passed.` |
| Page-frame manager | Same file: per-frame free/used/reserved state, managed and free counters, reserved ranges (first MiB, kernel, boot stack, framebuffer, memory map, boot info), next-fit search hint that frees move back. There is no per-frame metadata such as reference counts or owners. | `make test-memory`: reserved-range exclusion, only conventional memory managed, overlapping descriptors counted once, 4 GiB clamp, malformed-map rejection, re-initialization | `Free physical pages below 4 GiB` (count logged at boot) |
| Virtual memory manager | `virtual.cpp`: walk and edit the active page tables, `map_page`/`unmap_page`/`translate` for 4 KiB pages, preservation of 2 MiB and 1 GiB mappings, rollback of tables created by a failed map, reclamation of owned empty tables, NX detection and `EFER.NXE`. | `make test-virtual-memory` runs the real `map_page`, `unmap_page`, `translate`, and `initialize` (NX gating, EFER preservation) on simulated RAM: rejection paths, 4 KiB leaf map/translate, duplicate rejection, table rollback and reclamation, preserved 2 MiB and 1 GiB leaves. `make test-nx-permissions` covers the NX bit logic. Real CR3, TLB, and NX enforcement need hardware/QEMU. | `CPU NX supported; EFER.NXE enabled.` then `Virtual page map/unmap self-test passed.` |
| Kernel heap | `heap.cpp`: first-fit arenas of one physical page each, split and coalesce, empty arenas returned to the frame allocator, header magic checks reject foreign, interior, and double frees. | `make test-memory`: size limits, alignment, invalid and double free, all six coalescing orders, randomized overlap and pattern checks, exhaustion and recovery | `Kernel heap allocate/free self-test passed.` |
| User address spaces | `virtual.cpp`: cloned roots, per-page RWX/NX mappings, bounded user copies and page-table spinlock. `process.cpp`: fixed-capacity anonymous RW/NX reservations, fault-on-demand zero pages, and sparse free/reap. | `make test-virtual-memory` runs the real clone/activate/destroy, `map_user_page`/`unmap_user_page`, user RW/NX, RX, R, W^X rejection, `user_range_writable`, and exhaustion/rollback code on simulated RAM. `make test-nx-permissions`, `make test-elf64`, `make test-pe64` cover permission validation/load plans. Actual page faults, CPU enforcement of the user and NX bits, and successful `copy_to_user`/`copy_from_user` require ring-3/QEMU verification. | `Kernel address-space clone/switch self-test passed.` then `User-page isolation and NX/W^X permission self-test passed.` |

The user-isolation boot test reads the real PTEs: writable data is NX, code is
executable and read-only, a W+X request fails, a second address space started
while the first is active does not inherit its mappings, and the free-page
count returns to its starting value after teardown.

### Host test seam for page-table code

`tests/virtual_memory_host_test.cpp` links the unmodified `virtual.cpp` and
`physical.cpp` against a page-aligned host buffer standing in for physical
RAM. Under `HEARTOS_HOST_TEST`, page-table access in `virtual.cpp` goes through
`Memory::phys_to_ptr` (on the kernel it is the same identity pointer cast as
before). The privileged operations that cannot run on a host (CR3 read/write,
`invlpg`, CPUID, and the EFER MSR) go through small `hw_*` wrappers: the kernel
build keeps the original instructions, and host tests use the simulated state
in `Memory::Virtual::HostTest::hardware`. `HostTest::reset_state()` and
`HostTest::seed_active_root()` (declared in `virtual.hpp` only under
`HEARTOS_HOST_TEST`) install a synthetic active root and NX state. Nothing
from the seam is compiled into the kernel, and there is no syscall or runtime
feature for it.

The test exercises the real `initialize`, `map_page`, `unmap_page`,
`translate`, `create_address_space`, `activate_address_space`,
`destroy_address_space`, `map_user_page`, `unmap_user_page`,
`translate_in_address_space`, `translate_user_in_address_space`,
`user_page_permissions_in_address_space`, `user_range_writable`,
`active_root`, and the kernel's own `address_space_self_test` and
`user_mapping_self_test`. It checks:

- alignment, canonical-address, and range rejection with no side effects;
- NX fail-safe: no extended CPUID leaf or no NX bit leaves paging unarmed and
  EFER untouched, EFER bits are preserved when NXE is set, bad roots fail
  initialization, and user mappings are refused when NX is not active;
- 4 KiB leaf map/translate with the expected PTE flags and INVLPG calls,
  duplicate-map rejection, and unmap with reclamation of only owned tables;
- pre-existing 2 MiB and 1 GiB leaves are translated, never split, mapped
  over, or unmapped, and the shared boot tables stay byte-identical;
- clone isolation (private PML4 and PDPT, shared kernel entries not owned and
  never freed, same user VA mapped to different frames in two clones, no
  mapping into a shared kernel subtree), CR3 activation, and refusal to
  destroy the active or kernel root;
- user RW/NX, RX, and R PTE flags, rejection of W+X, execute-only, empty, and
  unknown permission sets, and `user_range_writable` across page boundaries;
- allocation exhaustion with rollback at each table level for `map_page`,
  `create_address_space`, and `map_user_page`, plus return of the simulated
  active root and the physical-page count to their starting values;
- low-user `[0x400000, 0x40000000)` hardening: overlapping non-conventional
  UEFI descriptor rejection, direct `map_user_page` refusal over kernel,
  framebuffer, RSDP, and MMIO ranges, supervisor-only `PML4[510]`/`PML4[511]`
  cloning and `destroy_address_space` preservation, active-only `invlpg` on
  `2 MiB` leaf re-coalescing, and `1 GiB` `pdpt[0]` large-page split/coalesce.

`copy_to_user` and `copy_from_user` are not exercised on success because they
dereference user virtual addresses. The host test calls them only on paths that
are rejected during page-table validation, before any dereference. The
hardware-aliasing step of `user_mapping_self_test` (writing through the user
VA and reading through the physical alias) is compiled out of host builds.
The test does not assert lock acquisition order (heap or page tables, then the
physical allocator); it checks only that guarded entry points are entered and
left in balance.

Still requiring hardware or QEMU: real CR3 loads and TLB invalidation, CPU
enforcement of the NX and user/supervisor bits, page faults, ring-3 execution,
successful user copies, the demand-zero page-fault path, and `initialize`
against the real UEFI page tables and a real CPUID/EFER. These are covered by
the UEFI boot self-tests listed above.

### Concurrency model: IRQ-save spinlocks, SMP boot still unsupported

`Memory::IrqSpinLockGuard` disables local maskable interrupts, acquires an
atomic spinlock, then releases it and restores the saved interrupt state. The
physical allocator and counters, heap and counters, and virtual page-table
mutators and walkers use separate locks. Lock order is heap or page tables
before physical allocator; the physical allocator never calls back into either
subsystem. The host memory test exercises concurrent lock contention and
parallel physical allocate/free operations. The virtual-memory host test
checks that every page-table entry point releases its lock and leaves the
simulated interrupt state balanced; it does not exercise multiple CPUs.

These locks serialize the memory data structures if multiple CPUs call them,
but HeartOS still has no application processor startup or cross-CPU TLB
shootdown. `invlpg` and CR3 activation affect only the local CPU, so
multi-CPU execution and concurrent use of one address space across CPUs remain
unsupported. This is not an end-to-end SMP claim. `Virtual::initialize` stays
boot-only. NMI handlers must not enter memory subsystems while a lock may be
held.

### Known limits and future work (outside the Phase 3 checklist)

- Physical memory: UEFI memory map only (BIOS boot is rejected), frames below
  4 GiB only, no zones or NUMA, no reclaim of boot-services memory, no
  per-frame reference counts or ownership (so no shared or copy-on-write pages).
- Kernel heap: a single allocation is limited to 4032 bytes, search is a linear
  first-fit walk, and a block reused after `free` is not zeroed (only frames
  from the frame allocator are).
- Virtual memory: 4 KiB user mappings (plus supervisor 2 MiB / 1 GiB boot
  leaves, split privately below 1 GiB on user demand). User virtual addresses
  must lie in `[0x400000, 0x40000000)` (when `is_low_user_range_safe` confirms
  no kernel, stack, boot-info, memory-map, RSDP, framebuffer, or non-conventional
  RAM overlap) or `[0x100000000, 0x8000000000)`. `[0, 0x400000)` and
  `[0x40000000, 0x100000000)` remain closed to ring 3. Anonymous RW/NX regions
  requested through user-memory syscalls reserve bounded virtual ranges;
  zero-filled pages are committed on valid user read/write faults and reclaimed
  at free or process exit. File-backed `mmap`, swapping, copy-on-write, ASLR,
  guard-page or stack-growth policy, huge pages, and general allocation policy
  remain unsupported. Kernel `map_page` leaves are
  writable when requested and are not NX; kernel W^X is not enforced, and its
  only caller in the audited sources is the boot self-test. Kernel mappings that need
  a new PML4 or PDPT entry after an address space is cloned are not propagated
  to that clone.
- Concurrency: SMP locking and TLB shootdown, as described above.

### Verification

Host (no hardware needed):

    make test-memory
    make test-nx-permissions
    make test-virtual-memory
    make test-elf64
    make test-pe64

The allocator has one guard that only a sanitizer can observe: the 4 GiB clamp
in `Physical::initialize`. Without it the bitmap index runs past the array.
Run the memory test under sanitizers once after changing `physical.cpp`:

    g++ -std=c++17 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
        -DHEARTOS_HOST_TEST -I. tests/memory_host_test.cpp kernel/memory/physical.cpp \
        kernel/memory/heap.cpp -o build/memory_asan && build/memory_asan

The page-table test can be run the same way:

    g++ -std=c++17 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined \
        -DHEARTOS_HOST_TEST -I. tests/virtual_memory_host_test.cpp kernel/memory/virtual.cpp \
        kernel/memory/physical.cpp -o build/virtual_memory_asan && build/virtual_memory_asan

Freestanding: `make` builds the kernel with `-ffreestanding` and
`-mgeneral-regs-only`. Boot: `make run-uefi` and confirm the messages in the
table above appear without a preceding `... self-test failed.` line.
