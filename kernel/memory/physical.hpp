#pragma once

#include "../../include/heartos_boot.h"

#include <stdint.h>

namespace Memory
{
    namespace Physical
    {
        constexpr uint64_t PAGE_SIZE = 0x1000;

        /* The first version consumes UEFI ConventionalMemory below 4 GiB. */
        bool initialize(const HeartOSBootInfo* boot_info);
        uint64_t allocate_page();
        bool free_page(uint64_t physical_address);
        uint64_t available_pages();
        uint64_t total_pages();
        /* True when [virtual_base, virtual_base + size) is inside the
           bounded low-user window [4 MiB, 1 GiB) and every page overlaps a
           reserved range (kernel, stack, framebuffer, memory map, boot info,
           RSDP, or non-conventional EFI memory descriptor). */
        bool is_low_user_range_reserved(uint64_t virtual_base, uint64_t size);
        /* True when [virtual_base, virtual_base + size) is inside the
           bounded low-user window [4 MiB, 1 GiB) and every page maps clean
           EFI_CONVENTIONAL_MEMORY disjoint from kernel/boot/firmware ranges. */
        bool is_low_user_range_safe(uint64_t virtual_base, uint64_t size);
    }
}
