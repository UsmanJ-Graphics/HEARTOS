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
    }
}
