#pragma once

#include <stdint.h>

namespace Memory
{
    namespace Virtual
    {
        constexpr uint64_t PAGE_SIZE = 0x1000;

        /* Operates on the active x86_64 page tables; maps 4 KiB pages only. */
        bool initialize();
        bool map_page(uint64_t virtual_address,
                      uint64_t physical_address,
                      bool writable);
        bool unmap_page(uint64_t virtual_address);
        bool translate(uint64_t virtual_address,
                       uint64_t* physical_address);
    }
}
