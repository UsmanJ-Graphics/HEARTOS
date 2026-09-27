#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Memory
{
    namespace Heap
    {
        /* This first heap supports one allocation of at most 4032 bytes. */
        bool initialize();
        void* allocate(size_t size);
        bool free(void* allocation);
        uint64_t live_allocations();
    }
}
