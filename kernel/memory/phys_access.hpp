#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Memory
{
#if defined(HEARTOS_HOST_TEST)
    /* Host tests point this at a page-aligned buffer standing in for RAM. */
    inline uint8_t* host_phys_base = nullptr;

    inline uint8_t* phys_to_ptr(uint64_t physical_address)
    {
        return host_phys_base + physical_address;
    }

    inline uint64_t ptr_to_phys(const void* pointer)
    {
        return static_cast<uint64_t>(
            static_cast<const uint8_t*>(pointer) - host_phys_base);
    }
#else
    /* PML4[510]: supervisor-only 4 GiB physical direct map activated by
       Memory::Virtual::initialize(), keeping phys_to_ptr disjoint from <4 GiB
       user virtual mappings while preserving early-boot identity access. */
    constexpr uint64_t PHYS_DIRECT_MAP_BASE = 0xFFFFFF0000000000ULL;
    constexpr uint64_t PHYS_DIRECT_MAP_LIMIT = 0x100000000ULL;
    inline bool high_phys_window_enabled = false;

    inline uint8_t* phys_to_ptr(uint64_t physical_address)
    {
        if (high_phys_window_enabled &&
            physical_address < PHYS_DIRECT_MAP_LIMIT)
        {
            return reinterpret_cast<uint8_t*>(
                static_cast<uintptr_t>(PHYS_DIRECT_MAP_BASE + physical_address));
        }
        return reinterpret_cast<uint8_t*>(
            static_cast<uintptr_t>(physical_address));
    }

    inline uint64_t ptr_to_phys(const void* pointer)
    {
        const uint64_t address =
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pointer));
        if (high_phys_window_enabled &&
            address >= PHYS_DIRECT_MAP_BASE &&
            address - PHYS_DIRECT_MAP_BASE < PHYS_DIRECT_MAP_LIMIT)
        {
            return address - PHYS_DIRECT_MAP_BASE;
        }
        return address;
    }
#endif
}
