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
    /* The first 4 GiB is identity-mapped, so a physical address is a pointer. */
    inline uint8_t* phys_to_ptr(uint64_t physical_address)
    {
        return reinterpret_cast<uint8_t*>(
            static_cast<uintptr_t>(physical_address));
    }

    inline uint64_t ptr_to_phys(const void* pointer)
    {
        return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pointer));
    }
#endif
}
