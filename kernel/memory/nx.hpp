#pragma once

#include <stdint.h>

namespace Memory
{
namespace Virtual
{
    constexpr uint32_t CPUID_EXTENDED_FEATURES_LEAF = 0x80000001u;
    constexpr uint32_t CPUID_NX_EDX_BIT = 1u << 20;
    constexpr uint64_t EFER_MSR = 0xC0000080u;
    constexpr uint64_t EFER_NXE_BIT = 1u << 11;

    constexpr bool cpu_reports_nx(uint32_t max_extended_leaf,
                                  uint32_t extended_features_edx)
    {
        return max_extended_leaf >= CPUID_EXTENDED_FEATURES_LEAF &&
            (extended_features_edx & CPUID_NX_EDX_BIT) != 0;
    }

    constexpr bool nx_is_enabled(uint64_t efer_value)
    {
        return (efer_value & EFER_NXE_BIT) != 0;
    }

    constexpr uint64_t enable_nx_in_efer(uint64_t efer_value)
    {
        return efer_value | EFER_NXE_BIT;
    }
}
}
