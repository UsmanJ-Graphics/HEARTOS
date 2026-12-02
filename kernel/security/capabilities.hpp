#pragma once

#include <stdint.h>

namespace Security
{
    enum class Capability : uint32_t
    {
        None = 0,
        LaunchProgram = 1u << 0,
        MutateTestDisk = 1u << 1
    };

    using CapabilitySet = uint32_t;

    constexpr CapabilitySet NO_CAPABILITIES = 0;
    constexpr CapabilitySet INTERACTIVE_SHELL_CAPABILITIES =
        static_cast<CapabilitySet>(Capability::LaunchProgram) |
        static_cast<CapabilitySet>(Capability::MutateTestDisk);

    constexpr bool has_capability(CapabilitySet set, Capability capability)
    {
        const CapabilitySet bit = static_cast<CapabilitySet>(capability);
        return bit != 0 && (set & bit) == bit;
    }
}
