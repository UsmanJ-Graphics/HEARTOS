#pragma once

#include <stdint.h>
#include "../../include/heartos_syscall.h"

namespace Security
{
    enum class Capability : uint32_t
    {
        None = 0,
        LaunchProgram = HEARTOS_CAPABILITY_LAUNCH_PROGRAM,
        MutateTestDisk = HEARTOS_CAPABILITY_MUTATE_TEST_DISK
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
