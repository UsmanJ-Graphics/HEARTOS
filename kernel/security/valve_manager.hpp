#pragma once

#include <stdint.h>
#include "../heart/state_machine.hpp"
#include "capabilities.hpp"

namespace ValveManager
{
    enum class Decision : uint8_t
    {
        Safe,
        Confirm,
        Block
    };

    using SystemState = Heart::State;

    enum class Action : uint8_t
    {
        ReadTelemetry,
        ReadFile,
        LaunchProgram,
        WriteTestDisk,
        DeleteData,
        RawHardwareAccess,
        ModifyKernel,
        Invalid
    };

    /* Capabilities are kernel-owned process metadata. Confirmation cannot
       grant an action the caller is not permitted to request. */
    Decision evaluate(Action action, Security::CapabilitySet capabilities,
                      SystemState state, bool confirmed);

    bool self_test();
}
