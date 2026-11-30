#pragma once

#include <stdint.h>

namespace ValveManager
{
    enum class Decision : uint8_t
    {
        Safe,
        Confirm,
        Block
    };

    enum class SystemState : uint8_t
    {
        Normal,
        Alert,
        Protect,
        Recovery
    };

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

    /* Pure policy evaluation. The boolean models prior approval; do not expose
       it as a caller-controlled authorization interface. */
    Decision evaluate(Action action, SystemState state, bool confirmed);

    bool self_test();
}
