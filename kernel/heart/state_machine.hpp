#pragma once

#include <stdint.h>

namespace Heart
{
    enum class State : uint8_t
    {
        Normal,
        Alert,
        Protect,
        Recovery
    };

    enum class Signal : uint8_t
    {
        HighLoad,
        SevereMemoryPressure,
        Anomaly,
        CriticalFailure,
        AlertCleared,
        RecoveryStarted,
        RecoveryComplete
    };

    State transition(State current, Signal signal);
    State current_state();
    bool report(Signal signal);
    void initialize();
    bool self_test();
}
