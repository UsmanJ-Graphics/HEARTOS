#pragma once

#include <stdint.h>

namespace Heart
{
    constexpr uint64_t RECORD_CAPACITY = 32;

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
        SecurityBreach,
        CriticalFailure,
        AlertCleared,
        RecoveryStarted,
        RecoveryComplete
    };

    struct Record
    {
        uint64_t sequence;
        State previous_state;
        Signal signal;
        State next_state;
    };

    State transition(State current, Signal signal);
    State current_state();
    bool report(Signal signal);
    /* Sequence numbers start at one after initialize(). Older entries are
       overwritten when the fixed-size in-memory history fills. */
    uint64_t record_count();
    bool read_record(uint64_t sequence, Record* record);
    void initialize();
    bool self_test();
    bool record_self_test();
}
