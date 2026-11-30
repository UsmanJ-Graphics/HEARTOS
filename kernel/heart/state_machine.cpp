#include "state_machine.hpp"

namespace
{
    uint32_t current_state_value =
        static_cast<uint32_t>(Heart::State::Normal);

    bool valid_state(Heart::State state)
    {
        return state == Heart::State::Normal ||
               state == Heart::State::Alert ||
               state == Heart::State::Protect ||
               state == Heart::State::Recovery;
    }

    bool valid_signal(Heart::Signal signal)
    {
        return signal >= Heart::Signal::HighLoad &&
               signal <= Heart::Signal::RecoveryComplete;
    }
}

namespace Heart
{
    State transition(State current, Signal signal)
    {
        if (!valid_state(current) || !valid_signal(signal))
            return State::Recovery;

        if (signal == Signal::CriticalFailure)
            return State::Recovery;

        switch (current)
        {
        case State::Normal:
            if (signal == Signal::HighLoad || signal == Signal::Anomaly)
                return State::Alert;
            if (signal == Signal::SevereMemoryPressure)
                return State::Protect;
            return State::Normal;

        case State::Alert:
            if (signal == Signal::SevereMemoryPressure)
                return State::Protect;
            if (signal == Signal::AlertCleared)
                return State::Recovery;
            return State::Alert;

        case State::Protect:
            if (signal == Signal::RecoveryStarted)
                return State::Recovery;
            return State::Protect;

        case State::Recovery:
            if (signal == Signal::RecoveryComplete)
                return State::Normal;
            return State::Recovery;
        }

        return State::Recovery;
    }

    State current_state()
    {
        return static_cast<State>(__atomic_load_n(
            &current_state_value, __ATOMIC_ACQUIRE));
    }

    bool report(Signal signal)
    {
        if (!valid_signal(signal))
            return false;

        uint32_t observed = __atomic_load_n(
            &current_state_value, __ATOMIC_ACQUIRE);
        for (;;)
        {
            const State next = transition(
                static_cast<State>(observed), signal);
            const uint32_t desired = static_cast<uint32_t>(next);
            if (__atomic_compare_exchange_n(
                    &current_state_value, &observed, desired, false,
                    __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
                return true;
        }
    }

    void initialize()
    {
        __atomic_store_n(&current_state_value,
                         static_cast<uint32_t>(State::Normal),
                         __ATOMIC_RELEASE);
    }

    bool self_test()
    {
        return transition(State::Normal, Signal::HighLoad) == State::Alert &&
               transition(State::Normal, Signal::Anomaly) == State::Alert &&
               transition(State::Alert, Signal::SevereMemoryPressure) ==
                   State::Protect &&
               transition(State::Normal, Signal::CriticalFailure) ==
                   State::Recovery &&
               transition(State::Protect, Signal::RecoveryStarted) ==
                   State::Recovery &&
               transition(State::Recovery, Signal::RecoveryComplete) ==
                   State::Normal &&
               transition(State::Protect, Signal::HighLoad) ==
                   State::Protect &&
               transition(State::Alert, static_cast<Signal>(0xFF)) ==
                   State::Recovery &&
               transition(static_cast<State>(0xFF), Signal::HighLoad) ==
                   State::Recovery;
    }
}
