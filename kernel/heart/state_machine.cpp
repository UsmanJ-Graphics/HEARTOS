#include "state_machine.hpp"

namespace
{
    struct RecordSlot
    {
        uint64_t published_sequence;
        uint8_t previous_state;
        uint8_t signal;
        uint8_t next_state;
    };

    uint32_t current_state_value =
        static_cast<uint32_t>(Heart::State::Normal);
    uint64_t total_record_count = 0;
    RecordSlot records[Heart::RECORD_CAPACITY]{};

    void append_record(Heart::State previous, Heart::Signal signal,
                       Heart::State next)
    {
        const uint64_t sequence = __atomic_add_fetch(
            &total_record_count, 1, __ATOMIC_RELAXED);
        RecordSlot& slot = records[(sequence - 1) % Heart::RECORD_CAPACITY];

        /* Publish last so readers can reject an in-progress slot update. */
        __atomic_store_n(&slot.published_sequence, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&slot.previous_state, static_cast<uint8_t>(previous),
                         __ATOMIC_RELAXED);
        __atomic_store_n(&slot.signal, static_cast<uint8_t>(signal),
                         __ATOMIC_RELAXED);
        __atomic_store_n(&slot.next_state, static_cast<uint8_t>(next),
                         __ATOMIC_RELAXED);
        __atomic_store_n(&slot.published_sequence, sequence, __ATOMIC_RELEASE);
    }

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
            if (signal == Signal::SecurityBreach)
                return State::Protect;
            if (signal == Signal::HighLoad)
                return State::Alert;
            if (signal == Signal::SevereMemoryPressure)
                return State::Protect;
            return State::Normal;

        case State::Alert:
            if (signal == Signal::SecurityBreach)
                return State::Protect;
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
            const State previous = static_cast<State>(observed);
            const State next = transition(previous, signal);
            const uint32_t desired = static_cast<uint32_t>(next);
            if (__atomic_compare_exchange_n(
                    &current_state_value, &observed, desired, false,
                    __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
            {
                append_record(previous, signal, next);
                return true;
            }
        }
    }

    uint64_t record_count()
    {
        return __atomic_load_n(&total_record_count, __ATOMIC_ACQUIRE);
    }

    bool read_record(uint64_t sequence, Record* record)
    {
        if (!record || sequence == 0)
            return false;

        const uint64_t count = record_count();
        if (sequence > count || count - sequence >= RECORD_CAPACITY)
            return false;

        const RecordSlot& slot = records[(sequence - 1) % RECORD_CAPACITY];
        const uint64_t first_sequence = __atomic_load_n(
            &slot.published_sequence, __ATOMIC_ACQUIRE);
        if (first_sequence != sequence)
            return false;

        const uint8_t previous = __atomic_load_n(
            &slot.previous_state, __ATOMIC_RELAXED);
        const uint8_t signal = __atomic_load_n(&slot.signal, __ATOMIC_RELAXED);
        const uint8_t next = __atomic_load_n(
            &slot.next_state, __ATOMIC_RELAXED);
        const uint64_t second_sequence = __atomic_load_n(
            &slot.published_sequence, __ATOMIC_ACQUIRE);
        if (first_sequence != second_sequence)
            return false;

        record->sequence = sequence;
        record->previous_state = static_cast<State>(previous);
        record->signal = static_cast<Signal>(signal);
        record->next_state = static_cast<State>(next);
        return true;
    }

    void initialize()
    {
        __atomic_store_n(&current_state_value,
                         static_cast<uint32_t>(State::Normal),
                         __ATOMIC_RELEASE);
        for (uint64_t index = 0; index < RECORD_CAPACITY; ++index)
        {
            __atomic_store_n(&records[index].published_sequence, 0,
                             __ATOMIC_RELAXED);
            __atomic_store_n(&records[index].previous_state, 0,
                             __ATOMIC_RELAXED);
            __atomic_store_n(&records[index].signal, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&records[index].next_state, 0, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&total_record_count, 0, __ATOMIC_RELEASE);
    }

    bool self_test()
    {
        return transition(State::Normal, Signal::HighLoad) == State::Alert &&
               transition(State::Normal, Signal::SecurityBreach) ==
                   State::Protect &&
               transition(State::Alert, Signal::SecurityBreach) ==
                   State::Protect &&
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

    bool record_self_test()
    {
        initialize();
        bool passed = report(Signal::HighLoad) &&
                      report(Signal::SecurityBreach) &&
                      record_count() == 2;

        Record breach{};
        passed = passed && read_record(2, &breach) &&
                 breach.sequence == 2 &&
                 breach.previous_state == State::Alert &&
                 breach.signal == Signal::SecurityBreach &&
                 breach.next_state == State::Protect &&
                 !read_record(0, &breach) &&
                 !read_record(3, &breach) &&
                 !read_record(2, nullptr);

        for (uint64_t index = 0; index < RECORD_CAPACITY + 3; ++index)
            passed = report(Signal::HighLoad) && passed;

        Record oldest{};
        Record newest{};
        passed = passed && record_count() == RECORD_CAPACITY + 5 &&
                 !read_record(1, &oldest) &&
                 read_record(6, &oldest) &&
                 read_record(RECORD_CAPACITY + 5, &newest) &&
                 oldest.sequence == 6 &&
                 newest.sequence == RECORD_CAPACITY + 5;

        initialize();
        return passed;
    }
}
