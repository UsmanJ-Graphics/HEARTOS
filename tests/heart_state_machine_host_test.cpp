#include "../kernel/heart/state_machine.hpp"
#include "../include/heartos_heart.h"

#include <stdint.h>
#include <stdio.h>

/*
 * The ring's retention capacity and the version-1 GET_HEART_RECORDS ABI
 * capacity must stay equal: HeartAI reads "capacity entries returned" as
 * "the retained history is full". The dispatcher also copies the Heart
 * signal value straight into the ABI record, so the enum values must match
 * the ABI constants. Nothing else ties these together.
 */
static_assert(Heart::RECORD_CAPACITY == HEARTOS_HEART_RECORD_CAPACITY,
              "Heart ring capacity differs from the GET_HEART_RECORDS ABI capacity");
static_assert(static_cast<uint32_t>(Heart::Signal::HighLoad) ==
                  HEARTOS_HEART_SIGNAL_HIGH_LOAD, "signal ABI value changed");
static_assert(static_cast<uint32_t>(Heart::Signal::SevereMemoryPressure) ==
                  HEARTOS_HEART_SIGNAL_SEVERE_MEMORY_PRESSURE,
              "signal ABI value changed");
static_assert(static_cast<uint32_t>(Heart::Signal::SecurityBreach) ==
                  HEARTOS_HEART_SIGNAL_SECURITY_BREACH,
              "signal ABI value changed");
static_assert(static_cast<uint32_t>(Heart::Signal::CriticalFailure) ==
                  HEARTOS_HEART_SIGNAL_CRITICAL_FAILURE,
              "signal ABI value changed");
static_assert(static_cast<uint32_t>(Heart::Signal::AlertCleared) ==
                  HEARTOS_HEART_SIGNAL_ALERT_CLEARED,
              "signal ABI value changed");
static_assert(static_cast<uint32_t>(Heart::Signal::RecoveryStarted) ==
                  HEARTOS_HEART_SIGNAL_RECOVERY_STARTED,
              "signal ABI value changed");
static_assert(static_cast<uint32_t>(Heart::Signal::RecoveryComplete) ==
                  HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE,
              "signal ABI value changed");

/*
 * Retained-history boundary tests against the real ring in
 * kernel/heart/state_machine.cpp. Every history length from 0 through
 * MAX_N is built from one deterministic signal script, so each record's
 * sequence, signal and states are known independently of the ring.
 *
 * mirror_get_records() copies the window logic of the GET_HEART_RECORDS
 * dispatcher branch in kernel/syscall/syscall.cpp. It is a mirror, not the
 * dispatcher: this host test does not run the dispatcher or any ring-3 code.
 * tests/ring3_selftest_code_test.py pins the dispatcher source to this logic.
 */
namespace
{
    constexpr uint64_t MAX_N = 200;           /* more than six full wraps */
    constexpr int64_t EAGAIN_RESULT = -11;
    constexpr int64_t EINVAL_RESULT = -22;

    const Heart::Signal script[] = {
        Heart::Signal::HighLoad,         Heart::Signal::AlertCleared,
        Heart::Signal::RecoveryComplete, Heart::Signal::SecurityBreach,
        Heart::Signal::HighLoad,         Heart::Signal::RecoveryStarted,
        Heart::Signal::RecoveryComplete, Heart::Signal::SevereMemoryPressure,
        Heart::Signal::CriticalFailure,  Heart::Signal::AlertCleared,
        Heart::Signal::RecoveryComplete, Heart::Signal::HighLoad};
    constexpr uint64_t SCRIPT_LENGTH = sizeof(script) / sizeof(script[0]);

    struct Expected
    {
        Heart::State previous;
        Heart::Signal signal;
        Heart::State next;
    };
    Expected expected[MAX_N + 1];              /* indexed by sequence */

    int history_failures;
#define HISTORY_CHECK(c) do { if (!(c)) { \
    printf("FAIL line %d: %s\n", __LINE__, #c); ++history_failures; } } while (0)

    void build_expected()
    {
        Heart::State state = Heart::State::Normal;
        for (uint64_t sequence = 1; sequence <= MAX_N; ++sequence)
        {
            const Heart::Signal signal = script[(sequence - 1) % SCRIPT_LENGTH];
            const Heart::State next = Heart::transition(state, signal);
            expected[sequence] = {state, signal, next};
            state = next;
        }
    }

    void load(uint64_t count)
    {
        Heart::initialize();
        for (uint64_t sequence = 1; sequence <= count; ++sequence)
        {
            if (!Heart::report(script[(sequence - 1) % SCRIPT_LENGTH]))
                ++history_failures;
        }
    }

    bool matches(const Heart::Record& record, uint64_t sequence)
    {
        return record.sequence == sequence &&
               record.previous_state == expected[sequence].previous &&
               record.signal == expected[sequence].signal &&
               record.next_state == expected[sequence].next;
    }

    Heart::Record sentinel()
    {
        Heart::Record record{};
        record.sequence = 0xDEADBEEFCAFEF00DULL;
        record.previous_state = static_cast<Heart::State>(0x7E);
        record.signal = static_cast<Heart::Signal>(0x7F);
        record.next_state = static_cast<Heart::State>(0x7D);
        return record;
    }

    bool is_sentinel(const Heart::Record& record)
    {
        const Heart::Record untouched = sentinel();
        return record.sequence == untouched.sequence &&
               record.previous_state == untouched.previous_state &&
               record.signal == untouched.signal &&
               record.next_state == untouched.next_state;
    }

    int64_t mirror_get_records(uint64_t total, size_t capacity,
                               Heart::Record* user)
    {
        if (capacity == 0 || capacity > Heart::RECORD_CAPACITY)
            return EINVAL_RESULT;
        if (total == 0)
            return 0;

        const size_t count = total < capacity ? static_cast<size_t>(total)
                                              : capacity;
        Heart::Record staged[Heart::RECORD_CAPACITY]{};
        const uint64_t first_sequence = total - count + 1;
        for (size_t index = 0; index < count; ++index)
        {
            if (!Heart::read_record(first_sequence + index, &staged[index]))
                return EAGAIN_RESULT;
        }
        for (size_t index = 0; index < count; ++index)
            user[index] = staged[index];
        return static_cast<int64_t>(count);
    }

    /* Window [lo, n] is what n accepted signals leave retained. */
    void check_history_of(uint64_t n)
    {
        load(n);
        HISTORY_CHECK(Heart::record_count() == n);
        HISTORY_CHECK(Heart::current_state() ==
                      (n == 0 ? Heart::State::Normal : expected[n].next));

        const uint64_t lo = n > Heart::RECORD_CAPACITY
            ? n - Heart::RECORD_CAPACITY + 1 : 1;
        Heart::Record record{};

        /* Sequence 0 and everything past the newest never exist. */
        record = sentinel();
        HISTORY_CHECK(!Heart::read_record(0, &record) && is_sentinel(record));
        record = sentinel();
        HISTORY_CHECK(!Heart::read_record(UINT64_MAX, &record) &&
                      is_sentinel(record));
        HISTORY_CHECK(!Heart::read_record(n == 0 ? 1 : n, nullptr));
        for (uint64_t sequence = n + 1; sequence <= n + 3; ++sequence)
        {
            record = sentinel();
            HISTORY_CHECK(!Heart::read_record(sequence, &record) &&
                          is_sentinel(record));
        }

        /* Exactly sequences lo..n are readable; older ones are stale and a
           failed read leaves the caller's record untouched. */
        for (uint64_t sequence = 1; sequence <= n; ++sequence)
        {
            record = sentinel();
            const bool ok = Heart::read_record(sequence, &record);
            if (sequence < lo)
                HISTORY_CHECK(!ok && is_sentinel(record));
            else
                HISTORY_CHECK(ok && matches(record, sequence));
        }

        /* Dispatcher window: newest min(n, capacity), oldest to newest. */
        static const size_t capacities[] = {1, 2, 5, 31, 32};
        for (size_t capacity : capacities)
        {
            Heart::Record user[Heart::RECORD_CAPACITY];
            for (Heart::Record& slot : user)
                slot = sentinel();
            const int64_t result = mirror_get_records(n, capacity, user);
            const size_t count = n < capacity ? static_cast<size_t>(n)
                                              : capacity;
            HISTORY_CHECK(result == static_cast<int64_t>(count));
            for (size_t index = 0; index < Heart::RECORD_CAPACITY; ++index)
            {
                if (index < count)
                    HISTORY_CHECK(matches(user[index], n - count + 1 + index));
                else
                    HISTORY_CHECK(is_sentinel(user[index]));
            }
        }
        Heart::Record user[Heart::RECORD_CAPACITY];
        HISTORY_CHECK(mirror_get_records(n, 0, user) == EINVAL_RESULT);
        HISTORY_CHECK(mirror_get_records(n, Heart::RECORD_CAPACITY + 1, user) ==
                      EINVAL_RESULT);
    }

    /* The dispatcher snapshots record_count() once, then reads each record.
       If appends land in between, the read fails cleanly (-EAGAIN) with
       nothing copied; if it succeeds, it is a correct contiguous window. */
    void check_stale_snapshot()
    {
        static const uint64_t before[] = {1, 2, 31, 32, 33, 40, 64, 70};
        static const size_t capacities[] = {1, 3, 32};
        static const uint64_t extra[] = {0, 1, 2, 31, 32, 33, 64};
        for (uint64_t pre : before)
        {
            for (size_t capacity : capacities)
            {
                for (uint64_t more : extra)
                {
                    load(pre);
                    const uint64_t total = Heart::record_count();
                    for (uint64_t s = pre + 1; s <= pre + more; ++s)
                        Heart::report(script[(s - 1) % SCRIPT_LENGTH]);

                    Heart::Record user[Heart::RECORD_CAPACITY];
                    for (Heart::Record& slot : user)
                        slot = sentinel();
                    const size_t count = pre < capacity
                        ? static_cast<size_t>(pre) : capacity;
                    const uint64_t first = pre - count + 1;
                    const bool first_still_retained =
                        (pre + more) - first < Heart::RECORD_CAPACITY;
                    const int64_t result =
                        mirror_get_records(total, capacity, user);
                    if (first_still_retained)
                    {
                        HISTORY_CHECK(result == static_cast<int64_t>(count));
                        for (size_t index = 0; index < count; ++index)
                            HISTORY_CHECK(matches(user[index], first + index));
                    }
                    else
                    {
                        HISTORY_CHECK(result == EAGAIN_RESULT);
                        for (const Heart::Record& slot : user)
                            HISTORY_CHECK(is_sentinel(slot));
                    }
                }
            }
        }
    }

    /* initialize() is a hard reset: nothing from before it is readable, and
       slots left over from older sequences are never served as new ones. */
    void check_reinitialize()
    {
        load(70);
        Heart::initialize();
        HISTORY_CHECK(Heart::record_count() == 0);
        Heart::Record record = sentinel();
        static const uint64_t stale[] = {1, 2, 38, 70};
        for (uint64_t sequence : stale)
        {
            record = sentinel();
            HISTORY_CHECK(!Heart::read_record(sequence, &record) &&
                          is_sentinel(record));
        }
        Heart::Record user[Heart::RECORD_CAPACITY];
        HISTORY_CHECK(mirror_get_records(Heart::record_count(), 32, user) == 0);
        HISTORY_CHECK(Heart::report(script[0]));
        HISTORY_CHECK(Heart::read_record(1, &record) && matches(record, 1));
        record = sentinel();
        HISTORY_CHECK(!Heart::read_record(2, &record) && is_sentinel(record));
    }

    bool ring_history_tests()
    {
        build_expected();
        for (uint64_t n = 0; n <= MAX_N; ++n)
            check_history_of(n);
        check_stale_snapshot();
        check_reinitialize();
        Heart::initialize();
        return history_failures == 0;
    }
}

int main()
{
    using Heart::Signal;
    using Heart::State;

    if (!Heart::self_test() || !Heart::record_self_test())
        return 1;

    Heart::initialize();
    if (Heart::current_state() != State::Normal ||
        !Heart::report(Signal::HighLoad) ||
        Heart::current_state() != State::Alert ||
        !Heart::report(Signal::SecurityBreach) ||
        Heart::current_state() != State::Protect ||
        !Heart::report(Signal::RecoveryStarted) ||
        Heart::current_state() != State::Recovery ||
        !Heart::report(Signal::RecoveryComplete) ||
        Heart::current_state() != State::Normal ||
        !Heart::report(Signal::HighLoad) ||
        Heart::current_state() != State::Alert ||
        !Heart::report(Signal::SevereMemoryPressure) ||
        Heart::current_state() != State::Protect ||
        !Heart::report(Signal::RecoveryStarted) ||
        Heart::current_state() != State::Recovery ||
        !Heart::report(Signal::RecoveryComplete) ||
        Heart::current_state() != State::Normal ||
        Heart::report(static_cast<Signal>(0xFF)))
        return 2;

    if (Heart::record_count() != 8)
        return 3;

    Heart::Record breach{};
    if (!Heart::read_record(2, &breach) || breach.sequence != 2 ||
        breach.previous_state != State::Alert ||
        breach.signal != Signal::SecurityBreach ||
        breach.next_state != State::Protect ||
        Heart::read_record(0, &breach) ||
        Heart::read_record(9, &breach) ||
        Heart::read_record(2, nullptr))
        return 4;

    Heart::initialize();
    for (uint64_t index = 0; index < Heart::RECORD_CAPACITY + 3; ++index)
    {
        if (!Heart::report(Signal::HighLoad))
            return 5;
    }

    Heart::Record oldest{};
    Heart::Record newest{};
    if (Heart::record_count() != Heart::RECORD_CAPACITY + 3 ||
        Heart::read_record(1, &oldest) ||
        !Heart::read_record(4, &oldest) ||
        !Heart::read_record(Heart::RECORD_CAPACITY + 3, &newest) ||
        oldest.sequence != 4 || newest.sequence != Heart::RECORD_CAPACITY + 3 ||
        newest.signal != Signal::HighLoad || newest.previous_state != State::Alert ||
        newest.next_state != State::Alert)
        return 6;

    if (!ring_history_tests())
        return 7;

    puts("heart_state_machine_host_test: OK");
    return 0;
}
