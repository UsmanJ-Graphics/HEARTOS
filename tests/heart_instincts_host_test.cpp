#include "../kernel/heart/instincts.hpp"
#include "../kernel/heart/state_machine.hpp"
#include "../kernel/security/valve_manager.hpp"

#include <stdint.h>
#include <stdio.h>

namespace
{
    using Heart::Instincts::Response;
    using Heart::Instincts::UNSUPPORTED_SYSCALL_LIMIT;
    using Heart::Instincts::UNSUPPORTED_SYSCALL_WINDOW_TICKS;

    /* These tests pin the current policy; they do not choose a new one. */
    static_assert(UNSUPPORTED_SYSCALL_LIMIT == 8, "breach threshold changed");
    static_assert(UNSUPPORTED_SYSCALL_WINDOW_TICKS == 100,
                  "window length changed");

    constexpr uint64_t LIMIT = UNSUPPORTED_SYSCALL_LIMIT;
    constexpr uint64_t WINDOW = UNSUPPORTED_SYSCALL_WINDOW_TICKS;

    int window_failures = 0;

    void expect(bool condition, const char* text, int line)
    {
        if (!condition)
        {
            fprintf(stderr, "FAIL (line %d): %s\n", line, text);
            ++window_failures;
        }
    }
#define EXPECT(condition) expect((condition), #condition, __LINE__)

    void fresh()
    {
        Heart::initialize();
        Heart::Instincts::initialize();
    }

    /* Report n unsupported syscalls at one PIT tick; return how many of them
       emitted a breach (a breach is the only non-NoChange response). */
    unsigned feed(uint64_t tick, unsigned n)
    {
        unsigned breaches = 0;
        for (unsigned i = 0; i < n; ++i)
            if (Heart::Instincts::observe_unsupported_syscall(tick) !=
                Response::NoChange)
                ++breaches;
        return breaches;
    }

    bool quiet()
    {
        return Heart::current_state() == Heart::State::Normal &&
               Heart::record_count() == 0;
    }

    /* Counter semantics of observe_unsupported_syscall:
       - a window starts at its first event and covers ticks [start, start+99];
       - an event at start+100 (or later) starts a fresh window at that tick;
       - the elapsed time is unsigned, so wrap past UINT64_MAX is continuous;
       - a counter that moves backward looks like a huge elapsed time, so it
         also starts a fresh window rather than extending the old one;
       - each window emits at most one breach, on its eighth event. */
    void test_below_threshold()
    {
        fresh();
        EXPECT(feed(1000, LIMIT - 1) == 0);
        EXPECT(quiet());
    }

    void test_eighth_just_before_expiry()
    {
        fresh();
        EXPECT(feed(1000, LIMIT - 1) == 0);
        EXPECT(feed(1000 + WINDOW - 1, 1) == 1);
        EXPECT(Heart::current_state() == Heart::State::Protect);
        EXPECT(Heart::record_count() == 1);
        /* More events in the same window stay quiet: one breach per window. */
        EXPECT(feed(1000 + WINDOW - 1, 50) == 0);
        EXPECT(feed(1000 + 10, 50) == 0);
        EXPECT(Heart::record_count() == 1);
    }

    void test_exact_expiry_starts_fresh_window()
    {
        fresh();
        EXPECT(feed(1000, LIMIT - 1) == 0);
        /* Seven old events plus this one would be eight, but it is the first
           event of a new window, so there is no breach and no escalation. */
        EXPECT(feed(1000 + WINDOW, 1) == 0);
        EXPECT(quiet());
        /* The new window is anchored at 1000+WINDOW and counts from one. */
        EXPECT(feed(1000 + WINDOW, LIMIT - 2) == 0);
        EXPECT(quiet());
        EXPECT(feed(1000 + WINDOW + WINDOW - 1, 1) == 1);
        EXPECT(Heart::record_count() == 1);

        /* One tick later than the boundary is also a fresh window. */
        fresh();
        EXPECT(feed(1000, LIMIT - 1) == 0);
        EXPECT(feed(1000 + WINDOW + 1, LIMIT - 1) == 0);
        EXPECT(quiet());

        /* A breach window followed by a fresh one with fewer than eight
           events adds no record; reaching eight adds exactly one. */
        fresh();
        EXPECT(feed(2000, LIMIT) == 1);
        EXPECT(Heart::record_count() == 1);
        EXPECT(feed(2000 + WINDOW, LIMIT - 1) == 0);
        EXPECT(Heart::record_count() == 1);
        EXPECT(feed(2000 + WINDOW, 1) == 1);
        EXPECT(Heart::record_count() == 2);
    }

    void test_repeated_calls_at_same_tick()
    {
        fresh();
        for (unsigned i = 0; i < LIMIT - 1; ++i)
            EXPECT(feed(777, 1) == 0);
        EXPECT(feed(777, 1) == 1);          /* exactly the eighth */
        EXPECT(feed(777, 200) == 0);
        EXPECT(Heart::record_count() == 1);

        /* The very first event after initialize() at tick 0 opens a window. */
        fresh();
        EXPECT(feed(0, LIMIT - 1) == 0);
        EXPECT(quiet());
        EXPECT(feed(WINDOW - 1, 1) == 1);
        EXPECT(Heart::record_count() == 1);
    }

    void test_counter_moves_backward_or_resets()
    {
        /* A backward step never completes a window by itself. */
        fresh();
        EXPECT(feed(5000, LIMIT - 1) == 0);
        EXPECT(feed(4999, 1) == 0);         /* one tick back */
        EXPECT(quiet());
        fresh();
        EXPECT(feed(5000, LIMIT - 1) == 0);
        EXPECT(feed(0, 1) == 0);            /* reset to zero */
        EXPECT(quiet());

        /* After a reset the new window counts from one and needs a full
           eight events of its own. */
        EXPECT(feed(0, LIMIT - 2) == 0);
        EXPECT(quiet());
        EXPECT(feed(WINDOW - 1, 1) == 1);
        EXPECT(Heart::record_count() == 1);

        /* A reset after a breach opens a new window: one more breach record
           for eight new events, none for fewer. */
        fresh();
        EXPECT(feed(5000, LIMIT) == 1);
        EXPECT(feed(3, LIMIT - 1) == 0);
        EXPECT(Heart::record_count() == 1);
        EXPECT(feed(3, 1) == 1);
        EXPECT(Heart::record_count() == 2);
    }

    void test_unsigned_wraparound()
    {
        const uint64_t start = UINT64_MAX - 10;

        /* Window opened 11 ticks before the wrap, eighth event after it. */
        fresh();
        EXPECT(feed(start, LIMIT - 1) == 0);
        EXPECT(feed(4, 1) == 1);            /* elapsed 15 */
        EXPECT(Heart::record_count() == 1);

        /* The last tick inside the window across the wrap is start+99. */
        fresh();
        EXPECT(feed(start, LIMIT - 1) == 0);
        EXPECT(feed(start + (WINDOW - 1), 1) == 1);   /* wraps to 88 */
        EXPECT(Heart::record_count() == 1);

        /* start+100 (wraps to 89) is a fresh window, not a continuation. */
        fresh();
        EXPECT(feed(start, LIMIT - 1) == 0);
        EXPECT(feed(start + WINDOW, 1) == 0);
        EXPECT(quiet());

        /* A window opened exactly at UINT64_MAX continues through 0. */
        fresh();
        EXPECT(feed(UINT64_MAX, LIMIT - 1) == 0);
        EXPECT(feed(0, 1) == 1);
        EXPECT(Heart::record_count() == 1);
    }

    /* Documents a limitation of the fixed window; it is not a requirement.
       Windows are anchored to their first event, not sliding, so a burst that
       straddles a boundary can be split across two windows and go unreported.
       Changing this would be a policy change, which this suite does not make. */
    void test_fixed_window_boundary_split_is_not_detected()
    {
        fresh();
        EXPECT(feed(1000, 1) == 0);
        EXPECT(feed(1000 + WINDOW - 1, 3) == 0);          /* 4 so far */
        EXPECT(feed(1000 + WINDOW, 4) == 0);              /* new window: 4 */
        EXPECT(quiet());
    }

    int run_window_tests()
    {
        test_below_threshold();
        test_eighth_just_before_expiry();
        test_exact_expiry_starts_fresh_window();
        test_repeated_calls_at_same_tick();
        test_counter_moves_backward_or_resets();
        test_unsigned_wraparound();
        test_fixed_window_boundary_split_is_not_detected();
        fresh();
        return window_failures;
    }
}

int main()
{
    using Heart::Instincts::Observation;
    using Heart::Instincts::Response;
    using Heart::State;

    if (!Heart::Instincts::self_test() ||
        !Heart::Instincts::unsupported_syscall_self_test() ||
        !Heart::Instincts::memory_pressure_self_test() ||
        !Heart::Instincts::run_queue_self_test())
        return 1;

    Heart::initialize();
    Heart::Instincts::initialize();
    if (Heart::Instincts::observe_free_pages(
            Heart::Instincts::MEMORY_PRESSURE_LIMIT_PAGES + 1) !=
            Response::NoChange ||
        Heart::Instincts::observe_free_pages(
            Heart::Instincts::MEMORY_PRESSURE_LIMIT_PAGES) !=
            Response::Protect ||
        Heart::current_state() != State::Protect ||
        ValveManager::evaluate(ValveManager::Action::LaunchProgram,
                               Security::INTERACTIVE_SHELL_CAPABILITIES,
                               Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::ReadTelemetry,
                               Security::NO_CAPABILITIES,
                               Heart::current_state(), false) !=
            ValveManager::Decision::Safe)
        return 5;

    Heart::initialize();
    Heart::Instincts::initialize();
    for (uint8_t index = 0;
         index < Heart::Instincts::UNSUPPORTED_SYSCALL_LIMIT - 1; ++index)
    {
        if (Heart::Instincts::observe_unsupported_syscall(50) != Response::NoChange)
            return 2;
    }
    if (Heart::Instincts::observe_unsupported_syscall(50) != Response::Protect ||
        ValveManager::evaluate(ValveManager::Action::LaunchProgram,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::WriteTestDisk,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::ReadTelemetry,
                              Security::NO_CAPABILITIES,
                              Heart::current_state(), false) !=
            ValveManager::Decision::Safe)
        return 3;

    Heart::initialize();
    Heart::Instincts::initialize();
    if (Heart::Instincts::observe(Observation::SecurityBreach) !=
            Response::Protect ||
        Heart::current_state() != State::Protect ||
        ValveManager::evaluate(ValveManager::Action::LaunchProgram,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::WriteTestDisk,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::ReadTelemetry,
                              Security::NO_CAPABILITIES,
                              Heart::current_state(), false) !=
            ValveManager::Decision::Safe)
        return 4;

    if (run_window_tests() != 0)
        return 6;

    return 0;
}
