#include "../kernel/heart/self_test_history.hpp"

#include <stdio.h>

/*
 * Host test for Heart::ScopedSelfTestHistory, linked against the real
 * kernel/heart/state_machine.cpp. This covers the seed/restore policy used by
 * the boot ring-3 self-test. It does NOT run the syscall dispatcher; that is
 * only exercised by the kernel boot self-test.
 */

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

static bool clean()
{
    Heart::Record r{};
    return Heart::record_count() == 0 &&
           Heart::current_state() == Heart::State::Normal &&
           !Heart::read_record(1, &r);
}

int main()
{
    /* Clean baseline: seeded with one state-neutral record, then restored. */
    Heart::initialize();
    CHECK(clean());
    {
        Heart::ScopedSelfTestHistory h;
        CHECK(h.seeded() && h.history_nonempty());
        CHECK(Heart::record_count() == 1);
        CHECK(Heart::current_state() == Heart::State::Normal);   /* never ALERT/PROTECT/RECOVERY */
        Heart::Record r{};
        CHECK(Heart::read_record(1, &r) && r.sequence == 1 &&
              r.previous_state == Heart::State::Normal &&
              r.signal == Heart::Signal::AlertCleared &&
              r.next_state == Heart::State::Normal);
        CHECK(h.restore());
        CHECK(clean());
    }

    /* The seeding signal is state-neutral from NORMAL (and only used there). */
    CHECK(Heart::transition(Heart::State::Normal, Heart::Signal::AlertCleared) ==
          Heart::State::Normal);

    /* Non-clean baseline: nothing is added, changed, or discarded. */
    Heart::initialize();
    CHECK(Heart::report(Heart::Signal::HighLoad));              /* NORMAL -> ALERT */
    {
        Heart::ScopedSelfTestHistory h;
        CHECK(!h.seeded() && h.history_nonempty());
        CHECK(Heart::record_count() == 1 &&
              Heart::current_state() == Heart::State::Alert);
        CHECK(h.restore());
        CHECK(Heart::record_count() == 1 &&
              Heart::current_state() == Heart::State::Alert);
        Heart::Record r{};
        CHECK(Heart::read_record(1, &r) && r.signal == Heart::Signal::HighLoad &&
              r.next_state == Heart::State::Alert);
    }

    /* A wrapped (full) history is likewise left alone. */
    Heart::initialize();
    for (uint64_t i = 0; i < Heart::RECORD_CAPACITY + 7; ++i)
        CHECK(Heart::report(Heart::Signal::HighLoad));
    {
        const uint64_t count = Heart::record_count();
        Heart::ScopedSelfTestHistory h;
        CHECK(!h.seeded() && h.history_nonempty() && h.restore());
        CHECK(Heart::record_count() == count);
        Heart::Record r{};
        CHECK(Heart::read_record(count, &r) && r.sequence == count);
    }

    /* If something else reports while seeded, restore() refuses to erase it. */
    Heart::initialize();
    {
        Heart::ScopedSelfTestHistory h;
        CHECK(h.seeded());
        CHECK(Heart::report(Heart::Signal::HighLoad));          /* foreign event */
        CHECK(!h.restore());
        CHECK(Heart::record_count() == 2 &&
              Heart::current_state() == Heart::State::Alert);   /* preserved */
    }

    /* Restore, then a second helper use, is repeatable (deterministic). */
    Heart::initialize();
    for (int round = 0; round < 3; ++round)
    {
        Heart::ScopedSelfTestHistory h;
        CHECK(h.seeded() && Heart::record_count() == 1 && h.restore() && clean());
    }

    Heart::initialize();
    if (failures) { printf("%d failure(s)\n", failures); return 1; }
    puts("heart_self_test_history_test: OK");
    return 0;
}
