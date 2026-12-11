/* Host integration test: trusted observations -> Heart state -> ValveManager.
 *
 * Drives the real Heart state machine, Instincts monitors and
 * ValveManager::evaluate together. It does NOT run interrupts, the scheduler,
 * ring-3 code, or the PIT termination/reap of untrusted ELF applications
 * (those live in irq_dispatch and need QEMU), and it does not use HeartAI. */
#include "../kernel/heart/instincts.hpp"
#include "../kernel/heart/state_machine.hpp"
#include "../kernel/security/valve_manager.hpp"

#include <cstdio>
#include <initializer_list>

namespace
{
    int failures = 0;
    using ValveManager::Action;
    using ValveManager::Decision;
    using Heart::Instincts::Response;
    using Heart::Signal;
    using Heart::State;

#define CHECK(condition) \
    do { if (!(condition)) { \
        std::printf("FAIL (line %d): %s\n", __LINE__, #condition); \
        ++failures; } } while (0)

    void fresh()
    {
        Heart::initialize();
        Heart::Instincts::initialize();
    }

    Decision shell(Action action, bool confirmed = false)
    {
        return ValveManager::evaluate(
            action, Security::INTERACTIVE_SHELL_CAPABILITIES,
            Heart::current_state(), confirmed);
    }

    Decision app(Action action)
    {
        return ValveManager::evaluate(action, Security::NO_CAPABILITIES,
                                      Heart::current_state(), true);
    }

    /* ALERT/NORMAL require confirmation; PROTECT/RECOVERY block outright. */
    void expect_sensitive(bool blocked)
    {
        for (Action action : {Action::LaunchProgram, Action::WriteTestDisk,
                              Action::DeleteData})
        {
            if (blocked)
            {
                CHECK(shell(action) == Decision::Block);
                CHECK(shell(action, true) == Decision::Block);
            }
            else
            {
                CHECK(shell(action) == Decision::Confirm);
                CHECK(shell(action, true) == Decision::Safe);
            }
            /* Untrusted apps hold no capability in any state. */
            CHECK(app(action) == Decision::Block);
        }
        /* Reads and telemetry stay available in every state. */
        CHECK(app(Action::ReadTelemetry) == Decision::Safe);
        CHECK(app(Action::ReadFile) == Decision::Safe);
        CHECK(app(Action::RawHardwareAccess) == Decision::Block);
        CHECK(app(Action::ModifyKernel) == Decision::Block);
    }

    void breach_via_syscall_probe(uint64_t ticks)
    {
        for (unsigned i = 0;
             i < Heart::Instincts::UNSUPPORTED_SYSCALL_LIMIT; ++i)
            Heart::Instincts::observe_unsupported_syscall(ticks);
    }
}

int main()
{
    /* Each real state maps to the documented policy. */
    fresh();
    CHECK(Heart::current_state() == State::Normal);
    expect_sensitive(false);
    CHECK(Heart::Instincts::observe(
              Heart::Instincts::Observation::HighLoad) == Response::Alert);
    CHECK(Heart::current_state() == State::Alert);
    expect_sensitive(false);
    fresh();
    CHECK(Heart::Instincts::observe(
              Heart::Instincts::Observation::SecurityBreach) ==
          Response::Protect);
    expect_sensitive(true);
    fresh();
    CHECK(Heart::Instincts::observe(
              Heart::Instincts::Observation::CriticalFailure) ==
          Response::Recovery);
    CHECK(Heart::current_state() == State::Recovery);
    expect_sensitive(true);

    /* Syscall probe: seven rejected calls change nothing; the eighth records
       one breach and blocks sensitive actions. */
    fresh();
    for (unsigned i = 0; i + 1 < Heart::Instincts::UNSUPPORTED_SYSCALL_LIMIT;
         ++i)
        CHECK(Heart::Instincts::observe_unsupported_syscall(10) ==
              Response::NoChange);
    expect_sensitive(false);
    CHECK(Heart::record_count() == 0);
    CHECK(Heart::Instincts::observe_unsupported_syscall(10) ==
          Response::Protect);
    expect_sensitive(true);
    Heart::Record record{};
    CHECK(Heart::record_count() == 1 && Heart::read_record(1, &record) &&
          record.signal == Signal::SecurityBreach &&
          record.previous_state == State::Normal &&
          record.next_state == State::Protect);

    /* PROTECT is latched: clearing the memory detector does not leave it. */
    fresh();
    CHECK(Heart::Instincts::observe_free_pages(
              Heart::Instincts::MEMORY_PRESSURE_LIMIT_PAGES) ==
          Response::Protect);
    CHECK(Heart::Instincts::observe_free_pages(1000000) ==
          Response::NoChange);
    CHECK(Heart::current_state() == State::Protect);
    expect_sensitive(true);
    CHECK(Heart::record_count() == 1);

    /* ALERT escalates to PROTECT; the run-queue clearing afterwards must not
       downgrade PROTECT into RECOVERY/NORMAL, and adds no records. */
    fresh();
    CHECK(Heart::Instincts::observe_ready_threads(
              Heart::Instincts::RUN_QUEUE_ALERT_THREADS) == Response::Alert);
    breach_via_syscall_probe(50);
    CHECK(Heart::current_state() == State::Protect);
    CHECK(Heart::record_count() == 2);
    CHECK(Heart::read_record(1, &record) && record.signal == Signal::HighLoad &&
          record.next_state == State::Alert);
    CHECK(Heart::read_record(2, &record) &&
          record.signal == Signal::SecurityBreach &&
          record.previous_state == State::Alert &&
          record.next_state == State::Protect);
    for (int sample = 0; sample < 3; ++sample)
        CHECK(Heart::Instincts::observe_ready_threads(0) ==
              Response::NoChange);
    CHECK(Heart::Instincts::observe_ready_threads(
              Heart::Instincts::RUN_QUEUE_ALERT_THREADS) ==
          Response::NoChange);
    CHECK(Heart::current_state() == State::Protect);
    CHECK(Heart::record_count() == 2);
    expect_sensitive(true);

    /* A new unsupported-syscall window while already in PROTECT stays PROTECT
       and records its own breach once per window. */
    breach_via_syscall_probe(50 + Heart::Instincts::UNSUPPORTED_SYSCALL_WINDOW_TICKS);
    CHECK(Heart::current_state() == State::Protect);
    CHECK(Heart::record_count() == 3);

    /* Run-queue-only episode: ALERT -> RECOVERY (blocked) -> NORMAL. */
    fresh();
    CHECK(Heart::Instincts::observe_ready_threads(
              Heart::Instincts::RUN_QUEUE_ALERT_THREADS) == Response::Alert);
    CHECK(Heart::Instincts::observe_ready_threads(
              Heart::Instincts::RUN_QUEUE_CLEAR_THREADS) == Response::Recovery);
    CHECK(Heart::current_state() == State::Recovery);
    expect_sensitive(true);
    CHECK(Heart::Instincts::observe_ready_threads(
              Heart::Instincts::RUN_QUEUE_CLEAR_THREADS) == Response::NoChange);
    CHECK(Heart::current_state() == State::Normal);
    expect_sensitive(false);

    /* The state machine itself can leave PROTECT only through an explicit
       RecoveryStarted observation followed by RecoveryComplete. The trusted
       monitors above never report either signal, so on their own a
       breach-driven PROTECT persists until reboot. */
    fresh();
    Heart::Instincts::observe(Heart::Instincts::Observation::SecurityBreach);
    CHECK(Heart::Instincts::observe(
              Heart::Instincts::Observation::RecoveryStarted) ==
          Response::Recovery);
    expect_sensitive(true);
    Heart::Instincts::observe(Heart::Instincts::Observation::RecoveryComplete);
    CHECK(Heart::current_state() == State::Normal);
    expect_sensitive(false);

    /* Invalid observations are ignored and not recorded. */
    fresh();
    CHECK(Heart::Instincts::observe(
              Heart::Instincts::Observation::Invalid) == Response::NoChange);
    CHECK(Heart::record_count() == 0 && Heart::current_state() == State::Normal);

    fresh();
    if (failures)
    {
        std::printf("%d check(s) failed\n", failures);
        return 1;
    }
    std::printf("PASS: Heart observation -> state -> ValveManager flow "
                "(host test; no interrupts, scheduler, or ring-3 code)\n");
    return 0;
}
