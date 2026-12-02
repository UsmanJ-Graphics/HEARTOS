#include "instincts.hpp"

#include "state_machine.hpp"

namespace
{
    uint64_t unsupported_window_start = 0;
    uint8_t unsupported_count = 0;
    bool unsupported_window_active = false;
    bool unsupported_breach_emitted = false;
    bool memory_pressure_active = false;
    bool run_queue_alert_active = false;
    bool run_queue_recovery_pending = false;

    bool map_observation(Heart::Instincts::Observation observation,
                        Heart::Signal* signal)
    {
        if (!signal)
            return false;

        switch (observation)
        {
        case Heart::Instincts::Observation::HighLoad:
            *signal = Heart::Signal::HighLoad;
            return true;
        case Heart::Instincts::Observation::SevereMemoryPressure:
            *signal = Heart::Signal::SevereMemoryPressure;
            return true;
        case Heart::Instincts::Observation::SecurityBreach:
            *signal = Heart::Signal::SecurityBreach;
            return true;
        case Heart::Instincts::Observation::CriticalFailure:
            *signal = Heart::Signal::CriticalFailure;
            return true;
        case Heart::Instincts::Observation::AlertCleared:
            *signal = Heart::Signal::AlertCleared;
            return true;
        case Heart::Instincts::Observation::RecoveryStarted:
            *signal = Heart::Signal::RecoveryStarted;
            return true;
        case Heart::Instincts::Observation::RecoveryComplete:
            *signal = Heart::Signal::RecoveryComplete;
            return true;
        case Heart::Instincts::Observation::Invalid:
            return false;
        }

        return false;
    }

    Heart::Instincts::Response response_for(Heart::State state)
    {
        switch (state)
        {
        case Heart::State::Normal:
            return Heart::Instincts::Response::NoChange;
        case Heart::State::Alert:
            return Heart::Instincts::Response::Alert;
        case Heart::State::Protect:
            return Heart::Instincts::Response::Protect;
        case Heart::State::Recovery:
            return Heart::Instincts::Response::Recovery;
        }

        return Heart::Instincts::Response::Recovery;
    }
}

namespace Heart
{
    namespace Instincts
    {
        Response observe(Observation observation)
        {
            Signal signal = Signal::HighLoad;
            if (!map_observation(observation, &signal) || !Heart::report(signal))
                return Response::NoChange;

            /* ValveManager reads this state at each protected operation. In
               PROTECT it blocks program launches and guarded disk mutations. */
            return response_for(Heart::current_state());
        }

        void initialize()
        {
            unsupported_window_start = 0;
            unsupported_count = 0;
            unsupported_window_active = false;
            unsupported_breach_emitted = false;
            memory_pressure_active = false;
            run_queue_alert_active = false;
            run_queue_recovery_pending = false;
        }

        Response observe_unsupported_syscall(uint64_t pit_ticks)
        {
            if (!unsupported_window_active ||
                pit_ticks - unsupported_window_start >=
                    UNSUPPORTED_SYSCALL_WINDOW_TICKS)
            {
                unsupported_window_start = pit_ticks;
                unsupported_count = 0;
                unsupported_window_active = true;
                unsupported_breach_emitted = false;
            }

            if (unsupported_count < UNSUPPORTED_SYSCALL_LIMIT)
                ++unsupported_count;

            if (unsupported_count == UNSUPPORTED_SYSCALL_LIMIT &&
                !unsupported_breach_emitted)
            {
                unsupported_breach_emitted = true;
                return observe(Observation::SecurityBreach);
            }

            return Response::NoChange;
        }

        Response observe_free_pages(uint64_t free_pages)
        {
            if (free_pages <= MEMORY_PRESSURE_LIMIT_PAGES)
            {
                if (memory_pressure_active)
                    return Response::NoChange;
                memory_pressure_active = true;
                return observe(Observation::SevereMemoryPressure);
            }

            if (free_pages >= MEMORY_PRESSURE_CLEAR_PAGES)
                memory_pressure_active = false;
            return Response::NoChange;
        }

        Response observe_ready_threads(uint64_t ready_threads)
        {
            if (ready_threads >= RUN_QUEUE_ALERT_THREADS)
            {
                if (run_queue_alert_active)
                    return Response::NoChange;

                run_queue_alert_active = true;
                if (Heart::current_state() == State::Normal)
                    return observe(Observation::HighLoad);
                return Response::NoChange;
            }

            if (ready_threads > RUN_QUEUE_CLEAR_THREADS)
                return Response::NoChange;

            if (run_queue_alert_active)
            {
                run_queue_alert_active = false;
                if (Heart::current_state() == State::Alert)
                {
                    run_queue_recovery_pending = true;
                    return observe(Observation::AlertCleared);
                }
                if (Heart::current_state() != State::Recovery)
                    run_queue_recovery_pending = false;
                return Response::NoChange;
            }

            if (run_queue_recovery_pending &&
                Heart::current_state() == State::Recovery)
            {
                run_queue_recovery_pending = false;
                return observe(Observation::RecoveryComplete);
            }

            return Response::NoChange;
        }

        bool self_test()
        {
            Heart::initialize();
            bool passed = observe(Observation::HighLoad) == Response::Alert &&
                          observe(Observation::SecurityBreach) == Response::Protect &&
                          observe(Observation::RecoveryStarted) == Response::Recovery &&
                          observe(Observation::RecoveryComplete) == Response::NoChange;

            Heart::initialize();
            passed = passed &&
                     observe(Observation::SevereMemoryPressure) == Response::Protect &&
                     observe(Observation::CriticalFailure) == Response::Recovery &&
                     observe(Observation::Invalid) == Response::NoChange &&
                     Heart::current_state() == State::Recovery;
            Heart::initialize();
            return passed;
        }

        bool unsupported_syscall_self_test()
        {
            Heart::initialize();
            initialize();

            bool passed = true;
            for (uint8_t index = 0; index < UNSUPPORTED_SYSCALL_LIMIT - 1;
                 ++index)
            {
                passed = observe_unsupported_syscall(20) ==
                             Response::NoChange && passed;
            }
            passed = passed && Heart::current_state() == State::Normal &&
                     observe_unsupported_syscall(20) == Response::Protect &&
                     Heart::current_state() == State::Protect &&
                     Heart::record_count() == 1 &&
                     observe_unsupported_syscall(20) == Response::NoChange &&
                     Heart::record_count() == 1;

            /* The window boundary begins a fresh sample while keeping the
               system's already-protective state latched. */
            passed = passed && observe_unsupported_syscall(
                                   20 + UNSUPPORTED_SYSCALL_WINDOW_TICKS) ==
                                   Response::NoChange;
            for (uint8_t index = 1;
                 index < UNSUPPORTED_SYSCALL_LIMIT - 1; ++index)
            {
                passed = observe_unsupported_syscall(
                             20 + UNSUPPORTED_SYSCALL_WINDOW_TICKS) ==
                             Response::NoChange && passed;
            }
            passed = passed && Heart::current_state() == State::Protect &&
                     Heart::record_count() == 1 &&
                     observe_unsupported_syscall(
                         20 + UNSUPPORTED_SYSCALL_WINDOW_TICKS) ==
                         Response::Protect &&
                     Heart::record_count() == 2;

            Heart::initialize();
            initialize();
            return passed;
        }

        bool memory_pressure_self_test()
        {
            Heart::initialize();
            initialize();

            bool passed = observe_free_pages(
                              MEMORY_PRESSURE_LIMIT_PAGES + 1) ==
                              Response::NoChange &&
                          observe_free_pages(
                              MEMORY_PRESSURE_LIMIT_PAGES) ==
                              Response::Protect &&
                          Heart::current_state() == State::Protect &&
                          Heart::record_count() == 1 &&
                          observe_free_pages(0) == Response::NoChange &&
                          Heart::record_count() == 1 &&
                          observe_free_pages(
                              MEMORY_PRESSURE_CLEAR_PAGES - 1) ==
                              Response::NoChange &&
                          Heart::record_count() == 1 &&
                          observe_free_pages(MEMORY_PRESSURE_CLEAR_PAGES) ==
                              Response::NoChange &&
                          observe_free_pages(
                              MEMORY_PRESSURE_LIMIT_PAGES) ==
                              Response::Protect &&
                          Heart::record_count() == 2;

            Heart::initialize();
            initialize();
            return passed;
        }

        bool run_queue_self_test()
        {
            Heart::initialize();
            initialize();

            bool passed = observe_ready_threads(
                              RUN_QUEUE_ALERT_THREADS - 1) ==
                              Response::NoChange &&
                          observe_ready_threads(RUN_QUEUE_ALERT_THREADS) ==
                              Response::Alert &&
                          Heart::current_state() == State::Alert &&
                          Heart::record_count() == 1 &&
                          observe_ready_threads(
                              RUN_QUEUE_ALERT_THREADS) ==
                              Response::NoChange &&
                          observe_ready_threads(
                              RUN_QUEUE_CLEAR_THREADS + 1) ==
                              Response::NoChange &&
                          Heart::record_count() == 1 &&
                          observe_ready_threads(
                              RUN_QUEUE_CLEAR_THREADS) ==
                              Response::Recovery &&
                          Heart::current_state() == State::Recovery &&
                          Heart::record_count() == 2 &&
                          observe_ready_threads(
                              RUN_QUEUE_CLEAR_THREADS) ==
                              Response::NoChange &&
                          Heart::current_state() == State::Normal &&
                          Heart::record_count() == 3;

            Heart::initialize();
            initialize();
            return passed;
        }
    }
}
