#pragma once

#include <stdint.h>

namespace Heart
{
    namespace Instincts
    {
        constexpr uint8_t UNSUPPORTED_SYSCALL_LIMIT = 8;
        constexpr uint64_t UNSUPPORTED_SYSCALL_WINDOW_TICKS = 100;
        constexpr uint64_t MEMORY_PRESSURE_LIMIT_PAGES = 128;
        constexpr uint64_t MEMORY_PRESSURE_CLEAR_PAGES = 256;
        constexpr uint64_t RUN_QUEUE_ALERT_THREADS = 8;
        constexpr uint64_t RUN_QUEUE_CLEAR_THREADS = 3;

        /* Inputs are supplied only by trusted kernel monitors. This interface
           is not exposed through the user syscall ABI. */
        enum class Observation : uint8_t
        {
            HighLoad,
            SevereMemoryPressure,
            SecurityBreach,
            CriticalFailure,
            AlertCleared,
            RecoveryStarted,
            RecoveryComplete,
            Invalid
        };

        enum class Response : uint8_t
        {
            NoChange,
            Alert,
            Protect,
            Recovery
        };

        /* Apply one trusted observation to Heart's state and return the
           resulting response category for kernel policy consumers. */
        Response observe(Observation observation);

        /* Kernel syscall dispatch feeds rejected syscall numbers here. Eight
           within one PIT second emit a security-breach observation. */
        void initialize();
        Response observe_unsupported_syscall(uint64_t pit_ticks);
        /* Samples free physical pages; low-memory escalation is latched until
           the allocator recovers above the hysteresis threshold. */
        Response observe_free_pages(uint64_t free_pages);
        /* Reports queued runnable-thread pressure as ALERT, with hysteresis. */
        Response observe_ready_threads(uint64_t ready_threads);

        bool self_test();
        bool unsupported_syscall_self_test();
        bool memory_pressure_self_test();
        bool run_queue_self_test();
    }
}
