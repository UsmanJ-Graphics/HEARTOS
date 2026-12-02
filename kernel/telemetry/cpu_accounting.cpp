#include "cpu_accounting.hpp"

namespace
{
    volatile uint64_t idle_ticks = 0;
    volatile uint64_t kernel_ticks = 0;
    volatile uint64_t process_ticks = 0;

    static void record(Telemetry::CpuTicks* ticks, bool idle,
                       bool process_context)
    {
        if (!ticks)
            return;
        if (idle)
            ++ticks->idle;
        else if (process_context)
            ++ticks->process;
        else
            ++ticks->kernel;
    }
}

namespace Telemetry
{
    void reset_cpu_ticks()
    {
        __atomic_store_n(&idle_ticks, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&kernel_ticks, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&process_ticks, 0, __ATOMIC_RELEASE);
    }

    void record_cpu_tick(bool idle, bool process_context)
    {
        if (idle)
            __atomic_add_fetch(&idle_ticks, 1, __ATOMIC_RELAXED);
        else if (process_context)
            __atomic_add_fetch(&process_ticks, 1, __ATOMIC_RELAXED);
        else
            __atomic_add_fetch(&kernel_ticks, 1, __ATOMIC_RELAXED);
    }

    CpuTicks cpu_ticks()
    {
        return {
            __atomic_load_n(&idle_ticks, __ATOMIC_ACQUIRE),
            __atomic_load_n(&kernel_ticks, __ATOMIC_ACQUIRE),
            __atomic_load_n(&process_ticks, __ATOMIC_ACQUIRE)
        };
    }

    bool cpu_accounting_self_test()
    {
        CpuTicks simulated{};
        record(&simulated, true, false);
        record(&simulated, false, false);
        record(&simulated, false, true);
        record(&simulated, true, true);
        return simulated.idle == 2 && simulated.kernel == 1 &&
               simulated.process == 1;
    }
}
