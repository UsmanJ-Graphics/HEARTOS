#pragma once

#include <stdint.h>

namespace Telemetry
{
    struct CpuTicks
    {
        uint64_t idle;
        uint64_t kernel;
        uint64_t process;
    };

    void reset_cpu_ticks();
    void record_cpu_tick(bool idle, bool process_context);
    CpuTicks cpu_ticks();
    bool cpu_accounting_self_test();
}
