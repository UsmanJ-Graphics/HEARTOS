#include "kernel/telemetry/cpu_accounting.hpp"

int main()
{
    Telemetry::reset_cpu_ticks();
    Telemetry::record_cpu_tick(true, false);
    Telemetry::record_cpu_tick(false, false);
    Telemetry::record_cpu_tick(false, true);
    Telemetry::record_cpu_tick(true, true);

    const Telemetry::CpuTicks ticks = Telemetry::cpu_ticks();
    if (ticks.idle != 2 || ticks.kernel != 1 || ticks.process != 1)
        return 1;
    if (ticks.idle + ticks.kernel + ticks.process != 4)
        return 2;
    if (!Telemetry::cpu_accounting_self_test())
        return 3;

    Telemetry::reset_cpu_ticks();
    const Telemetry::CpuTicks cleared = Telemetry::cpu_ticks();
    return (cleared.idle == 0 && cleared.kernel == 0 &&
            cleared.process == 0) ? 0 : 4;
}
