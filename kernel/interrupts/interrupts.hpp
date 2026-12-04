#pragma once

#include <stdint.h>

namespace Interrupts
{
    void init();
    bool start_timer(uint32_t frequency_hz);
    bool enable_irq(uint8_t irq);
    uint64_t timer_ticks();
    uint32_t timer_frequency_hz();
    bool install_user_syscall_gate();
}
