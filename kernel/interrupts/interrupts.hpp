#pragma once

#include <stdint.h>

namespace Interrupts
{
    void init();
    bool start_timer(uint32_t frequency_hz);
    bool enable_irq(uint8_t irq);
    uint64_t timer_ticks();
    bool install_user_test_gate();
    void reset_user_test_result();
    bool user_test_interrupt_valid();
}
