#pragma once

#include <stdint.h>

namespace Interrupts
{
    void init();
    bool start_timer(uint32_t frequency_hz);
    uint64_t timer_ticks();
}
