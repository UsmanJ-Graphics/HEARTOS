#pragma once

#include <stdint.h>

namespace Mouse
{
    bool initialize();
    void handle_interrupt();
    bool read_event(uint64_t* event);
}
