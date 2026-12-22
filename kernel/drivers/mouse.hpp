#pragma once

#include <stdint.h>

namespace Mouse
{
    bool initialize();
    void handle_interrupt();
    bool read_event(uint64_t* event);
    /* Independent broadcast stream for the Win64 GUI event pump. */
    bool read_gui_event(uint64_t* event);
    /* Discard GUI events produced before a new Win64 GUI session starts.
     * The shell/HDesktop ring is not touched. */
    void flush_gui_events();
}
