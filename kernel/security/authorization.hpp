#pragma once

#include "valve_manager.hpp"

namespace ValveManager
{
    /* Runs policy evaluation and, when needed, requests kernel-read Y/N input. */
    bool authorize(Action action, const char* description);
}
