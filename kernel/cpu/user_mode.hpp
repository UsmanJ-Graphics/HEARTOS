#pragma once

#include <stdint.h>

namespace Cpu
{
    void enter_user_mode(uint64_t entry, uint64_t stack_top);
    bool scheduled_ring3_syscall_self_test();
}
