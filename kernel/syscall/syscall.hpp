#pragma once

#include <stdint.h>

namespace Syscall
{
    constexpr uint64_t GET_TICKS = 0;

    void reset_user_round_trip_test();
    bool user_round_trip_test_passed();
}

/* Returns nonzero only for the private test-completion call. */
extern "C" uint64_t heartos_syscall_dispatch(uint64_t* interrupt_frame);
