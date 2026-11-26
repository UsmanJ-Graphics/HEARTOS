#pragma once

#include <stdint.h>

namespace Syscall
{
    constexpr uint64_t GET_TICKS = 0;
    constexpr uint64_t WRITE = 1;
    constexpr uint64_t EXIT = 2;
    constexpr uint64_t READ_CHAR = 3;
    constexpr uint64_t GET_FREE_PAGES = 4;
    constexpr uint64_t TEST_COMPLETE = 0xFFFFFFFFFFFFFFFEULL;

    void reset_user_round_trip_test();
    bool user_round_trip_test_passed();
    uint64_t user_round_trip_test_failures();
}

/* Returns nonzero when the syscall path must leave ring 3. */
extern "C" uint64_t heartos_syscall_dispatch(uint64_t* interrupt_frame);
