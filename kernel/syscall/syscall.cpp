#include "syscall.hpp"

#include "../interrupts/interrupts.hpp"

namespace
{
    constexpr uint64_t TEST_COMPLETE = 0xFFFFFFFFFFFFFFFEULL;
    constexpr uint64_t ENOSYS_VALUE = static_cast<uint64_t>(-38);

    volatile bool user_test_saw_ticks = false;
    volatile bool user_test_completed = false;
    volatile bool user_test_valid = false;
}

namespace Syscall
{
    void reset_user_round_trip_test()
    {
        user_test_saw_ticks = false;
        user_test_completed = false;
        user_test_valid = false;
    }

    bool user_round_trip_test_passed()
    {
        return user_test_completed && user_test_valid;
    }
}

extern "C" uint64_t heartos_syscall_dispatch(uint64_t* interrupt_frame)
{
    if (!interrupt_frame)
        return 0;

    /* The frame points at vector,error,RIP,CS,RFLAGS; saved GP registers
       immediately precede it in the order documented by isr.asm. */
    uint64_t& number = interrupt_frame[-1]; /* saved RAX */
    const uint64_t argument1 = interrupt_frame[-7]; /* saved RDI */

    if (number == Syscall::GET_TICKS)
    {
        number = Interrupts::timer_ticks();
        user_test_saw_ticks = true;
        return 0;
    }

    if (number == TEST_COMPLETE)
    {
        user_test_completed = true;
        user_test_valid = user_test_saw_ticks &&
                          argument1 <= Interrupts::timer_ticks();
        return 1;
    }

    number = ENOSYS_VALUE;
    return 0;
}
