#include "syscall.hpp"

#include "../interrupts/interrupts.hpp"
#include "../memory/virtual.hpp"
#include "../memory/physical.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/vga.hpp"
#include "../drivers/keyboard.hpp"
#include "../process/scheduler.hpp"
#include "../process/process.hpp"
#include "../ipc/message_queue.hpp"

namespace
{
    constexpr uint64_t ENOSYS_VALUE = static_cast<uint64_t>(-38);
    constexpr uint64_t EFAULT_VALUE = static_cast<uint64_t>(-14);
    constexpr uint64_t EINVAL_VALUE = static_cast<uint64_t>(-22);
    constexpr uint64_t EAGAIN_VALUE = static_cast<uint64_t>(-11);
    constexpr uint64_t ESRCH_VALUE = static_cast<uint64_t>(-3);
    constexpr size_t MAX_WRITE_LENGTH = 256;
    constexpr uint64_t TEST_WRITE_LENGTH = 18;

    volatile bool user_test_saw_ticks = false;
    volatile bool user_test_write_passed = false;
    volatile bool user_test_completed = false;
    volatile bool user_test_valid = false;
    volatile uint64_t user_test_tick_value = 0;
    volatile uint64_t user_test_failure_mask = 0;
}

namespace Syscall
{
    void reset_user_round_trip_test()
    {
        user_test_saw_ticks = false;
        user_test_write_passed = false;
        user_test_completed = false;
        user_test_valid = false;
        user_test_tick_value = 0;
        user_test_failure_mask = 0;
    }

    bool user_round_trip_test_passed()
    {
        return user_test_completed && user_test_valid;
    }

    uint64_t user_round_trip_test_failures()
    {
        return user_test_failure_mask;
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
    const uint64_t argument2 = interrupt_frame[-6]; /* saved RSI */

    if (number == Syscall::GET_TICKS)
    {
        number = Interrupts::timer_ticks();
        user_test_tick_value = number;
        user_test_saw_ticks = true;
        return 0;
    }

    if (number == Syscall::WRITE)
    {
        if (argument2 > MAX_WRITE_LENGTH)
        {
            number = EINVAL_VALUE;
            return 0;
        }

        char buffer[MAX_WRITE_LENGTH];
        if (!Memory::Virtual::copy_from_user(buffer, argument1,
                                             static_cast<size_t>(argument2)))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        for (uint64_t index = 0; index < argument2; ++index)
        {
            VGA::putc(buffer[index]);
            Serial::putc(buffer[index]);
        }
        user_test_write_passed = argument2 != 0;
        number = argument2;
        return 0;
    }

    if (number == Syscall::READ_CHAR)
    {
        char character = 0;
        if (Keyboard::read_char(&character))
            number = static_cast<uint8_t>(character);
        else
            number = EAGAIN_VALUE;
        return 0;
    }

    if (number == Syscall::GET_FREE_PAGES)
    {
        number = Memory::Physical::available_pages();
        return 0;
    }

    if (number == Syscall::SEND_MESSAGE)
    {
        IPC::Message message{};
        if (!Memory::Virtual::copy_from_user(&message, argument2,
                                             sizeof(message)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!argument1 || message.size > IPC::MESSAGE_PAYLOAD_CAPACITY)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        if (!Process::send_message(argument1, &message))
        {
            Process::ProcessInfo recipient{};
            number = Process::get_info(argument1, &recipient)
                ? EAGAIN_VALUE : ESRCH_VALUE;
            return 0;
        }
        number = 0;
        return 0;
    }

    if (number == Syscall::RECEIVE_MESSAGE)
    {
        constexpr size_t MESSAGE_BYTES = sizeof(IPC::Message);
        if (!Memory::Virtual::user_range_writable(argument1, MESSAGE_BYTES))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        IPC::Message message{};
        if (!Process::receive_message(&message))
        {
            number = EAGAIN_VALUE;
            return 0;
        }
        if (!Memory::Virtual::copy_to_user(argument1, &message,
                                           MESSAGE_BYTES))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = 0;
        return 0;
    }

    if (number == Syscall::EXIT)
    {
        if (argument1 > UINT32_MAX ||
            !Scheduler::record_current_user_exit(
                static_cast<int32_t>(static_cast<uint32_t>(argument1))))
        {
            number = EINVAL_VALUE;
            return 0;
        }
        return 1;
    }

    if (number == Syscall::TEST_COMPLETE)
    {
        user_test_completed = true;
        uint64_t failures = 0;
        if (!user_test_saw_ticks)
            failures |= 1ULL << 0;
        if (!user_test_write_passed)
            failures |= 1ULL << 1;
        if (argument1 != user_test_tick_value)
            failures |= 1ULL << 2;
        if (interrupt_frame[-13] != TEST_WRITE_LENGTH)
            failures |= 1ULL << 3;
        if (interrupt_frame[-14] != EFAULT_VALUE)
            failures |= 1ULL << 4;
        if (interrupt_frame[-15] != EINVAL_VALUE)
            failures |= 1ULL << 5;
        if (interrupt_frame[-2] != ENOSYS_VALUE)
            failures |= 1ULL << 6;
        if (user_test_tick_value > Interrupts::timer_ticks())
            failures |= 1ULL << 7;
        if (interrupt_frame[-8] != EFAULT_VALUE)
            failures |= 1ULL << 8;
        if (interrupt_frame[-9] != EFAULT_VALUE)
            failures |= 1ULL << 9;
        if (interrupt_frame[-10] != ESRCH_VALUE)
            failures |= 1ULL << 10;
        user_test_failure_mask = failures;
        user_test_valid = failures == 0;
        /* Always leave ring 3 cleanly; report failed assertions to the caller. */
        return 1;
    }

    number = ENOSYS_VALUE;
    return 0;
}
