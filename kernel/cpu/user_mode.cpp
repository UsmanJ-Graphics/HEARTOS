#include "user_mode.hpp"

#include "segments.hpp"
#include "../interrupts/interrupts.hpp"
#include "../core/logger.hpp"
#include "../memory/physical.hpp"
#include "../memory/virtual.hpp"
#include "../process/scheduler.hpp"
#include "../syscall/syscall.hpp"
#include "../heart/self_test_history.hpp"

#include <stddef.h>
#include <stdint.h>

namespace
{
    constexpr uint64_t USER_CODE_ADDRESS = 0x4000000000ULL;
    constexpr uint64_t USER_STACK_ADDRESS = 0x4000002000ULL;
    /* Test syscall I/O, invalid user pointers, IPC errors, and errno returns.
       The GET_HEART_RECORDS call (number 24, capacity 4, unmapped output
       pointer) keeps its result in RCX; the code only passes the address
       and never dereferences it. */
    const uint8_t user_test_code[] = {
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* int 0x80: GET_TICKS */
        0x49, 0x89, 0xC4,                   /* mov r12, rax */
        0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x02, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* int 0x80: WRITE */
        0x49, 0x89, 0xC5,                   /* mov r13, rax */
        0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x10, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* WRITE from an unmapped page */
        0x49, 0x89, 0xC6,                   /* mov r14, rax */
        0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x02, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* oversized WRITE */
        0x49, 0x89, 0xC7,                   /* mov r15, rax */
        0x48, 0xB8, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x10, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* GET_TELEMETRY unmapped output */
        0x48, 0x89, 0xC5,                   /* mov rbp, rax */
        0x48, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x10, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* GET_HEART_RECORDS unmapped output */
        0x48, 0x89, 0xC1,                   /* mov rcx, rax */
        0x48, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x10, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* OPEN_FILE unmapped path */
        0x49, 0x89, 0xC3,                   /* mov r11, rax */
        0x48, 0xB8, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* unknown syscall */
        0x48, 0x89, 0xC3,                   /* mov rbx, rax */
        0x48, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x00, 0x10, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* SEND_MESSAGE unmapped source */
        0x49, 0x89, 0xC0,                   /* mov r8, rax */
        0x48, 0xB8, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x02, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* RECEIVE_MESSAGE read-only dest */
        0x49, 0x89, 0xC1,                   /* mov r9, rax */
        0x48, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x00, 0x03, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,                         /* SEND_MESSAGE unknown target */
        0x49, 0x89, 0xC2,                   /* mov r10, rax */
        0x4C, 0x89, 0xE7,                   /* mov rdi, r12 */
        0x48, 0xB8, 0xFE, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF,             /* private test completion */
        0xCD, 0x80,
        0x0F, 0x0B
    };
    const char user_test_message[] = "HeartOS says hi!\r\n";

    struct ScheduledUserTest
    {
        uint64_t entry;
        uint64_t stack_top;
    };

    static void copy_test_code(uint64_t physical_page)
    {
        volatile uint8_t* const destination =
            reinterpret_cast<volatile uint8_t*>(
                static_cast<uintptr_t>(physical_page));
        for (size_t index = 0; index < sizeof(user_test_code); ++index)
            destination[index] = user_test_code[index];
        volatile uint8_t* const message_destination =
            reinterpret_cast<volatile uint8_t*>(
                static_cast<uintptr_t>(physical_page + 0x200));
        for (size_t index = 0; index < sizeof(user_test_message); ++index)
            message_destination[index] =
                static_cast<uint8_t>(user_test_message[index]);
    }

    static void scheduled_user_test_thread(void* argument)
    {
        const ScheduledUserTest* const test =
            static_cast<const ScheduledUserTest*>(argument);
        if (test)
            Cpu::enter_user_mode(test->entry, test->stack_top);
    }
}

namespace Cpu
{
    bool scheduled_ring3_syscall_self_test()
    {
        if (!segment_self_test())
            return false;

        /* Make Heart history nonempty (state-neutral) so GET_HEART_RECORDS
           reaches its output-pointer check; restored below. */
        Heart::ScopedSelfTestHistory heart_history;
        const bool heart_history_ready = heart_history.history_nonempty();

        const uint64_t original_root = Memory::Virtual::active_root();
        const uint64_t original_free_pages =
            Memory::Physical::available_pages();
        Memory::Virtual::AddressSpace test_space{};
        const bool space_created =
            Memory::Virtual::create_address_space(&test_space);
        const uint64_t code_page = space_created
            ? Memory::Physical::allocate_page()
            : 0;
        const uint64_t stack_page = code_page
            ? Memory::Physical::allocate_page()
            : 0;

        if (code_page)
            copy_test_code(code_page);

        uint64_t ignored_translation = 0;
        const bool initially_isolated =
            !Memory::Virtual::translate(USER_CODE_ADDRESS,
                                        &ignored_translation) &&
            !Memory::Virtual::translate(USER_STACK_ADDRESS,
                                        &ignored_translation);
        const bool code_mapped = space_created && code_page &&
            initially_isolated && Memory::Virtual::map_user_page(
                &test_space, USER_CODE_ADDRESS, code_page,
                Memory::Virtual::USER_PAGE_READ_EXECUTE);
        const bool stack_mapped = space_created && stack_page &&
            Memory::Virtual::map_user_page(
                &test_space, USER_STACK_ADDRESS, stack_page,
                Memory::Virtual::USER_PAGE_READ_WRITE);

        bool trap_valid = false;
        bool returned_to_kernel = false;
        const bool gate_ready = Interrupts::install_user_syscall_gate();
        Syscall::reset_user_round_trip_test();
        ScheduledUserTest user_test = {
            USER_CODE_ADDRESS,
            USER_STACK_ADDRESS + Memory::Virtual::PAGE_SIZE
        };
        const bool thread_created = code_mapped && stack_mapped && gate_ready &&
            Scheduler::create_kernel_thread_in_address_space(
                scheduled_user_test_thread, &user_test, 0,
                test_space.root_physical_address);
        const bool scheduler_ran = thread_created && Scheduler::run_until_idle();
        if (scheduler_ran)
        {
            trap_valid = Syscall::user_round_trip_test_passed();
            if (!trap_valid)
                Log::hex("Ring-3 syscall test failure mask",
                         Syscall::user_round_trip_test_failures());
            if (trap_valid && heart_history_ready)
                Log::info("Heart records nonempty-history invalid-pointer self-test passed (-EFAULT).");
            else if (Syscall::user_round_trip_test_failures() &
                     Syscall::HEART_RECORDS_FAILURES)
                Log::error("Heart records nonempty-history invalid-pointer self-test failed.");
            returned_to_kernel = Memory::Virtual::active_root() ==
                                 original_root;
        }

        const Memory::Virtual::AddressSpace kernel_space{original_root};
        const bool kernel_restored =
            Memory::Virtual::activate_address_space(&kernel_space) &&
            Memory::Virtual::active_root() == original_root;

        const bool stack_unmapped = stack_mapped &&
            Memory::Virtual::unmap_user_page(&test_space, USER_STACK_ADDRESS);
        const bool code_unmapped = code_mapped &&
            Memory::Virtual::unmap_user_page(&test_space, USER_CODE_ADDRESS);
        const bool space_destroyed = test_space.root_physical_address &&
            Memory::Virtual::destroy_address_space(&test_space);
        const bool stack_freed = stack_page &&
            Memory::Physical::free_page(stack_page);
        const bool code_freed = code_page &&
            Memory::Physical::free_page(code_page);

        /* Return Heart state and history to what they were before the test. */
        const bool heart_history_restored = heart_history.restore();
        if (!heart_history_restored)
            Log::error("Heart history restore after the records pointer self-test failed.");

        return space_created && code_page && stack_page && initially_isolated &&
               code_mapped && stack_mapped && gate_ready && scheduler_ran &&
               trap_valid &&
               returned_to_kernel && kernel_restored && stack_unmapped &&
               code_unmapped && space_destroyed && stack_freed && code_freed &&
               heart_history_ready && heart_history_restored &&
               Memory::Physical::available_pages() == original_free_pages;
    }
}
