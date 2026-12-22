#include "syscall.hpp"

#include "../interrupts/interrupts.hpp"
#include "../time/rtc_utc.hpp"
#include "../memory/critical_section.hpp"
#include "../drivers/io.hpp"
#include "../core/logger.hpp"
#include "../memory/virtual.hpp"
#include "../memory/physical.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/vga.hpp"
#include "../drivers/keyboard.hpp"
#include "../drivers/mouse.hpp"
#include "../../include/heartos_keyboard.h"
#include "../../include/heartos_mouse.h"
#include "../../include/heartos_telemetry.h"
#include "../../include/heartos_heart.h"
#include "../heart/state_machine.hpp"
#include "../heart/instincts.hpp"
#include "../telemetry/cpu_accounting.hpp"
#include "../process/scheduler.hpp"
#include "../process/process.hpp"
#include "../process/winapi_compat.hpp"
#include "../process/win64_gui.hpp"
#include "../process/crt_console.hpp"
#include "../process/crt_format.hpp"
#include "../process/crt_input.hpp"
#include "../process/winapi_codepage.hpp"
#include "../process/elf_loader.hpp"
#include "../process/pe_loader.hpp"
#include "../process/virtual_query.hpp"
#include "../security/authorization.hpp"
#include "../ipc/message_queue.hpp"
#include "../filesystem/fat32.hpp"

namespace
{
    static_assert(sizeof(HeartOSHeartRecord) == 32,
                  "Heart record syscall ABI size changed");
    /* GET_HEART_RECORDS copies Heart enum values straight into the ABI record,
       and HeartAI reads "capacity entries returned" as "retained history is
       full", so the ring capacity and these values must equal the ABI's. */
    static_assert(Heart::RECORD_CAPACITY == HEARTOS_HEART_RECORD_CAPACITY,
                  "Heart ring capacity differs from the record ABI capacity");
    static_assert(
        static_cast<uint32_t>(Heart::Signal::HighLoad) ==
            HEARTOS_HEART_SIGNAL_HIGH_LOAD &&
        static_cast<uint32_t>(Heart::Signal::SevereMemoryPressure) ==
            HEARTOS_HEART_SIGNAL_SEVERE_MEMORY_PRESSURE &&
        static_cast<uint32_t>(Heart::Signal::SecurityBreach) ==
            HEARTOS_HEART_SIGNAL_SECURITY_BREACH &&
        static_cast<uint32_t>(Heart::Signal::CriticalFailure) ==
            HEARTOS_HEART_SIGNAL_CRITICAL_FAILURE &&
        static_cast<uint32_t>(Heart::Signal::AlertCleared) ==
            HEARTOS_HEART_SIGNAL_ALERT_CLEARED &&
        static_cast<uint32_t>(Heart::Signal::RecoveryStarted) ==
            HEARTOS_HEART_SIGNAL_RECOVERY_STARTED &&
        static_cast<uint32_t>(Heart::Signal::RecoveryComplete) ==
            HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE,
        "Heart signal values differ from the record ABI");
    static_assert(
        static_cast<uint32_t>(Heart::State::Normal) == HEARTOS_STATE_NORMAL &&
        static_cast<uint32_t>(Heart::State::Alert) == HEARTOS_STATE_ALERT &&
        static_cast<uint32_t>(Heart::State::Protect) == HEARTOS_STATE_PROTECT &&
        static_cast<uint32_t>(Heart::State::Recovery) ==
            HEARTOS_STATE_RECOVERY,
        "Heart state values differ from the record/telemetry ABI");
    static_assert(sizeof(HeartOSTelemetrySnapshot) == 80,
                  "Telemetry snapshot ABI size changed");

    constexpr uint64_t ENOSYS_VALUE = static_cast<uint64_t>(-38);
    constexpr uint64_t EFAULT_VALUE = static_cast<uint64_t>(-14);
    constexpr uint64_t EBADF_VALUE = static_cast<uint64_t>(-9);
    constexpr uint64_t EINVAL_VALUE = static_cast<uint64_t>(-22);
    constexpr int32_t EINVAL_RESULT_VALUE = -22;
    constexpr uint64_t EAGAIN_VALUE = static_cast<uint64_t>(-11);
    constexpr uint64_t ENOEXEC_VALUE = static_cast<uint64_t>(-8);
    constexpr size_t MAX_PROGRAM_ARGUMENT_TEXT = 256;
    constexpr size_t MAX_GUI_TEXT_LENGTH = 128;

    uint32_t handle_api_error(int32_t error)
    {
        switch (error)
        {
        case -3:  /* ESRCH */
        case -9:  /* EBADF */
            return 6; /* ERROR_INVALID_HANDLE */
        case -12: /* ENOMEM */
            return 8; /* ERROR_NOT_ENOUGH_MEMORY */
        case -14: /* EFAULT */
            return 998; /* ERROR_NOACCESS */
        case -22: /* EINVAL */
            return 87; /* ERROR_INVALID_PARAMETER */
        default:
            return 31; /* ERROR_GEN_FAILURE */
        }
    }

    bool keyboard_queue_empty()
    {
        return !Keyboard::has_key();
    }
    constexpr uint64_t ESRCH_VALUE = static_cast<uint64_t>(-3);
    constexpr size_t MAX_WRITE_LENGTH = 256;
    constexpr size_t MAX_FILE_IO_LENGTH = 256;
    constexpr uint64_t TEST_WRITE_LENGTH = 18;

    uint8_t guarded_fat32_write_buffer[FAT32::MAX_WRITE_SIZE];
    uint8_t guarded_fat32_write_lock = 0;

    class GuardedFat32WriteGuard
    {
    public:
        GuardedFat32WriteGuard()
        {
            while (__atomic_test_and_set(&guarded_fat32_write_lock,
                                         __ATOMIC_ACQUIRE))
            {
                __asm__ __volatile__("pause");
            }
        }

        ~GuardedFat32WriteGuard()
        {
            __atomic_clear(&guarded_fat32_write_lock, __ATOMIC_RELEASE);
        }

        GuardedFat32WriteGuard(const GuardedFat32WriteGuard&) = delete;
        GuardedFat32WriteGuard& operator=(const GuardedFat32WriteGuard&) = delete;
    };

    Process::WinAPI::CodePage::Scratch winapi_codepage_scratch;
    uint8_t winapi_codepage_lock = 0;

    class WinAPICodePageGuard
    {
    public:
        WinAPICodePageGuard()
        {
            while (__atomic_test_and_set(&winapi_codepage_lock,
                                         __ATOMIC_ACQUIRE))
            {
                __asm__ __volatile__("pause");
            }
        }

        ~WinAPICodePageGuard()
        {
            __atomic_clear(&winapi_codepage_lock, __ATOMIC_RELEASE);
        }

        WinAPICodePageGuard(const WinAPICodePageGuard&) = delete;
        WinAPICodePageGuard& operator=(const WinAPICodePageGuard&) = delete;
    };

    bool winapi_codepage_read(void*, void* destination, uint64_t source,
                              size_t length)
    {
        return Memory::Virtual::copy_from_user(destination, source, length);
    }

    bool winapi_codepage_write(void*, uint64_t destination,
                               const void* source, size_t length)
    {
        return Memory::Virtual::copy_to_user(destination, source, length);
    }

    bool winapi_codepage_writable(void*, uint64_t destination, size_t length)
    {
        return Memory::Virtual::user_range_writable(destination, length);
    }

    Process::WinAPI::CodePage::GuestAccess winapi_codepage_access()
    {
        return {winapi_codepage_read, winapi_codepage_write,
                winapi_codepage_writable, nullptr};
    }

    volatile bool user_test_saw_ticks = false;
    volatile bool user_test_write_passed = false;
    volatile bool user_test_completed = false;
    volatile bool user_test_valid = false;
    volatile bool user_test_active = false;
    volatile bool user_test_saw_heart_history = false;
    volatile uint64_t user_test_tick_value = 0;
    volatile uint64_t user_test_failure_mask = 0;

    static bool copy_user_text(char* destination, uint64_t user_text,
                               size_t capacity, bool allow_empty)
    {
        if (!destination || !user_text || capacity == 0)
            return false;
        for (size_t index = 0; index < capacity; ++index)
        {
            if (user_text > UINT64_MAX - index ||
                !Memory::Virtual::copy_from_user(
                    &destination[index], user_text + index, 1))
                return false;
            if (destination[index] == '\0')
                return allow_empty || index != 0;
        }
        return false;
    }

    static bool copy_user_bounded_name(char* destination, uint64_t user_text,
                                       size_t max_length,
                                       uint64_t* failure_errno)
    {
        if (!failure_errno)
            return false;
        if (!destination || !user_text)
        {
            *failure_errno = EINVAL_VALUE;
            return false;
        }
        for (size_t index = 0; index <= max_length; ++index)
        {
            if (user_text > UINT64_MAX - index ||
                !Memory::Virtual::copy_from_user(
                    &destination[index], user_text + index, 1))
            {
                *failure_errno = EFAULT_VALUE;
                return false;
            }
            if (destination[index] == '\0')
            {
                if (index == 0)
                {
                    *failure_errno = EINVAL_VALUE;
                    return false;
                }
                return true;
            }
            if (index == max_length)
            {
                *failure_errno = EINVAL_VALUE;
                return false;
            }
        }
        *failure_errno = EINVAL_VALUE;
        return false;
    }

    static bool copy_user_atom_name(char* destination, uint64_t user_text,
                                    uint64_t* failure_errno)
    {
        return copy_user_bounded_name(
            destination, user_text, Process::MAX_LOCAL_ATOM_NAME_LENGTH,
            failure_errno);
    }

    static bool copy_user_module_name_w(char* destination,
                                        uint64_t user_text,
                                        uint32_t* failure_error)
    {
        constexpr size_t MAX_MODULE_NAME_CHARS = 63;
        if (!failure_error)
            return false;
        *failure_error = 87;
        if (!destination || !user_text)
            return false;
        size_t index = 0;
        for (; index < MAX_MODULE_NAME_CHARS; ++index)
        {
            if (user_text > UINT64_MAX - index * sizeof(uint16_t))
                return false;
            uint16_t unit = 0;
            if (!Memory::Virtual::copy_from_user(
                    &unit, user_text + index * sizeof(uint16_t), sizeof(unit)))
            {
                *failure_error = 998;
                return false;
            }
            if (unit == 0)
            {
                if (index == 0)
                    return false;
                destination[index] = '\0';
                return true;
            }
            if (unit > 0x7F)
                return false;
            destination[index] = static_cast<char>(unit);
        }
        return false;
    }

    static bool equal_ascii_case_insensitive(const char* left,
                                             const char* right)
    {
        if (!left || !right)
            return false;
        size_t index = 0;
        for (;; ++index)
        {
            char a = left[index];
            char b = right[index];
            if (a >= 'A' && a <= 'Z')
                a = static_cast<char>(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z')
                b = static_cast<char>(b + ('a' - 'A'));
            if (a != b)
                return false;
            if (a == '\0')
                return true;
        }
    }

    static bool copy_user_path(char* destination, uint64_t user_path)
    {
        return copy_user_text(destination, user_path,
                              VFS::MAX_PATH_LENGTH + 1, false);
    }

    static int32_t wait_for_local_objects(const uint32_t* handles,
                                          size_t count, bool wait_all,
                                          uint32_t timeout_ms)
    {
        int32_t result = Process::try_wait_synchronization_objects(
            handles, count, wait_all);
        if (result != Process::EVENT_WAIT_TIMEOUT || timeout_ms == 0)
            return result;

        const uint64_t wait_ticks =
            (static_cast<uint64_t>(timeout_ms) + 9) / 10;
        const uint64_t start = Interrupts::timer_ticks();
        for (;;)
        {
            result = Process::try_wait_synchronization_objects(
                handles, count, wait_all);
            if (result != Process::EVENT_WAIT_TIMEOUT)
                return result;
            if (timeout_ms != Process::EVENT_WAIT_INFINITE &&
                Interrupts::timer_ticks() - start >= wait_ticks)
            {
                return Process::EVENT_WAIT_TIMEOUT;
            }
            if (Scheduler::ready_count() != 0)
                Scheduler::yield();
            else
                __asm__ __volatile__("sti; hlt; cli" ::: "memory");
        }
    }
}

namespace Syscall
{
    void reset_user_round_trip_test()
    {
        user_test_saw_ticks = false;
        user_test_write_passed = false;
        user_test_completed = false;
        user_test_valid = false;
        user_test_active = true;
        user_test_saw_heart_history = false;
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
    uint64_t argument1 = interrupt_frame[-7]; /* saved RDI */
    uint64_t argument2 = interrupt_frame[-6]; /* saved RSI */
    uint64_t argument3 = interrupt_frame[-4]; /* saved RDX */
    const uint64_t argument4 = interrupt_frame[-2]; /* saved RBX */
    const uint64_t argument5 = interrupt_frame[-8]; /* saved R8 */
    const uint64_t saved_rcx = interrupt_frame[-3];
    const uint64_t saved_r9 = interrupt_frame[-9];
    const uint64_t saved_r10 = interrupt_frame[-10];

    /* Phase 18: snapshot ring-3 registers for GetThreadContext/SetThreadContext. */
    if ((interrupt_frame[3] & 3u) == 3u)
    {
        Scheduler::SavedUserRegs regs{};
        regs.rax = interrupt_frame[-1];
        regs.rbx = interrupt_frame[-2];
        regs.rcx = interrupt_frame[-3];
        regs.rdx = interrupt_frame[-4];
        regs.rbp = interrupt_frame[-5];
        regs.rsi = interrupt_frame[-6];
        regs.rdi = interrupt_frame[-7];
        regs.r8  = interrupt_frame[-8];
        regs.r9  = interrupt_frame[-9];
        regs.r10 = interrupt_frame[-10];
        regs.r11 = interrupt_frame[-11];
        regs.r12 = interrupt_frame[-12];
        regs.r13 = interrupt_frame[-13];
        regs.r14 = interrupt_frame[-14];
        regs.r15 = interrupt_frame[-15];
        regs.rip = interrupt_frame[2];
        regs.cs  = static_cast<uint16_t>(interrupt_frame[3]);
        regs.rflags = interrupt_frame[4];
        regs.rsp = interrupt_frame[5];
        regs.ss  = static_cast<uint16_t>(interrupt_frame[6]);
        regs.valid = true;
        Scheduler::record_current_user_regs(regs);
    }

    if (number == Syscall::GET_SYSTEM_FILETIME)
    {
        // Only an explicitly configured QEMU UTC RTC is supported. Never
        // substitute uptime or invented calendar time, and do not touch CMOS
        // on a normal (including physical hardware) build.
        const auto get = [](uint64_t& value) -> bool {
#if defined(HEARTOS_QEMU_UTC_RTC)
            Memory::IrqGuard guard;
            // QEMU-only platform policy: NMI remains unmasked; bit 7 is zero.
            // Register C (read-to-clear) and all CMOS data writes are avoided.
            return Clock::read_filetime([](uint8_t reg) -> uint8_t {
                outb(0x70, reg);
                return inb(0x71);
            }, value);
#else
            (void)value;
            return false;
#endif
        };
        if (!Memory::Virtual::user_range_writable(saved_rcx, sizeof(uint64_t)))
            number = EFAULT_VALUE;
        else
            number = static_cast<uint64_t>(Clock::filetime_to_user(saved_rcx, get,
                [](uint64_t out, const void* value, size_t size) {
                    return Memory::Virtual::copy_to_user(out,value,size);
                }));
        return 0;
    }

    if (number == Syscall::GET_TICKS)
    {
        number = Interrupts::timer_ticks();
        user_test_tick_value = number;
        user_test_saw_ticks = true;
        return 0;
    }

    if (number == Syscall::VIRTUALQUERY)
    {
        /* Bounded VirtualQuery – the Win64 calling convention places
           lpAddress in RCX, lpBuffer in RDX, dwLength in R8; this kernel's
           int 0x80 ABI expects RCX=address, RDX=flags (must be 0),
           R8=output buffer, R9=output length, so the KERNEL32 stub shuffles
           the arguments before the interrupt. Only regions tracked for the
           current process are described; anything else fails closed. */
        const uint64_t lp_address = interrupt_frame[-3]; /* RCX */
        const uint32_t  flags     = (uint32_t)interrupt_frame[-4]; /* RDX */
        const uint64_t lp_buffer  = interrupt_frame[-8]; /* R8 */
        const uint64_t dw_length  = interrupt_frame[-9]; /* R9 */

        number = Process::WinAPI::virtual_query(lp_address, flags,
                                                lp_buffer, dw_length);
        return 0;
    }

    if (number == Syscall::VIRTUALPROTECT)
    {
        /* Bounded VirtualProtect – Win64 passes lpAddress in RCX, dwSize in
           RDX, flNewProtect in R8, lpflOldProtect in R9. This kernel's int
           0x80 ABI reads RCX from interrupt_frame[-3], RDX from [-4], R8 from
           [-8], R9 from [-9]. Only pages in tracked regions may be protected;
           W+X is rejected by the memory layer. */
        const uint64_t lp_address = interrupt_frame[-3]; /* RCX */
        const uint64_t dw_size    = interrupt_frame[-4]; /* RDX */
        const uint32_t  new_protect =
            (uint32_t)interrupt_frame[-8]; /* R8 */
        const uint64_t old_protect_ptr = interrupt_frame[-9]; /* R9 */

        number = Process::WinAPI::virtual_protect(
            Scheduler::current_process_id(), lp_address, dw_size,
            new_protect, old_protect_ptr);
        return 0;
    }

    if (number == Syscall::GET_PROCESS_ID)
    {
        number = static_cast<uint32_t>(Process::current_id());
        return 0;
    }

    if (number == Syscall::GET_THREAD_ID)
    {
        number = static_cast<uint32_t>(Scheduler::current_thread_id());
        return 0;
    }

    if (number == Syscall::GET_LAST_ERROR)
    {
        number = Scheduler::current_last_error();
        return 0;
    }

    if (number == Syscall::SET_LAST_ERROR)
    {
        Scheduler::set_current_last_error(static_cast<uint32_t>(argument1));
        number = 0;
        return 0;
    }

    if (number == Syscall::GET_BUILTIN_MODULE_HANDLE)
    {
        char module_name[64]{};
        uint32_t failure_error = 87;
        if (!copy_user_module_name_w(module_name, argument1, &failure_error))
        {
            Scheduler::set_current_last_error(failure_error);
            number = 0;
            return 0;
        }
        Process::WinAPI::BuiltinModule module{};
        if (equal_ascii_case_insensitive(module_name, "KERNEL32.dll"))
            module = Process::WinAPI::BuiltinModule::Kernel32;
        else if (equal_ascii_case_insensitive(module_name, "KERNELBASE.dll"))
            module = Process::WinAPI::BuiltinModule::Kernelbase;
        else if (equal_ascii_case_insensitive(module_name, "MSVCRT.dll"))
            module = Process::WinAPI::BuiltinModule::Msvcrt;
        else if (equal_ascii_case_insensitive(module_name, "UCRTBASE.dll"))
            module = Process::WinAPI::BuiltinModule::Ucrtbase;
        else if (equal_ascii_case_insensitive(module_name, "USER32.dll"))
            module = Process::WinAPI::BuiltinModule::User32;
        else if (equal_ascii_case_insensitive(module_name, "GDI32.dll"))
            module = Process::WinAPI::BuiltinModule::Gdi32;
        else
        {
            Scheduler::set_current_last_error(126); /* MOD_NOT_FOUND */
            number = 0;
            return 0;
        }
        number = Process::WinAPI::builtin_module_handle(
            Process::current_id(), module);
        if (number == 0)
            Scheduler::set_current_last_error(87);
        return 0;
    }

    if (number == Syscall::GET_BUILTIN_PROC_ADDRESS)
    {
        constexpr uint32_t ERROR_MOD_NOT_FOUND = 126;
        constexpr uint32_t ERROR_PROC_NOT_FOUND = 127;
        constexpr uint32_t ERROR_NOACCESS = 998;
        Process::WinAPI::BuiltinModule module{};
        if (!Process::WinAPI::builtin_module_from_handle(
                Process::current_id(), saved_rcx, &module))
        {
            /* Fall back to dynamically loaded PE DLLs owned by this process. */
            const int64_t dyn_addr = Process::get_proc_address_ex_for_current(
                saved_rcx, argument3);
            if (dyn_addr > 0)
            {
                number = static_cast<uint64_t>(dyn_addr);
                return 0;
            }
            Scheduler::set_current_last_error(
                dyn_addr == -3 ? ERROR_PROC_NOT_FOUND : ERROR_MOD_NOT_FOUND);
            number = 0;
            return 0;
        }
        const uint64_t user_name = argument3;
        /* MAKEINTRESOURCEA ordinals are intentionally unsupported because the
           shim has no complete, stable ordinal table. */
        if (user_name != 0 && user_name <= UINT16_MAX)
        {
            Scheduler::set_current_last_error(ERROR_PROC_NOT_FOUND);
            number = 0;
            return 0;
        }
        char export_name[Process::PE64::IMPORT_NAME_LENGTH]{};
        bool name_terminated = false;
        uint32_t name_error = 87;
        if (user_name != 0)
        {
            for (size_t index = 0; index < sizeof(export_name); ++index)
            {
                if (user_name > UINT64_MAX - index ||
                    !Memory::Virtual::copy_from_user(
                        &export_name[index], user_name + index, 1))
                {
                    name_error = ERROR_NOACCESS;
                    break;
                }
                if (export_name[index] == '\0')
                {
                    name_terminated = index != 0;
                    break;
                }
            }
        }
        if (!name_terminated)
        {
            Scheduler::set_current_last_error(name_error);
            number = 0;
            return 0;
        }
        char module_name[Process::PE64::IMPORT_MODULE_NAME_LENGTH]{};
        if (!Process::WinAPI::builtin_module_name(
                module, module_name, sizeof(module_name)))
        {
            Scheduler::set_current_last_error(ERROR_MOD_NOT_FOUND);
            number = 0;
            return 0;
        }
        uint64_t address = 0;
        Process::WinAPI::Error resolve_error =
            Process::WinAPI::Error::None;
        if (!Process::WinAPI::resolve_export(
                module_name, export_name, argument5, &address, &resolve_error))
        {
            Scheduler::set_current_last_error(ERROR_PROC_NOT_FOUND);
            number = 0;
            return 0;
        }
        number = address;
        return 0;
    }

    if (number == Syscall::MULTIBYTE_TO_WIDECHAR)
    {
        WinAPICodePageGuard guard;
        Process::WinAPI::CodePage::GuestAccess access = winapi_codepage_access();
        const auto result = Process::WinAPI::CodePage::multi_byte_to_wide(
            access, winapi_codepage_scratch,
            static_cast<uint32_t>(saved_rcx),
            static_cast<uint32_t>(argument3), argument5,
            static_cast<int32_t>(static_cast<uint32_t>(saved_r9)), argument1,
            static_cast<int32_t>(static_cast<uint32_t>(argument2)));
        if (result.error != 0)
            Scheduler::set_current_last_error(result.error);
        number = result.count;
        return 0;
    }

    if (number == Syscall::WIDECHAR_TO_MULTIBYTE)
    {
        WinAPICodePageGuard guard;
        Process::WinAPI::CodePage::GuestAccess access = winapi_codepage_access();
        const auto result = Process::WinAPI::CodePage::wide_to_multi_byte(
            access, winapi_codepage_scratch,
            static_cast<uint32_t>(saved_rcx),
            static_cast<uint32_t>(argument3), argument5,
            static_cast<int32_t>(static_cast<uint32_t>(saved_r9)), argument1,
            static_cast<int32_t>(static_cast<uint32_t>(argument2)), argument4,
            saved_r10);
        if (result.error != 0)
            Scheduler::set_current_last_error(result.error);
        number = result.count;
        return 0;
    }

    if (number == Syscall::TLS_ALLOC)
    {
        number = static_cast<uint64_t>(Process::allocate_local_tls_index());
        return 0;
    }

    if (number == Syscall::TLS_GET_VALUE)
    {
        if (argument1 > UINT32_MAX)
        {
            Scheduler::set_current_last_error(87);
            number = 0;
            return 0;
        }
        uint64_t value = 0;
        const int32_t result = Process::get_local_tls_value(
            static_cast<uint32_t>(argument1), &value);
        if (result == 0)
        {
            Scheduler::set_current_last_error(0);
            number = value;
        }
        else
        {
            Scheduler::set_current_last_error(
                result == EINVAL_RESULT_VALUE ? 87 : 31);
            number = 0;
        }
        return 0;
    }

    if (number == Syscall::TLS_SET_VALUE)
    {
        if (argument1 > UINT32_MAX)
        {
            Scheduler::set_current_last_error(87);
            number = 0;
            return 0;
        }
        const int32_t result = Process::set_local_tls_value(
            static_cast<uint32_t>(argument1), argument2);
        if (result == 0)
        {
            number = 1;
        }
        else
        {
            Scheduler::set_current_last_error(
                result == EINVAL_RESULT_VALUE ? 87 : 31);
            number = 0;
        }
        return 0;
    }

    if (number >= Syscall::INITIALIZE_CRITICAL_SECTION &&
        number <= Syscall::SET_CRITICAL_SECTION_SPIN_COUNT)
    {
        int64_t result = 0;
        switch (number)
        {
        case Syscall::INITIALIZE_CRITICAL_SECTION:
            result = Process::initialize_critical_section(argument1);
            break;
        case Syscall::DELETE_CRITICAL_SECTION:
            result = Process::delete_critical_section(argument1);
            break;
        case Syscall::ENTER_CRITICAL_SECTION:
            result = Process::enter_critical_section(argument1);
            break;
        case Syscall::LEAVE_CRITICAL_SECTION:
            result = Process::leave_critical_section(argument1);
            break;
        case Syscall::TRY_ENTER_CRITICAL_SECTION:
            result = Process::try_enter_critical_section(argument1);
            break;
        case Syscall::SET_CRITICAL_SECTION_SPIN_COUNT:
            if (argument2 > UINT32_MAX)
                result = EINVAL_VALUE;
            else
                result = Process::set_critical_section_spin_count(
                    argument1, static_cast<uint32_t>(argument2));
            break;
        }
        number = static_cast<uint64_t>(result);
        return 0;
    }

    if (number == Syscall::QUERY_PERFORMANCE)
    {
        /* argument1 = LARGE_INTEGER* output, argument2 = 0 counter / 1 Hz. */
        if (argument2 > 1)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        if (!argument1 || !Memory::Virtual::user_range_writable(
                              argument1, sizeof(uint64_t)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        const uint64_t value = argument2 == 0
            ? Interrupts::timer_ticks()
            : Interrupts::timer_frequency_hz();
        if (value == 0)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        number = Memory::Virtual::copy_to_user(argument1, &value,
                                               sizeof(value))
            ? 0 : EFAULT_VALUE;
        return 0;
    }

    if (number == Syscall::SLEEP_TICKS)
    {
        if (argument1 == 0)
        {
            Scheduler::yield();
            number = 0;
            return 0;
        }
        const uint64_t start = Interrupts::timer_ticks();
        while (Interrupts::timer_ticks() - start < argument1)
            __asm__ __volatile__("sti; hlt; cli" ::: "memory");
        number = 0;
        return 0;
    }

    // Raw CRT descriptor I/O shares the existing file syscall validation.
    // Console descriptors and string-mode console writes retain their old path.
    if (number == Syscall::CRT_CONSOLE_READ || number == Syscall::CRT_CONSOLE_WRITE)
    {
        const auto route = Process::WinAPI::crt_file_io_route(
            number == Syscall::CRT_CONSOLE_WRITE, saved_rcx, saved_r9,
            Process::FIRST_FILE_DESCRIPTOR, Process::FIRST_EVENT_HANDLE);
        if (route != 0)
        {
            number = route < 0 ? EBADF_VALUE :
                (route == 1 ? Syscall::READ_FILE : Syscall::WRITE_FILE);
            if (route < 0) return 0;
            argument1 = saved_rcx;
            argument2 = argument3;
            argument3 = argument5;
        }
    }

    if (number == Syscall::CRT_CONSOLE_READ || number == Syscall::CRT_CONSOLE_FGETS)
    {
        auto writable = [](uint64_t dest, size_t len) {
            return Memory::Virtual::user_range_writable(dest, len);
        };
        auto next = [](uint16_t& key, bool wait) {
            while (!Keyboard::read_key(&key))
            {
                if (!wait) return false;
                if (Scheduler::block_current_if(keyboard_queue_empty)) continue;
                __asm__ __volatile__("sti; hlt; cli" ::: "memory");
            }
            return true;
        };
        auto copy = [](uint64_t dest, const void* src, size_t len) {
            return Memory::Virtual::copy_to_user(dest, src, len);
        };
        auto* line = Process::current_cooked_line();
        if (number == Syscall::CRT_CONSOLE_FGETS)
            number = line ? static_cast<uint64_t>(Process::WinAPI::crt_console_fgets(
                *line, saved_rcx, argument3, argument5, writable, next, copy,
                [](char c) { VGA::putc(c); Serial::putc(c); })) : EBADF_VALUE;
        else if (saved_rcx == 0 && line && line->begin < line->end)
            number = static_cast<uint64_t>(Process::WinAPI::crt_console_pending_read(
                *line, argument3, argument5, writable, copy));
        else
            number = static_cast<uint64_t>(Process::WinAPI::crt_console_read(
                saved_rcx, argument3, argument5, writable, next, copy));
        return 0;
    }

    if (number == Syscall::CRT_FORMAT)
    {
        number = static_cast<uint64_t>(Process::WinAPI::crt_format(
            saved_rcx, argument3, argument5, saved_r9,
            [](void* dest, uint64_t src, size_t len) {
                return Memory::Virtual::copy_from_user(dest, src, len);
            },
            [](uint64_t destination, const char* bytes, size_t len, uint64_t mode) {
                if (mode == 1)
                    return Memory::Virtual::user_range_writable(destination, len+1) &&
                           Memory::Virtual::copy_to_user(destination, bytes, len+1);
                for (size_t i=0;i<len;++i)
                {
                    if (bytes[i]=='\n') { VGA::putc('\r'); Serial::putc('\r'); }
                    VGA::putc(bytes[i]); Serial::putc(bytes[i]);
                }
                return true;
            }));
        return 0;
    }

    if (number == Syscall::CRT_CONSOLE_WRITE)
    {
        number = static_cast<uint64_t>(Process::WinAPI::crt_console_write(
            saved_rcx, argument3, argument5, saved_r9,
            [](void* dest, uint64_t src, size_t len) {
                return Memory::Virtual::copy_from_user(dest, src, len);
            },
            [](char c) { VGA::putc(c); Serial::putc(c); }));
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
            VGA::putc(buffer[index]);
        Serial::write(buffer, static_cast<unsigned long>(argument2));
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

    if (number == Syscall::WAIT_CHAR)
    {
        uint16_t key = 0;
        while (!Keyboard::read_key(&key))
        {
            /* Atomically sleep if another scheduler thread can run. If this
               is the only runnable thread, halt until an interrupt arrives. */
            if (Scheduler::block_current_if(keyboard_queue_empty))
                continue;
            __asm__ __volatile__("sti; hlt; cli" ::: "memory");
        }
        number = key;
        return 0;
    }

    if (number == Syscall::WAIT_KEY_OR_TICK)
    {
        uint16_t key = 0;
        if (!Keyboard::read_key(&key))
        {
            /* Let the next interrupt (normally the PIT tick) wake the caller.
               A queued key also wakes HLT immediately, and the second read
               closes the check/sleep race while interrupts were disabled. */
            __asm__ __volatile__("sti; hlt; cli" ::: "memory");
            (void)Keyboard::read_key(&key);
        }
        number = key;
        return 0;
    }

    if (number == Syscall::READ_MOUSE_EVENT)
    {
        uint64_t event = 0;
        if (Mouse::read_event(&event))
            number = event;
        else
            number = 0;
        return 0;
    }

    if (number == Syscall::GET_FREE_PAGES)
    {
        number = Memory::Physical::available_pages();
        return 0;
    }

    if (number == Syscall::GET_CAPABILITIES)
    {
        number = Process::current_capabilities();
        return 0;
    }

    if (number == Syscall::USER_MEMORY_ALLOCATE)
    {
        number = Process::allocate_user_memory(static_cast<size_t>(argument1));
        return 0;
    }

    if (number == Syscall::USER_MEMORY_FREE)
    {
        number = Process::free_user_memory(argument1) ? 1 : 0;
        return 0;
    }

    if (number == Syscall::USER_MEMORY_REALLOCATE)
    {
        number = Process::reallocate_user_memory(
            argument1, static_cast<size_t>(argument2));
        return 0;
    }

    if (number == Syscall::GET_TELEMETRY)
    {
        if (!argument1 || !Memory::Virtual::user_range_writable(
                              argument1, sizeof(HeartOSTelemetrySnapshot)))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        const Telemetry::CpuTicks cpu_ticks = Telemetry::cpu_ticks();
        const HeartOSTelemetrySnapshot snapshot = {
            HEARTOS_TELEMETRY_VERSION,
            sizeof(HeartOSTelemetrySnapshot),
            Interrupts::timer_ticks(),
            cpu_ticks.idle,
            cpu_ticks.kernel,
            cpu_ticks.process,
            Process::current_cpu_ticks(),
            Memory::Physical::available_pages(),
            Memory::Physical::total_pages(),
            Process::active_count(),
            static_cast<uint32_t>(Heart::current_state()),
            0
        };
        number = Memory::Virtual::copy_to_user(
                     argument1, &snapshot, sizeof(snapshot))
                     ? 0 : EFAULT_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_GET_DISPLAY_SIZE)
    {
        uint32_t width = 0;
        uint32_t height = 0;
        if (!VGA::get_display_size(&width, &height))
        {
            number = static_cast<uint64_t>(-19);
            return 0;
        }
        number = static_cast<uint64_t>(width) |
                 (static_cast<uint64_t>(height) << 32);
        return 0;
    }

    if (number == Syscall::GUI_SET_VIEWPORT)
    {
        const uint32_t x = static_cast<uint32_t>(argument1);
        const uint32_t y = static_cast<uint32_t>(argument1 >> 32);
        const uint32_t width = static_cast<uint32_t>(argument2);
        const uint32_t height = static_cast<uint32_t>(argument2 >> 32);
        number = VGA::gui_set_viewport(x, y, width, height)
            ? 0 : EINVAL_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_FILL_RECT)
    {
        const uint32_t x = static_cast<uint32_t>(argument1);
        const uint32_t y = static_cast<uint32_t>(argument1 >> 32);
        const uint32_t width = static_cast<uint32_t>(argument2);
        const uint32_t height = static_cast<uint32_t>(argument2 >> 32);
        number = VGA::gui_fill_rect(x, y, width, height,
                                    static_cast<uint32_t>(argument3))
            ? 0 : EINVAL_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_DRAW_TEXT)
    {
        const uint32_t x = static_cast<uint32_t>(argument1);
        const uint32_t y = static_cast<uint32_t>(argument1 >> 32);
        char text[MAX_GUI_TEXT_LENGTH + 1];
        if (!copy_user_text(text, argument2, sizeof(text), true))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = VGA::gui_draw_text(
                     x, y, text, static_cast<uint32_t>(argument3))
            ? 0 : EINVAL_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_DRAW_LINE)
    {
        const uint32_t x0 = static_cast<uint32_t>(argument1);
        const uint32_t y0 = static_cast<uint32_t>(argument1 >> 32);
        const uint32_t x1 = static_cast<uint32_t>(argument2);
        const uint32_t y1 = static_cast<uint32_t>(argument2 >> 32);
        number = VGA::gui_draw_line(
                     x0, y0, x1, y1, static_cast<uint32_t>(argument3))
            ? 0 : EINVAL_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_BLIT_ROW)
    {
        const uint32_t x = static_cast<uint32_t>(argument1);
        const uint32_t y = static_cast<uint32_t>(argument1 >> 32);
        if (argument2 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const uint32_t pixel_count = static_cast<uint32_t>(argument2);
        if (pixel_count == 0 ||
            pixel_count > HEARTOS_GUI_MAX_BLIT_ROW_PIXELS)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        uint32_t pixels[HEARTOS_GUI_MAX_BLIT_ROW_PIXELS];
        if (!Memory::Virtual::copy_from_user(
                pixels, argument3, pixel_count * sizeof(uint32_t)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = VGA::gui_blit_row(x, y, pixel_count, pixels)
            ? 0 : EINVAL_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_SET_POINTER)
    {
        const uint32_t x = static_cast<uint32_t>(argument1);
        const uint32_t y = static_cast<uint32_t>(argument1 >> 32);
        const bool positioned = VGA::gui_set_pointer(
            x, y, static_cast<uint32_t>(argument2));
        if (positioned)
        {
            /* HDesktop and the Win64 compositor share one screen. Keep the
             * compositor's pointer origin current so a desktop-launched GUI
             * application does not jump to a stale default position. */
            Process::Win64::Gui::set_pointer_position(
                static_cast<int32_t>(x), static_cast<int32_t>(y),
                static_cast<uint32_t>(argument2));
        }
        number = positioned ? 0 : EINVAL_VALUE;
        return 0;
    }

    if (number == Syscall::GUI_RESTORE_CONSOLE)
    {
        VGA::restore_console();
        number = 0;
        return 0;
    }

    if (number == Syscall::GUI_SCROLL_CONSOLE)
    {
        VGA::scroll_console(static_cast<int32_t>(argument1));
        number = 0;
        return 0;
    }

    if (number == Syscall::GET_HEART_RECORDS)
    {
        if (argument2 == 0 ||
            argument2 > HEARTOS_HEART_RECORD_CAPACITY)
        {
            number = EINVAL_VALUE;
            return 0;
        }

        const uint64_t total = Heart::record_count();
        /* Boot self-test evidence only: records whether this dispatcher call
           saw nonempty history (and so reached the output-pointer check). */
        if (user_test_active)
            user_test_saw_heart_history = total != 0;
        if (total == 0)
        {
            number = 0;
            return 0;
        }

        const size_t capacity = static_cast<size_t>(argument2);
        const size_t count = total < capacity
            ? static_cast<size_t>(total) : capacity;
        const size_t bytes = count * sizeof(HeartOSHeartRecord);
        if (!argument1 || !Memory::Virtual::user_range_writable(argument1, bytes))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        HeartOSHeartRecord output[HEARTOS_HEART_RECORD_CAPACITY]{};
        const uint64_t first_sequence = total - count + 1;
        for (size_t index = 0; index < count; ++index)
        {
            Heart::Record record{};
            if (!Heart::read_record(first_sequence + index, &record))
            {
                number = EAGAIN_VALUE;
                return 0;
            }

            output[index].version = HEARTOS_HEART_RECORD_VERSION;
            output[index].size = sizeof(HeartOSHeartRecord);
            output[index].sequence = record.sequence;
            output[index].previous_state =
                static_cast<uint32_t>(record.previous_state);
            output[index].signal = static_cast<uint32_t>(record.signal);
            output[index].next_state = static_cast<uint32_t>(record.next_state);
            output[index].reserved = 0;
        }

        number = Memory::Virtual::copy_to_user(argument1, output, bytes)
            ? count : EFAULT_VALUE;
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

    if (number == Syscall::LIST_FILES)
    {
        if (!argument1 || argument2 == 0 ||
            argument2 > VFS::MAX_DIRECTORY_LIST_BYTES)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const size_t capacity = static_cast<size_t>(argument2);
        if (!Memory::Virtual::user_range_writable(argument1, capacity))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        char names[VFS::MAX_DIRECTORY_LIST_BYTES];
        const int64_t result = VFS::list_root(names, capacity);
        if (result < 0)
        {
            number = static_cast<uint64_t>(result);
            return 0;
        }
        if (result != 0 &&
            !Memory::Virtual::copy_to_user(argument1, names,
                                           static_cast<size_t>(result)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(result);
        return 0;
    }

    if (number == Syscall::LIST_DIRECTORY)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!argument2 || argument3 == 0 ||
            argument3 > VFS::MAX_DIRECTORY_LIST_BYTES)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const size_t capacity = static_cast<size_t>(argument3);
        if (!Memory::Virtual::user_range_writable(argument2, capacity))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        char names[VFS::MAX_DIRECTORY_LIST_BYTES];
        const int64_t result = VFS::list_directory(path, names, capacity);
        if (result < 0)
        {
            number = static_cast<uint64_t>(result);
            return 0;
        }
        if (result != 0 &&
            !Memory::Virtual::copy_to_user(argument2, names,
                                           static_cast<size_t>(result)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(result);
        return 0;
    }

    if (number == Syscall::CRT_OPEN)
    {
        const int flags = argument2 > UINT32_MAX ? -22 :
            Process::WinAPI::crt_open_flags(static_cast<uint32_t>(argument2));
        if (flags < 0) { number = EINVAL_VALUE; return 0; }
        argument2 = static_cast<uint32_t>(flags);
        number = Syscall::OPEN_FILE;
    }
    if (number == Syscall::CRT_CLOSE)
    {
        const uint32_t fd = static_cast<uint32_t>(argument1);
        if (fd < Process::FIRST_FILE_DESCRIPTOR || fd >= Process::FIRST_EVENT_HANDLE)
        { number = EBADF_VALUE; return 0; }
        // Compatibility guard, not an authorization boundary: the FILE slots
        // are guest-owned. Copy safely before closing any kernel descriptor.
        uint32_t slots[8 * 12];
        if (!Memory::Virtual::copy_from_user(slots, argument2, sizeof(slots)))
        { number = EFAULT_VALUE; return 0; }
        if (Process::WinAPI::crt_stream_owns_fd(slots, fd))
        { number = EBADF_VALUE; return 0; }
        number = static_cast<uint64_t>(static_cast<int64_t>(Process::close_file(fd)));
        return 0;
    }

    /* ---- Phase 18 syscalls (88..100) ---- */
    if (number == Syscall::CREATE_USER_THREAD)
    {
        uint64_t handle = 0;
        uint32_t tid = 0;
        if (!Memory::Virtual::user_range_writable(argument3, sizeof(handle)) ||
            !Memory::Virtual::user_range_writable(saved_r9, sizeof(tid)))
        { number = EFAULT_VALUE; return 0; }
        const int32_t rc = Process::create_user_thread(argument1, argument2, &handle, &tid);
        if (rc != 0) { number = static_cast<uint64_t>(static_cast<int64_t>(rc)); return 0; }
        if (!Memory::Virtual::copy_to_user(argument3, &handle, sizeof(handle)) ||
            !Memory::Virtual::copy_to_user(saved_r9, &tid, sizeof(tid)))
        { number = EFAULT_VALUE; return 0; }
        number = 0;
        return 0;
    }
    if (number == Syscall::EXIT_USER_THREAD)
    {
        Process::exit_user_thread(static_cast<int32_t>(argument1));
    }
    if (number == Syscall::GET_EXIT_CODE_THREAD)
    {
        uint32_t code = 0;
        const int32_t rc = Process::get_exit_code_thread(static_cast<uint32_t>(argument1), &code);
        if (rc != 0) { number = static_cast<uint64_t>(static_cast<int64_t>(rc)); return 0; }
        number = Memory::Virtual::copy_to_user(argument2, &code, sizeof(code)) ? 0 : EFAULT_VALUE;
        return 0;
    }
    if (number == Syscall::SUSPEND_THREAD)
    {
        uint32_t prev = 0;
        const int32_t rc = Process::suspend_user_thread(static_cast<uint32_t>(argument1), &prev);
        if (rc != 0) { number = static_cast<uint64_t>(static_cast<int64_t>(rc)); return 0; }
        number = Memory::Virtual::copy_to_user(argument2, &prev, sizeof(prev)) ? 0 : EFAULT_VALUE;
        return 0;
    }
    if (number == Syscall::RESUME_THREAD)
    {
        uint32_t prev = 0;
        const int32_t rc = Process::resume_user_thread(static_cast<uint32_t>(argument1), &prev);
        if (rc != 0) { number = static_cast<uint64_t>(static_cast<int64_t>(rc)); return 0; }
        number = Memory::Virtual::copy_to_user(argument2, &prev, sizeof(prev)) ? 0 : EFAULT_VALUE;
        return 0;
    }
    if (number == Syscall::SET_THREAD_PRIORITY)
    {
        const int32_t rc = Process::set_user_thread_priority(
            static_cast<uint32_t>(argument1), static_cast<int32_t>(argument2));
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::GET_THREAD_CONTEXT)
    {
        const int32_t rc = Process::get_user_thread_context(
            static_cast<uint32_t>(argument1), argument2);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::SET_THREAD_CONTEXT)
    {
        const int32_t rc = Process::set_user_thread_context(
            static_cast<uint32_t>(argument1), argument2);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::CRT_LOCK)
    {
        number = static_cast<uint64_t>(static_cast<int64_t>(
            Process::crt_lock(static_cast<int32_t>(argument1))));
        return 0;
    }
    if (number == Syscall::CRT_UNLOCK)
    {
        number = static_cast<uint64_t>(static_cast<int64_t>(
            Process::crt_unlock(static_cast<int32_t>(argument1))));
        return 0;
    }
    if (number == Syscall::RTL_LOOKUP_FUNCTION_ENTRY)
    {
        uint64_t img_base = 0;
        const int32_t rc = Process::rtl_lookup_function_entry(argument1, &img_base, argument3);
        if (rc != 0) { number = static_cast<uint64_t>(static_cast<int64_t>(rc)); return 0; }
        number = Memory::Virtual::copy_to_user(argument2, &img_base, sizeof(img_base)) ? 0 : EFAULT_VALUE;
        return 0;
    }
    if (number == Syscall::RTL_ADD_FUNCTION_TABLE)
    {
        const int32_t rc = Process::rtl_add_function_table(
            argument1, static_cast<uint32_t>(argument2), argument3);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::RTL_VIRTUAL_UNWIND)
    {
        uint64_t bundle[5]{};
        if (!Memory::Virtual::copy_from_user(bundle, saved_r9, sizeof(bundle)))
        { number = EFAULT_VALUE; return 0; }
        const int32_t rc = Process::rtl_virtual_unwind(
            static_cast<uint32_t>(argument1), argument2, argument3,
            bundle[0], bundle[1], saved_r9 + 16);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }

    /* ---- Phase 19 syscalls (102..118) ---- */
    auto copy_user_ansi_or_wide = [](char* dst, size_t cap, uint64_t src, bool is_wide) -> bool {
        if (!dst || cap == 0 || !src) return false;
        size_t i = 0;
        for (; i + 1 < cap; ++i)
        {
            if (is_wide)
            {
                uint16_t ch = 0;
                if (!Memory::Virtual::copy_from_user(&ch, src + i * 2, 2)) return false;
                if (ch == 0) break;
                if (ch > 0x7F) return false;
                dst[i] = static_cast<char>(ch);
            }
            else
            {
                char ch = 0;
                if (!Memory::Virtual::copy_from_user(&ch, src + i, 1)) return false;
                if (ch == 0) break;
                dst[i] = ch;
            }
        }
        dst[i] = '\0';
        return true;
    };
    if (number == Syscall::LOAD_LIBRARY)
    {
        char lib_path[64]{};
        if (!copy_user_ansi_or_wide(lib_path, sizeof(lib_path), argument1, argument3 != 0))
        { number = EFAULT_VALUE; return 0; }
        const int32_t rc = Process::load_library_for_current(
            lib_path, static_cast<uint32_t>(argument2), saved_r9);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::FREE_LIBRARY)
    {
        const int32_t rc = Process::free_library_for_current(
            argument1, argument2, static_cast<uint32_t>(argument3));
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::GET_MODULE_HANDLE_EX)
    {
        const int32_t rc = Process::get_module_handle_ex_for_current(
            static_cast<uint32_t>(argument1), argument2, argument3, saved_r9 != 0);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::GET_PROC_ADDRESS_EX)
    {
        const int64_t rc = Process::get_proc_address_ex_for_current(argument1, argument2);
        number = static_cast<uint64_t>(rc);
        return 0;
    }
    if (number == Syscall::DISABLE_THREAD_LIB_CALLS)
    {
        const int32_t rc = Process::disable_thread_library_calls_for_current(argument1);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::CREATE_FILE_MAPPING)
    {
        char map_name[64]{};
        const char* name_ptr = nullptr;
        if (saved_r9 != 0)
        {
            if (!copy_user_ansi_or_wide(map_name, sizeof(map_name), saved_r9, false))
            { number = EFAULT_VALUE; return 0; }
            name_ptr = map_name;
        }
        const int64_t rc = Process::create_file_mapping_for_current(
            argument1, static_cast<uint32_t>(argument2), argument3, name_ptr);
        number = static_cast<uint64_t>(rc);
        return 0;
    }
    if (number == Syscall::OPEN_FILE_MAPPING)
    {
        char map_name[64]{};
        if (!copy_user_ansi_or_wide(map_name, sizeof(map_name), argument3, saved_r9 != 0))
        { number = EFAULT_VALUE; return 0; }
        const int64_t rc = Process::open_file_mapping_for_current(
            static_cast<uint32_t>(argument1), map_name);
        number = static_cast<uint64_t>(rc);
        return 0;
    }
    if (number == Syscall::MAP_VIEW_OF_FILE)
    {
        const int64_t rc = Process::map_view_of_file_for_current(
            argument1, static_cast<uint32_t>(argument2), argument3, saved_r9);
        number = static_cast<uint64_t>(rc);
        return 0;
    }
    if (number == Syscall::UNMAP_VIEW_OF_FILE)
    {
        const int32_t rc = Process::unmap_view_of_file_for_current(argument1);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::FLUSH_VIEW_OF_FILE)
    {
        const int32_t rc = Process::flush_view_of_file_for_current(argument1, argument2);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::GET_OVERLAPPED_RESULT)
    {
        const int32_t rc = Process::get_overlapped_result_for_current(
            argument1, argument2, argument3, saved_r9 != 0);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::REG_OPEN_OR_CREATE)
    {
        char subkey[64]{};
        const char* sk_ptr = nullptr;
        if (argument3 != 2)
        {
            if (!copy_user_ansi_or_wide(subkey, sizeof(subkey), argument2, false))
            { number = static_cast<uint64_t>(-87); return 0; }
            sk_ptr = subkey;
        }
        const int32_t rc = Process::reg_open_or_create_for_current(
            argument1, sk_ptr, static_cast<uint32_t>(argument3), saved_r9);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::REG_QUERY_VALUE)
    {
        char valname[64]{};
        if (argument2 != 0 && !copy_user_ansi_or_wide(valname, sizeof(valname), argument2, false))
        { number = static_cast<uint64_t>(-87); return 0; }
        const int32_t rc = Process::reg_query_value_for_current(
            argument1, argument2 ? valname : "", argument3, saved_r9);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::REG_SET_VALUE)
    {
        char valname[64]{};
        if (argument2 != 0 && !copy_user_ansi_or_wide(valname, sizeof(valname), argument2, false))
        { number = static_cast<uint64_t>(-87); return 0; }
        const int32_t rc = Process::reg_set_value_for_current(
            argument1, argument2 ? valname : "",
            static_cast<uint32_t>(argument3), saved_r9);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::REG_DELETE_VALUE)
    {
        char valname[64]{};
        if (argument2 != 0 && !copy_user_ansi_or_wide(valname, sizeof(valname), argument2, false))
        { number = static_cast<uint64_t>(-87); return 0; }
        const int32_t rc = Process::reg_delete_value_for_current(
            argument1, argument2 ? valname : "");
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::REG_ENUM)
    {
        const int32_t rc = Process::reg_enum_for_current(
            argument1, static_cast<uint32_t>(argument2),
            argument3 != 0, saved_r9);
        number = static_cast<uint64_t>(static_cast<int64_t>(rc));
        return 0;
    }
    if (number == Syscall::OPEN_FILE)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (argument2 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(Process::open_file(
            path, static_cast<uint32_t>(argument2)));
        return 0;
    }

    if (number == Syscall::READ_FILE)
    {
        if (argument1 > UINT32_MAX || argument3 > MAX_FILE_IO_LENGTH)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        if (argument3 && !Memory::Virtual::user_range_writable(
                             argument2, static_cast<size_t>(argument3)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        uint8_t buffer[MAX_FILE_IO_LENGTH];
        const int64_t result = Process::read_file(
            static_cast<uint32_t>(argument1), buffer,
            static_cast<size_t>(argument3));
        if (result <= 0)
        {
            number = static_cast<uint64_t>(result);
            return 0;
        }
        if (!Memory::Virtual::copy_to_user(
                argument2, buffer, static_cast<size_t>(result)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(result);
        return 0;
    }

    if (number == Syscall::WRITE_FILE)
    {
        if (argument1 > UINT32_MAX || argument3 > MAX_FILE_IO_LENGTH)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        uint8_t buffer[MAX_FILE_IO_LENGTH];
        if (argument3 && !Memory::Virtual::copy_from_user(
                             buffer, argument2,
                             static_cast<size_t>(argument3)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(Process::write_file(
            static_cast<uint32_t>(argument1), buffer,
            static_cast<size_t>(argument3)));
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_OVERWRITE)
    {
        if (argument3 == 0 || argument3 > FAT32::MAX_WRITE_SIZE)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        /* Reject an unreadable data buffer before asking the operator to
           confirm; the bytes are still copied (and re-validated) below. */
        if (!Memory::Virtual::user_range_readable(
                argument2, static_cast<size_t>(argument3)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::WriteTestDisk,
                                     "overwrite a test-disk file"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        if (!Memory::Virtual::copy_from_user(
                guarded_fat32_write_buffer, argument2,
                static_cast<size_t>(argument3)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = FAT32::guarded_overwrite_file(
            path, guarded_fat32_write_buffer,
            static_cast<size_t>(argument3))
            ? argument3 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_CREATE)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::WriteTestDisk,
                                     "create a test-disk file"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        number = FAT32::guarded_create_file(path)
            ? 0 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_DELETE)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::DeleteData,
                                     "delete a test-disk file"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        number = FAT32::guarded_delete_file(path)
            ? 0 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_MKDIR)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::WriteTestDisk,
                                     "create a test-disk directory"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        number = FAT32::guarded_create_directory(path)
            ? 0 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_RMDIR)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::DeleteData,
                                     "remove a test-disk directory"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        number = FAT32::guarded_delete_directory(path)
            ? 0 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_RENAME)
    {
        char source_path[VFS::MAX_PATH_LENGTH + 1];
        char destination_path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(source_path, argument1) ||
            !copy_user_path(destination_path, argument2))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::WriteTestDisk,
                                     "rename a test-disk file"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        number = FAT32::guarded_rename_file(source_path, destination_path)
            ? 0 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::GUARDED_FAT32_COPY)
    {
        char source_path[VFS::MAX_PATH_LENGTH + 1];
        char destination_path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(source_path, argument1) ||
            !copy_user_path(destination_path, argument2))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::WriteTestDisk,
                                     "copy a file to the test disk"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        GuardedFat32WriteGuard write_guard;
        number = FAT32::guarded_copy_file(source_path, destination_path)
            ? 0 : static_cast<uint64_t>(-13);
        return 0;
    }

    if (number == Syscall::SEEK_FILE)
    {
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(Process::seek_file(
            static_cast<uint32_t>(argument1), static_cast<size_t>(argument2)));
        return 0;
    }

    if (number == Syscall::SEEK_FILE_EX)
    {
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        if (argument3 > static_cast<uint64_t>(VFS::SeekOrigin::End))
        {
            number = EINVAL_VALUE;
            return 0;
        }
        int64_t displacement = 0;
        const bool pointer_mode =
            argument5 == Syscall::SEEK_FILE_EX_POINTER_MODE;
        if (pointer_mode)
        {
            if (!argument2 || !Memory::Virtual::copy_from_user(
                    &displacement, argument2, sizeof(displacement)))
            {
                number = EFAULT_VALUE;
                return 0;
            }
            /* Validate the optional result before changing the file cursor. */
            if (argument4 && !Memory::Virtual::user_range_writable(
                    argument4, sizeof(int64_t)))
            {
                number = EFAULT_VALUE;
                return 0;
            }
        }
        else
        {
            displacement = static_cast<int64_t>(argument2);
            if (static_cast<uint64_t>(static_cast<int64_t>(
                    static_cast<int32_t>(displacement))) != argument2)
            {
                number = EINVAL_VALUE;
                return 0;
            }
        }
        const int64_t result = Process::seek_file_from(
            static_cast<uint32_t>(argument1), displacement,
            static_cast<VFS::SeekOrigin>(argument3));
        if (result >= 0 && pointer_mode && argument4 != 0)
        {
            if (!Memory::Virtual::copy_to_user(
                    argument4, &result, sizeof(result)))
            {
                number = EFAULT_VALUE;
                return 0;
            }
        }
        number = static_cast<uint64_t>(result);
        return 0;
    }

    if (number == Syscall::CRT_FDOPEN)
    {
        number = argument1 > UINT32_MAX || argument2 > UINT32_MAX
            ? EINVAL_VALUE : static_cast<uint64_t>(Process::validate_fdopen(
                static_cast<uint32_t>(argument1), static_cast<uint32_t>(argument2)));
        return 0;
    }

    if (number == Syscall::GET_FILE_SIZE)
    {
        /* argument1 = descriptor, argument2 = user int64_t* destination.
           The kernel performs the store so a bad user pointer becomes
           -EFAULT instead of a ring-3 fault inside the Win64 stub. */
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        if (!argument2 || !Memory::Virtual::user_range_writable(
                              argument2, sizeof(int64_t)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        const int64_t size = Process::get_file_size(
            static_cast<uint32_t>(argument1));
        if (size < 0)
        {
            number = static_cast<uint64_t>(size);
            return 0;
        }
        number = Memory::Virtual::copy_to_user(argument2, &size, sizeof(size))
            ? 0 : EFAULT_VALUE;
        return 0;
    }

    if (number == Syscall::GET_FILE_SIZE_LOW)
    {
        /* argument1 = descriptor, argument2 = optional uint32_t* high part.
           Return the low DWORD directly in RAX, like Win32 GetFileSize. */
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const int64_t size = Process::get_file_size(
            static_cast<uint32_t>(argument1));
        if (size < 0)
        {
            number = static_cast<uint64_t>(size);
            return 0;
        }
        if (argument2)
        {
            if (!Memory::Virtual::user_range_writable(
                    argument2, sizeof(uint32_t)))
            {
                number = EFAULT_VALUE;
                return 0;
            }
            const uint32_t high = static_cast<uint32_t>(
                static_cast<uint64_t>(size) >> 32);
            if (!Memory::Virtual::copy_to_user(argument2, &high, sizeof(high)))
            {
                number = EFAULT_VALUE;
                return 0;
            }
        }
        number = static_cast<uint32_t>(size);
        return 0;
    }

    if (number == Syscall::GET_PATH_KIND)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        if (!copy_user_path(path, argument1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(VFS::path_kind(path));
        return 0;
    }

    if (number == Syscall::GET_FILE_TYPE)
    {
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        /* The current WinAPI console shim uses handle 1 for standard streams. */
        if (argument1 == 1)
        {
            number = 2; /* FILE_TYPE_CHAR */
            return 0;
        }
        const int64_t size = Process::get_file_size(
            static_cast<uint32_t>(argument1));
        number = size < 0 ? static_cast<uint64_t>(size) : 1; /* DISK */
        return 0;
    }

    if (number == Syscall::CLOSE_FILE)
    {
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const uint32_t handle = static_cast<uint32_t>(argument1);
        const int32_t result = (handle >= Process::FIRST_EVENT_HANDLE)
            ? Process::close_local_event(handle)
            : Process::close_file(handle);
        number = static_cast<uint64_t>(static_cast<int64_t>(result));
        return 0;
    }

    if (number == Syscall::GET_HANDLE_INFORMATION)
    {
        int32_t result = 0;
        uint32_t flags = 0;
        if (argument1 > UINT32_MAX)
            result = -9;
        else if (!argument2)
            result = -22;
        else if (!Memory::Virtual::user_range_writable(
                     argument2, sizeof(flags)))
            result = -14;
        else
        {
            result = Process::get_handle_information(
                static_cast<uint32_t>(argument1), &flags);
            if (result == 0 &&
                !Memory::Virtual::copy_to_user(argument2, &flags,
                                               sizeof(flags)))
                result = -14;
        }
        if (result < 0)
        {
            Scheduler::set_current_last_error(handle_api_error(result));
            number = 0;
        }
        else
        {
            number = 1;
        }
        return 0;
    }

    if (number == Syscall::DUPLICATE_LOCAL_SYNC_HANDLE)
    {
        int32_t result = 0;
        uint32_t duplicate_handle = 0;
        uint64_t output_handle = 0;
        const uint32_t inherit = static_cast<uint32_t>(argument5 >> 32);
        const uint32_t options = static_cast<uint32_t>(argument5);
        if (argument1 != UINT64_MAX || argument3 != UINT64_MAX)
            result = -9;
        else if (argument2 != UINT64_MAX - 1 && argument2 > UINT32_MAX)
            result = -9;
        else if (inherit != 0 || options != 2u)
            result = -22;
        else if (!argument4)
            result = -22;
        else if (!Memory::Virtual::user_range_writable(
                     argument4, sizeof(output_handle)))
            result = -14;
        else
        {
            result = (argument2 == UINT64_MAX - 1)
                ? Process::duplicate_current_thread_handle()
                : Process::duplicate_local_sync_handle(
                      static_cast<uint32_t>(argument2));
            if (result >= 0)
            {
                duplicate_handle = static_cast<uint32_t>(result);
                output_handle = duplicate_handle;
                if (!Memory::Virtual::copy_to_user(
                        argument4, &output_handle, sizeof(output_handle)))
                {
                    const int32_t close_result =
                        Process::close_local_event(duplicate_handle);
                    result = close_result < 0 ? close_result : -14;
                }
            }
        }
        if (result < 0)
        {
            Scheduler::set_current_last_error(handle_api_error(result));
            number = 0;
        }
        else
        {
            number = 1;
        }
        return 0;
    }

    if (number == Syscall::GET_THREAD_PRIORITY)
    {
        int32_t priority = 0;
        const int32_t rc = Process::get_user_thread_priority(
            argument1, &priority);
        if (rc < 0)
        {
            Scheduler::set_current_last_error(handle_api_error(rc));
            number = 0x7FFFFFFFULL; /* THREAD_PRIORITY_ERROR_RETURN */
        }
        else
        {
            number = static_cast<uint64_t>(static_cast<uint32_t>(priority));
        }
        return 0;
    }

    if (number == Syscall::GUI_USER32)
    {
        number = Process::Win64::Gui::dispatch_user32(
            static_cast<uint32_t>(argument1), argument2, argument3,
            argument4, argument5);
        return 0;
    }

    if (number == Syscall::GUI_GDI32)
    {
        number = Process::Win64::Gui::dispatch_gdi32(
            static_cast<uint32_t>(argument1), argument2, argument3,
            argument4, argument5);
        return 0;
    }

    if (number == Syscall::GUI_PRESENT)
    {
        number = Process::Win64::Gui::present_desktop() ? 1 : 0;
        return 0;
    }

    if (number == Syscall::GUI_POLL_INPUT)
    {
        number = Process::Win64::Gui::poll_input(
            static_cast<uint32_t>(argument1));
        return 0;
    }

    if (number == Syscall::ADD_ATOM || number == Syscall::FIND_ATOM)
    {
        char atom_name[Process::MAX_LOCAL_ATOM_NAME_LENGTH + 1];
        uint64_t read_errno = EFAULT_VALUE;
        if (!copy_user_atom_name(atom_name, argument1, &read_errno))
        {
            number = read_errno;
            return 0;
        }
        const int32_t result = (number == Syscall::ADD_ATOM)
            ? Process::add_local_atom(atom_name)
            : Process::find_local_atom(atom_name);
        number = static_cast<uint64_t>(static_cast<int64_t>(result));
        return 0;
    }

    if (number == Syscall::GET_ATOM_NAME)
    {
        const int64_t buffer_size = static_cast<int64_t>(argument3);
        if (!argument2 || buffer_size <= 0 || buffer_size > INT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        if (argument1 < Process::FIRST_LOCAL_ATOM || argument1 > UINT16_MAX)
        {
            number = static_cast<uint64_t>(static_cast<int64_t>(-9)); /* EBADF */
            return 0;
        }
        char atom_name[Process::MAX_LOCAL_ATOM_NAME_LENGTH + 1];
        const int32_t full_length = Process::get_local_atom_name(
            static_cast<uint16_t>(argument1), atom_name,
            static_cast<int32_t>(sizeof(atom_name)));
        if (full_length < 0)
        {
            number = static_cast<uint64_t>(static_cast<int64_t>(full_length));
            return 0;
        }
        const size_t max_chars = static_cast<size_t>(buffer_size - 1);
        const size_t copy_chars = static_cast<size_t>(full_length) < max_chars
            ? static_cast<size_t>(full_length) : max_chars;
        atom_name[copy_chars] = '\0';
        if (!Memory::Virtual::user_range_writable(argument2, copy_chars + 1) ||
            !Memory::Virtual::copy_to_user(argument2, atom_name,
                                           copy_chars + 1))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(copy_chars);
        return 0;
    }

    if (number == Syscall::CREATE_EVENT)
    {
        const int32_t handle = Process::create_local_event(
            argument1 != 0, argument2 != 0);
        number = static_cast<uint64_t>(static_cast<int64_t>(handle));
        return 0;
    }

    if (number == Syscall::CREATE_MUTEX)
    {
        char mutex_name[Process::MAX_LOCAL_MUTEX_NAME_LENGTH + 1];
        const char* name_ptr = nullptr;
        if (argument3 != 0)
        {
            uint64_t read_errno = EFAULT_VALUE;
            if (!copy_user_bounded_name(
                    mutex_name, argument3,
                    Process::MAX_LOCAL_MUTEX_NAME_LENGTH, &read_errno))
            {
                number = read_errno;
                return 0;
            }
            name_ptr = mutex_name;
        }
        bool already_exists = false;
        const int32_t handle = Process::create_local_mutex(
            argument2 != 0, name_ptr, &already_exists);
        if (handle >= 0 && name_ptr != nullptr)
        {
            constexpr uint32_t ERROR_ALREADY_EXISTS_VALUE = 183;
            Scheduler::set_current_last_error(
                already_exists ? ERROR_ALREADY_EXISTS_VALUE : 0u);
        }
        number = static_cast<uint64_t>(static_cast<int64_t>(handle));
        return 0;
    }

    if (number == Syscall::RELEASE_MUTEX)
    {
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const int32_t result = Process::release_local_mutex(
            static_cast<uint32_t>(argument1));
        number = static_cast<uint64_t>(static_cast<int64_t>(result));
        return 0;
    }

    if (number == Syscall::CREATE_SEMAPHORE)
    {
        if (argument2 > UINT32_MAX || argument3 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const int32_t handle = Process::create_local_semaphore(
            static_cast<uint32_t>(argument2),
            static_cast<uint32_t>(argument3));
        number = static_cast<uint64_t>(static_cast<int64_t>(handle));
        return 0;
    }

    if (number == Syscall::RELEASE_SEMAPHORE)
    {
        if (argument1 > UINT32_MAX || argument2 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        uint32_t previous = 0;
        const uint32_t handle = static_cast<uint32_t>(argument1);
        const uint32_t release_count = static_cast<uint32_t>(argument2);
        const bool has_previous = argument3 != 0;
        if (has_previous &&
            !Memory::Virtual::user_range_writable(argument3, sizeof(previous)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        const int32_t result = Process::release_local_semaphore(
            handle, release_count, has_previous ? &previous : nullptr);
        if (result == 0 && has_previous &&
            !Memory::Virtual::copy_to_user(argument3, &previous,
                                            sizeof(previous)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        number = static_cast<uint64_t>(static_cast<int64_t>(result));
        return 0;
    }

    if (number == Syscall::SET_EVENT || number == Syscall::RESET_EVENT)
    {
        if (argument1 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const uint32_t handle = static_cast<uint32_t>(argument1);
        const int32_t result = (number == Syscall::SET_EVENT)
            ? Process::set_local_event(handle)
            : Process::reset_local_event(handle);
        number = static_cast<uint64_t>(static_cast<int64_t>(result));
        return 0;
    }

    if (number == Syscall::WAIT_SINGLE_OBJECT)
    {
        if (argument1 > UINT32_MAX || argument2 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }
        const uint32_t handle = static_cast<uint32_t>(argument1);
        const uint32_t timeout_ms = static_cast<uint32_t>(argument2);
        const int32_t wait_result = wait_for_local_objects(
            &handle, 1, false, timeout_ms);
        number = static_cast<uint64_t>(static_cast<int64_t>(wait_result));
        return 0;
    }

    if (number == Syscall::WAIT_MULTIPLE_OBJECTS)
    {
        if (argument1 == 0 || argument1 > Process::MAX_PROCESS_EVENTS ||
            argument4 > UINT32_MAX)
        {
            number = EINVAL_VALUE;
            return 0;
        }

        const size_t count = static_cast<size_t>(argument1);
        uint64_t raw_handles[Process::MAX_PROCESS_EVENTS]{};
        if (!argument2 || !Memory::Virtual::copy_from_user(
                raw_handles, argument2, count * sizeof(raw_handles[0])))
        {
            number = EFAULT_VALUE;
            return 0;
        }

        uint32_t handles[Process::MAX_PROCESS_EVENTS]{};
        for (size_t index = 0; index < count; ++index)
        {
            if (raw_handles[index] > UINT32_MAX)
            {
                number = EBADF_VALUE;
                return 0;
            }
            handles[index] = static_cast<uint32_t>(raw_handles[index]);
        }

        const int32_t wait_result = wait_for_local_objects(
            handles, count, argument3 != 0,
            static_cast<uint32_t>(argument4));
        number = static_cast<uint64_t>(static_cast<int64_t>(wait_result));
        return 0;
    }

    if (number == Syscall::RUN_PROGRAM)
    {
        char path[VFS::MAX_PATH_LENGTH + 1];
        char arguments[MAX_PROGRAM_ARGUMENT_TEXT + 1];
        if (!copy_user_path(path, argument1) ||
            !copy_user_text(arguments, argument2, sizeof(arguments), true) ||
            !Memory::Virtual::user_range_writable(argument3, sizeof(int32_t)))
        {
            number = EFAULT_VALUE;
            return 0;
        }
        if (!ValveManager::authorize(ValveManager::Action::LaunchProgram,
                                     "launch a user program"))
        {
            number = static_cast<uint64_t>(-13);
            return 0;
        }
        int32_t exit_code = 0;
        const bool launched = Process::PE64::has_exe_extension(path)
            ? Process::PE64::launch(path, arguments, &exit_code)
            : Process::ELF64::launch(path, arguments, &exit_code);
        if (!launched)
        {
            number = ENOEXEC_VALUE;
            return 0;
        }
        if (!Memory::Virtual::copy_to_user(argument3, &exit_code,
                                           sizeof(exit_code)))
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
        user_test_active = false;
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
        if (interrupt_frame[-5] != EFAULT_VALUE)
            failures |= 1ULL << 11;
        if (interrupt_frame[-11] != EFAULT_VALUE)
            failures |= 1ULL << 12;
        /* GET_HEART_RECORDS, valid capacity, unmapped output pointer: the
           result (saved in RCX, frame slot -3) must be exactly -EFAULT, and
           the dispatcher must have seen nonempty history. 0 would mean the
           empty-history early return, not pointer rejection. */
        if (interrupt_frame[-3] != EFAULT_VALUE)
            failures |= Syscall::HEART_RECORDS_RESULT_FAILURE;
        if (!user_test_saw_heart_history)
            failures |= Syscall::HEART_RECORDS_HISTORY_FAILURE;
        user_test_failure_mask = failures;
        user_test_valid = failures == 0;
        /* Always leave ring 3 cleanly; report failed assertions to the caller. */
        return 1;
    }

    if (!user_test_active)
    {
        const Heart::State previous_state = Heart::current_state();
        const Heart::Instincts::Response response =
            Heart::Instincts::observe_unsupported_syscall(
                Interrupts::timer_ticks());
        if (response == Heart::Instincts::Response::Protect &&
            previous_state != Heart::State::Protect)
        {
            Log::warn("Repeated unsupported syscalls triggered Heart PROTECT.");
        }
    }

    number = ENOSYS_VALUE;
    return 0;
}
