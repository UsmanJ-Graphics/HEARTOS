#include "process.hpp"

#include "scheduler.hpp"
#include "../memory/virtual.hpp"

namespace
{
    struct ProcessControlBlock
    {
        uint64_t id;
        uint64_t parent_id;
        uint64_t main_thread_id;
        uint64_t address_space_root;
        Process::State state;
        int32_t exit_code;
        Process::Entry entry;
        void* argument;
        bool wait_claimed;
    };

    ProcessControlBlock processes[Process::MAX_PROCESSES];
    uint64_t next_process_id = 1;
    bool process_table_initialized = false;

    static uint64_t save_and_disable_interrupts()
    {
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        return 1ULL << 9;
#else
        uint64_t flags = 0;
        __asm__ __volatile__("pushfq; popq %0; cli"
                             : "=r"(flags)
                             :
                             : "memory");
        return flags;
#endif
    }

    static void restore_interrupts(uint64_t flags)
    {
#if !defined(HEARTOS_SCHEDULER_HOST_TEST)
        if (flags & (1ULL << 9))
            __asm__ __volatile__("sti" : : : "memory");
#else
        (void)flags;
#endif
    }

    static void clear_process(ProcessControlBlock* process)
    {
        process->id = 0;
        process->parent_id = 0;
        process->main_thread_id = 0;
        process->address_space_root = 0;
        process->state = Process::State::Unused;
        process->exit_code = 0;
        process->entry = nullptr;
        process->argument = nullptr;
        process->wait_claimed = false;
    }

    static ProcessControlBlock* find_process(uint64_t process_id)
    {
        for (size_t index = 0; index < Process::MAX_PROCESSES; ++index)
        {
            if (processes[index].id == process_id &&
                processes[index].state != Process::State::Unused)
            {
                return &processes[index];
            }
        }
        return nullptr;
    }

    static Process::State translate_state(Scheduler::ThreadState state)
    {
        switch (state)
        {
        case Scheduler::ThreadState::Ready: return Process::State::Ready;
        case Scheduler::ThreadState::Running: return Process::State::Running;
        case Scheduler::ThreadState::Blocked: return Process::State::Blocked;
        case Scheduler::ThreadState::Exited: return Process::State::Exited;
        case Scheduler::ThreadState::Unused: break;
        }
        return Process::State::Unused;
    }

    static void process_trampoline(void* argument)
    {
        ProcessControlBlock* const process =
            static_cast<ProcessControlBlock*>(argument);
        if (!process || process->state == Process::State::Unused ||
            !process->entry)
        {
            Scheduler::exit_current_thread(-1);
        }

        const Process::Entry entry = process->entry;
        void* const entry_argument = process->argument;
        const int32_t exit_code = entry(entry_argument);

        const uint64_t flags = save_and_disable_interrupts();
        process->exit_code = exit_code;
        process->state = Process::State::Exited;
        restore_interrupts(flags);
        Scheduler::exit_current_thread(exit_code);
    }

    volatile bool process_test_parent_ran;
    volatile bool process_test_child_ran;
    volatile bool process_test_wait_succeeded;
    volatile bool process_test_duplicate_wait_rejected;
    volatile bool process_test_child_identity_valid;
    volatile bool process_test_parent_root_restored;
    volatile bool process_test_process_info_valid;
    volatile int32_t process_test_exit_code;
    uint64_t process_test_parent_root;

    static int32_t process_test_child(void*)
    {
        process_test_child_ran = true;
        const uint64_t process_id = Process::current_id();
        Process::ProcessInfo info{};
        process_test_child_identity_valid = process_id != 0 &&
            Process::get_info(process_id, &info) &&
            info.id == process_id && info.parent_id == 0 &&
            info.address_space_root == Memory::Virtual::active_root() &&
            info.address_space_root != process_test_parent_root;
        return 0x1234;
    }

    static void process_test_driver(void*)
    {
        process_test_parent_ran = true;
        process_test_parent_root = Memory::Virtual::active_root();
        uint64_t child_process_id = 0;
        if (!Process::create_kernel_process(process_test_child, nullptr,
                                            &child_process_id))
        {
            return;
        }

        Process::ProcessInfo info{};
        process_test_process_info_valid =
            Process::get_info(child_process_id, &info) &&
            info.id == child_process_id && info.parent_id == 0 &&
            info.address_space_root != process_test_parent_root;

        int32_t exit_code = 0;
        process_test_wait_succeeded = Process::wait_for_process(
            child_process_id, &exit_code);
        process_test_parent_root_restored =
            process_test_wait_succeeded &&
            Memory::Virtual::active_root() == process_test_parent_root;
        process_test_exit_code = exit_code;
        process_test_duplicate_wait_rejected = process_test_wait_succeeded &&
            !Process::wait_for_process(child_process_id, nullptr);
    }
}

namespace Process
{
    bool initialize()
    {
        const uint64_t flags = save_and_disable_interrupts();
        if (process_table_initialized)
        {
            restore_interrupts(flags);
            return false;
        }

        for (size_t index = 0; index < MAX_PROCESSES; ++index)
            clear_process(&processes[index]);
        next_process_id = 1;
        process_table_initialized = true;
        restore_interrupts(flags);
        return true;
    }

    uint64_t current_id()
    {
        return Scheduler::current_process_id();
    }

    bool create_kernel_process(Entry entry, void* argument,
                              uint64_t* process_id)
    {
        if (process_id)
            *process_id = 0;
        if (!process_table_initialized || !entry || !process_id)
            return false;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* process = nullptr;
        for (size_t index = 0; index < MAX_PROCESSES; ++index)
        {
            if (processes[index].state == State::Unused)
            {
                process = &processes[index];
                break;
            }
        }
        if (!process)
        {
            restore_interrupts(flags);
            return false;
        }

        clear_process(process);
        process->id = next_process_id++;
        process->parent_id = Scheduler::current_process_id();
        process->state = State::Starting;
        process->entry = entry;
        process->argument = argument;

        Memory::Virtual::AddressSpace address_space{};
        if (!Memory::Virtual::create_address_space(&address_space))
        {
            clear_process(process);
            restore_interrupts(flags);
            return false;
        }
        process->address_space_root = address_space.root_physical_address;

        uint64_t thread_id = 0;
        if (!Scheduler::create_kernel_thread_in_address_space(
                process_trampoline, process, process->id,
                process->address_space_root, &thread_id, true))
        {
            Memory::Virtual::destroy_address_space(&address_space);
            clear_process(process);
            restore_interrupts(flags);
            return false;
        }

        process->main_thread_id = thread_id;
        process->state = State::Ready;
        *process_id = process->id;
        restore_interrupts(flags);
        return true;
    }

    bool get_info(uint64_t process_id, ProcessInfo* info)
    {
        if (!process_table_initialized || !process_id || !info)
            return false;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        if (!process)
        {
            restore_interrupts(flags);
            return false;
        }

        info->id = process->id;
        info->parent_id = process->parent_id;
        info->main_thread_id = process->main_thread_id;
        info->address_space_root = process->address_space_root;
        info->state = process->state;
        info->exit_code = process->exit_code;

        Scheduler::ThreadState thread_state;
        if (process->main_thread_id && Scheduler::get_thread_state(
                process->main_thread_id, &thread_state))
        {
            const State actual_state = translate_state(thread_state);
            if (actual_state != State::Unused)
                info->state = actual_state;
        }

        restore_interrupts(flags);
        return true;
    }

    bool wait_for_process(uint64_t process_id, int32_t* exit_code)
    {
        if (exit_code)
            *exit_code = 0;
        if (!process_table_initialized || !process_id)
            return false;

        const uint64_t parent_id = Scheduler::current_process_id();
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        if (!process || process->parent_id != parent_id ||
            process->wait_claimed)
        {
            restore_interrupts(flags);
            return false;
        }

        process->wait_claimed = true;
        const uint64_t thread_id = process->main_thread_id;
        const uint64_t address_space_root = process->address_space_root;
        restore_interrupts(flags);

        int32_t status = 0;
        const bool joined = thread_id == 0 ||
            Scheduler::join_kernel_thread(thread_id, &status);
        const uint64_t finish_flags = save_and_disable_interrupts();
        ProcessControlBlock* const current = find_process(process_id);
        if (!joined || current != process)
        {
            if (current == process)
                process->wait_claimed = false;
            restore_interrupts(finish_flags);
            return false;
        }

        if (thread_id == 0)
            status = process->exit_code;

        if (address_space_root)
        {
            Memory::Virtual::AddressSpace address_space = {
                address_space_root
            };
            if (!Memory::Virtual::destroy_address_space(&address_space))
            {
                process->main_thread_id = 0;
                process->exit_code = status;
                process->state = State::Exited;
                process->wait_claimed = false;
                restore_interrupts(finish_flags);
                return false;
            }
        }

        if (exit_code)
            *exit_code = status;
        clear_process(process);
        restore_interrupts(finish_flags);
        return true;
    }

    bool self_test()
    {
        if (!process_table_initialized)
            return false;

        process_test_parent_ran = false;
        process_test_child_ran = false;
        process_test_wait_succeeded = false;
        process_test_duplicate_wait_rejected = false;
        process_test_child_identity_valid = false;
        process_test_parent_root_restored = false;
        process_test_process_info_valid = false;
        process_test_exit_code = 0;

        bool passed = Scheduler::create_kernel_thread(
            process_test_driver, nullptr);
        if (passed)
            passed = Scheduler::run_until_idle();

        passed = passed && process_test_parent_ran && process_test_child_ran &&
                 process_test_wait_succeeded &&
                 process_test_duplicate_wait_rejected &&
                 process_test_process_info_valid &&
                 process_test_child_identity_valid &&
                 process_test_parent_root_restored &&
                 process_test_exit_code == 0x1234;

        const uint64_t flags = save_and_disable_interrupts();
        for (size_t index = 0; index < MAX_PROCESSES; ++index)
            passed = processes[index].state == State::Unused && passed;
        restore_interrupts(flags);
        return passed;
    }
}
