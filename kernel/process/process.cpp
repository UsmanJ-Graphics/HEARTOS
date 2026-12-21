#include "process.hpp"

#include "virtual_query.hpp"
#include "crt_input.hpp"
#include "win64_runtime.hpp"
#include "win64_peb_teb.hpp"
#include "win64_unwind.hpp"

#include "scheduler.hpp"
#include "../memory/virtual.hpp"
#include "../memory/physical.hpp"
#include "../memory/phys_access.hpp"
#include "../memory/critical_section.hpp"
#include "../cpu/user_mode.hpp"
#include "../interrupts/interrupts.hpp"
#include "../syscall/syscall.hpp"
#include "../core/logger.hpp"
#include "../ipc/message_queue.hpp"
#include "../security/capabilities.hpp"

namespace
{
    constexpr size_t MAX_PROCESS_FILE_DESCRIPTORS = 8;
    constexpr size_t MAX_USER_ALLOCATIONS = 64;
    constexpr size_t USER_HEAP_MAX_PAGES = 4096;
    constexpr uint64_t USER_HEAP_BASE = 0x7000000000ULL;
    constexpr int32_t ENOENT_VALUE = -2;
    constexpr int32_t ESRCH_VALUE = -3;
    constexpr int32_t EPERM_VALUE = -1;
    constexpr int32_t EBADF_VALUE = -9;
    constexpr int32_t ENOMEM_VALUE = -12;
    constexpr int32_t EINVAL_VALUE = -22;
    static_assert(Process::MAX_PROCESS_TLS_SLOTS ==
                      Scheduler::MAX_THREAD_TLS_SLOTS,
                  "Process TLS indexes must fit each scheduler TCB");

    struct ProcessFileDescriptor
    {
        bool used;
        VFS::Handle handle;
        uint32_t flags;
    };

    struct LocalAtom
    {
        bool used;
        uint32_t reference_count;
        uint8_t name_length;
        char name[Process::MAX_LOCAL_ATOM_NAME_LENGTH + 1];
    };

    enum class SyncObjectType : uint8_t
    {
        Empty,
        Event,
        Mutex,
        Semaphore
    };

    struct ProcessSyncObject
    {
        bool used;
        SyncObjectType type;
        bool manual_reset;
        bool signaled;
        uint64_t owner_thread_id;
        uint32_t recursion_count;
        uint32_t count;
        uint32_t maximum_count;
    };

    struct ProcessSyncHandle
    {
        bool used;
        uint8_t object_index;
    };

    struct UserAllocation
    {
        uint64_t base;
        uint32_t page_count;
        size_t requested_size;
        bool used;
    };

    struct UserThreadSlot
    {
        bool used;
        bool is_main;
        uint64_t thread_id;
        uint64_t entry;
        uint64_t argument;
        uint64_t stack_base;
        uint64_t stack_phys[Process::USER_THREAD_STACK_PAGES];
        uint64_t teb_va;
        uint64_t teb_phys;
    };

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
        bool user_mode;
        bool untrusted_application;
        bool expected_fault_self_test;
        Security::CapabilitySet capabilities;
        uint64_t cpu_ticks;
        uint64_t user_entry;
        uint64_t user_stack_top;
        bool wait_claimed;
        IPC::MessageQueue mailbox;
        ProcessFileDescriptor file_descriptors[
            MAX_PROCESS_FILE_DESCRIPTORS];
        UserAllocation user_allocations[MAX_USER_ALLOCATIONS];
        LocalAtom local_atoms[Process::MAX_LOCAL_ATOMS];
        ProcessSyncObject local_events[Process::MAX_PROCESS_EVENTS];
        ProcessSyncHandle local_event_handles[Process::MAX_PROCESS_EVENTS];
        uint64_t allocated_tls_indexes;
        Process::WinAPI::CookedLine cooked_line;
        Process::WinAPI::TrackedRegion tracked_regions[
            Process::WinAPI::MAX_TRACKED_REGIONS];
        size_t tracked_region_count;
        uint64_t peb_va;
        uint64_t pe_image_base;
        uint32_t pe_image_size;
        uint32_t pe_exception_rva;
        uint32_t pe_exception_size;
        UserThreadSlot thread_slots[Process::MAX_PROCESS_THREADS];
        Process::Win64::Unwind::DynamicFunctionTable dynamic_tables[
            Process::Win64::Unwind::MAX_DYNAMIC_FUNCTION_TABLES];
        uint64_t crt_lock_owner[Process::MAX_CRT_LOCKS];
        uint32_t crt_lock_depth[Process::MAX_CRT_LOCKS];
    };

    static char ascii_lower(char ch)
    {
        return (ch >= 'A' && ch <= 'Z')
            ? static_cast<char>(ch - 'A' + 'a') : ch;
    }

    static bool atom_name_length(const char* name, size_t* out_length)
    {
        if (!name || !out_length)
            return false;
        size_t len = 0;
        while (len <= Process::MAX_LOCAL_ATOM_NAME_LENGTH && name[len] != '\0')
            ++len;
        if (len == 0 || len > Process::MAX_LOCAL_ATOM_NAME_LENGTH)
            return false;
        *out_length = len;
        return true;
    }

    static bool equal_atom_names(const char* left, const char* right,
                                 size_t length)
    {
        for (size_t i = 0; i < length; ++i)
        {
            if (ascii_lower(left[i]) != ascii_lower(right[i]))
                return false;
        }
        return true;
    }

    static size_t find_atom_slot(const ProcessControlBlock* process,
                                 const char* name, size_t length)
    {
        for (size_t index = 0; index < Process::MAX_LOCAL_ATOMS; ++index)
        {
            const LocalAtom& entry = process->local_atoms[index];
            if (entry.used && entry.name_length == length &&
                equal_atom_names(entry.name, name, length))
                return index;
        }
        return Process::MAX_LOCAL_ATOMS;
    }

    constexpr uint64_t USER_CODE_ADDRESS = 0x4000000000ULL;
    constexpr uint64_t USER_STACK_ADDRESS = 0x4000002000ULL;
    constexpr uint64_t USER_MESSAGE_ADDRESS = USER_CODE_ADDRESS + 0x100;
    constexpr int32_t USER_TEST_EXIT_CODE = 0xBEEF;
    const char user_process_message[] =
        "Hello from HeartOS user process!\r\n";
    const uint8_t user_exit_test_code[] = {
        /* The keyboard queue is empty during this startup check. */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::READ_CHAR),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x48, 0x83, 0xF8, 0xF5, /* cmp rax, -EAGAIN */
        0x75, 0x3E,
        /* WRITE(message, message length) */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::WRITE),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x01, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x48, 0xBE,
        static_cast<uint8_t>(sizeof(user_process_message) - 1),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        /* A short write is a failure; successful output exits with 0xBEEF. */
        0x48, 0x83, 0xF8,
        static_cast<uint8_t>(sizeof(user_process_message) - 1),
        0x75, 0x18,
        0x48, 0xB8, static_cast<uint8_t>(Syscall::EXIT),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0xEF, 0xBE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x0F, 0x0B,
        /* Failure path exits with status 1. */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::EXIT),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x0F, 0x0B
    };
    /* Low-address (0x400000) position-independent ring-3 self-test blobs. */
    const char user_low_process_message[] =
        "Hello from 0x400000 HeartOS user process!\r\n";
    const uint8_t user_low_exit_test_code[] = {
        /* WRITE(message at code+0x100, length) */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::WRITE),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x3D, 0xEF, 0x00, 0x00, 0x00, /* lea rdi, [rip + 0xEF] -> code+0x100 */
        0x48, 0xBE,
        static_cast<uint8_t>(sizeof(user_low_process_message) - 1),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x48, 0x83, 0xF8,
        static_cast<uint8_t>(sizeof(user_low_process_message) - 1),
        0x75, 0x18,
        0x48, 0xB8, static_cast<uint8_t>(Syscall::EXIT),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0xEF, 0xBE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x0F, 0x0B,
        /* Failure path exits with status 1. */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::EXIT),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x0F, 0x0B
    };
    /* Each blob faults on its first instruction or protected read. */
    const uint8_t user_fault_ud2_code[] = {0x0F, 0x0B};
    const uint8_t user_fault_null_store_code[] = {
        0x48, 0x89, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00 /* mov [0], rax */
    };
    const uint8_t user_fault_privileged_code[] = {0xFA}; /* cli in ring 3 */
    const uint8_t user_fault_kernel_read_code[] = {
        0x48, 0xB8, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, /* mov rax, 0x100000 */
        0x48, 0x8B, 0x00,                                           /* mov rax, [rax] (#PF) */
        0x0F, 0x0B
    };
    const uint8_t user_fault_low_sibling_read_code[] = {
        0x48, 0x8D, 0x05, 0xF9, 0x0F, 0x00, 0x00, /* lea rax, [rip + 0x0FF9] -> code_va+0x1000 */
        0x48, 0x8B, 0x00,                         /* mov rax, [rax] (#PF on supervisor 4K split sibling) */
        0x0F, 0x0B
    };
    const uint8_t user_fault_direct_map_read_code[] = {
        0x48, 0xB8, 0x00, 0x00, 0x10, 0x00, 0x00, 0xFF, 0xFF, 0xFF, /* mov rax, 0xFFFFFF0000100000 */
        0x48, 0x8B, 0x00,                                           /* mov rax, [rax] (#PF on PML4[510] direct map) */
        0x0F, 0x0B
    };
    constexpr size_t USER_IPC_TARGET_OFFSET = 45;
    constexpr size_t USER_IPC_PEER_TARGET_OFFSET = 12;
    const uint8_t user_ipc_sender_code[] = {
        0x48, 0xB8, static_cast<uint8_t>(Syscall::SEND_MESSAGE),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x00, 0x02, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x48, 0x85, 0xC0,
        0x41, 0x0F, 0x95, 0xC4,
        0x45, 0x0F, 0xB6, 0xE4,
        0x48, 0xB8, static_cast<uint8_t>(Syscall::EXIT),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x4C, 0x89, 0xE7,
        0xCD, 0x80,
        0x0F, 0x0B
    };
    const uint8_t user_ipc_test_code[] = {
        /* receive into a writable stack buffer */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::RECEIVE_MESSAGE),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0xD0, 0x2F, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        0x48, 0x85, 0xC0,             /* test rax, rax */
        0x41, 0x0F, 0x95, 0xC4,       /* setne r12b */
        0x45, 0x0F, 0xB6, 0xE4,       /* movzx r12d, r12b */
        /* Reply to the parent using a message prepared at code+0x200. */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::SEND_MESSAGE),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xBE, 0x00, 0x02, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0xCD, 0x80,
        /* Exit status is 0 only if RECEIVE_MESSAGE succeeded. */
        0x48, 0xB8, static_cast<uint8_t>(Syscall::EXIT),
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x4C, 0x89, 0xE7,             /* mov rdi, r12 */
        0xCD, 0x80,
        0x0F, 0x0B
    };
    static_assert(USER_IPC_TARGET_OFFSET + sizeof(uint64_t) <=
                  sizeof(user_ipc_test_code),
                  "User IPC target patch is outside the code blob");
    static_assert(USER_IPC_PEER_TARGET_OFFSET + sizeof(uint64_t) <=
                  sizeof(user_ipc_sender_code),
                  "User IPC peer patch is outside the code blob");

    ProcessControlBlock processes[Process::MAX_PROCESSES];
    uint64_t next_process_id = 1;
    bool process_table_initialized = false;
    Memory::IrqSpinLock user_memory_lock;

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

    static void close_process_files(ProcessControlBlock* process)
    {
        if (!process)
            return;
        const uint64_t flags = save_and_disable_interrupts();
        for (size_t index = 0; index < MAX_PROCESS_FILE_DESCRIPTORS; ++index)
        {
            ProcessFileDescriptor& descriptor =
                process->file_descriptors[index];
            if (descriptor.used)
                VFS::close(descriptor.handle);
            descriptor = {};
        }
        restore_interrupts(flags);
    }

    static bool release_user_allocation(Memory::Virtual::AddressSpace* space,
                                        UserAllocation* allocation)
    {
        if (!space || !allocation || !allocation->used ||
            allocation->page_count == 0)
            return false;

        /* Sparse anonymous regions have pages that have never faulted in. */
        for (uint32_t page = 0; page < allocation->page_count; ++page)
        {
            uint64_t physical = 0;
            if (Memory::Virtual::translate_user_in_address_space(
                    space, allocation->base +
                        static_cast<uint64_t>(page) *
                            Memory::Virtual::PAGE_SIZE,
                    &physical, false) &&
                !Memory::Virtual::translate_user_in_address_space(
                    space, allocation->base +
                        static_cast<uint64_t>(page) *
                            Memory::Virtual::PAGE_SIZE,
                    nullptr, true))
                return false;
        }
        for (uint32_t page = 0; page < allocation->page_count; ++page)
        {
            const uint64_t address = allocation->base +
                static_cast<uint64_t>(page) * Memory::Virtual::PAGE_SIZE;
            uint64_t physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    space, address, &physical, false))
                continue;
            if (!Memory::Virtual::unmap_user_page(space, address) ||
                !Memory::Physical::free_page(physical &
                    ~(Memory::Virtual::PAGE_SIZE - 1)))
                return false;
        }
        *allocation = {};
        return true;
    }

    static bool release_process_user_allocations(ProcessControlBlock* process)
    {
        Memory::IrqSpinLockGuard lock_guard(user_memory_lock);
        if (!process || !process->address_space_root)
            return false;
        Memory::Virtual::AddressSpace space = {
            process->address_space_root
        };
        for (size_t index = 0; index < MAX_USER_ALLOCATIONS; ++index)
        {
            UserAllocation& allocation = process->user_allocations[index];
            if (allocation.used && !release_user_allocation(&space,
                                                            &allocation))
                return false;
        }
        return true;
    }

    static void clear_process(ProcessControlBlock* process)
    {
        close_process_files(process);
        process->id = 0;
        process->parent_id = 0;
        process->main_thread_id = 0;
        process->address_space_root = 0;
        process->state = Process::State::Unused;
        process->exit_code = 0;
        process->entry = nullptr;
        process->argument = nullptr;
        process->user_mode = false;
        process->untrusted_application = false;
        process->expected_fault_self_test = false;
        process->capabilities = Security::NO_CAPABILITIES;
        process->cpu_ticks = 0;
        process->user_entry = 0;
        process->user_stack_top = 0;
        process->wait_claimed = false;
        process->allocated_tls_indexes = 0;
        process->cooked_line = {};
        process->tracked_region_count = 0;
        for (size_t index = 0; index < Process::WinAPI::MAX_TRACKED_REGIONS;
             ++index)
            process->tracked_regions[index] = {};
        process->mailbox.reset();
        for (size_t index = 0; index < MAX_USER_ALLOCATIONS; ++index)
            process->user_allocations[index] = {};
        for (size_t index = 0; index < Process::MAX_LOCAL_ATOMS; ++index)
            process->local_atoms[index] = {};
        for (size_t index = 0; index < Process::MAX_PROCESS_EVENTS; ++index)
        {
            process->local_events[index] = {};
            process->local_event_handles[index] = {};
        }
        process->peb_va = 0;
        process->pe_image_base = 0;
        process->pe_image_size = 0;
        process->pe_exception_rva = 0;
        process->pe_exception_size = 0;
        for (size_t index = 0; index < Process::MAX_PROCESS_THREADS; ++index)
            process->thread_slots[index] = {};
        for (size_t index = 0; index < Process::Win64::Unwind::MAX_DYNAMIC_FUNCTION_TABLES; ++index)
            process->dynamic_tables[index] = {};
        for (size_t index = 0; index < Process::MAX_CRT_LOCKS; ++index)
        {
            process->crt_lock_owner[index] = 0;
            process->crt_lock_depth[index] = 0;
        }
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
            (!process->entry && !process->user_mode))
        {
            Scheduler::exit_current_thread(-1);
        }

        if (process->user_mode)
        {
            Cpu::enter_user_mode(process->user_entry,
                                 process->user_stack_top);
            int32_t user_exit_code = -1;
            Scheduler::current_user_exit_code(&user_exit_code);
            switch (Process::classify_user_exit(
                        user_exit_code, process->expected_fault_self_test))
            {
            case Process::ExitDiagnostic::ProtectTerminationWarning:
                Log::warn("Heart PROTECT terminated a running user application.");
                break;
            case Process::ExitDiagnostic::UserFaultWarning:
                Log::warn("A ring-3 CPU fault terminated a user process.");
                break;
            case Process::ExitDiagnostic::ExpectedSelfTestFault:
                /* Expected startup self-test: serial evidence, no warning. */
                Log::info("Expected ring-3 fault self-test process terminated.");
                break;
            case Process::ExitDiagnostic::None:
                break;
            }
            close_process_files(process);
            const uint64_t flags = save_and_disable_interrupts();
            process->exit_code = user_exit_code;
            process->state = Process::State::Exited;
            restore_interrupts(flags);
            Scheduler::exit_current_thread(user_exit_code);
        }

        const Process::Entry entry = process->entry;
        void* const entry_argument = process->argument;
        const int32_t exit_code = entry(entry_argument);

        close_process_files(process);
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
    volatile bool process_test_user_process_passed;
    volatile bool process_test_user_fault_passed;
    volatile bool process_test_user_process_info_valid;
    volatile bool process_test_user_process_created;
    volatile bool process_test_user_process_waited;
    volatile int32_t process_test_user_process_exit_code;
    uint64_t process_test_user_pages_before;
    uint64_t process_test_user_pages_after;
    uint64_t process_test_parent_root;
    uint32_t process_test_parent_fd;
    volatile bool process_test_fd_isolated;
    volatile bool process_test_fd_round_trip;
    volatile bool process_test_ipc_delivered;
    volatile bool process_test_ipc_sender_ran;
    volatile bool process_test_user_ipc_passed;

    static int32_t process_test_ipc_sender(void*)
    {
        const uint64_t sender_id = Process::current_id();
        Process::ProcessInfo info{};
        IPC::Message message{};
        char parent_file_byte = 0;
        process_test_fd_isolated = Process::read_file(
            process_test_parent_fd, &parent_file_byte, 1) == EBADF_VALUE &&
            Process::validate_fdopen(process_test_parent_fd, 3) == EBADF_VALUE;
        message.type = 0x495043;
        message.size = 3;
        message.payload[0] = 'I';
        message.payload[1] = 'P';
        message.payload[2] = 'C';
        process_test_ipc_sender_ran = sender_id != 0 &&
            Process::get_info(sender_id, &info) &&
            Process::send_message(info.parent_id, &message);
        return process_test_ipc_sender_ran ? 0x4321 : -1;
    }

    struct UserIpcTestProcess
    {
        Memory::Virtual::AddressSpace address_space;
        uint64_t code_page;
        uint64_t stack_page;
        uint64_t process_id;
        bool code_mapped;
        bool stack_mapped;
        bool created;
    };

    static bool create_user_ipc_test_process(
        UserIpcTestProcess* test_process, const uint8_t* code_blob,
        size_t code_size, size_t target_offset, uint64_t target_process_id,
        const IPC::Message* outgoing_message)
    {
        if (!test_process || !code_blob || !code_size ||
            target_offset + sizeof(uint64_t) > code_size)
            return false;

        *test_process = {};
        const bool space_created = Memory::Virtual::create_address_space(
            &test_process->address_space);
        test_process->code_page = space_created
            ? Memory::Physical::allocate_page() : 0;
        test_process->stack_page = test_process->code_page
            ? Memory::Physical::allocate_page() : 0;
        if (!test_process->code_page || !test_process->stack_page)
            goto cleanup;

        {
            volatile uint8_t* const code =
                reinterpret_cast<volatile uint8_t*>(
                    Memory::phys_to_ptr(test_process->code_page));
            for (size_t index = 0; index < code_size; ++index)
                code[index] = code_blob[index];
            for (size_t index = 0; index < sizeof(target_process_id); ++index)
                code[target_offset + index] = static_cast<uint8_t>(
                    target_process_id >> (index * 8));

            if (outgoing_message)
            {
                const volatile uint8_t* const message =
                    reinterpret_cast<const volatile uint8_t*>(
                        outgoing_message);
                for (size_t index = 0; index < sizeof(*outgoing_message);
                     ++index)
                {
                    code[0x200 + index] = message[index];
                }
            }
        }

        test_process->code_mapped = Memory::Virtual::map_user_page(
            &test_process->address_space, USER_CODE_ADDRESS,
            test_process->code_page,
            Memory::Virtual::USER_PAGE_READ_EXECUTE);
        test_process->stack_mapped = test_process->code_mapped &&
            Memory::Virtual::map_user_page(
                &test_process->address_space, USER_STACK_ADDRESS,
                test_process->stack_page,
                Memory::Virtual::USER_PAGE_READ_WRITE);
        test_process->created = test_process->stack_mapped &&
            Process::create_user_process(
                &test_process->address_space, USER_CODE_ADDRESS,
                USER_STACK_ADDRESS + Memory::Virtual::PAGE_SIZE,
                &test_process->process_id,
                Process::UserProcessKind::Application);
        if (test_process->created)
            return true;

    cleanup:
        if (test_process->stack_mapped)
            Memory::Virtual::unmap_user_page(
                &test_process->address_space, USER_STACK_ADDRESS);
        if (test_process->code_mapped)
            Memory::Virtual::unmap_user_page(
                &test_process->address_space, USER_CODE_ADDRESS);
        if (test_process->address_space.root_physical_address)
            Memory::Virtual::destroy_address_space(
                &test_process->address_space);
        if (test_process->stack_page)
            Memory::Physical::free_page(test_process->stack_page);
        if (test_process->code_page)
            Memory::Physical::free_page(test_process->code_page);
        test_process->stack_page = 0;
        test_process->code_page = 0;
        return false;
    }

    static bool reclaim_user_ipc_test_process(
        UserIpcTestProcess* test_process, bool waited)
    {
        if (!test_process || !test_process->created || !waited)
            return false;
        const bool stack_freed = test_process->stack_page &&
            Memory::Physical::free_page(test_process->stack_page);
        const bool code_freed = test_process->code_page &&
            Memory::Physical::free_page(test_process->code_page);
        test_process->stack_page = 0;
        test_process->code_page = 0;
        return stack_freed && code_freed;
    }

    static bool process_test_user_ipc(uint64_t parent_process_id)
    {
        const uint64_t parent_root = Memory::Virtual::active_root();
        const uint64_t pages_before = Memory::Physical::available_pages();
        IPC::Message request{};
        request.type = 0x524551;
        request.size = 3;
        request.payload[0] = 'R';
        request.payload[1] = 'E';
        request.payload[2] = 'Q';
        IPC::Message response{};
        response.type = 0x52504C59;
        response.size = 3;
        response.payload[0] = 'R';
        response.payload[1] = 'P';
        response.payload[2] = 'L';

        UserIpcTestProcess sender{};
        UserIpcTestProcess receiver{};
        const bool sender_created = create_user_ipc_test_process(
            &sender, user_ipc_sender_code, sizeof(user_ipc_sender_code),
            USER_IPC_PEER_TARGET_OFFSET, 0, &request);
        const bool receiver_created = sender_created &&
            create_user_ipc_test_process(
                &receiver, user_ipc_test_code, sizeof(user_ipc_test_code),
                USER_IPC_TARGET_OFFSET, parent_process_id, &response);

        if (receiver_created)
        {
            volatile uint8_t* const sender_code =
                reinterpret_cast<volatile uint8_t*>(
                    Memory::phys_to_ptr(sender.code_page));
            for (size_t index = 0; index < sizeof(receiver.process_id); ++index)
            {
                sender_code[USER_IPC_PEER_TARGET_OFFSET + index] =
                    static_cast<uint8_t>(receiver.process_id >> (index * 8));
            }
        }

        Process::ProcessInfo sender_info{};
        Process::ProcessInfo receiver_info{};
        const bool address_spaces_isolated = receiver_created &&
            Process::get_info(sender.process_id, &sender_info) &&
            Process::get_info(receiver.process_id, &receiver_info) &&
            sender.process_id != receiver.process_id &&
            sender_info.parent_id == parent_process_id &&
            receiver_info.parent_id == parent_process_id &&
            sender_info.address_space_root != receiver_info.address_space_root &&
            sender_info.state == Process::State::Ready &&
            receiver_info.state == Process::State::Ready;

        int32_t sender_exit_code = -1;
        const bool sender_waited = sender_created &&
            Process::wait_for_process(sender.process_id, &sender_exit_code);
        int32_t receiver_exit_code = -1;
        const bool receiver_waited = receiver_created &&
            Process::wait_for_process(receiver.process_id,
                                      &receiver_exit_code);
        IPC::Message reply{};
        const bool reply_received = receiver_waited &&
            Process::receive_message(&reply);
        const bool message_valid = reply_received &&
            reply.sender == receiver.process_id && reply.type == 0x52504C59 &&
            reply.size == 3 && reply.payload[0] == 'R' &&
            reply.payload[1] == 'P' && reply.payload[2] == 'L';

        const bool sender_reclaimed = !sender_created ||
            reclaim_user_ipc_test_process(&sender, sender_waited);
        const bool receiver_reclaimed = !receiver_created ||
            reclaim_user_ipc_test_process(&receiver, receiver_waited);
        return sender_created && receiver_created && address_spaces_isolated &&
            sender_waited &&
            receiver_waited && sender_exit_code == 0 &&
            receiver_exit_code == 0 && message_valid && sender_reclaimed &&
            receiver_reclaimed && Memory::Virtual::active_root() == parent_root &&
            Memory::Physical::available_pages() == pages_before;
    }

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

        const char file_contents[] = "process private fd";
        const int32_t file_descriptor = Process::open_file(
            "/process-fd-test", VFS::READ | VFS::WRITE | VFS::CREATE |
                                    VFS::TRUNCATE);
        process_test_parent_fd = file_descriptor >=
                static_cast<int32_t>(Process::FIRST_FILE_DESCRIPTOR)
            ? static_cast<uint32_t>(file_descriptor) : UINT32_MAX;
        const bool attach_valid = file_descriptor >= 0 &&
            Process::validate_fdopen(static_cast<uint32_t>(file_descriptor), 3) == file_descriptor &&
            Process::validate_fdopen(static_cast<uint32_t>(file_descriptor), 1) == -22 &&
            Process::validate_fdopen(static_cast<uint32_t>(file_descriptor), 23) == -22;
        const bool file_written = file_descriptor >= 0 &&
            Process::write_file(static_cast<uint32_t>(file_descriptor),
                                file_contents, sizeof(file_contents) - 1) ==
                static_cast<int64_t>(sizeof(file_contents) - 1);

        uint64_t sender_process_id = 0;
        const bool sender_created = Process::create_kernel_process(
            process_test_ipc_sender, nullptr, &sender_process_id);
        int32_t sender_exit_code = -1;
        const bool sender_waited = sender_created &&
            Process::wait_for_process(sender_process_id, &sender_exit_code);
        IPC::Message message{};
        process_test_ipc_delivered = sender_waited &&
            sender_exit_code == 0x4321 &&
            Process::receive_message(&message) &&
            message.sender == sender_process_id && message.type == 0x495043 &&
            message.size == 3 && message.payload[0] == 'I' &&
            message.payload[1] == 'P' && message.payload[2] == 'C' &&
            !Process::receive_message(&message);

        char file_copy[sizeof(file_contents)] = {};
        const bool file_rewound = file_descriptor >= 0 &&
            Process::seek_file(static_cast<uint32_t>(file_descriptor), 0) == 0;
        const int64_t file_read = file_rewound
            ? Process::read_file(static_cast<uint32_t>(file_descriptor),
                                 file_copy, sizeof(file_copy) - 1)
            : -1;
        bool file_matches = file_read ==
            static_cast<int64_t>(sizeof(file_contents) - 1);
        for (size_t index = 0; index < sizeof(file_contents) - 1; ++index)
            file_matches = file_matches &&
                file_copy[index] == file_contents[index];
        const bool file_closed = file_descriptor >= 0 &&
            Process::close_file(static_cast<uint32_t>(file_descriptor)) == 0;
        const bool closed_fd_rejected = file_descriptor >= 0 &&
            Process::read_file(static_cast<uint32_t>(file_descriptor),
                               file_copy, 1) == EBADF_VALUE;
        process_test_fd_round_trip = attach_valid && file_written && file_rewound &&
            Process::validate_fdopen(static_cast<uint32_t>(file_descriptor), 3) == EBADF_VALUE &&
            file_matches && file_closed && closed_fd_rejected;

        process_test_user_ipc_passed = process_test_child_identity_valid &&
            process_test_user_ipc(process_id);
        return 0x1234;
    }

    /* Runs one ring-3 program at the specified user VA range and verifies exit. */
    static bool run_user_code_case_at(uint64_t code_va, uint64_t stack_va,
                                      const uint8_t* code, size_t code_size,
                                      const char* message, size_t message_len,
                                      Process::UserProcessKind kind,
                                      int32_t expected_exit_code)
    {
        const uint64_t parent_root = Memory::Virtual::active_root();
        const uint64_t pages_before = Memory::Physical::available_pages();
        Memory::Virtual::AddressSpace space{};
        const bool space_created =
            Memory::Virtual::create_address_space(&space);
        const uint64_t code_page = space_created
            ? Memory::Physical::allocate_page() : 0;
        const uint64_t stack_page = code_page
            ? Memory::Physical::allocate_page() : 0;
        if (code_page)
        {
            volatile uint8_t* const destination =
                reinterpret_cast<volatile uint8_t*>(
                    Memory::phys_to_ptr(code_page));
            for (size_t index = 0; index < code_size; ++index)
                destination[index] = code[index];
            for (size_t index = 0; index < message_len; ++index)
            {
                destination[0x100 + index] =
                    static_cast<uint8_t>(message[index]);
            }
        }

        const bool code_mapped = space_created && code_page &&
            Memory::Virtual::map_user_page(&space, code_va,
                                            code_page,
                                            Memory::Virtual::USER_PAGE_READ_EXECUTE);
        const bool stack_mapped = code_mapped && stack_page &&
            Memory::Virtual::map_user_page(&space, stack_va,
                                            stack_page,
                                            Memory::Virtual::USER_PAGE_READ_WRITE);
        uint64_t process_id = 0;
        const bool created = stack_mapped &&
            Process::create_user_process(
                &space, code_va,
                stack_va + Memory::Virtual::PAGE_SIZE,
                &process_id, kind);
        int32_t exit_code = 0;
        const bool waited = created &&
            Process::wait_for_process(process_id, &exit_code);
        Process::ProcessInfo reaped_info{};
        const bool reaped = waited &&
            !Process::get_info(process_id, &reaped_info) &&
            !Process::wait_for_process(process_id, nullptr);

        if (!created)
        {
            if (stack_mapped)
                Memory::Virtual::unmap_user_page(&space, stack_va);
            if (code_mapped)
                Memory::Virtual::unmap_user_page(&space, code_va);
            if (space.root_physical_address)
                Memory::Virtual::destroy_address_space(&space);
        }
        if (stack_page)
            Memory::Physical::free_page(stack_page);
        if (code_page)
            Memory::Physical::free_page(code_page);

        return waited && reaped &&
               exit_code == expected_exit_code &&
               Memory::Virtual::active_root() == parent_root &&
               Memory::Physical::available_pages() == pages_before;
    }

    static bool run_user_fault_case(const uint8_t* code, size_t code_size)
    {
        return run_user_code_case_at(
            USER_CODE_ADDRESS, USER_STACK_ADDRESS, code, code_size, nullptr, 0,
            Process::UserProcessKind::FaultSelfTest,
            Process::USER_FAULT_EXIT_CODE);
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

        if (!process_test_wait_succeeded || !process_test_parent_root_restored)
            return;

        const uint64_t original_free_pages =
            Memory::Physical::available_pages();
        process_test_user_pages_before = original_free_pages;
        Memory::Virtual::AddressSpace user_space{};
        const bool user_space_created =
            Memory::Virtual::create_address_space(&user_space);
        const uint64_t code_page = user_space_created
            ? Memory::Physical::allocate_page() : 0;
        const uint64_t stack_page = code_page
            ? Memory::Physical::allocate_page() : 0;
        if (code_page)
        {
            volatile uint8_t* const destination =
                reinterpret_cast<volatile uint8_t*>(
                    Memory::phys_to_ptr(code_page));
            for (size_t index = 0; index < sizeof(user_exit_test_code); ++index)
                destination[index] = user_exit_test_code[index];
            for (size_t index = 0;
                 index < sizeof(user_process_message); ++index)
            {
                destination[0x100 + index] =
                    static_cast<uint8_t>(user_process_message[index]);
            }
        }

        const bool code_mapped = user_space_created && code_page &&
            Memory::Virtual::map_user_page(&user_space, USER_CODE_ADDRESS,
                                            code_page,
                                            Memory::Virtual::USER_PAGE_READ_EXECUTE);
        const bool stack_mapped = code_mapped && stack_page &&
            Memory::Virtual::map_user_page(&user_space, USER_STACK_ADDRESS,
                                            stack_page,
                                            Memory::Virtual::USER_PAGE_READ_WRITE);
        uint64_t user_process_id = 0;
        const bool user_created = stack_mapped &&
            Process::create_user_process(
                &user_space, USER_CODE_ADDRESS,
                USER_STACK_ADDRESS + Memory::Virtual::PAGE_SIZE,
                &user_process_id, Process::UserProcessKind::Application);
        process_test_user_process_created = user_created;
        Process::ProcessInfo user_info{};
        process_test_user_process_info_valid = user_created &&
            user_space.root_physical_address == 0 &&
            Process::get_info(user_process_id, &user_info) &&
            user_info.id == user_process_id && user_info.parent_id == 0 &&
            user_info.address_space_root != process_test_parent_root &&
            Process::is_untrusted_application(user_process_id);
        Security::CapabilitySet user_capabilities =
            Security::INTERACTIVE_SHELL_CAPABILITIES;
        process_test_user_process_info_valid =
            process_test_user_process_info_valid &&
            Process::get_capabilities(user_process_id, &user_capabilities) &&
            user_capabilities == Security::NO_CAPABILITIES;
        int32_t user_exit_code = -1;
        const bool user_waited = user_created && Process::wait_for_process(
            user_process_id, &user_exit_code);
        process_test_user_process_waited = user_waited;
        process_test_user_process_exit_code = user_exit_code;

        if (!user_created)
        {
            if (stack_mapped)
                Memory::Virtual::unmap_user_page(&user_space,
                                                  USER_STACK_ADDRESS);
            if (code_mapped)
                Memory::Virtual::unmap_user_page(&user_space,
                                                  USER_CODE_ADDRESS);
            if (user_space.root_physical_address)
                Memory::Virtual::destroy_address_space(&user_space);
        }
        if (stack_page)
            Memory::Physical::free_page(stack_page);
        if (code_page)
            Memory::Physical::free_page(code_page);
        process_test_user_pages_after = Memory::Physical::available_pages();
        process_test_user_process_passed = user_waited &&
            process_test_user_process_info_valid &&
            user_exit_code == USER_TEST_EXIT_CODE &&
            Memory::Virtual::active_root() == process_test_parent_root &&
            process_test_user_pages_after == original_free_pages;

        uint64_t low_code_va = 0;
        for (uint64_t candidate = 0x400000ULL;
             candidate < 0x1000000ULL; candidate += 0x10000ULL)
        {
            if (Memory::Physical::is_low_user_range_safe(candidate, 0x3000ULL))
            {
                low_code_va = candidate;
                break;
            }
        }
        const bool low_exec_passed = low_code_va != 0 &&
            run_user_code_case_at(
                low_code_va, low_code_va + 0x2000ULL,
                user_low_exit_test_code, sizeof(user_low_exit_test_code),
                user_low_process_message, sizeof(user_low_process_message) - 1,
                Process::UserProcessKind::Application, USER_TEST_EXIT_CODE);

        process_test_user_fault_passed =
            run_user_fault_case(user_fault_ud2_code,
                                sizeof(user_fault_ud2_code)) &&
            run_user_fault_case(user_fault_null_store_code,
                                sizeof(user_fault_null_store_code)) &&
            run_user_fault_case(user_fault_privileged_code,
                                sizeof(user_fault_privileged_code)) &&
            low_exec_passed &&
            run_user_code_case_at(
                low_code_va, low_code_va + 0x2000ULL,
                user_fault_kernel_read_code,
                sizeof(user_fault_kernel_read_code), nullptr, 0,
                Process::UserProcessKind::FaultSelfTest,
                Process::USER_FAULT_EXIT_CODE) &&
            run_user_code_case_at(
                low_code_va, low_code_va + 0x2000ULL,
                user_fault_low_sibling_read_code,
                sizeof(user_fault_low_sibling_read_code), nullptr, 0,
                Process::UserProcessKind::FaultSelfTest,
                Process::USER_FAULT_EXIT_CODE) &&
            run_user_code_case_at(
                low_code_va, low_code_va + 0x2000ULL,
                user_fault_direct_map_read_code,
                sizeof(user_fault_direct_map_read_code), nullptr, 0,
                Process::UserProcessKind::FaultSelfTest,
                Process::USER_FAULT_EXIT_CODE);
    }
}

namespace Process
{
namespace WinAPI
{

    namespace
    {
        bool find_region_locked(const ProcessControlBlock* process,
                                uint64_t address, TrackedRegion* region)
        {
            if (!process || !region)
                return false;
            for (size_t index = 0; index < process->tracked_region_count;
                 ++index)
            {
                const TrackedRegion& candidate = process->tracked_regions[index];
                if (address >= candidate.base &&
                    address - candidate.base < candidate.size)
                {
                    *region = candidate;
                    return true;
                }
            }
            return false;
        }
    }

    bool track_memory_region(uint64_t process_id, uint64_t base,
                             uint64_t allocation_base, uint64_t size,
                             uint32_t protect, uint32_t type)
    {
        if (size == 0 || base > UINT64_MAX - size)
            return false;
        ProcessControlBlock* const process = find_process(process_id);
        if (!process || process->tracked_region_count >=
                          Process::WinAPI::MAX_TRACKED_REGIONS)
            return false;
        process->tracked_regions[process->tracked_region_count] = {
            base, allocation_base, size, protect, type};
        ++process->tracked_region_count;
        return true;
    }

    bool query_memory_region(uint64_t process_id, uint64_t address,
                             TrackedRegion* region)
    {
        return find_region_locked(find_process(process_id), address, region);
    }

    uint64_t virtual_query(uint64_t lp_address, uint32_t flags,
                           uint64_t lp_buffer, uint64_t dw_length)
    {
        if (flags != 0)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if (!lp_buffer)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if (dw_length < sizeof(MemoryBasicInformation64))
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if (!Memory::Virtual::user_range_writable(lp_buffer, dw_length))
        {
            Scheduler::set_current_last_error(ERROR_NOACCESS);
            return 0;
        }
        TrackedRegion region{};
        if (!query_memory_region(Scheduler::current_process_id(), lp_address,
                                 &region))
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        MemoryBasicInformation64 info{};
        info.base_address = region.base;
        info.allocation_base = region.allocation_base;
        info.allocation_protect = region.protect;
        info.region_size = region.size;
        info.state = MEM_COMMIT;
        info.protect = region.protect;
        info.type = region.type;
        if (!Memory::Virtual::copy_to_user(lp_buffer, &info, sizeof(info)))
        {
            Scheduler::set_current_last_error(ERROR_NOACCESS);
            return 0;
        }
        /* Success preserves the thread's prior last-error. */
        return static_cast<uint64_t>(sizeof(info));
    }

    namespace
    {
        /* Translate a Win32 PAGE_* protection into the page-table permission
           bits HeartOS can represent. Returns 0 for anything this model cannot
           implement safely: PAGE_NOACCESS (there is no reserved-but-not-present
           bit), PAGE_WRITECOPY (copy-on-write is not implemented),
           PAGE_EXECUTE_READWRITE (W+X, which the page tables forbid), and any
           unknown value. A user mapping must stay readable. */
        Memory::Virtual::UserPagePermissions page_protect_to_user_perms(
            uint32_t protect)
        {
            switch (protect)
            {
            case PAGE_READONLY:
                return Memory::Virtual::USER_PAGE_READ;
            case PAGE_READWRITE:
                return Memory::Virtual::USER_PAGE_READ_WRITE;
            case PAGE_EXECUTE_READ:
                return Memory::Virtual::USER_PAGE_READ_EXECUTE;
            default:
                return 0;
            }
        }
    }

    uint64_t virtual_protect(uint64_t process_id, uint64_t address,
                             uint64_t size, uint32_t new_protect,
                             uint64_t old_protect_ptr)
    {
        constexpr uint64_t page_size = Memory::Virtual::PAGE_SIZE;
        constexpr uint64_t page_mask = page_size - 1;

        /* Scalar validation happens before any page-table or metadata change. */
        if (size == 0 || address > UINT64_MAX - size)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }

        const Memory::Virtual::UserPagePermissions new_perms =
            page_protect_to_user_perms(new_protect);
        if (new_perms == 0)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }

        if (!old_protect_ptr ||
            !Memory::Virtual::user_range_writable(old_protect_ptr,
                                                  sizeof(uint32_t)))
        {
            Scheduler::set_current_last_error(ERROR_NOACCESS);
            return 0;
        }

        /* Page-align the byte range. address + size does not wrap (checked
           above), so the last affected byte is well defined. Rounding that byte
           up to the next page boundary must not wrap either; the final page of
           the address space fails this test. */
        const uint64_t page_start = address & ~page_mask;
        const uint64_t last_affected_byte = address + size - 1;
        const uint64_t page_end = (last_affected_byte & ~page_mask) + page_size;
        if (page_end <= page_start)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }

        /* Serialize against timer preemption so the page tables and the
           tracked-region table change together. Page-table helpers take their
           own IRQ-save spin lock; nesting is safe. */
        Memory::IrqGuard irq_guard;

        ProcessControlBlock* const process = find_process(process_id);
        if (!process || process->state == Process::State::Exited ||
            process->address_space_root == 0 ||
            Memory::Virtual::active_root() != process->address_space_root)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }

        Memory::Virtual::AddressSpace space = {process->address_space_root};

        /* Validate every page in the aligned range is mapped and tracked, and
           remember the first page's protection. Nothing is mutated yet. */
        uint32_t first_old_protect = PAGE_NOACCESS;
        for (uint64_t page = page_start; page < page_end; page += page_size)
        {
            uint64_t physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    &space, page, &physical, false))
            {
                Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }

            TrackedRegion region{};
            if (!query_memory_region(process_id, page, &region) ||
                (region.base & page_mask) != 0 ||
                ((region.base + region.size) & page_mask) != 0)
            {
                Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }

            if (page == page_start)
                first_old_protect = region.protect;
        }

        /* Rebuild the tracked-region table for the whole-page change and verify
           capacity before touching page tables. An overlapped region splits into
           an old-protection before-piece, a new-protection span, and an
           old-protection after-piece. Contiguous pieces that share
           {protect, allocation_base, type} are coalesced so a page-wide change
           never leaves byte-sized or duplicated metadata. */
        TrackedRegion rebuilt[MAX_TRACKED_REGIONS];
        size_t rebuilt_count = 0;
        bool fits = true;

        auto append_region = [&](uint64_t base, uint64_t allocation_base,
                                 uint64_t region_size, uint32_t protect,
                                 uint32_t type) -> bool
        {
            if (region_size == 0)
                return true;
            if (rebuilt_count > 0)
            {
                TrackedRegion& tail = rebuilt[rebuilt_count - 1];
                if (tail.protect == protect && tail.type == type &&
                    tail.allocation_base == allocation_base &&
                    tail.base + tail.size == base)
                {
                    tail.size += region_size;
                    return true;
                }
            }
            if (rebuilt_count >= MAX_TRACKED_REGIONS)
                return false;
            rebuilt[rebuilt_count] = {base, allocation_base, region_size,
                                      protect, type};
            ++rebuilt_count;
            return true;
        };

        for (size_t index = 0;
             index < process->tracked_region_count && fits; ++index)
        {
            const TrackedRegion& region = process->tracked_regions[index];
            const uint64_t region_end = region.base + region.size;

            if (region_end <= page_start || region.base >= page_end)
            {
                fits = append_region(region.base, region.allocation_base,
                                     region.size, region.protect, region.type);
                continue;
            }

            if (region.base < page_start)
            {
                fits = append_region(region.base, region.allocation_base,
                                     page_start - region.base, region.protect,
                                     region.type);
            }
            if (fits)
            {
                const uint64_t span_start =
                    region.base > page_start ? region.base : page_start;
                const uint64_t span_end =
                    region_end < page_end ? region_end : page_end;
                fits = append_region(span_start, region.allocation_base,
                                     span_end - span_start, new_protect,
                                     region.type);
            }
            if (fits && region_end > page_end)
            {
                fits = append_region(page_end, region.allocation_base,
                                     region_end - page_end, region.protect,
                                     region.type);
            }
        }

        if (!fits)
        {
            Scheduler::set_current_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }

        /* Restore the permissions of the already-changed prefix. The tracked
           regions are still the pre-change table here, so each page's original
           protection is recovered from them. */
        auto restore_pages = [&](uint64_t stop_page)
        {
            for (uint64_t page = page_start; page < stop_page;
                 page += page_size)
            {
                TrackedRegion original{};
                if (!query_memory_region(process_id, page, &original))
                    continue;
                const Memory::Virtual::UserPagePermissions original_perms =
                    page_protect_to_user_perms(original.protect);
                if (original_perms != 0)
                {
                    Memory::Virtual::set_user_page_permissions(&space, page,
                                                               original_perms);
                }
            }
        };

        /* Apply the permission change page by page. */
        for (uint64_t page = page_start; page < page_end; page += page_size)
        {
            if (!Memory::Virtual::set_user_page_permissions(&space, page,
                                                            new_perms))
            {
                restore_pages(page);
                Scheduler::set_current_last_error(ERROR_NOACCESS);
                return 0;
            }
        }

        /* Publish the previous protection of the first affected page. A fault
           here (for example the buffer page was just made read-only) rolls the
           whole permission change back. */
        const uint32_t old_protect_value = first_old_protect;
        if (!Memory::Virtual::copy_to_user(old_protect_ptr, &old_protect_value,
                                           sizeof(old_protect_value)))
        {
            restore_pages(page_end);
            Scheduler::set_current_last_error(ERROR_NOACCESS);
            return 0;
        }

        /* Commit the pre-computed table. Capacity was verified above, so this
           cannot fail and always leaves metadata consistent with the pages. */
        for (size_t index = 0; index < rebuilt_count; ++index)
            process->tracked_regions[index] = rebuilt[index];
        for (size_t index = rebuilt_count; index < MAX_TRACKED_REGIONS; ++index)
            process->tracked_regions[index] = {};
        process->tracked_region_count = rebuilt_count;

        /* Success preserves the thread's prior last-error. */
        return 1;
    }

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

    bool create_user_process(Memory::Virtual::AddressSpace* address_space,
                             uint64_t user_entry, uint64_t user_stack_top,
                             uint64_t* process_id, UserProcessKind kind,
                             uint64_t user_gs_base,
                             const WinAPI::TrackedRegion* initial_regions,
                             size_t initial_region_count)
    {
        if (process_id)
            *process_id = 0;
        if (!process_table_initialized || !address_space ||
            !address_space->root_physical_address || !process_id ||
            user_stack_top == 0 ||
            !user_process_kind_valid(kind) ||
            initial_region_count > WinAPI::MAX_TRACKED_REGIONS ||
            (initial_region_count && !initial_regions))
        {
            Log::error("User process creation rejected invalid state or arguments.");
            return false;
        }
        if (!Interrupts::install_user_syscall_gate())
        {
            Log::error("User process creation could not install the syscall gate.");
            return false;
        }

        uint64_t ignored_physical_address = 0;
        if (!Memory::Virtual::translate_user_in_address_space(
                address_space, user_entry, &ignored_physical_address) ||
            !Memory::Virtual::translate_user_in_address_space(
                address_space, user_stack_top - 1,
                &ignored_physical_address, true))
        {
            Log::error("User process entry or stack is not mapped with required permissions.");
            return false;
        }

        if (user_gs_base && (kind != UserProcessKind::Application ||
            (user_gs_base & 0xfff) ||
            !Memory::Virtual::translate_user_in_address_space(
                address_space, user_gs_base, &ignored_physical_address, true)))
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
            Log::error("User process table is full.");
            return false;
        }

        clear_process(process);
        process->id = next_process_id++;
        process->parent_id = Scheduler::current_process_id();
        process->state = State::Starting;
        process->address_space_root = address_space->root_physical_address;
        process->user_mode = true;
        process->untrusted_application = user_process_kind_untrusted(kind);
        process->expected_fault_self_test =
            user_process_kind_expects_fault(kind);
        process->capabilities = user_process_kind_capabilities(kind);
        process->user_entry = user_entry;
        process->user_stack_top = user_stack_top;
        // Loader-provided kernel metadata is copied before the initial thread
        // becomes runnable. The loader has validated mapping permissions.
        for (size_t i = 0; i < initial_region_count; ++i)
            process->tracked_regions[i] = initial_regions[i];
        process->tracked_region_count = initial_region_count;

        uint64_t thread_id = 0;
        if (!Scheduler::create_kernel_thread_in_address_space(
                process_trampoline, process, process->id,
                process->address_space_root, &thread_id, true, user_gs_base))
        {
            clear_process(process);
            restore_interrupts(flags);
            Log::error("Scheduler could not allocate or queue the user process thread.");
            return false;
        }

        process->main_thread_id = thread_id;
        /* Populate real ClientId.UniqueProcess / UniqueThread in main TEB. */
        if (user_gs_base)
        {
            uint64_t teb_pa = 0;
            Memory::Virtual::AddressSpace as = {process->address_space_root};
            if (Memory::Virtual::translate_user_in_address_space(
                    &as, user_gs_base, &teb_pa, true))
            {
                uint8_t* const teb_ptr = Memory::phys_to_ptr(teb_pa);
                Win64::write_u64(teb_ptr, Win64::TEB_CLIENT_PID_OFFSET, process->id);
                Win64::write_u64(teb_ptr, Win64::TEB_CLIENT_TID_OFFSET, thread_id);
            }
        }
        process->thread_slots[0].used = true;
        process->thread_slots[0].is_main = true;
        process->thread_slots[0].thread_id = thread_id;
        process->thread_slots[0].teb_va = user_gs_base;
        process->state = State::Ready;
        *process_id = process->id;
        address_space->root_physical_address = 0;
        restore_interrupts(flags);
        return true;
    }

    bool is_untrusted_application(uint64_t process_id)
    {
        if (!process_table_initialized || !process_id)
            return false;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        const bool untrusted = process && process->user_mode &&
                               process->untrusted_application &&
                               process->state != State::Exited;
        restore_interrupts(flags);
        return untrusted;
    }

    bool current_is_untrusted_application()
    {
        return is_untrusted_application(Scheduler::current_process_id());
    }

    bool current_expects_user_fault_self_test()
    {
        const uint64_t process_id = Scheduler::current_process_id();
        if (!process_table_initialized || !process_id)
            return false;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        const bool expected = process && process->user_mode &&
                              process->expected_fault_self_test &&
                              process->state != State::Exited;
        restore_interrupts(flags);
        return expected;
    }

    bool get_capabilities(uint64_t process_id,
                          Security::CapabilitySet* capabilities)
    {
        if (!process_table_initialized || !process_id || !capabilities)
            return false;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        if (!process || !process->user_mode ||
            process->state == State::Exited)
        {
            restore_interrupts(flags);
            return false;
        }

        *capabilities = process->capabilities;
        restore_interrupts(flags);
        return true;
    }

    Security::CapabilitySet current_capabilities()
    {
        const uint64_t process_id = Scheduler::current_process_id();
        if (!process_table_initialized || !process_id)
            return Security::NO_CAPABILITIES;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        const Security::CapabilitySet capabilities = process &&
                process->user_mode && process->state != State::Exited
            ? process->capabilities : Security::NO_CAPABILITIES;
        restore_interrupts(flags);
        return capabilities;
    }

    void record_current_cpu_tick()
    {
        const uint64_t process_id = Scheduler::current_process_id();
        if (!process_table_initialized || !process_id)
            return;

        ProcessControlBlock* const process = find_process(process_id);
        if (process && process->user_mode && process->state != State::Exited)
            ++process->cpu_ticks;
    }

    uint64_t current_cpu_ticks()
    {
        const uint64_t process_id = Scheduler::current_process_id();
        if (!process_table_initialized || !process_id)
            return 0;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        const uint64_t ticks = process && process->user_mode &&
                               process->state != State::Exited
            ? process->cpu_ticks : 0;
        restore_interrupts(flags);
        return ticks;
    }

    static ProcessControlBlock* current_user_heap_process()
    {
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || !process->user_mode ||
            !process->untrusted_application ||
            process->state == State::Exited ||
            Memory::Virtual::active_root() != process->address_space_root)
        {
            return nullptr;
        }
        return process;
    }

    static bool find_free_user_heap_range(
        const ProcessControlBlock* process,
        Memory::Virtual::AddressSpace* space,
        size_t page_count,
        uint64_t* base_out)
    {
        constexpr size_t PAGE_SIZE = Memory::Virtual::PAGE_SIZE;
        if (!process || !space || !base_out || page_count == 0 ||
            page_count > USER_HEAP_MAX_PAGES)
            return false;

        for (size_t candidate = 0;
             candidate + page_count <= USER_HEAP_MAX_PAGES; ++candidate)
        {
            const uint64_t candidate_base = USER_HEAP_BASE +
                                            candidate * PAGE_SIZE;
            const uint64_t candidate_end = candidate_base +
                                           page_count * PAGE_SIZE;
            bool overlaps_reservation = false;
            for (size_t existing_index = 0;
                 existing_index < MAX_USER_ALLOCATIONS; ++existing_index)
            {
                const UserAllocation& existing =
                    process->user_allocations[existing_index];
                if (!existing.used)
                    continue;
                const uint64_t existing_end = existing.base +
                    static_cast<uint64_t>(existing.page_count) * PAGE_SIZE;
                if (candidate_base < existing_end &&
                    existing.base < candidate_end)
                {
                    overlaps_reservation = true;
                    break;
                }
            }
            if (overlaps_reservation)
                continue;
            size_t page = 0;
            while (page < page_count)
            {
                uint64_t ignored_physical = 0;
                const uint64_t address = USER_HEAP_BASE +
                    (candidate + page) * PAGE_SIZE;
                if (Memory::Virtual::translate_in_address_space(
                        space, address, &ignored_physical))
                    break;
                ++page;
            }
            if (page == page_count)
            {
                *base_out = candidate_base;
                return true;
            }
            candidate += page;
        }
        return false;
    }

    uint64_t allocate_user_memory(size_t size)
    {
        constexpr size_t PAGE_SIZE = Memory::Virtual::PAGE_SIZE;
        if (!process_table_initialized || size == 0 ||
            size > USER_HEAP_MAX_PAGES * PAGE_SIZE ||
            size > SIZE_MAX - (PAGE_SIZE - 1))
            return 0;
        const size_t page_count = (size + PAGE_SIZE - 1) / PAGE_SIZE;
        Memory::IrqSpinLockGuard lock_guard(user_memory_lock);
        ProcessControlBlock* const process = current_user_heap_process();
        if (!process || page_count > USER_HEAP_MAX_PAGES)
            return 0;

        UserAllocation* allocation = nullptr;
        for (size_t index = 0; index < MAX_USER_ALLOCATIONS; ++index)
        {
            if (!process->user_allocations[index].used)
            {
                allocation = &process->user_allocations[index];
                break;
            }
        }
        if (!allocation)
            return 0;

        Memory::Virtual::AddressSpace space = {
            process->address_space_root
        };
        uint64_t base = 0;
        if (!find_free_user_heap_range(process, &space, page_count, &base))
            return 0;

        *allocation = {base, static_cast<uint32_t>(page_count), size, true};
        return base;
    }

    uint64_t reallocate_user_memory(uint64_t base, size_t new_size)
    {
        constexpr size_t PAGE_SIZE = Memory::Virtual::PAGE_SIZE;
        if (!process_table_initialized || base == 0 || new_size == 0 ||
            new_size > USER_HEAP_MAX_PAGES * PAGE_SIZE ||
            new_size > SIZE_MAX - (PAGE_SIZE - 1))
            return 0;
        const size_t new_page_count = (new_size + PAGE_SIZE - 1) / PAGE_SIZE;
        Memory::IrqSpinLockGuard lock_guard(user_memory_lock);
        ProcessControlBlock* const process = current_user_heap_process();
        if (!process || new_page_count > USER_HEAP_MAX_PAGES)
            return 0;

        UserAllocation* old_allocation = nullptr;
        for (size_t index = 0; index < MAX_USER_ALLOCATIONS; ++index)
        {
            UserAllocation& candidate = process->user_allocations[index];
            if (candidate.used && candidate.base == base)
            {
                old_allocation = &candidate;
                break;
            }
        }
        if (!old_allocation || old_allocation->page_count == 0 ||
            old_allocation->requested_size == 0 ||
            old_allocation->requested_size >
                static_cast<size_t>(old_allocation->page_count) * PAGE_SIZE)
        {
            return 0;
        }

        const size_t old_size = old_allocation->requested_size;
        if (new_size == old_size)
            return base;

        Memory::Virtual::AddressSpace space = {
            process->address_space_root
        };
        uint64_t new_base = 0;
        if (!find_free_user_heap_range(process, &space, new_page_count,
                                       &new_base))
        {
            return 0;
        }

        const size_t copy_size = old_size < new_size ? old_size : new_size;
        const size_t copy_pages = (copy_size + PAGE_SIZE - 1) / PAGE_SIZE;
        for (size_t page_index = 0; page_index < copy_pages; ++page_index)
        {
            const uint64_t page_offset =
                static_cast<uint64_t>(page_index) * PAGE_SIZE;
            uint64_t old_physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    &space, base + page_offset, &old_physical, false))
            {
                /* Unfaulted demand-zero pages remain unmapped (all zero). */
                continue;
            }

            const uint64_t new_physical = Memory::Physical::allocate_page();
            if (!new_physical)
            {
                if (page_index > 0)
                {
                    UserAllocation partial = {
                        new_base, static_cast<uint32_t>(page_index), 0, true
                    };
                    release_user_allocation(&space, &partial);
                }
                return 0;
            }

            if (!Memory::Virtual::map_user_page(
                    &space, new_base + page_offset, new_physical,
                    Memory::Virtual::USER_PAGE_READ_WRITE))
            {
                Memory::Physical::free_page(new_physical);
                if (page_index > 0)
                {
                    UserAllocation partial = {
                        new_base, static_cast<uint32_t>(page_index), 0, true
                    };
                    release_user_allocation(&space, &partial);
                }
                return 0;
            }

            const size_t remaining = copy_size -
                static_cast<size_t>(page_offset);
            const size_t chunk = remaining < PAGE_SIZE ? remaining : PAGE_SIZE;
            const volatile uint8_t* const source =
                Memory::phys_to_ptr(old_physical);
            volatile uint8_t* const destination =
                Memory::phys_to_ptr(new_physical);
            for (size_t byte = 0; byte < chunk; ++byte)
                destination[byte] = source[byte];
        }

        UserAllocation old_snapshot = *old_allocation;
        *old_allocation = {
            new_base, static_cast<uint32_t>(new_page_count), new_size, true
        };
        release_user_allocation(&space, &old_snapshot);
        return new_base;
    }

    bool free_user_memory(uint64_t base)
    {
        if (!process_table_initialized || base == 0)
            return false;
        Memory::IrqSpinLockGuard lock_guard(user_memory_lock);
        ProcessControlBlock* const process = current_user_heap_process();
        if (!process)
            return false;
        Memory::Virtual::AddressSpace space = {
            process->address_space_root
        };
        for (size_t index = 0; index < MAX_USER_ALLOCATIONS; ++index)
        {
            UserAllocation& allocation = process->user_allocations[index];
            if (allocation.used && allocation.base == base)
            {
                const bool released = release_user_allocation(&space,
                                                               &allocation);
                return released;
            }
        }
        return false;
    }

    bool resolve_user_memory_fault(uint64_t address, uint64_t error_code)
    {
        /* x86 #PF: only non-present user data reads/writes are demand-zero.
           Protection, reserved-bit, and instruction-fetch faults stay fatal. */
        constexpr uint64_t PF_PRESENT = 1ULL << 0;
        constexpr uint64_t PF_USER = 1ULL << 2;
        constexpr uint64_t PF_RESERVED = 1ULL << 3;
        constexpr uint64_t PF_INSTRUCTION = 1ULL << 4;
        if (!process_table_initialized || (error_code & PF_PRESENT) ||
            !(error_code & PF_USER) ||
            (error_code & (PF_RESERVED | PF_INSTRUCTION)))
            return false;

        const uint64_t page_address = address &
            ~(Memory::Virtual::PAGE_SIZE - 1);
        Memory::IrqSpinLockGuard lock_guard(user_memory_lock);
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || !process->user_mode ||
            !process->untrusted_application ||
            process->state == State::Exited ||
            Memory::Virtual::active_root() != process->address_space_root)
            return false;

        bool reserved = false;
        for (size_t index = 0; index < MAX_USER_ALLOCATIONS; ++index)
        {
            const UserAllocation& allocation = process->user_allocations[index];
            if (!allocation.used)
                continue;
            const uint64_t bytes =
                static_cast<uint64_t>(allocation.page_count) *
                Memory::Virtual::PAGE_SIZE;
            if (address >= allocation.base && address - allocation.base < bytes)
            {
                reserved = true;
                break;
            }
        }
        if (!reserved)
            return false;

        Memory::Virtual::AddressSpace space = {
            process->address_space_root
        };
        uint64_t ignored = 0;
        if (Memory::Virtual::translate_user_in_address_space(
                &space, page_address, &ignored, false))
            return false;

        const uint64_t physical = Memory::Physical::allocate_page();
        if (!physical)
            return false;
        if (Memory::Virtual::map_user_page(&space, page_address, physical,
                Memory::Virtual::USER_PAGE_READ_WRITE))
            return true;
        Memory::Physical::free_page(physical);
        return false;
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

    uint64_t active_count()
    {
        if (!process_table_initialized)
            return 0;

        const uint64_t flags = save_and_disable_interrupts();
        uint64_t count = 0;
        for (size_t index = 0; index < MAX_PROCESSES; ++index)
        {
            const State state = processes[index].state;
            if (state != State::Unused && state != State::Exited)
                ++count;
        }
        restore_interrupts(flags);
        return count;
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

#if !defined(HEARTOS_SCHEDULER_HOST_TEST)
        Scheduler::terminate_process_threads(process->id, thread_id, status);
#endif
        for (size_t i = 1; i < Process::MAX_PROCESS_THREADS; ++i)
        {
            UserThreadSlot& slot = process->thread_slots[i];
            if (!slot.used) continue;
            for (size_t p = 0; p < Process::USER_THREAD_STACK_PAGES; ++p)
            {
                if (slot.stack_phys[p])
                    Memory::Physical::free_page(slot.stack_phys[p]);
            }
            if (slot.teb_phys)
                Memory::Physical::free_page(slot.teb_phys);
            slot = {};
        }

        if (!release_process_user_allocations(process))
        {
            process->main_thread_id = 0;
            process->exit_code = status;
            process->state = State::Exited;
            process->wait_claimed = false;
            restore_interrupts(finish_flags);
            return false;
        }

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

    bool send_message(uint64_t recipient_id, const IPC::Message* message)
    {
        if (!process_table_initialized || !recipient_id || !message ||
            message->size > IPC::MESSAGE_PAYLOAD_CAPACITY)
            return false;

        const uint64_t sender_id = Scheduler::current_process_id();
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const sender = sender_id
            ? find_process(sender_id) : nullptr;
        ProcessControlBlock* const recipient = find_process(recipient_id);
        if ((sender_id && (!sender || sender->state == State::Exited)) ||
            !recipient || recipient->state == State::Exited)
        {
            restore_interrupts(flags);
            return false;
        }

        IPC::Message queued = *message;
        queued.sender = sender_id;
        const bool sent = recipient->mailbox.try_send(queued);
        restore_interrupts(flags);
        return sent;
    }

    bool receive_message(IPC::Message* message)
    {
        const uint64_t process_id = Scheduler::current_process_id();
        if (!process_table_initialized || !process_id || !message)
            return false;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        const bool received = process && process->state != State::Exited &&
            process->mailbox.try_receive(message);
        restore_interrupts(flags);
        return received;
    }

    WinAPI::CookedLine* current_cooked_line()
    {
        auto* process = find_process(Scheduler::current_process_id());
        return process && process->user_mode && process->state != State::Exited
            ? &process->cooked_line : nullptr;
    }

    int32_t open_file(const char* path, uint32_t flags)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;

        const uint64_t process_id = Scheduler::current_process_id();
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        size_t descriptor_index = 0;
        while (descriptor_index < MAX_PROCESS_FILE_DESCRIPTORS &&
               process->file_descriptors[descriptor_index].used)
            ++descriptor_index;
        if (descriptor_index == MAX_PROCESS_FILE_DESCRIPTORS)
        {
            restore_interrupts(interrupt_flags);
            return -24; /* EMFILE */
        }

        VFS::Handle handle = 0;
        const int32_t result = VFS::open(path, flags, &handle);
        if (result == 0)
        {
            process->file_descriptors[descriptor_index] = {true, handle, flags};
            restore_interrupts(interrupt_flags);
            return static_cast<int32_t>(FIRST_FILE_DESCRIPTOR +
                                        descriptor_index);
        }

        restore_interrupts(interrupt_flags);
        return result;
    }

    int64_t read_file(uint32_t descriptor, void* buffer, size_t length)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >=
                MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessFileDescriptor& file_descriptor = process->file_descriptors[
            descriptor - FIRST_FILE_DESCRIPTOR];
        if (!file_descriptor.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const int64_t result = VFS::read(file_descriptor.handle, buffer, length);
        restore_interrupts(interrupt_flags);
        return result;
    }

    int64_t write_file(uint32_t descriptor, const void* buffer, size_t length)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >=
                MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessFileDescriptor& file_descriptor = process->file_descriptors[
            descriptor - FIRST_FILE_DESCRIPTOR];
        if (!file_descriptor.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const int64_t result = VFS::write(file_descriptor.handle, buffer, length);
        restore_interrupts(interrupt_flags);
        return result;
    }

    int32_t seek_file(uint32_t descriptor, size_t offset)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >=
                MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessFileDescriptor& file_descriptor = process->file_descriptors[
            descriptor - FIRST_FILE_DESCRIPTOR];
        if (!file_descriptor.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const int32_t result = VFS::seek(file_descriptor.handle, offset);
        restore_interrupts(interrupt_flags);
        return result;
    }

    int64_t seek_file_from(uint32_t descriptor, int64_t offset,
                           VFS::SeekOrigin origin)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >=
                MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessFileDescriptor& file_descriptor = process->file_descriptors[
            descriptor - FIRST_FILE_DESCRIPTOR];
        if (!file_descriptor.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const int64_t result = VFS::seek_from(
            file_descriptor.handle, offset, origin);
        restore_interrupts(interrupt_flags);
        return result;
    }

    int32_t validate_fdopen(uint32_t descriptor, uint32_t flags)
    {
        constexpr uint32_t access = VFS::READ | VFS::WRITE | VFS::APPEND;
        if (flags != 1 && flags != 3 && flags != 14 && flags != 15 &&
            flags != 22 && flags != 23)
            return -22;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >= MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;
        const uint64_t saved = save_and_disable_interrupts();
        const ProcessControlBlock* process = find_process(Scheduler::current_process_id());
        int32_t result = ESRCH_VALUE;
        if (process && process->state != State::Exited)
        {
            const auto& entry = process->file_descriptors[descriptor - FIRST_FILE_DESCRIPTOR];
            result = !entry.used ? EBADF_VALUE :
                (entry.flags & access) != (flags & access) ? -22 :
                static_cast<int32_t>(descriptor);
        }
        restore_interrupts(saved);
        return result;
    }

    int64_t get_file_size(uint32_t descriptor)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >=
                MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        const ProcessFileDescriptor& file_descriptor =
            process->file_descriptors[descriptor - FIRST_FILE_DESCRIPTOR];
        if (!file_descriptor.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const int64_t result = VFS::file_size(file_descriptor.handle);
        restore_interrupts(interrupt_flags);
        return result;
    }

    int32_t close_file(uint32_t descriptor)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        if (descriptor < FIRST_FILE_DESCRIPTOR ||
            descriptor - FIRST_FILE_DESCRIPTOR >=
                MAX_PROCESS_FILE_DESCRIPTORS)
            return EBADF_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessFileDescriptor& file_descriptor = process->file_descriptors[
            descriptor - FIRST_FILE_DESCRIPTOR];
        if (!file_descriptor.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const int32_t result = VFS::close(file_descriptor.handle);
        if (result == 0)
            file_descriptor = {};
        restore_interrupts(interrupt_flags);
        return result;
    }

    int32_t add_local_atom(const char* name)
    {
        size_t length = 0;
        if (!atom_name_length(name, &length))
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        const size_t existing = find_atom_slot(process, name, length);
        if (existing < MAX_LOCAL_ATOMS)
        {
            LocalAtom& entry = process->local_atoms[existing];
            if (entry.reference_count < UINT32_MAX)
                ++entry.reference_count;
            restore_interrupts(interrupt_flags);
            return static_cast<int32_t>(FIRST_LOCAL_ATOM + existing);
        }

        size_t free_slot = MAX_LOCAL_ATOMS;
        for (size_t index = 0; index < MAX_LOCAL_ATOMS; ++index)
        {
            if (!process->local_atoms[index].used)
            {
                free_slot = index;
                break;
            }
        }
        if (free_slot == MAX_LOCAL_ATOMS)
        {
            restore_interrupts(interrupt_flags);
            return ENOMEM_VALUE;
        }

        LocalAtom& slot = process->local_atoms[free_slot];
        slot.used = true;
        slot.reference_count = 1;
        slot.name_length = static_cast<uint8_t>(length);
        for (size_t i = 0; i < length; ++i)
            slot.name[i] = name[i];
        slot.name[length] = '\0';
        restore_interrupts(interrupt_flags);
        return static_cast<int32_t>(FIRST_LOCAL_ATOM + free_slot);
    }

    int32_t find_local_atom(const char* name)
    {
        size_t length = 0;
        if (!atom_name_length(name, &length))
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        const ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        const size_t existing = find_atom_slot(process, name, length);
        restore_interrupts(interrupt_flags);
        if (existing == MAX_LOCAL_ATOMS)
            return ENOENT_VALUE;
        return static_cast<int32_t>(FIRST_LOCAL_ATOM + existing);
    }

    int32_t get_local_atom_name(uint16_t atom, char* buffer, int32_t buffer_size)
    {
        if (!buffer || buffer_size <= 0)
            return EINVAL_VALUE;
        if (atom < FIRST_LOCAL_ATOM ||
            static_cast<size_t>(atom - FIRST_LOCAL_ATOM) >= MAX_LOCAL_ATOMS)
            return EBADF_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        const ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        const LocalAtom& entry = process->local_atoms[atom - FIRST_LOCAL_ATOM];
        if (!entry.used)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }

        const size_t max_chars = static_cast<size_t>(buffer_size - 1);
        const size_t copy_chars = entry.name_length < max_chars
            ? entry.name_length : max_chars;
        for (size_t i = 0; i < copy_chars; ++i)
            buffer[i] = entry.name[i];
        buffer[copy_chars] = '\0';
        restore_interrupts(interrupt_flags);
        return static_cast<int32_t>(copy_chars);
    }

    static int32_t allocate_local_sync_object(
        ProcessControlBlock* process, const ProcessSyncObject& object)
    {
        size_t free_object_slot = Process::MAX_PROCESS_EVENTS;
        size_t free_handle_slot = Process::MAX_PROCESS_EVENTS;
        for (size_t index = 0; index < Process::MAX_PROCESS_EVENTS; ++index)
        {
            if (free_object_slot == Process::MAX_PROCESS_EVENTS &&
                !process->local_events[index].used)
                free_object_slot = index;
            if (free_handle_slot == Process::MAX_PROCESS_EVENTS &&
                !process->local_event_handles[index].used)
                free_handle_slot = index;
        }
        if (free_object_slot == Process::MAX_PROCESS_EVENTS ||
            free_handle_slot == Process::MAX_PROCESS_EVENTS)
            return ENOMEM_VALUE;

        process->local_events[free_object_slot] = object;
        process->local_event_handles[free_handle_slot] = {
            true, static_cast<uint8_t>(free_object_slot)};
        return static_cast<int32_t>(Process::FIRST_EVENT_HANDLE +
                                    free_handle_slot);
    }

    int32_t create_local_event(bool manual_reset, bool initial_state)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        const int32_t handle = allocate_local_sync_object(process, {
            true, SyncObjectType::Event, manual_reset, initial_state,
            0, 0, 0, 0});
        restore_interrupts(interrupt_flags);
        return handle;
    }

    static ProcessSyncObject* lookup_process_object(ProcessControlBlock* process,
                                                    uint32_t handle)
    {
        if (!process || handle < Process::FIRST_EVENT_HANDLE ||
            handle - Process::FIRST_EVENT_HANDLE >=
                Process::MAX_PROCESS_EVENTS)
            return nullptr;
        const ProcessSyncHandle& object_handle = process->local_event_handles[
            handle - Process::FIRST_EVENT_HANDLE];
        if (!object_handle.used ||
            object_handle.object_index >= Process::MAX_PROCESS_EVENTS)
            return nullptr;
        ProcessSyncObject& object =
            process->local_events[object_handle.object_index];
        return object.used ? &object : nullptr;
    }

    int32_t get_handle_information(uint32_t handle, uint32_t* flags)
    {
        if (!flags)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        bool valid_handle = handle == 1;
        if (!valid_handle && handle >= Process::FIRST_FILE_DESCRIPTOR &&
            handle - Process::FIRST_FILE_DESCRIPTOR <
                MAX_PROCESS_FILE_DESCRIPTORS)
        {
            valid_handle = process->file_descriptors[
                handle - Process::FIRST_FILE_DESCRIPTOR].used;
        }
        if (!valid_handle && handle >= Process::FIRST_EVENT_HANDLE &&
            handle < Process::FIRST_THREAD_HANDLE)
            valid_handle = lookup_process_object(process, handle) != nullptr;
        if (!valid_handle && handle >= Process::FIRST_THREAD_HANDLE &&
            handle - Process::FIRST_THREAD_HANDLE < Process::MAX_PROCESS_THREADS)
            valid_handle = process->thread_slots[handle - Process::FIRST_THREAD_HANDLE].used;
        if (!valid_handle)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }

        *flags = 0;
        restore_interrupts(interrupt_flags);
        return 0;
    }

    int32_t duplicate_local_sync_handle(uint32_t source_handle)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessSyncObject* const object =
            lookup_process_object(process, source_handle);
        if (!object)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }

        const size_t source_slot =
            source_handle - Process::FIRST_EVENT_HANDLE;
        const uint8_t object_index =
            process->local_event_handles[source_slot].object_index;
        size_t free_handle_slot = Process::MAX_PROCESS_EVENTS;
        for (size_t index = 0; index < Process::MAX_PROCESS_EVENTS; ++index)
        {
            if (!process->local_event_handles[index].used)
            {
                free_handle_slot = index;
                break;
            }
        }
        if (free_handle_slot == Process::MAX_PROCESS_EVENTS)
        {
            restore_interrupts(interrupt_flags);
            return ENOMEM_VALUE;
        }

        process->local_event_handles[free_handle_slot] = {
            true, object_index};
        restore_interrupts(interrupt_flags);
        return static_cast<int32_t>(Process::FIRST_EVENT_HANDLE +
                                    free_handle_slot);
    }

    int32_t set_local_event(uint32_t handle)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessSyncObject* const event = lookup_process_object(process, handle);
        if (!event)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        if (event->type != SyncObjectType::Event)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        event->signaled = true;
        restore_interrupts(interrupt_flags);
        return 0;
    }

    int32_t reset_local_event(uint32_t handle)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessSyncObject* const event = lookup_process_object(process, handle);
        if (!event)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        if (event->type != SyncObjectType::Event)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        event->signaled = false;
        restore_interrupts(interrupt_flags);
        return 0;
    }

    int32_t close_local_event(uint32_t handle)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessSyncObject* const event = lookup_process_object(process, handle);
        if (!event)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        const size_t handle_slot = handle - Process::FIRST_EVENT_HANDLE;
        const uint8_t object_index =
            process->local_event_handles[handle_slot].object_index;
        process->local_event_handles[handle_slot] = {};
        for (size_t index = 0; index < Process::MAX_PROCESS_EVENTS; ++index)
        {
            if (process->local_event_handles[index].used &&
                process->local_event_handles[index].object_index ==
                    object_index)
            {
                restore_interrupts(interrupt_flags);
                return 0;
            }
        }
        process->local_events[object_index] = {};
        restore_interrupts(interrupt_flags);
        return 0;
    }

    int32_t create_local_mutex(bool initially_owned)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        const uint64_t owner = initially_owned
            ? Scheduler::current_thread_id() : 0;
        const int32_t handle = allocate_local_sync_object(process, {
            true, SyncObjectType::Mutex, false, !initially_owned,
            owner, initially_owned ? 1u : 0u, 0, 0});
        restore_interrupts(interrupt_flags);
        return handle;
    }

    int32_t release_local_mutex(uint32_t handle)
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessSyncObject* const mutex = lookup_process_object(process, handle);
        if (!mutex || mutex->type != SyncObjectType::Mutex)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        if (mutex->owner_thread_id != Scheduler::current_thread_id())
        {
            restore_interrupts(interrupt_flags);
            return EPERM_VALUE;
        }
        if (mutex->recursion_count > 1)
        {
            --mutex->recursion_count;
        }
        else
        {
            mutex->recursion_count = 0;
            mutex->owner_thread_id = 0;
            mutex->signaled = true;
        }
        restore_interrupts(interrupt_flags);
        return 0;
    }

    int32_t create_local_semaphore(uint32_t initial_count,
                                   uint32_t maximum_count)
    {
        if (maximum_count == 0 || initial_count > maximum_count)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        const int32_t handle = allocate_local_sync_object(process, {
            true, SyncObjectType::Semaphore, false,
            initial_count != 0, 0, 0, initial_count, maximum_count});
        restore_interrupts(interrupt_flags);
        return handle;
    }

    int32_t release_local_semaphore(uint32_t handle, uint32_t release_count,
                                    uint32_t* previous_count)
    {
        if (release_count == 0)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        ProcessSyncObject* const semaphore =
            lookup_process_object(process, handle);
        if (!semaphore || semaphore->type != SyncObjectType::Semaphore)
        {
            restore_interrupts(interrupt_flags);
            return EBADF_VALUE;
        }
        if (release_count > semaphore->maximum_count ||
            semaphore->count > semaphore->maximum_count - release_count)
        {
            restore_interrupts(interrupt_flags);
            return EINVAL_VALUE;
        }
        if (previous_count)
            *previous_count = semaphore->count;
        semaphore->count += release_count;
        semaphore->signaled = semaphore->count != 0;
        restore_interrupts(interrupt_flags);
        return 0;
    }

    int32_t try_wait_synchronization_objects(const uint32_t* handles,
                                             size_t count, bool wait_all)
    {
        if (!handles || count == 0 || count > MAX_PROCESS_EVENTS)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        ProcessSyncObject* objects[MAX_PROCESS_EVENTS]{};
        for (size_t index = 0; index < count; ++index)
        {
            objects[index] = lookup_process_object(process, handles[index]);
            if (!objects[index])
            {
                restore_interrupts(interrupt_flags);
                return EBADF_VALUE;
            }
            for (size_t previous = 0; previous < index; ++previous)
            {
                if (objects[index] == objects[previous])
                {
                    restore_interrupts(interrupt_flags);
                    return EINVAL_VALUE;
                }
            }
        }

        const uint64_t thread_id = Scheduler::current_thread_id();
        const auto ready = [thread_id](const ProcessSyncObject* object)
        {
            switch (object->type)
            {
            case SyncObjectType::Event:
                return object->signaled;
            case SyncObjectType::Mutex:
                return object->owner_thread_id == 0 ||
                       object->owner_thread_id == thread_id;
            case SyncObjectType::Semaphore:
                return object->count != 0;
            default:
                return false;
            }
        };
        const auto acquire = [thread_id](ProcessSyncObject* object)
        {
            if (object->type == SyncObjectType::Event)
            {
                if (!object->manual_reset)
                    object->signaled = false;
            }
            else if (object->type == SyncObjectType::Mutex)
            {
                if (object->owner_thread_id == 0)
                {
                    object->owner_thread_id = thread_id;
                    object->recursion_count = 1;
                }
                else
                {
                    ++object->recursion_count;
                }
                object->signaled = false;
            }
            else if (object->type == SyncObjectType::Semaphore)
            {
                --object->count;
                object->signaled = object->count != 0;
            }
        };

        if (wait_all)
        {
            for (size_t index = 0; index < count; ++index)
            {
                if (!ready(objects[index]))
                {
                    restore_interrupts(interrupt_flags);
                    return EVENT_WAIT_TIMEOUT;
                }
                if (objects[index]->type == SyncObjectType::Mutex &&
                    objects[index]->owner_thread_id == thread_id &&
                    objects[index]->recursion_count == UINT32_MAX)
                {
                    restore_interrupts(interrupt_flags);
                    return EINVAL_VALUE;
                }
            }
            for (size_t index = 0; index < count; ++index)
                acquire(objects[index]);
            restore_interrupts(interrupt_flags);
            return EVENT_WAIT_OBJECT_0;
        }

        for (size_t index = 0; index < count; ++index)
        {
            if (!ready(objects[index]))
                continue;
            if (objects[index]->type == SyncObjectType::Mutex &&
                objects[index]->owner_thread_id == thread_id &&
                objects[index]->recursion_count == UINT32_MAX)
            {
                restore_interrupts(interrupt_flags);
                return EINVAL_VALUE;
            }
            acquire(objects[index]);
            restore_interrupts(interrupt_flags);
            return EVENT_WAIT_OBJECT_0 + static_cast<int32_t>(index);
        }

        restore_interrupts(interrupt_flags);
        return EVENT_WAIT_TIMEOUT;
    }

    int32_t try_wait_synchronization_object(uint32_t handle)
    {
        return try_wait_synchronization_objects(&handle, 1, false);
    }

    int32_t try_wait_local_event(uint32_t handle)
    {
        return try_wait_synchronization_object(handle);
    }

    static bool valid_critical_section_state(
        const Win64CriticalSection& section)
    {
        if (section.debug_info != 0 || section.lock_semaphore != 0)
            return false;
        if (section.lock_count == -1)
            return section.recursion_count == 0 &&
                   section.owning_thread == 0;
        return section.lock_count >= 0 &&
               section.recursion_count > 0 &&
               section.owning_thread != 0 &&
               section.lock_count == section.recursion_count - 1;
    }

    enum class CriticalSectionOperation : uint8_t
    {
        Initialize,
        Delete,
        Enter,
        Leave,
        TryEnter,
        SetSpinCount
    };

    static int64_t update_critical_section(
        uint64_t user_address, CriticalSectionOperation operation,
        uint32_t spin_count = 0)
    {
        if (!user_address ||
            (user_address & (alignof(uint64_t) - 1)) != 0)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;

        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }

        Win64CriticalSection section{};
        if (!Memory::Virtual::user_range_writable(
                user_address, sizeof(section)) ||
            !Memory::Virtual::copy_from_user(&section, user_address,
                                             sizeof(section)))
        {
            restore_interrupts(interrupt_flags);
            return -14;
        }

        const bool initialized = valid_critical_section_state(section);
        const uint64_t thread_id = Scheduler::current_thread_id();
        int64_t result = 0;
        bool write_back = true;
        switch (operation)
        {
        case CriticalSectionOperation::Initialize:
            if (!initialized)
            {
                section = {};
                section.lock_count = -1;
            }
            break;
        case CriticalSectionOperation::Delete:
            if (!initialized)
                result = EINVAL_VALUE;
            else if (section.owning_thread != 0)
                result = -16;
            else
                section = {};
            break;
        case CriticalSectionOperation::Enter:
        case CriticalSectionOperation::TryEnter:
            if (!initialized)
            {
                result = EINVAL_VALUE;
            }
            else if (section.owning_thread == 0 ||
                     section.owning_thread == thread_id)
            {
                if (section.recursion_count == INT32_MAX)
                {
                    result = -75;
                }
                else
                {
                    section.owning_thread = thread_id;
                    ++section.recursion_count;
                    ++section.lock_count;
                    result = operation == CriticalSectionOperation::TryEnter
                        ? 1 : 0;
                }
            }
            else if (operation == CriticalSectionOperation::TryEnter)
            {
                result = 0;
                write_back = false;
            }
            else
            {
                result = -16;
            }
            break;
        case CriticalSectionOperation::Leave:
            if (!initialized)
                result = EINVAL_VALUE;
            else if (section.owning_thread != thread_id)
                result = EPERM_VALUE;
            else if (section.recursion_count > 1)
            {
                --section.recursion_count;
                --section.lock_count;
            }
            else
            {
                section.owning_thread = 0;
                section.recursion_count = 0;
                section.lock_count = -1;
            }
            break;
        case CriticalSectionOperation::SetSpinCount:
            if (!initialized)
                result = EINVAL_VALUE;
            else
            {
                result = static_cast<uint32_t>(section.spin_count);
                section.spin_count = spin_count;
            }
            break;
        }

        if (result < 0 || !write_back)
        {
            restore_interrupts(interrupt_flags);
            return result;
        }
        if (!Memory::Virtual::copy_to_user(user_address, &section,
                                           sizeof(section)))
        {
            restore_interrupts(interrupt_flags);
            return -14;
        }
        restore_interrupts(interrupt_flags);
        return result;
    }

    int32_t initialize_critical_section(uint64_t user_address)
    {
        return static_cast<int32_t>(update_critical_section(
            user_address, CriticalSectionOperation::Initialize));
    }

    int32_t delete_critical_section(uint64_t user_address)
    {
        return static_cast<int32_t>(update_critical_section(
            user_address, CriticalSectionOperation::Delete));
    }

    int32_t enter_critical_section(uint64_t user_address)
    {
        return static_cast<int32_t>(update_critical_section(
            user_address, CriticalSectionOperation::Enter));
    }

    int32_t leave_critical_section(uint64_t user_address)
    {
        return static_cast<int32_t>(update_critical_section(
            user_address, CriticalSectionOperation::Leave));
    }

    int32_t try_enter_critical_section(uint64_t user_address)
    {
        return static_cast<int32_t>(update_critical_section(
            user_address, CriticalSectionOperation::TryEnter));
    }

    int64_t set_critical_section_spin_count(uint64_t user_address,
                                            uint32_t spin_count)
    {
        return update_critical_section(user_address,
            CriticalSectionOperation::SetSpinCount, spin_count);
    }

    int32_t allocate_local_tls_index()
    {
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        for (uint32_t index = 0; index < MAX_PROCESS_TLS_SLOTS; ++index)
        {
            const uint64_t bit = 1ULL << index;
            if ((process->allocated_tls_indexes & bit) == 0)
            {
                process->allocated_tls_indexes |= bit;
                restore_interrupts(interrupt_flags);
                return static_cast<int32_t>(index);
            }
        }
        restore_interrupts(interrupt_flags);
        return ENOMEM_VALUE;
    }

    int32_t get_local_tls_value(uint32_t index, uint64_t* value)
    {
        if (index >= MAX_PROCESS_TLS_SLOTS || !value)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        if ((process->allocated_tls_indexes & (1ULL << index)) == 0)
        {
            restore_interrupts(interrupt_flags);
            return EINVAL_VALUE;
        }
        const bool succeeded = Scheduler::current_tls_value(index, value);
        restore_interrupts(interrupt_flags);
        return succeeded ? 0 : ESRCH_VALUE;
    }

    int32_t set_local_tls_value(uint32_t index, uint64_t value)
    {
        if (index >= MAX_PROCESS_TLS_SLOTS)
            return EINVAL_VALUE;
        if (!process_table_initialized)
            return ESRCH_VALUE;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(
            Scheduler::current_process_id());
        if (!process || process->state == State::Exited ||
            !process->user_mode || !process->untrusted_application)
        {
            restore_interrupts(interrupt_flags);
            return ESRCH_VALUE;
        }
        if ((process->allocated_tls_indexes & (1ULL << index)) == 0)
        {
            restore_interrupts(interrupt_flags);
            return EINVAL_VALUE;
        }
        const bool succeeded = Scheduler::set_current_tls_value(index, value);
        restore_interrupts(interrupt_flags);
        return succeeded ? 0 : ESRCH_VALUE;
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
        process_test_user_process_passed = false;
        process_test_user_fault_passed = false;
        process_test_user_process_info_valid = false;
        process_test_user_process_created = false;
        process_test_user_process_waited = false;
        process_test_user_process_exit_code = -1;
        process_test_user_pages_before = 0;
        process_test_user_pages_after = 0;
        process_test_ipc_delivered = false;
        process_test_ipc_sender_ran = false;
        process_test_user_ipc_passed = false;
        process_test_parent_fd = UINT32_MAX;
        process_test_fd_isolated = false;
        process_test_fd_round_trip = false;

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
                 process_test_fd_isolated && process_test_fd_round_trip &&
                 process_test_ipc_sender_ran && process_test_ipc_delivered &&
                 process_test_user_ipc_passed &&
                 process_test_exit_code == 0x1234 &&
                 process_test_user_process_passed &&
                 process_test_user_fault_passed;

        if (!passed)
        {
            Log::hex("Process self-test user created",
                     process_test_user_process_created ? 1 : 0);
            Log::hex("Process self-test user info valid",
                     process_test_user_process_info_valid ? 1 : 0);
            Log::hex("Process self-test user waited",
                     process_test_user_process_waited ? 1 : 0);
            Log::hex("Process self-test user exit code",
                     static_cast<uint32_t>(
                         process_test_user_process_exit_code));
            Log::hex("Process self-test user fault",
                     process_test_user_fault_passed ? 1 : 0);
            Log::hex("Process self-test pages before",
                     process_test_user_pages_before);
            Log::hex("Process self-test pages after",
                     process_test_user_pages_after);
            Log::hex("Process self-test fd isolation",
                     process_test_fd_isolated ? 1 : 0);
            Log::hex("Process self-test fd round trip",
                     process_test_fd_round_trip ? 1 : 0);
        }

        const uint64_t flags = save_and_disable_interrupts();
        bool all_processes_unused = true;
        for (size_t index = 0; index < MAX_PROCESSES; ++index)
        {
            all_processes_unused =
                processes[index].state == State::Unused && all_processes_unused;
            passed = processes[index].state == State::Unused && passed;
        }
        restore_interrupts(flags);
        const bool filesystem_reset = all_processes_unused && VFS::initialize();
        return passed && filesystem_reset;
    }

    /* ---- Phase 18: User threads, contexts, CRT locks, and AMD64 unwind ---- */
    static constexpr int32_t P18_EFAULT = -14;
    static constexpr int32_t P18_EACCES = -13;
    static constexpr int32_t P18_ENOSYS = -38;

    static bool user_read_cb(void* /*unused*/, uint64_t address,
                             void* output, size_t length)
    {
        return Memory::Virtual::copy_from_user(output, address, length);
    }

#if !defined(HEARTOS_SCHEDULER_HOST_TEST)
    static UserThreadSlot* lookup_thread_handle(ProcessControlBlock* process,
                                                uint32_t handle)
    {
        if (!process) return nullptr;
        if (handle == 0xFFFFFFFEu)
            return &process->thread_slots[0];
        if (handle < FIRST_THREAD_HANDLE ||
            handle - FIRST_THREAD_HANDLE >= MAX_PROCESS_THREADS)
            return nullptr;
        UserThreadSlot& slot = process->thread_slots[handle - FIRST_THREAD_HANDLE];
        return slot.used ? &slot : nullptr;
    }
#endif

    static int32_t map_win_priority(int32_t win_prio, int8_t* out_prio)
    {
        if (!out_prio) return EINVAL_VALUE;
        switch (win_prio)
        {
        case Win64::THREAD_PRIORITY_IDLE:
        case Win64::THREAD_PRIORITY_LOWEST:       *out_prio = -2; return 0;
        case Win64::THREAD_PRIORITY_BELOW_NORMAL: *out_prio = -1; return 0;
        case Win64::THREAD_PRIORITY_NORMAL:       *out_prio = 0;  return 0;
        case Win64::THREAD_PRIORITY_ABOVE_NORMAL: *out_prio = 1;  return 0;
        case Win64::THREAD_PRIORITY_HIGHEST:
        case Win64::THREAD_PRIORITY_TIME_CRITICAL:*out_prio = 2;  return 0;
        default: return EINVAL_VALUE;
        }
    }

    void set_process_exception_metadata(uint64_t process_id,
                                        uint64_t image_base,
                                        uint32_t image_size,
                                        uint32_t exception_rva,
                                        uint32_t exception_size)
    {
        if (!process_table_initialized || !process_id) return;
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        if (process)
        {
            process->pe_image_base = image_base;
            process->pe_image_size = image_size;
            process->pe_exception_rva = exception_rva;
            process->pe_exception_size = exception_size;
        }
        restore_interrupts(flags);
    }

    void set_process_peb_address(uint64_t process_id, uint64_t peb_va)
    {
        if (!process_table_initialized || !process_id) return;
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(process_id);
        if (process)
            process->peb_va = peb_va;
        restore_interrupts(flags);
    }

#if !defined(HEARTOS_SCHEDULER_HOST_TEST)
    static void user_thread_trampoline(void* raw_slot)
    {
        UserThreadSlot* const slot = static_cast<UserThreadSlot*>(raw_slot);
        if (!slot) Scheduler::exit_current_thread(USER_FAULT_EXIT_CODE);
        const uint64_t stack_top = slot->stack_base +
            USER_THREAD_STACK_PAGES * Memory::Virtual::PAGE_SIZE;
        Cpu::enter_user_mode(slot->entry, stack_top - 40);
        int32_t exit_code = 0;
        Scheduler::current_user_exit_code(&exit_code);
        Scheduler::exit_current_thread(exit_code);
    }
#endif

    int32_t create_user_thread(uint64_t entry, uint64_t argument,
                               uint64_t* out_handle, uint32_t* out_tid)
    {
        if (!entry || !out_handle || !out_tid) return EINVAL_VALUE;
        if (!process_table_initialized) return ESRCH_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)argument;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        if (!process || process->state == State::Exited || !process->user_mode)
        {
            restore_interrupts(flags);
            return ESRCH_VALUE;
        }
        size_t slot_index = MAX_PROCESS_THREADS;
        for (size_t i = 1; i < MAX_PROCESS_THREADS; ++i)
        {
            if (!process->thread_slots[i].used) { slot_index = i; break; }
        }
        if (slot_index == MAX_PROCESS_THREADS)
        {
            restore_interrupts(flags);
            return ENOMEM_VALUE;
        }

        constexpr uint64_t PAGE = Memory::Virtual::PAGE_SIZE;
        const uint64_t region_base = 0x5000000000ULL +
            (static_cast<uint64_t>(process->id & 0xFFULL) << 24) +
            (static_cast<uint64_t>(slot_index) << 16);
        const uint64_t stack_base = region_base;
        const uint64_t teb_va = region_base + (USER_THREAD_STACK_PAGES + 1) * PAGE;
        Memory::Virtual::AddressSpace as = {process->address_space_root};

        UserThreadSlot& slot = process->thread_slots[slot_index];
        slot = {};
        for (size_t p = 0; p < USER_THREAD_STACK_PAGES; ++p)
        {
            const uint64_t phys = Memory::Physical::allocate_page();
            if (!phys || !Memory::Virtual::map_user_page(
                    &as, stack_base + p * PAGE, phys,
                    Memory::Virtual::USER_PAGE_READ_WRITE))
            {
                if (phys) Memory::Physical::free_page(phys);
                for (size_t j = 0; j < p; ++j)
                {
                    Memory::Virtual::unmap_user_page(&as, stack_base + j * PAGE);
                    Memory::Physical::free_page(slot.stack_phys[j]);
                }
                slot = {};
                restore_interrupts(flags);
                return ENOMEM_VALUE;
            }
            slot.stack_phys[p] = phys;
        }
        const uint64_t teb_phys = Memory::Physical::allocate_page();
        if (!teb_phys || !Memory::Virtual::map_user_page(
                &as, teb_va, teb_phys, Memory::Virtual::USER_PAGE_READ_WRITE))
        {
            if (teb_phys) Memory::Physical::free_page(teb_phys);
            for (size_t j = 0; j < USER_THREAD_STACK_PAGES; ++j)
            {
                Memory::Virtual::unmap_user_page(&as, stack_base + j * PAGE);
                Memory::Physical::free_page(slot.stack_phys[j]);
            }
            slot = {};
            restore_interrupts(flags);
            return ENOMEM_VALUE;
        }

        uint8_t* const teb_ptr = Memory::phys_to_ptr(teb_phys);
        Win64::build_teb_page(teb_ptr, PAGE, teb_va, process->peb_va,
                              stack_base + USER_THREAD_STACK_PAGES * PAGE,
                              stack_base, process->id, 0, 0);
        slot.used = true;
        slot.is_main = false;
        slot.entry = entry;
        slot.argument = argument;
        slot.stack_base = stack_base;
        slot.teb_va = teb_va;
        slot.teb_phys = teb_phys;

        uint64_t tid = 0;
        if (!Scheduler::create_kernel_thread_in_address_space(
                user_thread_trampoline, &slot, process->id,
                process->address_space_root, &tid, true, teb_va))
        {
            Memory::Virtual::unmap_user_page(&as, teb_va);
            Memory::Physical::free_page(teb_phys);
            for (size_t j = 0; j < USER_THREAD_STACK_PAGES; ++j)
            {
                Memory::Virtual::unmap_user_page(&as, stack_base + j * PAGE);
                Memory::Physical::free_page(slot.stack_phys[j]);
            }
            slot = {};
            restore_interrupts(flags);
            return ENOMEM_VALUE;
        }
        slot.thread_id = tid;
        Win64::write_u64(teb_ptr, Win64::TEB_CLIENT_TID_OFFSET, tid);
        *out_handle = FIRST_THREAD_HANDLE + static_cast<uint64_t>(slot_index);
        *out_tid = static_cast<uint32_t>(tid);
        restore_interrupts(flags);
        return 0;
#endif
    }

    [[noreturn]] void exit_user_thread(int32_t exit_code)
    {
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)exit_code;
        for (;;) {}
#else
        Scheduler::record_current_user_exit(exit_code);
        Scheduler::exit_current_thread(exit_code);
#endif
    }

    int32_t get_exit_code_thread(uint32_t handle, uint32_t* out_code)
    {
        if (!out_code) return EINVAL_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)handle;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        UserThreadSlot* const slot = lookup_thread_handle(process, handle);
        if (!slot) { restore_interrupts(flags); return EBADF_VALUE; }
        const uint64_t tid = (handle == 0xFFFFFFFEu) ? Scheduler::current_thread_id() : slot->thread_id;
        int32_t code = 0;
        bool exited = false;
        const bool ok = Scheduler::get_thread_exit_code(tid, process->id, &code, &exited);
        restore_interrupts(flags);
        if (!ok) return EBADF_VALUE;
        *out_code = exited ? static_cast<uint32_t>(code) : 259u;
        return 0;
#endif
    }

    int32_t suspend_user_thread(uint32_t handle, uint32_t* out_prev_count)
    {
        if (!out_prev_count) return EINVAL_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)handle;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        UserThreadSlot* const slot = lookup_thread_handle(process, handle);
        if (!slot) { restore_interrupts(flags); return EBADF_VALUE; }
        const uint64_t tid = (handle == 0xFFFFFFFEu) ? Scheduler::current_thread_id() : slot->thread_id;
        const bool ok = Scheduler::suspend_thread(tid, process->id, out_prev_count);
        restore_interrupts(flags);
        return ok ? 0 : EINVAL_VALUE;
#endif
    }

    int32_t resume_user_thread(uint32_t handle, uint32_t* out_prev_count)
    {
        if (!out_prev_count) return EINVAL_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)handle;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        UserThreadSlot* const slot = lookup_thread_handle(process, handle);
        if (!slot) { restore_interrupts(flags); return EBADF_VALUE; }
        const uint64_t tid = (handle == 0xFFFFFFFEu) ? Scheduler::current_thread_id() : slot->thread_id;
        const bool ok = Scheduler::resume_thread(tid, process->id, out_prev_count);
        restore_interrupts(flags);
        return ok ? 0 : EINVAL_VALUE;
#endif
    }

    int32_t set_user_thread_priority(uint32_t handle, int32_t win_priority)
    {
        int8_t mapped = 0;
        if (map_win_priority(win_priority, &mapped) != 0)
            return EINVAL_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)handle;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        UserThreadSlot* const slot = lookup_thread_handle(process, handle);
        if (!slot) { restore_interrupts(flags); return EBADF_VALUE; }
        const uint64_t tid = (handle == 0xFFFFFFFEu) ? Scheduler::current_thread_id() : slot->thread_id;
        const bool ok = Scheduler::set_thread_priority(tid, process->id, mapped);
        restore_interrupts(flags);
        return ok ? 0 : EINVAL_VALUE;
#endif
    }

    int32_t get_user_thread_context(uint32_t handle, uint64_t user_ctx_ptr)
    {
        Win64::Context64 ctx{};
        if (!Memory::Virtual::copy_from_user(&ctx, user_ctx_ptr, sizeof(ctx)))
            return P18_EFAULT;
        if ((ctx.context_flags & Win64::CONTEXT_AMD64) == 0 ||
            (ctx.context_flags & ~Win64::CONTEXT_SUPPORTED_GET) != 0)
            return EINVAL_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)handle;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        UserThreadSlot* const slot = lookup_thread_handle(process, handle);
        if (!slot) { restore_interrupts(flags); return EBADF_VALUE; }
        const uint64_t tid = (handle == 0xFFFFFFFEu) ? Scheduler::current_thread_id() : slot->thread_id;
        Scheduler::SavedUserRegs regs{};
        const bool ok = Scheduler::get_thread_user_regs(tid, process->id, &regs);
        restore_interrupts(flags);
        if (!ok) return EINVAL_VALUE;

        const uint32_t req = ctx.context_flags;
        ctx = {};
        ctx.context_flags = req;
        if (req & Win64::CONTEXT_CONTROL)
        {
            ctx.seg_cs = regs.cs;
            ctx.seg_ss = regs.ss;
            ctx.eflags = static_cast<uint32_t>(regs.rflags);
            ctx.rsp = regs.rsp;
            ctx.rip = regs.rip;
        }
        if (req & Win64::CONTEXT_INTEGER)
        {
            ctx.rax = regs.rax; ctx.rbx = regs.rbx; ctx.rcx = regs.rcx; ctx.rdx = regs.rdx;
            ctx.rbp = regs.rbp; ctx.rsi = regs.rsi; ctx.rdi = regs.rdi;
            ctx.r8 = regs.r8;   ctx.r9 = regs.r9;   ctx.r10 = regs.r10; ctx.r11 = regs.r11;
            ctx.r12 = regs.r12; ctx.r13 = regs.r13; ctx.r14 = regs.r14; ctx.r15 = regs.r15;
        }
        return Memory::Virtual::copy_to_user(user_ctx_ptr, &ctx, sizeof(ctx))
            ? 0 : P18_EFAULT;
#endif
    }

    int32_t set_user_thread_context(uint32_t handle, uint64_t user_ctx_ptr)
    {
        Win64::Context64 ctx{};
        if (!Memory::Virtual::copy_from_user(&ctx, user_ctx_ptr, sizeof(ctx)))
            return P18_EFAULT;
        if ((ctx.context_flags & Win64::CONTEXT_AMD64) == 0 ||
            (ctx.context_flags & ~Win64::CONTEXT_SUPPORTED_SET) != 0)
            return EINVAL_VALUE;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
        (void)handle;
        return P18_ENOSYS;
#else
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        UserThreadSlot* const slot = lookup_thread_handle(process, handle);
        if (!slot) { restore_interrupts(flags); return EBADF_VALUE; }
        const uint64_t tid = (handle == 0xFFFFFFFEu) ? Scheduler::current_thread_id() : slot->thread_id;
        Scheduler::SavedUserRegs regs{};
        if (!Scheduler::get_thread_user_regs(tid, process->id, &regs))
        {
            restore_interrupts(flags);
            return EINVAL_VALUE;
        }
        if (ctx.context_flags & Win64::CONTEXT_CONTROL)
        {
            if (ctx.rip >= 0x0000800000000000ULL || ctx.rsp >= 0x0000800000000000ULL)
            {
                restore_interrupts(flags);
                return EINVAL_VALUE;
            }
            regs.rip = ctx.rip;
            regs.rsp = ctx.rsp;
            regs.rflags = (regs.rflags & ~Win64::USER_MODIFIABLE_RFLAGS_MASK) |
                          (static_cast<uint64_t>(ctx.eflags) & Win64::USER_MODIFIABLE_RFLAGS_MASK);
        }
        if (ctx.context_flags & Win64::CONTEXT_INTEGER)
        {
            regs.rax = ctx.rax; regs.rbx = ctx.rbx; regs.rcx = ctx.rcx; regs.rdx = ctx.rdx;
            regs.rbp = ctx.rbp; regs.rsi = ctx.rsi; regs.rdi = ctx.rdi;
            regs.r8 = ctx.r8;   regs.r9 = ctx.r9;   regs.r10 = ctx.r10; regs.r11 = ctx.r11;
            regs.r12 = ctx.r12; regs.r13 = ctx.r13; regs.r14 = ctx.r14; regs.r15 = ctx.r15;
        }
        const bool ok = Scheduler::set_thread_user_regs(tid, process->id, regs);
        restore_interrupts(flags);
        return ok ? 0 : EINVAL_VALUE;
#endif
    }

    int32_t crt_lock(int32_t lock_num)
    {
        if (lock_num < 0 || static_cast<size_t>(lock_num) >= MAX_CRT_LOCKS)
            return EINVAL_VALUE;
        const uint64_t tid = Scheduler::current_thread_id();
        for (;;)
        {
            const uint64_t flags = save_and_disable_interrupts();
            ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
            if (!process || process->state == State::Exited)
            {
                restore_interrupts(flags);
                return ESRCH_VALUE;
            }
            uint64_t& owner = process->crt_lock_owner[lock_num];
            uint32_t& depth = process->crt_lock_depth[lock_num];
            if (owner == 0 || owner == tid)
            {
                owner = tid;
                if (depth < UINT32_MAX) ++depth;
                restore_interrupts(flags);
                return 0;
            }
            restore_interrupts(flags);
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
            return -16; /* EBUSY in single-thread host test harness */
#else
            Scheduler::yield();
#endif
        }
    }

    int32_t crt_unlock(int32_t lock_num)
    {
        if (lock_num < 0 || static_cast<size_t>(lock_num) >= MAX_CRT_LOCKS)
            return EINVAL_VALUE;
        const uint64_t tid = Scheduler::current_thread_id();
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(flags);
            return ESRCH_VALUE;
        }
        uint64_t& owner = process->crt_lock_owner[lock_num];
        uint32_t& depth = process->crt_lock_depth[lock_num];
        if (owner != tid || depth == 0)
        {
            restore_interrupts(flags);
            return P18_EACCES;
        }
        if (--depth == 0)
            owner = 0;
        restore_interrupts(flags);
        return 0;
    }

    int32_t rtl_lookup_function_entry(uint64_t control_pc,
                                      uint64_t* out_image_base,
                                      uint64_t out_rf_ptr)
    {
        if (!out_image_base || !out_rf_ptr) return EINVAL_VALUE;
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(flags);
            return ESRCH_VALUE;
        }
        const uint64_t img_base = process->pe_image_base;
        const uint32_t img_size = process->pe_image_size;
        const uint32_t exc_rva = process->pe_exception_rva;
        const uint32_t exc_size = process->pe_exception_size;
        Win64::Unwind::DynamicFunctionTable dyn[Win64::Unwind::MAX_DYNAMIC_FUNCTION_TABLES];
        for (size_t i = 0; i < Win64::Unwind::MAX_DYNAMIC_FUNCTION_TABLES; ++i)
            dyn[i] = process->dynamic_tables[i];
        restore_interrupts(flags);

        Win64::RuntimeFunction64 rf{};
        if (img_base && exc_rva && exc_size >= sizeof(rf))
        {
            const uint32_t count = exc_size / sizeof(rf);
            if (Win64::Unwind::lookup_function_in_table(
                    control_pc, img_base, img_base + exc_rva, count, img_size,
                    user_read_cb, nullptr, &rf))
            {
                *out_image_base = img_base;
                return Memory::Virtual::copy_to_user(out_rf_ptr, &rf, sizeof(rf))
                    ? 0 : P18_EFAULT;
            }
        }
        for (size_t i = 0; i < Win64::Unwind::MAX_DYNAMIC_FUNCTION_TABLES; ++i)
        {
            if (!dyn[i].used) continue;
            if (Win64::Unwind::lookup_function_in_table(
                    control_pc, dyn[i].base_address, dyn[i].entries_va,
                    dyn[i].entry_count, 0x10000000ULL,
                    user_read_cb, nullptr, &rf))
            {
                *out_image_base = dyn[i].base_address;
                return Memory::Virtual::copy_to_user(out_rf_ptr, &rf, sizeof(rf))
                    ? 0 : P18_EFAULT;
            }
        }
        return ENOENT_VALUE;
    }

    int32_t rtl_add_function_table(uint64_t table_va, uint32_t entry_count,
                                   uint64_t base_address)
    {
        if (!table_va || !base_address || entry_count == 0 ||
            entry_count > Win64::Unwind::MAX_PDATA_ENTRIES)
            return EINVAL_VALUE;
        const size_t bytes = static_cast<size_t>(entry_count) * sizeof(Win64::RuntimeFunction64);
        if (!Memory::Virtual::user_range_readable(table_va, bytes))
            return P18_EFAULT;
        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        if (!process || process->state == State::Exited)
        {
            restore_interrupts(flags);
            return ESRCH_VALUE;
        }
        for (size_t i = 0; i < Win64::Unwind::MAX_DYNAMIC_FUNCTION_TABLES; ++i)
        {
            if (!process->dynamic_tables[i].used)
            {
                process->dynamic_tables[i] = {true, base_address, table_va, entry_count};
                restore_interrupts(flags);
                return 0;
            }
        }
        restore_interrupts(flags);
        return ENOMEM_VALUE;
    }

    int32_t rtl_virtual_unwind(uint32_t handler_type, uint64_t image_base,
                               uint64_t control_pc, uint64_t entry_va,
                               uint64_t ctx_va, uint64_t out_triple_va)
    {
        Win64::RuntimeFunction64 rf{};
        Win64::Context64 ctx{};
        if (!Memory::Virtual::copy_from_user(&rf, entry_va, sizeof(rf)) ||
            !Memory::Virtual::copy_from_user(&ctx, ctx_va, sizeof(ctx)))
            return P18_EFAULT;

        const uint64_t flags = save_and_disable_interrupts();
        ProcessControlBlock* const process = find_process(Scheduler::current_process_id());
        const uint64_t img_size = (process && process->pe_image_base == image_base)
            ? static_cast<uint64_t>(process->pe_image_size)
            : 0x10000000ULL;
        restore_interrupts(flags);

        uint64_t out[3] = {0, 0, 0};
        if (!Win64::Unwind::virtual_unwind(
                static_cast<uint8_t>(handler_type), image_base, img_size,
                control_pc, rf, &ctx, user_read_cb, nullptr,
                &out[0], &out[1], &out[2]))
            return EINVAL_VALUE;

        if (!Memory::Virtual::copy_to_user(ctx_va, &ctx, sizeof(ctx)) ||
            !Memory::Virtual::copy_to_user(out_triple_va, out, sizeof(out)))
            return P18_EFAULT;
        return 0;
    }
}
