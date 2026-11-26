#pragma once

#include <stddef.h>
#include <stdint.h>
#include "../../include/heartos_ipc.h"

namespace IPC { using Message = HeartOSIPCMessage; }

namespace Memory { namespace Virtual { struct AddressSpace; } }

namespace Process
{
    constexpr size_t MAX_PROCESSES = 16;

    enum class State : uint8_t
    {
        Unused,
        Starting,
        Ready,
        Running,
        Blocked,
        Exited
    };

    using Entry = int32_t (*)(void* argument);

    struct ProcessInfo
    {
        uint64_t id;
        uint64_t parent_id;
        uint64_t main_thread_id;
        uint64_t address_space_root;
        State state;
        int32_t exit_code;
    };

    bool initialize();
    /* Clones the active kernel mappings; requires virtual memory initialized. */
    bool create_kernel_process(Entry entry, void* argument,
                              uint64_t* process_id);
    /* Launches mapped ring-3 code. Success transfers address-space ownership. */
    bool create_user_process(Memory::Virtual::AddressSpace* address_space,
                             uint64_t user_entry, uint64_t user_stack_top,
                             uint64_t* process_id);
    bool wait_for_process(uint64_t process_id, int32_t* exit_code = nullptr);
    bool get_info(uint64_t process_id, ProcessInfo* info);
    /* Nonblocking; sender ID is taken from the currently running process. */
    bool send_message(uint64_t recipient_id, const IPC::Message* message);
    /* Receives only from the current process's mailbox. */
    bool receive_message(IPC::Message* message);
    uint64_t current_id();
    bool self_test();
}
