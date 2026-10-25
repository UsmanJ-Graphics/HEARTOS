#pragma once

#include <stddef.h>
#include <stdint.h>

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
    bool wait_for_process(uint64_t process_id, int32_t* exit_code = nullptr);
    bool get_info(uint64_t process_id, ProcessInfo* info);
    uint64_t current_id();
    bool self_test();
}
