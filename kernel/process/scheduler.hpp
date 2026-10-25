#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Scheduler
{
    constexpr size_t MAX_READY_THREADS = 32;
    constexpr size_t MAX_KERNEL_THREADS = MAX_READY_THREADS - 1;

    enum class ThreadState : uint8_t
    {
        Unused,
        Ready,
        Running,
        Blocked,
        Exited
    };

    using ThreadEntry = void (*)(void* argument);

    /* Zero-initialize each TCB before setting its id and state. */
    /* Context switching will use the saved stack fields in a later step. */
    struct ThreadControlBlock
    {
        uint64_t id;
        ThreadState state;
        uintptr_t stack_base;
        size_t stack_size;
        uintptr_t saved_stack_pointer;
        ThreadEntry entry;
        void* argument;
        ThreadControlBlock* next_ready;
        bool in_ready_queue;
    };

    bool initialize();
    bool enqueue_ready(ThreadControlBlock* thread);
    ThreadControlBlock* dequeue_ready();
    uint64_t ready_count();
    bool create_kernel_thread(ThreadEntry entry, void* argument);
    void yield();
    bool run_until_idle();

    /* Queue and cooperative context-switch checks used during kernel startup. */
    bool self_test();
    bool context_switch_self_test();
}
