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

    /* Single-core thread mutex; do not acquire it from an ISR or another CPU. */
    struct Mutex
    {
        bool locked;
        uint64_t owner_id;
    };

    /* Zero-initialize each TCB before setting its id and state. */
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
        ThreadControlBlock* next_waiting;
        bool in_ready_queue;
    };

    bool initialize();
    bool enqueue_ready(ThreadControlBlock* thread);
    ThreadControlBlock* dequeue_ready();
    uint64_t ready_count();
    /* Call from kernel thread context or before scheduling starts, never an ISR. */
    bool create_kernel_thread(ThreadEntry entry, void* argument);
    void yield();
    bool block_current();
    bool block_current_if(bool (*should_block)());
    bool wake_one_blocked();
    void on_timer_tick();
    bool run_until_idle();
    [[noreturn]] void run_forever();
    void mutex_initialize(Mutex* mutex);
    bool mutex_lock(Mutex* mutex);
    bool mutex_unlock(Mutex* mutex);

    /* Queue and cooperative context-switch checks used during kernel startup. */
    bool self_test();
    bool context_switch_self_test();
    bool blocking_self_test();
    bool runtime_thread_self_test();
    bool timer_preemption_self_test();
}
