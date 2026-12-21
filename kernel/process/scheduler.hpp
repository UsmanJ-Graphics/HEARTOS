#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Scheduler
{
    constexpr size_t MAX_READY_THREADS = 32;
    constexpr size_t MAX_KERNEL_THREADS = MAX_READY_THREADS - 1;
    constexpr size_t MAX_THREAD_TLS_SLOTS = 64;

    enum class ThreadState : uint8_t
    {
        Unused,
        Ready,
        Running,
        Blocked,
        Exited
    };

    enum class WaitKind : uint8_t
    {
        None,
        Generic,
        Join
    };

    using ThreadEntry = void (*)(void* argument);

    /* Single-core thread mutex; do not acquire it from an ISR or another CPU. */
    struct Mutex
    {
        bool locked;
        uint64_t owner_id;
    };

    struct UserModeContext
    {
        uintptr_t kernel_rsp;
        uint64_t kernel_rflags;
        uint64_t rbx;
        uint64_t rbp;
        uint64_t r12;
        uint64_t r13;
        uint64_t r14;
        uint64_t r15;
    };

    static_assert(offsetof(UserModeContext, kernel_rsp) == 0 &&
                  offsetof(UserModeContext, kernel_rflags) == 8 &&
                  offsetof(UserModeContext, rbx) == 16 &&
                  offsetof(UserModeContext, r15) == 56,
                  "Assembly UserModeContext offsets changed");

    struct SavedUserRegs
    {
        uint64_t rax, rbx, rcx, rdx;
        uint64_t rbp, rsi, rdi;
        uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
        uint64_t rip, rflags, rsp;
        uint16_t cs, ss;
        bool valid;
    };

    /* Zero-initialize each TCB before setting its id and state. */
    struct ThreadControlBlock
    {
        uint64_t id;
        uint64_t process_id;
        uint32_t last_error;
        uint64_t user_gs_base;
        uint64_t tls_values[MAX_THREAD_TLS_SLOTS];
        uint32_t suspend_count;
        int8_t priority;
        bool suspended;
        SavedUserRegs saved_user_regs;
        ThreadState state;
        WaitKind wait_kind;
        int32_t exit_code;
        uintptr_t stack_base;
        size_t stack_size;
        uintptr_t privilege_stack_base;
        size_t privilege_stack_size;
        uintptr_t saved_stack_pointer;
        /* Physical CR3 root; each context switch activates its thread's root. */
        uint64_t address_space_root;
        bool user_exit_called;
        int32_t user_exit_code;
        ThreadEntry entry;
        void* argument;
        ThreadControlBlock* next_ready;
        ThreadControlBlock* next_waiting;
        ThreadControlBlock* join_waiter;
        bool in_ready_queue;
        bool joinable;
        bool join_claimed;
        UserModeContext user_mode_context;
    };

    bool initialize();
    bool enqueue_ready(ThreadControlBlock* thread);
    ThreadControlBlock* dequeue_ready();
    uint64_t ready_count();
    /* Creates a system thread in process 0; never call from an ISR. */
    bool create_kernel_thread(ThreadEntry entry, void* argument,
                              uint64_t* thread_id = nullptr,
                              bool joinable = false);
    bool create_kernel_thread_for_process(ThreadEntry entry, void* argument,
                                         uint64_t process_id,
                                         uint64_t* thread_id = nullptr,
                                         bool joinable = false);
    /* Creates a kernel-mode thread using an already-created address space. */
    bool create_kernel_thread_in_address_space(
        ThreadEntry entry, void* argument, uint64_t process_id,
        uint64_t address_space_root, uint64_t* thread_id = nullptr,
        bool joinable = false, uint64_t user_gs_base = 0);
    uint64_t current_process_id();
    uint64_t current_thread_id();
    uint32_t current_last_error();
    void set_current_last_error(uint32_t error);
    bool current_tls_value(uint32_t index, uint64_t* value);
    bool set_current_tls_value(uint32_t index, uint64_t value);
    void clear_current_tls_values();
    /* True only while the bootstrap scheduler context is waiting in HLT. */
    bool is_idle();
    bool get_thread_state(uint64_t thread_id, ThreadState* state,
                          uint64_t* process_id = nullptr);
    bool get_thread_exit_code(uint64_t thread_id, uint64_t owner_process_id,
                              int32_t* exit_code, bool* exited);
    bool suspend_thread(uint64_t thread_id, uint64_t owner_process_id,
                        uint32_t* prev_count);
    bool resume_thread(uint64_t thread_id, uint64_t owner_process_id,
                       uint32_t* prev_count);
    bool set_thread_priority(uint64_t thread_id, uint64_t owner_process_id,
                             int8_t priority);
    bool get_thread_priority(uint64_t thread_id, uint64_t owner_process_id,
                             int8_t* priority);
    void record_current_user_regs(const SavedUserRegs& regs);
    bool get_thread_user_regs(uint64_t thread_id, uint64_t owner_process_id,
                              SavedUserRegs* out_regs);
    bool set_thread_user_regs(uint64_t thread_id, uint64_t owner_process_id,
                              const SavedUserRegs& regs);
    void terminate_process_threads(uint64_t process_id, uint64_t except_thread_id,
                                   int32_t exit_code);
    /* Returns zero for the bootstrap scheduler context. */
    uintptr_t current_privilege_stack_top();
    UserModeContext* current_user_mode_context();
    bool record_current_user_exit(int32_t exit_code);
    bool current_user_exit_code(int32_t* exit_code);
    /* Joinable threads must be joined once to release their TCB and stack. */
    bool join_kernel_thread(uint64_t thread_id, int32_t* exit_code = nullptr);
    [[noreturn]] void exit_current_thread(int32_t exit_code);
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
    bool address_space_switch_self_test();
    bool blocking_self_test();
    bool runtime_thread_self_test();
    bool thread_join_self_test();
    bool timer_preemption_self_test();
}
