#include "scheduler.hpp"

#include "../memory/heap.hpp"
#include "../memory/virtual.hpp"
#include "../cpu/segments.hpp"
#include "../interrupts/interrupts.hpp"
#include "../core/logger.hpp"

extern "C" void __attribute__((sysv_abi)) heartos_context_switch(
    uintptr_t* previous_stack_pointer,
    uintptr_t next_stack_pointer);
extern "C" [[noreturn]] void __attribute__((sysv_abi))
    heartos_thread_trampoline();

namespace
{
    constexpr size_t KERNEL_THREAD_STACK_SIZE = 3072;
    /* Keep syscall/exception frames away from small general thread stacks. */
    constexpr size_t THREAD_PRIVILEGE_STACK_SIZE = 65536;
    constexpr size_t THREAD_PRIVILEGE_STACK_GUARD_SIZE = 64;
    constexpr uint8_t THREAD_PRIVILEGE_STACK_GUARD_BYTE = 0xA5;
    alignas(16) uint8_t privilege_stacks[Scheduler::MAX_KERNEL_THREADS]
                                         [THREAD_PRIVILEGE_STACK_SIZE];

    struct ReadyQueue
    {
        Scheduler::ThreadControlBlock* head;
        Scheduler::ThreadControlBlock* tail;
        uint64_t count;
        bool initialized;
    };

    ReadyQueue ready_queue;
    Scheduler::ThreadControlBlock* blocked_head = nullptr;
    Scheduler::ThreadControlBlock* blocked_tail = nullptr;
    Scheduler::ThreadControlBlock thread_pool[Scheduler::MAX_KERNEL_THREADS];
    Scheduler::ThreadControlBlock* current_thread = nullptr;
    uint64_t next_thread_id = 1;
    volatile uint64_t scheduler_tick_count = 0;
    uint32_t quantum_ticks = 0;
    volatile bool idle_halt_active = false;

    static void initialize_privilege_stack_guard(size_t thread_index)
    {
        for (size_t index = 0; index < THREAD_PRIVILEGE_STACK_GUARD_SIZE;
             ++index)
        {
            privilege_stacks[thread_index][index] =
                THREAD_PRIVILEGE_STACK_GUARD_BYTE;
        }
    }

    static bool privilege_stack_guard_intact(
        const Scheduler::ThreadControlBlock* thread)
    {
        if (!thread || !thread->privilege_stack_base)
            return true;
        const uintptr_t base = reinterpret_cast<uintptr_t>(privilege_stacks);
        const uintptr_t address = thread->privilege_stack_base;
        const uintptr_t bytes = sizeof(privilege_stacks);
        if (address < base || address - base >= bytes ||
            (address - base) % THREAD_PRIVILEGE_STACK_SIZE != 0)
            return false;
        const size_t thread_index = static_cast<size_t>(
            (address - base) / THREAD_PRIVILEGE_STACK_SIZE);
        const volatile uint8_t* const guard = privilege_stacks[thread_index];
        for (size_t index = 0; index < THREAD_PRIVILEGE_STACK_GUARD_SIZE;
             ++index)
        {
            if (guard[index] != THREAD_PRIVILEGE_STACK_GUARD_BYTE)
                return false;
        }
        return true;
    }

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

    static void clear_thread(Scheduler::ThreadControlBlock* thread)
    {
        thread->id = 0;
        thread->process_id = 0;
        thread->last_error = 0;
        thread->state = Scheduler::ThreadState::Unused;
        thread->wait_kind = Scheduler::WaitKind::None;
        thread->exit_code = 0;
        thread->stack_base = 0;
        thread->stack_size = 0;
        thread->privilege_stack_base = 0;
        thread->privilege_stack_size = 0;
        thread->saved_stack_pointer = 0;
        thread->address_space_root = 0;
        thread->user_exit_called = false;
        thread->user_exit_code = 0;
        thread->entry = nullptr;
        thread->argument = nullptr;
        thread->next_ready = nullptr;
        thread->next_waiting = nullptr;
        thread->join_waiter = nullptr;
        thread->in_ready_queue = false;
        thread->joinable = false;
        thread->join_claimed = false;
        thread->user_mode_context = {};
    }

    static bool enqueue(ReadyQueue& queue,
                        Scheduler::ThreadControlBlock* thread)
    {
        if (!queue.initialized || !thread ||
            thread->state != Scheduler::ThreadState::Ready ||
            thread->in_ready_queue || thread->next_ready ||
            queue.count >= Scheduler::MAX_READY_THREADS)
        {
            return false;
        }

        thread->next_ready = nullptr;
        thread->in_ready_queue = true;
        if (queue.tail)
            queue.tail->next_ready = thread;
        else
            queue.head = thread;
        queue.tail = thread;
        ++queue.count;
        return true;
    }

    static Scheduler::ThreadControlBlock* dequeue(ReadyQueue& queue)
    {
        if (!queue.initialized || !queue.head)
            return nullptr;

        Scheduler::ThreadControlBlock* const thread = queue.head;
        queue.head = thread->next_ready;
        if (!queue.head)
            queue.tail = nullptr;

        thread->next_ready = nullptr;
        thread->in_ready_queue = false;
        --queue.count;
        return thread;
    }

    static void append_blocked(Scheduler::ThreadControlBlock* thread)
    {
        thread->next_waiting = nullptr;
        if (blocked_tail)
            blocked_tail->next_waiting = thread;
        else
            blocked_head = thread;
        blocked_tail = thread;
    }

    static bool remove_blocked(Scheduler::ThreadControlBlock* thread)
    {
        Scheduler::ThreadControlBlock* previous = nullptr;
        Scheduler::ThreadControlBlock* current = blocked_head;
        while (current && current != thread)
        {
            previous = current;
            current = current->next_waiting;
        }
        if (!current)
            return false;

        if (previous)
            previous->next_waiting = current->next_waiting;
        else
            blocked_head = current->next_waiting;
        if (blocked_tail == current)
            blocked_tail = previous;
        current->next_waiting = nullptr;
        return true;
    }

    static bool initialize_thread_stack(
        Scheduler::ThreadControlBlock* thread)
    {
        if (!thread || !thread->stack_base ||
            thread->stack_size < 8 * sizeof(uintptr_t) ||
            thread->stack_base > UINTPTR_MAX - thread->stack_size)
        {
            return false;
        }

        const uintptr_t stack_end =
            (thread->stack_base + thread->stack_size) &
            ~static_cast<uintptr_t>(0xF);
        if (stack_end < thread->stack_base + 8 * sizeof(uintptr_t))
            return false;

        /* Six saved registers, a trampoline address, and 8-byte stack padding. */
        uintptr_t* const frame = reinterpret_cast<uintptr_t*>(
            stack_end - 8 * sizeof(uintptr_t));
        for (size_t index = 0; index < 6; ++index)
            frame[index] = 0;
        frame[6] = reinterpret_cast<uintptr_t>(&heartos_thread_trampoline);
        frame[7] = 0;
        thread->saved_stack_pointer = reinterpret_cast<uintptr_t>(frame);
        return true;
    }

    static bool release_thread_stacks(
        Scheduler::ThreadControlBlock* thread)
    {
        if (!thread)
            return false;
        if (thread->stack_base)
        {
            if (!Memory::Heap::free(
                    reinterpret_cast<void*>(thread->stack_base)))
            {
                return false;
            }
            thread->stack_base = 0;
            thread->stack_size = 0;
            thread->saved_stack_pointer = 0;
        }
        /* Privilege stacks are fixed per TCB slot and live in kernel BSS. */
        thread->privilege_stack_base = 0;
        thread->privilege_stack_size = 0;
        return true;
    }

    static bool cleanup_thread_pool()
    {
        while (dequeue(ready_queue))
        {
        }

        bool succeeded = true;
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            Scheduler::ThreadControlBlock* const thread = &thread_pool[index];
            if (thread->state == Scheduler::ThreadState::Unused)
                continue;

            if (thread->in_ready_queue)
            {
                succeeded = false;
                continue;
            }
            if (thread->state == Scheduler::ThreadState::Blocked ||
                thread->next_waiting)
            {
                succeeded = false;
                continue;
            }
            if (!release_thread_stacks(thread))
            {
                succeeded = false;
                continue;
            }
            clear_thread(thread);
        }
        return succeeded && ready_queue.count == 0;
    }

    static void switch_context(Scheduler::ThreadControlBlock* previous,
                               Scheduler::ThreadControlBlock* next)
    {
        if (!previous || !next || !next->address_space_root)
        {
            for (;;)
                __asm__ __volatile__("cli; hlt");
        }

        uint64_t next_privilege_stack_top = 0;
        if (next->privilege_stack_base && next->privilege_stack_size &&
            next->privilege_stack_base <=
                UINTPTR_MAX - next->privilege_stack_size)
        {
            next_privilege_stack_top =
                (next->privilege_stack_base + next->privilege_stack_size) &
                ~static_cast<uintptr_t>(0xFULL);
        }
        if (!Cpu::set_kernel_stack_top(next_privilege_stack_top))
        {
            for (;;)
                __asm__ __volatile__("cli; hlt");
        }

        if (Memory::Virtual::active_root() != next->address_space_root)
        {
            const Memory::Virtual::AddressSpace target = {
                next->address_space_root
            };
            if (!Memory::Virtual::activate_address_space(&target))
            {
                /* Switching stacks under the wrong CR3 would corrupt state. */
                for (;;)
                    __asm__ __volatile__("cli; hlt");
            }
        }

        heartos_context_switch(&previous->saved_stack_pointer,
                               next->saved_stack_pointer);
    }

    static void reap_exited_threads()
    {
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            Scheduler::ThreadControlBlock* const thread = &thread_pool[index];
            if (thread == current_thread ||
                thread->state != Scheduler::ThreadState::Exited ||
                thread->joinable || thread->join_claimed ||
                thread->in_ready_queue || thread->next_ready ||
                thread->next_waiting)
            {
                continue;
            }

            if (release_thread_stacks(thread))
            {
                clear_thread(thread);
            }
        }
    }
}

namespace
{
    volatile uint64_t context_test_order[6];
    volatile uint64_t context_test_order_count;
    volatile uint64_t context_test_shared_value;
    volatile bool context_test_mutex_valid;
    Scheduler::Mutex context_test_mutex;
    uint64_t context_test_thread_a_id = 1;
    uint64_t context_test_thread_b_id = 2;
    volatile bool preempt_test_a_started;
    volatile bool preempt_test_b_started;
    volatile bool preempt_test_a_saw_b;
    volatile bool preempt_test_b_saw_a;
    volatile bool block_test_waiter_started;
    volatile bool block_test_waiter_resumed;
    volatile bool block_test_waker_ran;
    volatile bool runtime_test_parent_started;
    volatile uint64_t runtime_test_child_count;
    volatile bool runtime_test_spawn_succeeded;
    volatile bool join_test_parent_started;
    volatile bool join_test_child_ran;
    volatile bool join_test_succeeded;
    volatile bool join_test_duplicate_rejected;
    volatile bool join_test_unrelated_wake_ignored;
    volatile int32_t join_test_exit_code;
    struct AddressSpaceSwitchTestContext
    {
        uint64_t root;
        uint64_t switches;
    } address_space_switch_contexts[2];
    volatile bool address_space_switch_test_valid;

    constexpr uint64_t RUNTIME_TEST_CHILD_COUNT =
        Scheduler::MAX_KERNEL_THREADS;

    static void runtime_test_child(void*)
    {
        ++runtime_test_child_count;
    }

    static void runtime_test_parent(void*)
    {
        runtime_test_parent_started = true;
        runtime_test_spawn_succeeded = true;
        for (uint64_t index = 0; index < RUNTIME_TEST_CHILD_COUNT; ++index)
        {
            if (!Scheduler::create_kernel_thread(runtime_test_child, nullptr))
            {
                runtime_test_spawn_succeeded = false;
                return;
            }

            Scheduler::yield();
            if (runtime_test_child_count != index + 1)
            {
                runtime_test_spawn_succeeded = false;
                return;
            }
        }
    }

    static void join_test_child(void*)
    {
        join_test_child_ran = true;
        join_test_unrelated_wake_ignored =
            !Scheduler::wake_one_blocked();
        Scheduler::exit_current_thread(0x42);
    }

    static void join_test_parent(void*)
    {
        join_test_parent_started = true;
        uint64_t child_id = 0;
        if (!Scheduler::create_kernel_thread(join_test_child, nullptr,
                                             &child_id, true))
        {
            return;
        }

        int32_t exit_code = 0;
        join_test_succeeded = Scheduler::join_kernel_thread(child_id,
                                                            &exit_code);
        join_test_exit_code = exit_code;
        join_test_duplicate_rejected = join_test_succeeded &&
            !Scheduler::join_kernel_thread(child_id, nullptr);
    }

    static void preempt_test_thread_a(void*)
    {
        const uint64_t start_tick = scheduler_tick_count;
        preempt_test_a_started = true;
        uint64_t spins = 0;
        while (!preempt_test_b_started &&
               scheduler_tick_count - start_tick < 25 &&
               spins < 100000000ULL)
        {
            __asm__ __volatile__("pause");
            ++spins;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
            Scheduler::on_timer_tick();
#endif
        }
        preempt_test_a_saw_b = preempt_test_b_started;
    }

    static void preempt_test_thread_b(void*)
    {
        const uint64_t start_tick = scheduler_tick_count;
        preempt_test_b_started = true;
        uint64_t spins = 0;
        while (!preempt_test_a_started &&
               scheduler_tick_count - start_tick < 25 &&
               spins < 100000000ULL)
        {
            __asm__ __volatile__("pause");
            ++spins;
#if defined(HEARTOS_SCHEDULER_HOST_TEST)
            Scheduler::on_timer_tick();
#endif
        }
        preempt_test_b_saw_a = preempt_test_a_started;
    }

    static void block_test_waiter(void*)
    {
        block_test_waiter_started = true;
        if (!Scheduler::block_current())
            return;
        block_test_waiter_resumed = true;
    }

    static void block_test_waker(void*)
    {
        block_test_waker_ran = block_test_waiter_started &&
                               Scheduler::wake_one_blocked();
    }

    static void context_test_thread(void* argument)
    {
        const uint64_t id = *static_cast<const uint64_t*>(argument);
        for (size_t iteration = 0; iteration < 3; ++iteration)
        {
            if (id == 2 && iteration == 0 &&
                Scheduler::mutex_unlock(&context_test_mutex))
            {
                context_test_mutex_valid = false;
                return;
            }

            if (!Scheduler::mutex_lock(&context_test_mutex))
            {
                context_test_mutex_valid = false;
                return;
            }

            /* Recursive locking must fail rather than deadlock the thread. */
            if (Scheduler::mutex_lock(&context_test_mutex))
                context_test_mutex_valid = false;

            const uint64_t index = context_test_order_count;
            if (index < 6)
                context_test_order[index] = id;
            context_test_order_count = index + 1;

            const uint64_t before_yield = context_test_shared_value;
            Scheduler::yield();
            if (context_test_shared_value != before_yield)
                context_test_mutex_valid = false;
            context_test_shared_value = before_yield + 1;

            if (!Scheduler::mutex_unlock(&context_test_mutex))
            {
                context_test_mutex_valid = false;
                return;
            }
            Scheduler::yield();
        }
    }

    static void address_space_switch_test_thread(void* argument)
    {
        AddressSpaceSwitchTestContext* const context =
            static_cast<AddressSpaceSwitchTestContext*>(argument);
        for (size_t iteration = 0; iteration < 3; ++iteration)
        {
            if (!context || Memory::Virtual::active_root() != context->root)
                address_space_switch_test_valid = false;
            else if (Cpu::kernel_stack_top() !=
                     Scheduler::current_privilege_stack_top())
                address_space_switch_test_valid = false;
            else
                ++context->switches;
            Scheduler::yield();
        }
    }
}

namespace Scheduler
{
    bool initialize()
    {
        if (ready_queue.initialized)
            return ready_queue.head == nullptr &&
                   ready_queue.tail == nullptr && ready_queue.count == 0 &&
                   blocked_head == nullptr && blocked_tail == nullptr;

        ready_queue.head = nullptr;
        ready_queue.tail = nullptr;
        ready_queue.count = 0;
        blocked_head = nullptr;
        blocked_tail = nullptr;
        ready_queue.initialized = true;
        return true;
    }

    bool enqueue_ready(ThreadControlBlock* thread)
    {
        return enqueue(ready_queue, thread);
    }

    ThreadControlBlock* dequeue_ready()
    {
        return dequeue(ready_queue);
    }

    uint64_t ready_count()
    {
        return ready_queue.count;
    }

    uint64_t current_process_id()
    {
        return current_thread ? current_thread->process_id : 0;
    }

    uint64_t current_thread_id()
    {
        return current_thread ? current_thread->id : 0;
    }

    uint32_t current_last_error()
    {
        return current_thread ? current_thread->last_error : 0;
    }

    void set_current_last_error(uint32_t error)
    {
        if (current_thread)
            current_thread->last_error = error;
    }

    bool is_idle()
    {
        return idle_halt_active;
    }

    bool get_thread_state(uint64_t thread_id, ThreadState* state,
                          uint64_t* process_id)
    {
        if (!thread_id || !state)
            return false;

        const uint64_t saved_flags = save_and_disable_interrupts();
        for (size_t index = 0; index < MAX_KERNEL_THREADS; ++index)
        {
            const ThreadControlBlock* const thread = &thread_pool[index];
            if (thread->id != thread_id ||
                thread->state == ThreadState::Unused)
            {
                continue;
            }

            *state = thread->state;
            if (process_id)
                *process_id = thread->process_id;
            restore_interrupts(saved_flags);
            return true;
        }

        restore_interrupts(saved_flags);
        return false;
    }

    uintptr_t current_privilege_stack_top()
    {
        if (!current_thread || !current_thread->privilege_stack_base ||
            !current_thread->privilege_stack_size ||
            current_thread->privilege_stack_base >
                UINTPTR_MAX - current_thread->privilege_stack_size)
        {
            return 0;
        }
        return (current_thread->privilege_stack_base +
                current_thread->privilege_stack_size) &
               ~static_cast<uintptr_t>(0xFULL);
    }

    UserModeContext* current_user_mode_context()
    {
        return current_thread ? &current_thread->user_mode_context : nullptr;
    }

    bool record_current_user_exit(int32_t exit_code)
    {
        if (!current_thread || current_thread->state != ThreadState::Running ||
            current_thread->process_id == 0 || current_thread->user_exit_called)
        {
            return false;
        }
        current_thread->user_exit_code = exit_code;
        current_thread->user_exit_called = true;
        return true;
    }

    bool current_user_exit_code(int32_t* exit_code)
    {
        if (!current_thread || !current_thread->user_exit_called)
            return false;
        if (exit_code)
            *exit_code = current_thread->user_exit_code;
        return true;
    }

    bool self_test()
    {
        if (!ready_queue.initialized || ready_queue.head ||
            ready_queue.tail || ready_queue.count != 0)
        {
            return false;
        }

        ReadyQueue test_queue{};
        test_queue.initialized = true;
        ThreadControlBlock threads[MAX_READY_THREADS + 1];
        bool passed = dequeue(test_queue) == nullptr;

        for (size_t index = 0; index < MAX_READY_THREADS + 1; ++index)
        {
            clear_thread(&threads[index]);
            threads[index].id = index + 1;
            threads[index].state = ThreadState::Ready;
        }

        passed = !enqueue(test_queue, nullptr) && passed;
        threads[MAX_READY_THREADS].state = ThreadState::Unused;
        passed = !enqueue(test_queue, &threads[MAX_READY_THREADS]) && passed;
        threads[MAX_READY_THREADS].state = ThreadState::Ready;
        for (size_t index = 0; index < MAX_READY_THREADS; ++index)
            passed = enqueue(test_queue, &threads[index]) && passed;

        passed = test_queue.count == MAX_READY_THREADS && passed;
        passed = !enqueue(test_queue, &threads[0]) && passed;
        passed = !enqueue(test_queue, &threads[MAX_READY_THREADS]) && passed;

        for (size_t index = 0; index < MAX_READY_THREADS; ++index)
        {
            ThreadControlBlock* const thread = dequeue(test_queue);
            passed = thread == &threads[index] && passed;
            if (thread)
                passed = !thread->in_ready_queue &&
                         thread->next_ready == nullptr && passed;
        }

        passed = test_queue.count == 0 && test_queue.head == nullptr &&
                 test_queue.tail == nullptr && passed;

        /* A dequeued thread can be queued again once it is marked ready. */
        passed = enqueue(test_queue, &threads[0]) && passed;
        passed = dequeue(test_queue) == &threads[0] && passed;
        passed = dequeue(test_queue) == nullptr && passed;

        /* Leave no stack-backed test TCB linked, even if an assertion failed. */
        while (dequeue(test_queue))
        {
        }

        for (size_t index = 0; index < MAX_READY_THREADS + 1; ++index)
            passed = !threads[index].in_ready_queue &&
                     threads[index].next_ready == nullptr && passed;

        return passed;
    }

    bool create_kernel_thread(ThreadEntry entry, void* argument,
                              uint64_t* thread_id, bool joinable)
    {
        if (current_process_id() != 0)
            return false;
        return create_kernel_thread_for_process(entry, argument, 0,
                                                thread_id, joinable);
    }

    bool create_kernel_thread_for_process(ThreadEntry entry, void* argument,
                                         uint64_t process_id,
                                         uint64_t* thread_id, bool joinable)
    {
        return create_kernel_thread_in_address_space(
            entry, argument, process_id, Memory::Virtual::active_root(),
            thread_id, joinable);
    }

    bool create_kernel_thread_in_address_space(
        ThreadEntry entry, void* argument, uint64_t process_id,
        uint64_t address_space_root, uint64_t* thread_id, bool joinable)
    {
        if (thread_id)
            *thread_id = 0;
        if (!ready_queue.initialized || !entry || !address_space_root ||
            (address_space_root & (Memory::Virtual::PAGE_SIZE - 1)) != 0)
        {
            Log::error("Scheduler rejected invalid thread state or address-space root.");
            return false;
        }
        if (!privilege_stack_guard_intact(current_thread))
        {
            Log::error("Current thread exhausted its kernel privilege stack.");
            return false;
        }
        if (joinable && !thread_id)
        {
            Log::error("Scheduler rejected a joinable thread without an ID output.");
            return false;
        }

        const uint64_t saved_flags = save_and_disable_interrupts();
        reap_exited_threads();

        ThreadControlBlock* thread = nullptr;
        for (size_t index = 0; index < MAX_KERNEL_THREADS; ++index)
        {
            if (thread_pool[index].state == ThreadState::Unused)
            {
                thread = &thread_pool[index];
                break;
            }
        }
        if (!thread)
        {
            restore_interrupts(saved_flags);
            Log::error("Scheduler kernel thread table is full.");
            return false;
        }

        void* const stack = Memory::Heap::allocate(KERNEL_THREAD_STACK_SIZE);
        const size_t thread_index = static_cast<size_t>(thread - thread_pool);
        void* const privilege_stack = privilege_stacks[thread_index];
        if (!stack)
        {
            restore_interrupts(saved_flags);
            Log::error("Scheduler could not allocate the kernel thread stack.");
            return false;
        }

        clear_thread(thread);
        thread->id = next_thread_id++;
        thread->process_id = process_id;
        thread->state = ThreadState::Ready;
        thread->stack_base = reinterpret_cast<uintptr_t>(stack);
        thread->stack_size = KERNEL_THREAD_STACK_SIZE;
        thread->privilege_stack_base =
            reinterpret_cast<uintptr_t>(privilege_stack);
        thread->privilege_stack_size = THREAD_PRIVILEGE_STACK_SIZE;
        initialize_privilege_stack_guard(thread_index);
        thread->address_space_root = address_space_root;
        thread->entry = entry;
        thread->argument = argument;
        thread->joinable = joinable;

        if (!initialize_thread_stack(thread))
        {
            release_thread_stacks(thread);
            clear_thread(thread);
            restore_interrupts(saved_flags);
            Log::error("Scheduler could not initialize the kernel thread stack frame.");
            return false;
        }
        if (!ready_queue.initialized)
        {
            release_thread_stacks(thread);
            clear_thread(thread);
            restore_interrupts(saved_flags);
            Log::error("Scheduler ready queue is not initialized.");
            return false;
        }
        if (thread->state != ThreadState::Ready || thread->in_ready_queue ||
            thread->next_ready)
        {
            release_thread_stacks(thread);
            clear_thread(thread);
            restore_interrupts(saved_flags);
            Log::error("Scheduler new thread has invalid ready-queue metadata.");
            return false;
        }
        if (ready_queue.count >= MAX_READY_THREADS)
        {
            const uint64_t queued = ready_queue.count;
            release_thread_stacks(thread);
            clear_thread(thread);
            restore_interrupts(saved_flags);
            Log::hex("Scheduler ready queue unexpectedly full; count=",
                     queued);
            return false;
        }
        if (!enqueue(ready_queue, thread))
        {
            release_thread_stacks(thread);
            clear_thread(thread);
            restore_interrupts(saved_flags);
            Log::error("Scheduler ready queue rejected the new kernel thread.");
            return false;
        }
        if (thread_id)
            *thread_id = thread->id;
        restore_interrupts(saved_flags);
        return true;
    }

    bool join_kernel_thread(uint64_t thread_id, int32_t* exit_code)
    {
        if (exit_code)
            *exit_code = 0;
        if (!thread_id)
            return false;

        uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const caller = current_thread;
        ThreadControlBlock* target = nullptr;
        for (size_t index = 0; index < MAX_KERNEL_THREADS; ++index)
        {
            if (thread_pool[index].id == thread_id &&
                thread_pool[index].state != ThreadState::Unused)
            {
                target = &thread_pool[index];
                break;
            }
        }

        if (!caller || caller->id == 0 || !target || target == caller ||
            !target->joinable || target->join_claimed ||
            caller->state != ThreadState::Running)
        {
            restore_interrupts(saved_flags);
            return false;
        }

        target->join_claimed = true;
        if (target->state != ThreadState::Exited)
        {
            ThreadControlBlock* const next = dequeue(ready_queue);
            if (!next)
            {
                target->join_claimed = false;
                restore_interrupts(saved_flags);
                return false;
            }

            target->join_waiter = caller;
            caller->state = ThreadState::Blocked;
            caller->wait_kind = WaitKind::Join;
            append_blocked(caller);
            next->state = ThreadState::Running;
            current_thread = next;
            switch_context(caller, next);
            restore_interrupts(saved_flags);

            saved_flags = save_and_disable_interrupts();
            if (current_thread != caller ||
                caller->state != ThreadState::Running ||
                caller->wait_kind != WaitKind::None ||
                target->state != ThreadState::Exited ||
                target->join_waiter != caller)
            {
                restore_interrupts(saved_flags);
                return false;
            }
            target->join_waiter = nullptr;
        }

        if (exit_code)
            *exit_code = target->exit_code;
        target->join_claimed = false;
        target->joinable = false;
        if (release_thread_stacks(target))
        {
            clear_thread(target);
        }
        else
        {
            restore_interrupts(saved_flags);
            return false;
        }
        restore_interrupts(saved_flags);
        return true;
    }

    [[noreturn]] void exit_current_thread(int32_t exit_code)
    {
        save_and_disable_interrupts();
        ThreadControlBlock* const finished = current_thread;
        if (!finished || finished->id == 0 ||
            finished->state != ThreadState::Running)
        {
            for (;;)
                __asm__ __volatile__("cli; hlt");
        }

        finished->exit_code = exit_code;
        finished->state = ThreadState::Exited;

        ThreadControlBlock* const waiter = finished->join_waiter;
        if (waiter && waiter->state == ThreadState::Blocked &&
            remove_blocked(waiter))
        {
            waiter->wait_kind = WaitKind::None;
            waiter->state = ThreadState::Ready;
            if (!enqueue(ready_queue, waiter))
            {
                waiter->state = ThreadState::Blocked;
                waiter->wait_kind = WaitKind::Join;
                append_blocked(waiter);
            }
        }

        ThreadControlBlock* const next = dequeue(ready_queue);
        if (!next)
        {
            for (;;)
                __asm__ __volatile__("cli; hlt");
        }

        next->state = ThreadState::Running;
        current_thread = next;
        switch_context(finished, next);

        for (;;)
            __asm__ __volatile__("cli; hlt");
    }

    void yield()
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        quantum_ticks = 0;
        ThreadControlBlock* const previous = current_thread;
        if (!previous || previous->state != ThreadState::Running)
        {
            restore_interrupts(saved_flags);
            return;
        }

        ThreadControlBlock* const next = dequeue(ready_queue);
        if (!next)
        {
            restore_interrupts(saved_flags);
            return;
        }

        previous->state = ThreadState::Ready;
        if (!enqueue(ready_queue, previous))
        {
            previous->state = ThreadState::Running;
            enqueue(ready_queue, next);
            restore_interrupts(saved_flags);
            return;
        }

        next->state = ThreadState::Running;
        current_thread = next;
        switch_context(previous, next);
        restore_interrupts(saved_flags);
    }

    bool block_current()
    {
        return block_current_if(nullptr);
    }

    bool block_current_if(bool (*should_block)())
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const previous = current_thread;
        if (!previous || previous->state != ThreadState::Running ||
            previous->wait_kind != WaitKind::None ||
            (should_block && !should_block()))
        {
            restore_interrupts(saved_flags);
            return false;
        }

        ThreadControlBlock* const next = dequeue(ready_queue);
        if (!next)
        {
            restore_interrupts(saved_flags);
            return false;
        }

        previous->state = ThreadState::Blocked;
        previous->wait_kind = WaitKind::Generic;
        append_blocked(previous);

        next->state = ThreadState::Running;
        current_thread = next;
        switch_context(previous, next);
        restore_interrupts(saved_flags);
        return true;
    }

    bool wake_one_blocked()
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* thread = blocked_head;
        while (thread && thread->wait_kind != WaitKind::Generic)
            thread = thread->next_waiting;
        if (!thread)
        {
            restore_interrupts(saved_flags);
            return false;
        }

        const bool removed = remove_blocked(thread);
        if (!removed)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        thread->wait_kind = WaitKind::None;
        thread->state = ThreadState::Ready;
        if (!enqueue(ready_queue, thread))
        {
            thread->state = ThreadState::Blocked;
            thread->wait_kind = WaitKind::Generic;
            append_blocked(thread);
            restore_interrupts(saved_flags);
            return false;
        }

        restore_interrupts(saved_flags);
        return true;
    }

    void on_timer_tick()
    {
        ++scheduler_tick_count;
        if (!current_thread || current_thread->state != ThreadState::Running ||
            !ready_queue.head)
        {
            quantum_ticks = 0;
            return;
        }

        if (++quantum_ticks >= 3)
        {
            quantum_ticks = 0;
            yield();
        }
    }

    bool run_until_idle()
    {
        if (!ready_queue.initialized || current_thread)
            return false;

        ThreadControlBlock boot_thread;
        clear_thread(&boot_thread);
        boot_thread.state = ThreadState::Running;
        boot_thread.address_space_root = Memory::Virtual::active_root();
        current_thread = &boot_thread;

        while (ready_queue.count != 0)
            yield();

        current_thread = nullptr;
        boot_thread.state = ThreadState::Unused;
        if (blocked_head || blocked_tail)
            return false;
        return ready_queue.head == nullptr && ready_queue.tail == nullptr &&
               cleanup_thread_pool();
    }

    [[noreturn]] void run_forever()
    {
        if (!ready_queue.initialized || current_thread)
        {
            for (;;)
                __asm__ __volatile__("cli; hlt");
        }

        ThreadControlBlock boot_thread;
        clear_thread(&boot_thread);
        boot_thread.state = ThreadState::Running;
        boot_thread.address_space_root = Memory::Virtual::active_root();
        current_thread = &boot_thread;

        for (;;)
        {
            const uint64_t saved_flags = save_and_disable_interrupts();
            if (ready_queue.head)
            {
                restore_interrupts(saved_flags);
                yield();
                continue;
            }

            /* STI;HLT avoids missing an IRQ between checking the ready queue
             * and idling the bootstrap scheduler context. */
            idle_halt_active = true;
            __asm__ __volatile__("sti; hlt" : : : "memory");
            idle_halt_active = false;
        }
    }

    void mutex_initialize(Mutex* mutex)
    {
        if (!mutex)
            return;
        const uint64_t saved_flags = save_and_disable_interrupts();
        mutex->locked = false;
        mutex->owner_id = 0;
        restore_interrupts(saved_flags);
    }

    bool mutex_lock(Mutex* mutex)
    {
        if (!mutex)
            return false;

        for (;;)
        {
            const uint64_t saved_flags = save_and_disable_interrupts();
            if (!current_thread)
            {
                restore_interrupts(saved_flags);
                return false;
            }
            if (!mutex->locked)
            {
                mutex->locked = true;
                mutex->owner_id = current_thread->id;
                restore_interrupts(saved_flags);
                return true;
            }

            const bool cannot_wait = mutex->owner_id == current_thread->id ||
                                     !ready_queue.head;
            restore_interrupts(saved_flags);
            if (cannot_wait)
                return false;
            yield();
        }
    }

    bool mutex_unlock(Mutex* mutex)
    {
        if (!mutex)
            return false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        if (!current_thread || !mutex->locked ||
            mutex->owner_id != current_thread->id)
        {
            restore_interrupts(saved_flags);
            return false;
        }

        mutex->owner_id = 0;
        mutex->locked = false;
        restore_interrupts(saved_flags);
        return true;
    }

    bool context_switch_self_test()
    {
        if (!ready_queue.initialized || ready_queue.head || ready_queue.tail ||
            ready_queue.count != 0 || blocked_head || blocked_tail ||
            current_thread)
        {
            return false;
        }

        context_test_order_count = 0;
        context_test_shared_value = 0;
        context_test_mutex_valid = true;
        mutex_initialize(&context_test_mutex);
        for (size_t index = 0; index < 6; ++index)
            context_test_order[index] = 0;

        bool passed = create_kernel_thread(context_test_thread,
                                           &context_test_thread_a_id);
        if (passed)
        {
            passed = create_kernel_thread(context_test_thread,
                                          &context_test_thread_b_id);
        }

        if (passed)
            passed = run_until_idle();

        static const uint64_t expected_order[] = {1, 2, 1, 2, 1, 2};
        passed = context_test_order_count == 6 && passed;
        for (size_t index = 0; index < 6; ++index)
            passed = context_test_order[index] == expected_order[index] &&
                     passed;

        passed = context_test_mutex_valid &&
                 context_test_shared_value == 6 &&
                 !context_test_mutex.locked && passed;

        return cleanup_thread_pool() && passed;
    }

    bool address_space_switch_self_test()
    {
        if (!ready_queue.initialized || ready_queue.head || ready_queue.tail ||
            ready_queue.count != 0 || blocked_head || blocked_tail ||
            current_thread)
        {
            return false;
        }

        const uint64_t kernel_root = Memory::Virtual::active_root();
        Memory::Virtual::AddressSpace spaces[2]{};
        bool created_first = Memory::Virtual::create_address_space(&spaces[0]);
        bool created_second = created_first &&
            Memory::Virtual::create_address_space(&spaces[1]);
        if (!created_first || !created_second ||
            spaces[0].root_physical_address == spaces[1].root_physical_address)
        {
            if (created_second)
                Memory::Virtual::destroy_address_space(&spaces[1]);
            if (created_first)
                Memory::Virtual::destroy_address_space(&spaces[0]);
            return false;
        }

        address_space_switch_test_valid = true;
        for (size_t index = 0; index < 2; ++index)
        {
            address_space_switch_contexts[index].root =
                spaces[index].root_physical_address;
            address_space_switch_contexts[index].switches = 0;
        }

        bool passed = create_kernel_thread_in_address_space(
            address_space_switch_test_thread, &address_space_switch_contexts[0],
            1, spaces[0].root_physical_address);
        if (passed)
        {
            passed = create_kernel_thread_in_address_space(
                address_space_switch_test_thread,
                &address_space_switch_contexts[1], 2,
                spaces[1].root_physical_address);
        }
        if (passed)
            passed = run_until_idle();

        passed = passed && address_space_switch_test_valid &&
            address_space_switch_contexts[0].switches == 3 &&
            address_space_switch_contexts[1].switches == 3 &&
            Memory::Virtual::active_root() == kernel_root;

        passed = cleanup_thread_pool() && passed;
        const Memory::Virtual::AddressSpace kernel_space = {kernel_root};
        const bool restored = Memory::Virtual::active_root() == kernel_root ||
            Memory::Virtual::activate_address_space(&kernel_space);
        const bool destroyed_second = restored &&
            Memory::Virtual::destroy_address_space(&spaces[1]);
        const bool destroyed_first = destroyed_second &&
            Memory::Virtual::destroy_address_space(&spaces[0]);
        return passed && destroyed_second && destroyed_first;
    }

    bool blocking_self_test()
    {
        if (!ready_queue.initialized || ready_queue.head || ready_queue.tail ||
            ready_queue.count != 0 || blocked_head || blocked_tail ||
            current_thread)
        {
            return false;
        }

        block_test_waiter_started = false;
        block_test_waiter_resumed = false;
        block_test_waker_ran = false;
        bool passed = create_kernel_thread(block_test_waiter, nullptr);
        if (passed)
            passed = create_kernel_thread(block_test_waker, nullptr);
        if (passed)
            passed = run_until_idle();

        passed = passed && block_test_waiter_started &&
                 block_test_waiter_resumed && block_test_waker_ran &&
                 !blocked_head && !blocked_tail;
        return cleanup_thread_pool() && passed;
    }

    bool runtime_thread_self_test()
    {
        if (!ready_queue.initialized || ready_queue.head || ready_queue.tail ||
            ready_queue.count != 0 || blocked_head || blocked_tail ||
            current_thread)
        {
            return false;
        }

        runtime_test_parent_started = false;
        runtime_test_child_count = 0;
        runtime_test_spawn_succeeded = false;
        bool passed = create_kernel_thread(runtime_test_parent, nullptr);
        if (passed)
            passed = run_until_idle();

        passed = passed && runtime_test_parent_started &&
                 runtime_test_child_count == RUNTIME_TEST_CHILD_COUNT &&
                 runtime_test_spawn_succeeded &&
                 !blocked_head && !blocked_tail;
        return cleanup_thread_pool() && passed;
    }

    bool thread_join_self_test()
    {
        if (!ready_queue.initialized || ready_queue.head || ready_queue.tail ||
            ready_queue.count != 0 || blocked_head || blocked_tail ||
            current_thread)
        {
            return false;
        }

        join_test_parent_started = false;
        join_test_child_ran = false;
        join_test_succeeded = false;
        join_test_duplicate_rejected = false;
        join_test_unrelated_wake_ignored = false;
        join_test_exit_code = 0;
        bool passed = create_kernel_thread(join_test_parent, nullptr);
        if (passed)
            passed = run_until_idle();

        passed = passed && join_test_parent_started && join_test_child_ran &&
                 join_test_succeeded && join_test_duplicate_rejected &&
                 join_test_unrelated_wake_ignored &&
                 join_test_exit_code == 0x42 &&
                 !blocked_head && !blocked_tail;
        return cleanup_thread_pool() && passed;
    }

    bool timer_preemption_self_test()
    {
        if (!ready_queue.initialized || ready_queue.head || ready_queue.tail ||
            ready_queue.count != 0 || blocked_head || blocked_tail ||
            current_thread)
        {
            return false;
        }

        preempt_test_a_started = false;
        preempt_test_b_started = false;
        preempt_test_a_saw_b = false;
        preempt_test_b_saw_a = false;
        quantum_ticks = 0;

        bool passed = create_kernel_thread(preempt_test_thread_a, nullptr);
        if (passed)
            passed = create_kernel_thread(preempt_test_thread_b, nullptr);
        if (passed)
            passed = run_until_idle();

        passed = passed && preempt_test_a_started && preempt_test_b_started &&
                 preempt_test_a_saw_b && preempt_test_b_saw_a;
        quantum_ticks = 0;
        return cleanup_thread_pool() && passed;
    }
}

extern "C" [[noreturn]] void __attribute__((sysv_abi))
heartos_thread_trampoline()
{
#if !defined(HEARTOS_SCHEDULER_HOST_TEST)
    __asm__ __volatile__("sti" : : : "memory");
#endif
    Scheduler::ThreadControlBlock* const finished = current_thread;
    if (!finished || !finished->entry)
    {
        for (;;)
            __asm__ __volatile__("cli; hlt");
    }

    finished->entry(finished->argument);
    Scheduler::exit_current_thread(0);
}
