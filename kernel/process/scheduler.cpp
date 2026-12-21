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
    /* Keep syscall/exception frames away from small general thread stacks while
       keeping total kernel footprint below 0x400000 so fixed-base Win64 PE32+
       executables (e.g., 0x400000 with relocations stripped) can map cleanly.
       Measured max syscall/VFS/FAT32/PE frame is <= 4.5 KiB. */
    constexpr size_t THREAD_PRIVILEGE_STACK_SIZE = 32768;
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
        thread->user_gs_base = 0;
        for (size_t index = 0; index < Scheduler::MAX_THREAD_TLS_SLOTS;
             ++index)
            thread->tls_values[index] = 0;
        thread->suspend_count = 0;
        thread->priority = 0;
        thread->suspended = false;
        thread->saved_user_regs = {};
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

        /* Single-core kernel never dereferences GS. Restore the incoming
           guest base (zero for contexts without a TEB) before switching stacks. */
        const uint64_t gs = next->user_gs_base;
#if !defined(HEARTOS_SCHEDULER_HOST_TEST)
        // A guest may have changed its GS selector. Clear it before setting
        // the MSR so IRET cannot invalidate a privileged selector/base.
        const uint16_t null_selector = 0;
        __asm__ __volatile__("movw %0, %%gs" : : "r"(null_selector) : "memory");
        __asm__ __volatile__("wrmsr" : : "c"(0xC0000101u),
                             "a"(static_cast<uint32_t>(gs)),
                             "d"(static_cast<uint32_t>(gs >> 32)) : "memory");
#else
        (void)gs;
#endif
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

    /* True if blocking `caller` on `target` would close a join cycle: target,
     * or a thread it is transitively joining, is already blocked joining
     * `caller`. Such a join can never complete and would leave every thread in
     * the cycle blocked forever, so join_kernel_thread() refuses it. A joined
     * thread records its waiter in join_waiter, so each hop below finds the
     * thread that `waiter` is joining. Caller holds interrupts disabled. */
    static bool join_would_deadlock(
        const Scheduler::ThreadControlBlock* caller,
        const Scheduler::ThreadControlBlock* target)
    {
        const Scheduler::ThreadControlBlock* waiter = target;
        for (size_t hop = 0; hop < Scheduler::MAX_KERNEL_THREADS; ++hop)
        {
            if (waiter->state != Scheduler::ThreadState::Blocked ||
                waiter->wait_kind != Scheduler::WaitKind::Join)
            {
                return false;
            }

            const Scheduler::ThreadControlBlock* joined = nullptr;
            for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS;
                 ++index)
            {
                const Scheduler::ThreadControlBlock* const candidate =
                    &thread_pool[index];
                if (candidate->state != Scheduler::ThreadState::Unused &&
                    candidate->join_waiter == waiter)
                {
                    joined = candidate;
                    break;
                }
            }
            if (!joined)
                return false;
            if (joined == caller)
                return true;
            waiter = joined;
        }
        /* A wait chain longer than the pool must itself contain a cycle. */
        return true;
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

    /* ------------------------------------------------------------------
     * Join lifecycle edge-case coverage. Each scenario runs as its own
     * non-joinable parent thread under run_until_idle(), so the pool is
     * empty (apart from that parent) when it starts. Thread stacks are only
     * KERNEL_THREAD_STACK_SIZE bytes, so shared state lives in globals and
     * the parents keep their locals small.
     * ---------------------------------------------------------------- */
    constexpr int32_t JOIN_TEST_EARLY_EXIT_CODE = -559038737; /* 0xDEADBEEF */
    constexpr int32_t JOIN_TEST_VALID_CODE = 0x11;
    constexpr int32_t JOIN_TEST_SELF_CODE = 0x33;
    constexpr int32_t JOIN_TEST_FILL_CODE_BASE = 0x2000;
    constexpr int32_t JOIN_TEST_REUSE_CODE = 0x3000;
    /* The scenario's parent occupies one pool slot; fill all the others. */
    constexpr size_t JOIN_TEST_FILL_COUNT = Scheduler::MAX_KERNEL_THREADS - 1;
    constexpr size_t JOIN_TEST_YIELD_LIMIT = 16;

    /* Failure bits: early-exit scenario. */
    constexpr uint32_t EARLY_CREATE = 1u << 0;
    constexpr uint32_t EARLY_NOT_EXITED = 1u << 1;
    constexpr uint32_t EARLY_NOT_RETAINED = 1u << 2;
    constexpr uint32_t EARLY_FILLER_CREATE = 1u << 3;
    constexpr uint32_t EARLY_REAPED = 1u << 4;
    constexpr uint32_t EARLY_JOIN = 1u << 5;
    constexpr uint32_t EARLY_CODE = 1u << 6;
    constexpr uint32_t EARLY_ID_RESOLVES = 1u << 7;
    constexpr uint32_t EARLY_DUPLICATE = 1u << 8;

    /* Failure bits: invalid-join scenario. */
    constexpr uint32_t INVALID_CREATE = 1u << 0;
    constexpr uint32_t INVALID_ZERO = 1u << 1;
    constexpr uint32_t INVALID_UNKNOWN = 1u << 2;
    constexpr uint32_t INVALID_OWN_ID = 1u << 3;
    constexpr uint32_t INVALID_DETACHED_READY = 1u << 4;
    constexpr uint32_t INVALID_STATE_CHANGED = 1u << 5;
    constexpr uint32_t INVALID_SELF_NOT_RUN = 1u << 6;
    constexpr uint32_t INVALID_SELF_ACCEPTED = 1u << 7;
    constexpr uint32_t INVALID_SELF_STATE = 1u << 8;
    constexpr uint32_t INVALID_DETACHED_EXITED = 1u << 9;
    constexpr uint32_t INVALID_DETACHED_KEPT = 1u << 10;
    constexpr uint32_t INVALID_VALID_JOIN = 1u << 11;
    constexpr uint32_t INVALID_VALID_CODE = 1u << 12;
    constexpr uint32_t INVALID_SELF_JOIN = 1u << 13;
    constexpr uint32_t INVALID_SELF_CODE = 1u << 14;

    /* Failure bits: cleanup/reclaim scenario. */
    constexpr uint32_t RECLAIM_START = 1u << 0;
    constexpr uint32_t RECLAIM_FILL = 1u << 1;
    constexpr uint32_t RECLAIM_NOT_FULL = 1u << 2;
    constexpr uint32_t RECLAIM_JOIN_FIRST = 1u << 3;
    constexpr uint32_t RECLAIM_CODE_FIRST = 1u << 4;
    constexpr uint32_t RECLAIM_OLD_ID = 1u << 5;
    constexpr uint32_t RECLAIM_ONE_FREE = 1u << 6;
    constexpr uint32_t RECLAIM_REUSE_CREATE = 1u << 7;
    constexpr uint32_t RECLAIM_ID_REUSED = 1u << 8;
    constexpr uint32_t RECLAIM_SLOT_NOT_REUSED = 1u << 9;
    constexpr uint32_t RECLAIM_JOIN_REUSED = 1u << 10;
    constexpr uint32_t RECLAIM_CODE_REUSED = 1u << 11;
    constexpr uint32_t RECLAIM_DRAIN = 1u << 12;
    constexpr uint32_t RECLAIM_FINAL_POOL = 1u << 13;

    constexpr int32_t JOIN_TEST_CYCLE_CODE_BASE = 0x40;
    constexpr size_t JOIN_TEST_CYCLE_MAX_RING = 3;

    /* Failure bits: join-cycle scenario. */
    constexpr uint32_t CYCLE_CREATE = 1u << 0;
    constexpr uint32_t CYCLE_DEADLOCK = 1u << 1;
    constexpr uint32_t CYCLE_NOT_ONE_REFUSED = 1u << 2;
    constexpr uint32_t CYCLE_CODE = 1u << 3;
    constexpr uint32_t CYCLE_SURVIVOR_JOIN = 1u << 4;
    constexpr uint32_t CYCLE_SURVIVOR_CODE = 1u << 5;
    constexpr uint32_t CYCLE_JOINED_STILL_THERE = 1u << 6;

    volatile uint32_t join_cycle_failures;
    volatile bool join_cycle_done;
    /* Ring of join_cycle_ring_size threads; thread i joins thread i + 1. */
    size_t join_cycle_ring_size;
    uint64_t join_cycle_ids[JOIN_TEST_CYCLE_MAX_RING];
    volatile bool join_cycle_finished[JOIN_TEST_CYCLE_MAX_RING];
    volatile bool join_cycle_joined[JOIN_TEST_CYCLE_MAX_RING];
    volatile int32_t join_cycle_codes[JOIN_TEST_CYCLE_MAX_RING];
    size_t join_cycle_indices[JOIN_TEST_CYCLE_MAX_RING] = {0, 1, 2};

    volatile uint32_t join_early_failures;
    volatile bool join_early_done;
    volatile uint32_t join_invalid_failures;
    volatile bool join_invalid_done;
    volatile bool join_invalid_self_ran;
    volatile uint32_t join_reclaim_failures;
    volatile bool join_reclaim_done;
    uint64_t join_reclaim_ids[JOIN_TEST_FILL_COUNT];

    struct JoinTestSlotSnapshot
    {
        uint64_t id;
        Scheduler::ThreadControlBlock* join_waiter;
        Scheduler::ThreadControlBlock* next_ready;
        Scheduler::ThreadControlBlock* next_waiting;
        int32_t exit_code;
        Scheduler::ThreadState state;
        Scheduler::WaitKind wait_kind;
        bool in_ready_queue;
        bool joinable;
        bool join_claimed;
    };

    struct JoinTestSnapshot
    {
        Scheduler::ThreadControlBlock* ready_head;
        Scheduler::ThreadControlBlock* ready_tail;
        uint64_t ready_count;
        Scheduler::ThreadControlBlock* blocked_head;
        Scheduler::ThreadControlBlock* blocked_tail;
        Scheduler::ThreadControlBlock* running;
        JoinTestSlotSnapshot slots[Scheduler::MAX_KERNEL_THREADS];
    };

    JoinTestSnapshot join_snapshot_before;
    JoinTestSnapshot join_snapshot_after;

    /* Several test threads can record into one mask; the read-modify-write
     * must not be split by a timer-driven context switch. */
    static void join_test_fail_if(volatile uint32_t* failures, bool failed,
                                  uint32_t bit)
    {
        if (!failed)
            return;
        const uint64_t saved_flags = save_and_disable_interrupts();
        *failures = *failures | bit;
        restore_interrupts(saved_flags);
    }

    static void* join_test_code_argument(int32_t code)
    {
        return reinterpret_cast<void*>(static_cast<intptr_t>(code));
    }

    /* Callers hold interrupts disabled so the TCB cannot change under them. */
    static Scheduler::ThreadControlBlock* join_test_find(uint64_t thread_id)
    {
        if (!thread_id)
            return nullptr;
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            if (thread_pool[index].id == thread_id &&
                thread_pool[index].state != Scheduler::ThreadState::Unused)
            {
                return &thread_pool[index];
            }
        }
        return nullptr;
    }

    static size_t join_test_unused_slots()
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        size_t unused = 0;
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            if (thread_pool[index].state == Scheduler::ThreadState::Unused)
                ++unused;
        }
        restore_interrupts(saved_flags);
        return unused;
    }

    static bool join_test_resolves(uint64_t thread_id,
                                   Scheduler::ThreadState* state)
    {
        return Scheduler::get_thread_state(thread_id, state);
    }

    /* Callers hold interrupts disabled. */
    static void join_test_capture(JoinTestSnapshot* snapshot)
    {
        snapshot->ready_head = ready_queue.head;
        snapshot->ready_tail = ready_queue.tail;
        snapshot->ready_count = ready_queue.count;
        snapshot->blocked_head = blocked_head;
        snapshot->blocked_tail = blocked_tail;
        snapshot->running = current_thread;
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            const Scheduler::ThreadControlBlock* const thread =
                &thread_pool[index];
            JoinTestSlotSnapshot* const slot = &snapshot->slots[index];
            slot->id = thread->id;
            slot->join_waiter = thread->join_waiter;
            slot->next_ready = thread->next_ready;
            slot->next_waiting = thread->next_waiting;
            slot->exit_code = thread->exit_code;
            slot->state = thread->state;
            slot->wait_kind = thread->wait_kind;
            slot->in_ready_queue = thread->in_ready_queue;
            slot->joinable = thread->joinable;
            slot->join_claimed = thread->join_claimed;
        }
    }

    static bool join_test_snapshots_equal(const JoinTestSnapshot& left,
                                          const JoinTestSnapshot& right)
    {
        if (left.ready_head != right.ready_head ||
            left.ready_tail != right.ready_tail ||
            left.ready_count != right.ready_count ||
            left.blocked_head != right.blocked_head ||
            left.blocked_tail != right.blocked_tail ||
            left.running != right.running)
        {
            return false;
        }
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            const JoinTestSlotSnapshot& a = left.slots[index];
            const JoinTestSlotSnapshot& b = right.slots[index];
            if (a.id != b.id || a.join_waiter != b.join_waiter ||
                a.next_ready != b.next_ready ||
                a.next_waiting != b.next_waiting ||
                a.exit_code != b.exit_code || a.state != b.state ||
                a.wait_kind != b.wait_kind ||
                a.in_ready_queue != b.in_ready_queue ||
                a.joinable != b.joinable || a.join_claimed != b.join_claimed)
            {
                return false;
            }
        }
        return true;
    }

    /* Exits immediately with the status encoded in its argument. */
    static void join_test_exit_with_argument(void* argument)
    {
        Scheduler::exit_current_thread(
            static_cast<int32_t>(reinterpret_cast<intptr_t>(argument)));
    }

    static void join_test_noop_thread(void*)
    {
    }

    /* Scenario 1: the child exits before the parent ever calls join. */
    static void join_test_early_exit_parent(void*)
    {
        uint64_t child_id = 0;
        if (!Scheduler::create_kernel_thread(
                join_test_exit_with_argument,
                join_test_code_argument(JOIN_TEST_EARLY_EXIT_CODE),
                &child_id, true))
        {
            join_test_fail_if(&join_early_failures, true, EARLY_CREATE);
            return;
        }

        Scheduler::ThreadState state = Scheduler::ThreadState::Unused;
        for (size_t attempt = 0; attempt < JOIN_TEST_YIELD_LIMIT; ++attempt)
        {
            if (join_test_resolves(child_id, &state) &&
                state == Scheduler::ThreadState::Exited)
            {
                break;
            }
            Scheduler::yield();
        }
        join_test_fail_if(&join_early_failures,
                          !(join_test_resolves(child_id, &state) &&
                            state == Scheduler::ThreadState::Exited),
                          EARLY_NOT_EXITED);

        /* The unjoined TCB must still carry the joinable exit status. */
        {
            const uint64_t saved_flags = save_and_disable_interrupts();
            const Scheduler::ThreadControlBlock* const child =
                join_test_find(child_id);
            const bool retained =
                child && child->state == Scheduler::ThreadState::Exited &&
                child->joinable && !child->join_claimed &&
                child->exit_code == JOIN_TEST_EARLY_EXIT_CODE;
            restore_interrupts(saved_flags);
            join_test_fail_if(&join_early_failures, !retained,
                              EARLY_NOT_RETAINED);
        }

        /* Creating a thread runs the reaper; an unjoined joinable thread
         * must survive it. */
        join_test_fail_if(&join_early_failures,
                          !Scheduler::create_kernel_thread(
                              join_test_noop_thread, nullptr),
                          EARLY_FILLER_CREATE);
        join_test_fail_if(&join_early_failures,
                          !(join_test_resolves(child_id, &state) &&
                            state == Scheduler::ThreadState::Exited),
                          EARLY_REAPED);

        int32_t exit_code = 0;
        const bool joined = Scheduler::join_kernel_thread(child_id,
                                                          &exit_code);
        join_test_fail_if(&join_early_failures, !joined, EARLY_JOIN);
        join_test_fail_if(&join_early_failures,
                          joined && exit_code != JOIN_TEST_EARLY_EXIT_CODE,
                          EARLY_CODE);
        join_test_fail_if(&join_early_failures,
                          join_test_resolves(child_id, &state),
                          EARLY_ID_RESOLVES);
        join_test_fail_if(&join_early_failures,
                          Scheduler::join_kernel_thread(child_id, nullptr),
                          EARLY_DUPLICATE);
        join_early_done = true;
    }

    /* A joinable thread that tries to join itself. The attempt must be
     * refused and must not claim or otherwise disturb its own TCB. */
    static void join_test_self_join_child(void*)
    {
        const uint64_t self_id = Scheduler::current_thread_id();
        int32_t exit_code = 0;
        const uint64_t saved_flags = save_and_disable_interrupts();
        join_test_capture(&join_snapshot_before);
        const bool joined = Scheduler::join_kernel_thread(self_id,
                                                          &exit_code);
        join_test_capture(&join_snapshot_after);
        restore_interrupts(saved_flags);

        join_invalid_self_ran = true;
        join_test_fail_if(&join_invalid_failures, joined,
                          INVALID_SELF_ACCEPTED);
        join_test_fail_if(&join_invalid_failures,
                          !join_test_snapshots_equal(join_snapshot_before,
                                                     join_snapshot_after),
                          INVALID_SELF_STATE);
        Scheduler::exit_current_thread(JOIN_TEST_SELF_CODE);
    }

    /* Scenario 2: invalid joins fail and leave the scheduler untouched. */
    static void join_test_invalid_parent(void*)
    {
        uint64_t joinable_id = 0;
        uint64_t detached_id = 0;
        uint64_t self_join_id = 0;
        const bool created =
            Scheduler::create_kernel_thread(
                join_test_exit_with_argument,
                join_test_code_argument(JOIN_TEST_VALID_CODE), &joinable_id,
                true) &&
            Scheduler::create_kernel_thread(join_test_noop_thread, nullptr,
                                            &detached_id, false) &&
            Scheduler::create_kernel_thread(join_test_self_join_child,
                                            nullptr, &self_join_id, true);
        if (!created)
        {
            join_test_fail_if(&join_invalid_failures, true, INVALID_CREATE);
            return;
        }

        /* Thread IDs are monotonic, so this one was never handed out. */
        const uint64_t unknown_id = self_join_id + 0x10000;
        int32_t exit_code = 0;
        bool zero = true;
        bool unknown = true;
        bool own_id = true;
        bool detached_ready = true;
        {
            /* No yield can occur inside this window; every join below must
             * fail before it blocks, dequeues or claims anything. */
            const uint64_t saved_flags = save_and_disable_interrupts();
            join_test_capture(&join_snapshot_before);
            zero = Scheduler::join_kernel_thread(0, &exit_code);
            unknown = Scheduler::join_kernel_thread(unknown_id, &exit_code);
            own_id = Scheduler::join_kernel_thread(
                Scheduler::current_thread_id(), &exit_code);
            detached_ready = Scheduler::join_kernel_thread(detached_id,
                                                           &exit_code);
            join_test_capture(&join_snapshot_after);
            restore_interrupts(saved_flags);
        }
        join_test_fail_if(&join_invalid_failures, zero, INVALID_ZERO);
        join_test_fail_if(&join_invalid_failures, unknown, INVALID_UNKNOWN);
        join_test_fail_if(&join_invalid_failures, own_id, INVALID_OWN_ID);
        join_test_fail_if(&join_invalid_failures, detached_ready,
                          INVALID_DETACHED_READY);
        join_test_fail_if(&join_invalid_failures,
                          !join_test_snapshots_equal(join_snapshot_before,
                                                     join_snapshot_after),
                          INVALID_STATE_CHANGED);

        /* Let all three children run to completion; none has been joined. */
        Scheduler::ThreadState state = Scheduler::ThreadState::Unused;
        for (size_t attempt = 0; attempt < JOIN_TEST_YIELD_LIMIT; ++attempt)
        {
            if (join_invalid_self_ran &&
                join_test_resolves(joinable_id, &state) &&
                state == Scheduler::ThreadState::Exited &&
                join_test_resolves(detached_id, &state) &&
                state == Scheduler::ThreadState::Exited)
            {
                break;
            }
            Scheduler::yield();
        }
        join_test_fail_if(&join_invalid_failures, !join_invalid_self_ran,
                          INVALID_SELF_NOT_RUN);

        /* A detached thread stays non-joinable after it has exited too, and
         * remains reapable (detached behavior is unchanged). */
        join_test_fail_if(&join_invalid_failures,
                          Scheduler::join_kernel_thread(detached_id, nullptr),
                          INVALID_DETACHED_EXITED);
        join_test_fail_if(&join_invalid_failures,
                          !Scheduler::create_kernel_thread(
                              join_test_noop_thread, nullptr),
                          INVALID_CREATE);
        join_test_fail_if(&join_invalid_failures,
                          join_test_resolves(detached_id, &state),
                          INVALID_DETACHED_KEPT);

        /* The failed attempts must not have used up either valid join. */
        int32_t joinable_code = 0;
        const bool joinable_joined =
            Scheduler::join_kernel_thread(joinable_id, &joinable_code);
        join_test_fail_if(&join_invalid_failures, !joinable_joined,
                          INVALID_VALID_JOIN);
        join_test_fail_if(&join_invalid_failures,
                          joinable_joined &&
                              joinable_code != JOIN_TEST_VALID_CODE,
                          INVALID_VALID_CODE);

        int32_t self_code = 0;
        const bool self_joined =
            Scheduler::join_kernel_thread(self_join_id, &self_code);
        join_test_fail_if(&join_invalid_failures, !self_joined,
                          INVALID_SELF_JOIN);
        join_test_fail_if(&join_invalid_failures,
                          self_joined && self_code != JOIN_TEST_SELF_CODE,
                          INVALID_SELF_CODE);
        join_invalid_done = true;
    }

    /* Scenario 3: fill the pool, join one thread, and confirm its slot and
     * stack are reusable by a new joinable thread. Needs one thread stack
     * per pool slot (MAX_KERNEL_THREADS * KERNEL_THREAD_STACK_SIZE) from the
     * kernel heap at the same time. */
    static void join_test_reclaim_parent(void*)
    {
        join_test_fail_if(&join_reclaim_failures,
                          join_test_unused_slots() != JOIN_TEST_FILL_COUNT,
                          RECLAIM_START);

        size_t created = 0;
        for (; created < JOIN_TEST_FILL_COUNT; ++created)
        {
            if (!Scheduler::create_kernel_thread(
                    join_test_exit_with_argument,
                    join_test_code_argument(
                        JOIN_TEST_FILL_CODE_BASE +
                        static_cast<int32_t>(created)),
                    &join_reclaim_ids[created], true))
            {
                break;
            }
        }
        if (created != JOIN_TEST_FILL_COUNT)
        {
            join_test_fail_if(&join_reclaim_failures, true, RECLAIM_FILL);
            /* Join whatever was created so the pool is drained. */
            for (size_t index = 0; index < created; ++index)
                Scheduler::join_kernel_thread(join_reclaim_ids[index],
                                              nullptr);
            return;
        }
        join_test_fail_if(&join_reclaim_failures,
                          join_test_unused_slots() != 0, RECLAIM_NOT_FULL);

        const uint64_t first_id = join_reclaim_ids[0];
        Scheduler::ThreadControlBlock* first_slot = nullptr;
        {
            const uint64_t saved_flags = save_and_disable_interrupts();
            first_slot = join_test_find(first_id);
            restore_interrupts(saved_flags);
        }

        int32_t exit_code = 0;
        const bool joined = Scheduler::join_kernel_thread(first_id,
                                                          &exit_code);
        join_test_fail_if(&join_reclaim_failures, !joined,
                          RECLAIM_JOIN_FIRST);
        join_test_fail_if(&join_reclaim_failures,
                          joined && exit_code != JOIN_TEST_FILL_CODE_BASE,
                          RECLAIM_CODE_FIRST);

        Scheduler::ThreadState state = Scheduler::ThreadState::Unused;
        join_test_fail_if(&join_reclaim_failures,
                          join_test_resolves(first_id, &state),
                          RECLAIM_OLD_ID);
        join_test_fail_if(&join_reclaim_failures,
                          join_test_unused_slots() != 1, RECLAIM_ONE_FREE);

        /* The only free slot is the one just reclaimed. */
        uint64_t reuse_id = 0;
        if (!Scheduler::create_kernel_thread(
                join_test_exit_with_argument,
                join_test_code_argument(JOIN_TEST_REUSE_CODE), &reuse_id,
                true))
        {
            join_test_fail_if(&join_reclaim_failures, true,
                              RECLAIM_REUSE_CREATE);
        }
        else
        {
            join_test_fail_if(&join_reclaim_failures,
                              reuse_id == 0 || reuse_id == first_id ||
                                  reuse_id <= join_reclaim_ids[created - 1],
                              RECLAIM_ID_REUSED);
            {
                const uint64_t saved_flags = save_and_disable_interrupts();
                join_test_fail_if(&join_reclaim_failures,
                                  first_slot == nullptr ||
                                      join_test_find(reuse_id) != first_slot,
                                  RECLAIM_SLOT_NOT_REUSED);
                restore_interrupts(saved_flags);
            }

            int32_t reuse_code = 0;
            const bool reuse_joined =
                Scheduler::join_kernel_thread(reuse_id, &reuse_code);
            join_test_fail_if(&join_reclaim_failures, !reuse_joined,
                              RECLAIM_JOIN_REUSED);
            join_test_fail_if(&join_reclaim_failures,
                              reuse_joined &&
                                  reuse_code != JOIN_TEST_REUSE_CODE,
                              RECLAIM_CODE_REUSED);
        }

        /* Drain the rest; each must still return its own exact status. */
        for (size_t index = 1; index < JOIN_TEST_FILL_COUNT; ++index)
        {
            int32_t drain_code = 0;
            if (!Scheduler::join_kernel_thread(join_reclaim_ids[index],
                                               &drain_code) ||
                drain_code !=
                    JOIN_TEST_FILL_CODE_BASE + static_cast<int32_t>(index))
            {
                join_test_fail_if(&join_reclaim_failures, true,
                                  RECLAIM_DRAIN);
            }
        }
        join_test_fail_if(&join_reclaim_failures,
                          join_test_unused_slots() != JOIN_TEST_FILL_COUNT,
                          RECLAIM_FINAL_POOL);
        join_reclaim_done = true;
    }

    /* Each ring thread tries to join its successor. Whichever join would
     * close the cycle must be refused instead of deadlocking the ring. */
    static void join_test_cycle_thread(void* argument)
    {
        const size_t self = *static_cast<const size_t*>(argument);
        const size_t next = (self + 1) % join_cycle_ring_size;
        int32_t code = 0;
        join_cycle_joined[self] =
            Scheduler::join_kernel_thread(join_cycle_ids[next], &code);
        join_cycle_codes[self] = code;
        join_cycle_finished[self] = true;
        Scheduler::exit_current_thread(
            JOIN_TEST_CYCLE_CODE_BASE + static_cast<int32_t>(self));
    }

    /* Scenario 4: a join cycle (2 or 3 threads, see join_cycle_ring_size) is
     * refused rather than deadlocked. */
    static void join_test_cycle_parent(void*)
    {
        const size_t ring = join_cycle_ring_size;
        for (size_t index = 0; index < ring; ++index)
        {
            if (!Scheduler::create_kernel_thread(
                    join_test_cycle_thread,
                    &join_cycle_indices[index],
                    &join_cycle_ids[index], true))
            {
                join_test_fail_if(&join_cycle_failures, true, CYCLE_CREATE);
                return;
            }
        }

        bool all_finished = false;
        for (size_t attempt = 0;
             attempt < JOIN_TEST_YIELD_LIMIT && !all_finished; ++attempt)
        {
            all_finished = true;
            for (size_t index = 0; index < ring; ++index)
                all_finished = all_finished && join_cycle_finished[index];
            if (!all_finished)
                Scheduler::yield();
        }
        if (!all_finished)
        {
            /* The ring is still blocked on itself. */
            join_test_fail_if(&join_cycle_failures, true, CYCLE_DEADLOCK);
            return;
        }

        /* Exactly one join (the one that would close the ring) is refused;
         * every successful join returned its target's exact exit status. */
        size_t refused = 0;
        for (size_t index = 0; index < ring; ++index)
        {
            const size_t next = (index + 1) % ring;
            if (!join_cycle_joined[index])
            {
                ++refused;
                continue;
            }
            join_test_fail_if(
                &join_cycle_failures,
                join_cycle_codes[index] !=
                    JOIN_TEST_CYCLE_CODE_BASE + static_cast<int32_t>(next),
                CYCLE_CODE);
        }
        join_test_fail_if(&join_cycle_failures, refused != 1,
                          CYCLE_NOT_ONE_REFUSED);

        /* A thread that someone joined is gone; the one nobody joined is
         * still joinable and is reclaimed here. */
        for (size_t index = 0; index < ring; ++index)
        {
            const size_t joiner = (index + ring - 1) % ring;
            Scheduler::ThreadState state = Scheduler::ThreadState::Unused;
            if (join_cycle_joined[joiner])
            {
                join_test_fail_if(
                    &join_cycle_failures,
                    join_test_resolves(join_cycle_ids[index], &state),
                    CYCLE_JOINED_STILL_THERE);
                continue;
            }

            int32_t code = 0;
            const bool joined =
                Scheduler::join_kernel_thread(join_cycle_ids[index], &code);
            join_test_fail_if(&join_cycle_failures, !joined,
                              CYCLE_SURVIVOR_JOIN);
            join_test_fail_if(
                &join_cycle_failures,
                joined &&
                    code != JOIN_TEST_CYCLE_CODE_BASE +
                                static_cast<int32_t>(index),
                CYCLE_SURVIVOR_CODE);
        }
        join_cycle_done = true;
    }

    /* Runs one scenario parent to idle and checks the pool is left clean. */
    static bool join_test_run_scenario(Scheduler::ThreadEntry parent)
    {
        if (!ready_queue.initialized || ready_queue.head ||
            ready_queue.tail || ready_queue.count != 0 || blocked_head ||
            blocked_tail || current_thread)
        {
            return false;
        }

        bool passed = Scheduler::create_kernel_thread(parent, nullptr);
        if (passed)
            passed = Scheduler::run_until_idle();
        passed = passed && !blocked_head && !blocked_tail;
        return cleanup_thread_pool() && passed;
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

    bool current_tls_value(uint32_t index, uint64_t* value)
    {
        if (index >= MAX_THREAD_TLS_SLOTS || !value || !current_thread)
            return false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        *value = current_thread->tls_values[index];
        restore_interrupts(saved_flags);
        return true;
    }

    bool set_current_tls_value(uint32_t index, uint64_t value)
    {
        if (index >= MAX_THREAD_TLS_SLOTS || !current_thread)
            return false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        current_thread->tls_values[index] = value;
        restore_interrupts(saved_flags);
        return true;
    }

    void clear_current_tls_values()
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        if (current_thread)
        {
            for (size_t index = 0; index < MAX_THREAD_TLS_SLOTS; ++index)
                current_thread->tls_values[index] = 0;
        }
        restore_interrupts(saved_flags);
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
        uint64_t address_space_root, uint64_t* thread_id, bool joinable,
        uint64_t user_gs_base)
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
        thread->user_gs_base = user_gs_base;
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
            caller->state != ThreadState::Running ||
            join_would_deadlock(caller, target))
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

        clear_current_tls_values();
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

        const int32_t quantum_limit = 3 + static_cast<int32_t>(current_thread->priority);
        const uint64_t effective_limit = static_cast<uint64_t>(
            quantum_limit < 1 ? 1 : (quantum_limit > 5 ? 5 : quantum_limit));
        if (++quantum_ticks >= effective_limit)
        {
            quantum_ticks = 0;
            yield();
        }
    }

    static Scheduler::ThreadControlBlock* find_owned_thread(
        uint64_t thread_id, uint64_t owner_process_id)
    {
        if (!thread_id) return nullptr;
        for (size_t index = 0; index < Scheduler::MAX_KERNEL_THREADS; ++index)
        {
            Scheduler::ThreadControlBlock* const t = &thread_pool[index];
            if (t->id == thread_id && t->state != Scheduler::ThreadState::Unused &&
                (owner_process_id == 0 || t->process_id == owner_process_id))
                return t;
        }
        return nullptr;
    }

    static bool remove_from_ready(Scheduler::ThreadControlBlock* target)
    {
        if (!target || !target->in_ready_queue) return false;
        Scheduler::ThreadControlBlock* prev = nullptr;
        Scheduler::ThreadControlBlock* cur = ready_queue.head;
        while (cur && cur != target)
        {
            prev = cur;
            cur = cur->next_ready;
        }
        if (!cur) return false;
        if (prev) prev->next_ready = cur->next_ready;
        else ready_queue.head = cur->next_ready;
        if (ready_queue.tail == cur) ready_queue.tail = prev;
        cur->next_ready = nullptr;
        cur->in_ready_queue = false;
        if (ready_queue.count > 0) --ready_queue.count;
        return true;
    }

    bool get_thread_exit_code(uint64_t thread_id, uint64_t owner_process_id,
                              int32_t* exit_code, bool* exited)
    {
        if (exit_code) *exit_code = 0;
        if (exited) *exited = false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        if (exited) *exited = (t->state == ThreadState::Exited);
        if (exit_code) *exit_code = (t->state == ThreadState::Exited) ? t->exit_code : 259;
        restore_interrupts(saved_flags);
        return true;
    }

    bool suspend_thread(uint64_t thread_id, uint64_t owner_process_id,
                        uint32_t* prev_count)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t || t->state == ThreadState::Exited || t->suspend_count >= 127)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        if (prev_count) *prev_count = t->suspend_count;
        t->suspend_count += 1;
        if (!t->suspended)
        {
            t->suspended = true;
            if (t->state == ThreadState::Ready && remove_from_ready(t))
            {
                t->state = ThreadState::Blocked;
                t->wait_kind = WaitKind::Generic;
                append_blocked(t);
            }
            else if (t == current_thread && t->state == ThreadState::Running)
            {
                ThreadControlBlock* const next = dequeue(ready_queue);
                if (next)
                {
                    t->state = ThreadState::Blocked;
                    t->wait_kind = WaitKind::Generic;
                    append_blocked(t);
                    next->state = ThreadState::Running;
                    current_thread = next;
                    switch_context(t, next);
                }
            }
        }
        restore_interrupts(saved_flags);
        return true;
    }

    bool resume_thread(uint64_t thread_id, uint64_t owner_process_id,
                       uint32_t* prev_count)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t || t->state == ThreadState::Exited)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        if (prev_count) *prev_count = t->suspend_count;
        if (t->suspend_count > 0)
        {
            t->suspend_count -= 1;
            if (t->suspend_count == 0 && t->suspended)
            {
                t->suspended = false;
                if (t->state == ThreadState::Blocked && t->wait_kind == WaitKind::Generic &&
                    remove_blocked(t))
                {
                    t->wait_kind = WaitKind::None;
                    t->state = ThreadState::Ready;
                    enqueue(ready_queue, t);
                }
            }
        }
        restore_interrupts(saved_flags);
        return true;
    }

    bool set_thread_priority(uint64_t thread_id, uint64_t owner_process_id,
                             int8_t priority)
    {
        if (priority < -2 || priority > 2) return false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t || t->state == ThreadState::Exited)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        t->priority = priority;
        restore_interrupts(saved_flags);
        return true;
    }

    bool get_thread_priority(uint64_t thread_id, uint64_t owner_process_id,
                             int8_t* priority)
    {
        if (!priority) return false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t || t->state == ThreadState::Exited)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        *priority = t->priority;
        restore_interrupts(saved_flags);
        return true;
    }

    void record_current_user_regs(const SavedUserRegs& regs)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        if (current_thread && current_thread->id != 0)
            current_thread->saved_user_regs = regs;
        restore_interrupts(saved_flags);
    }

    bool get_thread_user_regs(uint64_t thread_id, uint64_t owner_process_id,
                              SavedUserRegs* out_regs)
    {
        if (!out_regs) return false;
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t || !t->saved_user_regs.valid)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        *out_regs = t->saved_user_regs;
        restore_interrupts(saved_flags);
        return true;
    }

    bool set_thread_user_regs(uint64_t thread_id, uint64_t owner_process_id,
                              const SavedUserRegs& regs)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        ThreadControlBlock* const t = find_owned_thread(thread_id, owner_process_id);
        if (!t || t->state == ThreadState::Exited)
        {
            restore_interrupts(saved_flags);
            return false;
        }
        t->saved_user_regs = regs;
        t->saved_user_regs.valid = true;
        restore_interrupts(saved_flags);
        return true;
    }

    void terminate_process_threads(uint64_t process_id, uint64_t except_thread_id,
                                   int32_t exit_code)
    {
        if (!process_id) return;
        const uint64_t saved_flags = save_and_disable_interrupts();
        for (size_t index = 0; index < MAX_KERNEL_THREADS; ++index)
        {
            ThreadControlBlock* const t = &thread_pool[index];
            if (t->state == ThreadState::Unused || t->process_id != process_id ||
                t->id == except_thread_id || t == current_thread)
                continue;
            if (t->state == ThreadState::Ready)
                remove_from_ready(t);
            else if (t->state == ThreadState::Blocked)
                remove_blocked(t);
            t->wait_kind = WaitKind::None;
            t->suspended = false;
            t->suspend_count = 0;
            t->exit_code = exit_code;
            t->state = ThreadState::Exited;
            t->join_waiter = nullptr;
            t->join_claimed = false;
            t->joinable = false;
            if (release_thread_stacks(t))
                clear_thread(t);
        }
        restore_interrupts(saved_flags);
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
        passed = cleanup_thread_pool() && passed;

        /* Lifecycle edge cases. Every scenario runs even if an earlier one
         * failed so the failure mask of each is reported. */
        join_early_failures = 0;
        join_early_done = false;
        const bool early_ok =
            join_test_run_scenario(join_test_early_exit_parent) &&
            join_early_done && join_early_failures == 0;
        if (!early_ok)
            Log::hex("Scheduler join early-exit check failed; mask=",
                     static_cast<uint64_t>(join_early_failures));

        join_invalid_failures = 0;
        join_invalid_done = false;
        join_invalid_self_ran = false;
        const bool invalid_ok =
            join_test_run_scenario(join_test_invalid_parent) &&
            join_invalid_done && join_invalid_failures == 0;
        if (!invalid_ok)
            Log::hex("Scheduler join invalid-join check failed; mask=",
                     static_cast<uint64_t>(join_invalid_failures));

        join_reclaim_failures = 0;
        join_reclaim_done = false;
        const bool reclaim_ok =
            join_test_run_scenario(join_test_reclaim_parent) &&
            join_reclaim_done && join_reclaim_failures == 0;
        if (!reclaim_ok)
            Log::hex("Scheduler join reclaim check failed; mask=",
                     static_cast<uint64_t>(join_reclaim_failures));

        /* Last: a regression here leaves threads blocked for good. */
        bool cycle_ok = true;
        for (size_t ring = 2; ring <= JOIN_TEST_CYCLE_MAX_RING; ++ring)
        {
            join_cycle_failures = 0;
            join_cycle_done = false;
            join_cycle_ring_size = ring;
            for (size_t index = 0; index < JOIN_TEST_CYCLE_MAX_RING; ++index)
            {
                join_cycle_ids[index] = 0;
                join_cycle_finished[index] = false;
                join_cycle_joined[index] = false;
                join_cycle_codes[index] = 0;
            }
            const bool ring_ok =
                join_test_run_scenario(join_test_cycle_parent) &&
                join_cycle_done && join_cycle_failures == 0;
            if (!ring_ok)
                Log::hex("Scheduler join cycle check failed; mask=",
                         static_cast<uint64_t>(join_cycle_failures));
            cycle_ok = ring_ok && cycle_ok;
        }

        return early_ok && invalid_ok && reclaim_ok && cycle_ok && passed;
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
