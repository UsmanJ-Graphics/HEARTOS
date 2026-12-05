#pragma once

#include <stdint.h>
#if defined(HEARTOS_HOST_TEST)
#include <atomic>
#endif

namespace Memory
{
#if defined(HEARTOS_HOST_TEST)
    /* Host tests count critical sections instead of touching RFLAGS, so they
       can prove every guarded entry point is entered and left in balance. */
    inline thread_local int host_irq_depth = 0;
    inline std::atomic<unsigned> host_irq_entries{0};

    class IrqGuard
    {
    public:
        IrqGuard() { ++host_irq_depth; ++host_irq_entries; }
        ~IrqGuard() { --host_irq_depth; }
        IrqGuard(const IrqGuard&) = delete;
        IrqGuard& operator=(const IrqGuard&) = delete;
    };
#else
    /* Single-CPU critical section: save RFLAGS, disable interrupts, restore
       the saved state on scope exit. It nests safely, because an inner guard
       saves IF=0 and so leaves interrupts off until the outermost guard ends.
       This protects against timer-driven preemption and interrupt handlers;
       it is NOT an SMP lock. */
    class IrqGuard
    {
    public:
        IrqGuard()
        {
            __asm__ __volatile__("pushfq; popq %0; cli"
                                 : "=r"(flags_) : : "memory");
        }
        ~IrqGuard()
        {
            __asm__ __volatile__("pushq %0; popfq"
                                 : : "r"(flags_) : "memory", "cc");
        }
        IrqGuard(const IrqGuard&) = delete;
        IrqGuard& operator=(const IrqGuard&) = delete;

    private:
        uint64_t flags_;
    };
#endif

    /* IRQ-save spin lock for shared memory metadata. Interrupts are disabled
       before spinning so an interrupt on this CPU cannot deadlock on a lock
       held by the interrupted context. This protects callers on multiple
       CPUs; it does not provide TLB shootdown or make the whole kernel SMP. */
    struct IrqSpinLock
    {
        uint32_t state = 0;
    };

    class IrqSpinLockGuard
    {
    public:
        explicit IrqSpinLockGuard(IrqSpinLock& lock) : lock_(lock)
        {
#if defined(HEARTOS_HOST_TEST)
            ++host_irq_depth;
            ++host_irq_entries;
#else
            __asm__ __volatile__("pushfq; popq %0; cli"
                                 : "=r"(flags_) : : "memory");
#endif
            while (__atomic_exchange_n(&lock_.state, 1u, __ATOMIC_ACQUIRE))
            {
                while (__atomic_load_n(&lock_.state, __ATOMIC_RELAXED))
                    __asm__ __volatile__("pause" : : : "memory");
            }
        }

        ~IrqSpinLockGuard()
        {
            __atomic_store_n(&lock_.state, 0u, __ATOMIC_RELEASE);
#if defined(HEARTOS_HOST_TEST)
            --host_irq_depth;
#else
            __asm__ __volatile__("pushq %0; popfq"
                                 : : "r"(flags_) : "memory", "cc");
#endif
        }

        IrqSpinLockGuard(const IrqSpinLockGuard&) = delete;
        IrqSpinLockGuard& operator=(const IrqSpinLockGuard&) = delete;

    private:
        IrqSpinLock& lock_;
#if !defined(HEARTOS_HOST_TEST)
        uint64_t flags_ = 0;
#endif
    };
}
