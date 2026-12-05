#pragma once

#include <stdint.h>

namespace Memory
{
#if defined(HEARTOS_HOST_TEST)
    /* Host tests count critical sections instead of touching RFLAGS, so they
       can prove every guarded entry point is entered and left in balance. */
    inline int host_irq_depth = 0;
    inline unsigned host_irq_entries = 0;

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
}
