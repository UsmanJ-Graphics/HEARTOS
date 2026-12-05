#include "../kernel/interrupts/fault_policy.hpp"
#include "../include/heartos_syscall.h"

#include <stdint.h>
#include <stdio.h>

namespace
{
    int failures = 0;

    void check(bool condition, const char* name)
    {
        if (!condition)
        {
            printf("FAIL: %s\n", name);
            ++failures;
        }
    }
}

int main()
{
    constexpr uint64_t KERNEL_CS = 0x08;
    constexpr uint64_t USER_CS = 0x1B;

    check(FaultPolicy::from_user_mode(USER_CS), "user CS is ring 3");
    check(!FaultPolicy::from_user_mode(KERNEL_CS), "kernel CS is ring 0");
    check(!FaultPolicy::from_user_mode(0x10), "ring-0 data selector value");
    check(FaultPolicy::from_user_mode(0x03), "RPL 3 alone is ring 3");

    /* Common ring-3 faults terminate the process. */
    const uint64_t recoverable[] = {0, 1, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14,
                                    16, 17, 19, 20};
    for (uint64_t vector : recoverable)
        check(FaultPolicy::should_terminate_user_process(vector, USER_CS),
              "ring-3 fault vector is recoverable");

    /* The same vectors stay fatal when taken in the kernel. */
    for (uint64_t vector : recoverable)
        check(!FaultPolicy::should_terminate_user_process(vector, KERNEL_CS),
              "kernel-mode fault is never recoverable");

    /* NMI, double fault and machine check are never blamed on the process. */
    check(!FaultPolicy::should_terminate_user_process(2, USER_CS), "NMI");
    check(!FaultPolicy::should_terminate_user_process(8, USER_CS),
          "double fault");
    check(!FaultPolicy::should_terminate_user_process(18, USER_CS),
          "machine check");

    /* Vectors outside the exception range (IRQs, syscall gate, 255). */
    check(!FaultPolicy::should_terminate_user_process(32, USER_CS), "IRQ0");
    check(!FaultPolicy::should_terminate_user_process(128, USER_CS), "int 0x80");
    check(!FaultPolicy::should_terminate_user_process(255, USER_CS), "vector 255");

    /* Exit status must be distinct from the other documented statuses. */
    check(HEARTOS_EXIT_USER_FAULT == -126, "fault exit status value");
    check(HEARTOS_EXIT_USER_FAULT != HEARTOS_EXIT_PROTECT_TERMINATED,
          "fault status differs from PROTECT status");

    if (failures)
    {
        printf("%d fault policy check(s) failed\n", failures);
        return 1;
    }
    printf("Fault policy host test passed.\n");
    return 0;
}
