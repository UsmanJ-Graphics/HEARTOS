#pragma once

#include <stdint.h>

/*
 * Header-only policy for CPU exceptions so it can be checked on the host.
 * A fault is attributable to a process only when it was taken from ring 3 and
 * the vector is a normal fault/trap. NMI (2), double fault (8) and machine
 * check (18) are not caused by the interrupted program alone, so they stay
 * fatal even when they arrive while ring 3 was running.
 */
namespace FaultPolicy
{
    constexpr uint64_t EXCEPTION_VECTOR_COUNT = 32;
    constexpr uint64_t VECTOR_NMI = 2;
    constexpr uint64_t VECTOR_DOUBLE_FAULT = 8;
    constexpr uint64_t VECTOR_MACHINE_CHECK = 18;

    constexpr bool from_user_mode(uint64_t code_segment)
    {
        return (code_segment & 3) == 3;
    }

    constexpr bool vector_is_process_fault(uint64_t vector)
    {
        return vector < EXCEPTION_VECTOR_COUNT &&
               vector != VECTOR_NMI &&
               vector != VECTOR_DOUBLE_FAULT &&
               vector != VECTOR_MACHINE_CHECK;
    }

    /* True when only the faulting user process should be terminated. */
    constexpr bool should_terminate_user_process(uint64_t vector,
                                                 uint64_t code_segment)
    {
        return from_user_mode(code_segment) &&
               vector_is_process_fault(vector);
    }
}
