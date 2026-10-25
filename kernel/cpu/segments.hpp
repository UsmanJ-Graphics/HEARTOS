#pragma once

#include <stdint.h>

namespace Cpu
{
    constexpr uint16_t KERNEL_CODE_SELECTOR = 0x08;
    constexpr uint16_t KERNEL_DATA_SELECTOR = 0x10;
    constexpr uint16_t USER_CODE_SELECTOR = 0x1B;
    constexpr uint16_t USER_DATA_SELECTOR = 0x23;
    constexpr uint16_t TSS_SELECTOR = 0x28;

    bool initialize_segments();
    bool segment_self_test();
    /* Zero restores the firmware-independent bootstrap privilege stack. */
    bool set_kernel_stack_top(uint64_t stack_top);
    uint64_t kernel_stack_top();
    void enter_user_mode_test(uint64_t entry, uint64_t stack_top);
}
