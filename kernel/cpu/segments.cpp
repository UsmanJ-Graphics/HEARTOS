#include "segments.hpp"
#include "../process/scheduler.hpp"

#include <stddef.h>

extern "C" void heartos_enter_user_mode(uint64_t entry,
                                          uint64_t stack_top,
                                          Scheduler::UserModeContext* context);
extern "C" Scheduler::UserModeContext*
    heartos_user_mode_context_current();

namespace
{
    constexpr size_t PRIVILEGE_STACK_SIZE = 16 * 1024;
    constexpr uint64_t KERNEL_CODE_DESCRIPTOR = 0x00AF9A000000FFFFULL;
    constexpr uint64_t KERNEL_DATA_DESCRIPTOR = 0x00CF92000000FFFFULL;
    constexpr uint64_t USER_CODE_DESCRIPTOR = 0x00AFFA000000FFFFULL;
    constexpr uint64_t USER_DATA_DESCRIPTOR = 0x00CFF2000000FFFFULL;

    struct __attribute__((packed)) TaskStateSegment
    {
        uint32_t reserved0;
        uint64_t rsp0;
        uint64_t rsp1;
        uint64_t rsp2;
        uint64_t reserved1;
        uint64_t ist1;
        uint64_t ist2;
        uint64_t ist3;
        uint64_t ist4;
        uint64_t ist5;
        uint64_t ist6;
        uint64_t ist7;
        uint64_t reserved2;
        uint16_t reserved3;
        uint16_t io_map_base;
    };

    struct __attribute__((packed)) DescriptorTablePointer
    {
        uint16_t limit;
        uint64_t base;
    };

    static_assert(sizeof(TaskStateSegment) == 104,
                  "x86_64 TSS layout must be 104 bytes");
    static_assert(sizeof(DescriptorTablePointer) == 10,
                  "x86_64 GDTR must be 10 bytes");

    uint64_t gdt[7];
    TaskStateSegment tss;
    alignas(16) uint8_t privilege_stack[PRIVILEGE_STACK_SIZE];
    bool segments_initialized = false;

    static uint64_t bootstrap_stack_top()
    {
        return reinterpret_cast<uint64_t>(privilege_stack +
                                           sizeof(privilege_stack));
    }

    static uint64_t make_tss_descriptor(uint64_t base, uint32_t limit)
    {
        return (static_cast<uint64_t>(limit & 0xFFFFU)) |
               ((base & 0xFFFFFFULL) << 16) |
               (0x89ULL << 40) |
               (static_cast<uint64_t>((limit >> 16) & 0x0FU) << 48) |
               (((base >> 24) & 0xFFULL) << 56);
    }

    static void load_gdt(const DescriptorTablePointer* pointer)
    {
        __asm__ __volatile__(
            "lgdt (%0)\n"
            "pushq $0x08\n"
            "leaq 1f(%%rip), %%rax\n"
            "pushq %%rax\n"
            "lretq\n"
            "1:\n"
            "movw $0x10, %%ax\n"
            "movw %%ax, %%ds\n"
            "movw %%ax, %%es\n"
            "movw %%ax, %%ss\n"
            "xorw %%ax, %%ax\n"
            "movw %%ax, %%fs\n"
            "movw %%ax, %%gs\n"
            "movw $0x28, %%ax\n"
            "ltr %%ax\n"
            :
            : "r"(pointer)
            : "rax", "memory");
    }
}

namespace Cpu
{
    bool initialize_segments()
    {
        if (segments_initialized)
            return false;

        for (size_t index = 0; index < sizeof(tss); ++index)
            reinterpret_cast<uint8_t*>(&tss)[index] = 0;

        tss.rsp0 = bootstrap_stack_top();
        tss.io_map_base = sizeof(tss);

        gdt[0] = 0;
        gdt[1] = KERNEL_CODE_DESCRIPTOR;
        gdt[2] = KERNEL_DATA_DESCRIPTOR;
        gdt[3] = USER_CODE_DESCRIPTOR;
        gdt[4] = USER_DATA_DESCRIPTOR;
        gdt[5] = make_tss_descriptor(reinterpret_cast<uint64_t>(&tss),
                                     sizeof(tss) - 1);
        gdt[6] = reinterpret_cast<uint64_t>(&tss) >> 32;

        const DescriptorTablePointer gdtr = {
            static_cast<uint16_t>(sizeof(gdt) - 1),
            reinterpret_cast<uint64_t>(gdt)
        };
        load_gdt(&gdtr);
        segments_initialized = true;
        return true;
    }

    bool segment_self_test()
    {
        uint16_t current_cs = 0;
        uint16_t current_tr = 0;
        __asm__ __volatile__("mov %%cs, %0" : "=r"(current_cs));
        __asm__ __volatile__("str %0" : "=r"(current_tr));

        return segments_initialized && current_cs == KERNEL_CODE_SELECTOR &&
               current_tr == TSS_SELECTOR && tss.rsp0 != 0 &&
               (tss.rsp0 & 0xFULL) == 0 && tss.io_map_base == sizeof(tss);
    }

    bool set_kernel_stack_top(uint64_t stack_top)
    {
        if (!segments_initialized || (stack_top & 0xFULL) != 0)
            return false;
        tss.rsp0 = stack_top ? stack_top : bootstrap_stack_top();
        return true;
    }

    uint64_t kernel_stack_top()
    {
        return segments_initialized ? tss.rsp0 : 0;
    }

    void enter_user_mode(uint64_t entry, uint64_t stack_top)
    {
        uint64_t saved_flags = 0;
        __asm__ __volatile__("pushfq; popq %0; cli"
                             : "=r"(saved_flags)
                             :
                             : "memory");
        Scheduler::UserModeContext* const context =
            Scheduler::current_user_mode_context();
        if (context)
            heartos_enter_user_mode(entry, stack_top, context);
        if (saved_flags & (1ULL << 9))
            __asm__ __volatile__("sti" : : : "memory");
    }
}

extern "C" Scheduler::UserModeContext*
    heartos_user_mode_context_current()
{
    return Scheduler::current_user_mode_context();
}
