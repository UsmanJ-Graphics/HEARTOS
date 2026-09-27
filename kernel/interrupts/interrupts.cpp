#include "interrupts.hpp"

#include "../drivers/serial.hpp"

#include <stddef.h>
#include <stdint.h>

struct ExceptionFrame
{
    uint64_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
};

extern "C" void (*isr_stub_table[32])();
extern "C" void isr_255();
extern "C" [[noreturn]] void __attribute__((sysv_abi))
    exception_dispatch(const ExceptionFrame* frame);

namespace
{
    constexpr uint16_t KERNEL_CODE_SELECTOR = 0x08;
    constexpr uint8_t INTERRUPT_GATE_ATTRIBUTES = 0x8E;
    constexpr size_t EXCEPTION_VECTOR_COUNT = 32;

    struct __attribute__((packed)) IdtGate
    {
        uint16_t offset_low;
        uint16_t selector;
        uint8_t ist;
        uint8_t attributes;
        uint16_t offset_middle;
        uint32_t offset_high;
        uint32_t reserved;
    };

    struct __attribute__((packed)) IdtRegister
    {
        uint16_t limit;
        uint64_t base;
    };

    static_assert(sizeof(IdtGate) == 16, "x86_64 IDT gate must be 16 bytes");
    static_assert(sizeof(IdtRegister) == 10, "x86_64 IDTR must be 10 bytes");

    IdtGate idt[256];

    static void set_gate(size_t vector, void (*handler)())
    {
        const uint64_t address = reinterpret_cast<uint64_t>(handler);
        IdtGate& gate = idt[vector];

        gate.offset_low = static_cast<uint16_t>(address);
        gate.selector = KERNEL_CODE_SELECTOR;
        gate.ist = 0;
        gate.attributes = INTERRUPT_GATE_ATTRIBUTES;
        gate.offset_middle = static_cast<uint16_t>(address >> 16);
        gate.offset_high = static_cast<uint32_t>(address >> 32);
        gate.reserved = 0;
    }

    static void serial_hex(uint64_t value)
    {
        static const char digits[] = "0123456789ABCDEF";

        Serial::write("0x");
        for (int shift = 60; shift >= 0; shift -= 4)
            Serial::putc(digits[(value >> shift) & 0xF]);
    }
}

namespace Interrupts
{
    void init()
    {
        /* Unhandled IRQs and reserved vectors go to a fatal diagnostic stub. */
        for (size_t vector = 0; vector < 256; ++vector)
            set_gate(vector, isr_255);

        for (size_t vector = 0; vector < EXCEPTION_VECTOR_COUNT; ++vector)
            set_gate(vector, isr_stub_table[vector]);

        const IdtRegister idtr = {
            static_cast<uint16_t>(sizeof(idt) - 1),
            reinterpret_cast<uint64_t>(idt)
        };
        __asm__ __volatile__("lidt %0" : : "m"(idtr) : "memory");
    }
}

extern "C" [[noreturn]] void __attribute__((sysv_abi))
    exception_dispatch(const ExceptionFrame* frame)
{
    uint64_t page_fault_address = 0;
    if (frame->vector == 14)
        __asm__ __volatile__("mov %%cr2, %0" : "=r"(page_fault_address));

    Serial::write("\n[EXCEPTION] HeartOS received a CPU exception\n");
    Serial::write("vector=");
    serial_hex(frame->vector);
    Serial::write(" error=");
    serial_hex(frame->error_code);
    Serial::write(" RIP=");
    serial_hex(frame->rip);
    Serial::write(" CS=");
    serial_hex(frame->cs);
    Serial::write(" RFLAGS=");
    serial_hex(frame->rflags);
    Serial::write("\n");

    if (frame->vector == 14)
    {
        Serial::write("CR2=");
        serial_hex(page_fault_address);
        Serial::write("\n");
    }

    Serial::write("System halted.\n");
    for (;;)
        __asm__ __volatile__("cli; hlt");
}
