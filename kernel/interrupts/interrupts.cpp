#include "interrupts.hpp"

#include "fault_policy.hpp"

#include "../drivers/io.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/keyboard.hpp"
#include "../drivers/mouse.hpp"
#include "../process/scheduler.hpp"
#include "../process/process.hpp"
#include "../memory/physical.hpp"
#include "../heart/instincts.hpp"
#include "../heart/state_machine.hpp"
#include "../telemetry/cpu_accounting.hpp"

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
extern "C" void (*irq_stub_table[16])();
extern "C" void isr_255();
extern "C" void user_syscall_interrupt_stub();
extern "C" uint64_t __attribute__((sysv_abi))
    exception_dispatch(const ExceptionFrame* frame);
extern "C" uint64_t __attribute__((sysv_abi))
    irq_dispatch(const ExceptionFrame* frame);

namespace
{
    constexpr uint16_t KERNEL_CODE_SELECTOR = 0x08;
    constexpr uint8_t INTERRUPT_GATE_ATTRIBUTES = 0x8E;
    constexpr size_t EXCEPTION_VECTOR_COUNT = 32;
    constexpr size_t IRQ_VECTOR_BASE = 32;
    constexpr size_t IRQ_VECTOR_COUNT = 16;
    constexpr uint16_t PIC_MASTER_COMMAND = 0x20;
    constexpr uint16_t PIC_MASTER_DATA = 0x21;
    constexpr uint16_t PIC_SLAVE_COMMAND = 0xA0;
    constexpr uint16_t PIC_SLAVE_DATA = 0xA1;
    constexpr uint16_t PIT_CHANNEL_0 = 0x40;
    constexpr uint16_t PIT_COMMAND = 0x43;
    constexpr uint32_t PIT_INPUT_HZ = 1193182;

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
    volatile uint64_t pit_tick_count = 0;
    uint32_t pit_frequency_hz = 0;
    bool pit_started = false;
    bool idt_initialized = false;

    static void set_gate(size_t vector, void (*handler)(),
                         uint8_t attributes = INTERRUPT_GATE_ATTRIBUTES)
    {
        const uint64_t address = reinterpret_cast<uint64_t>(handler);
        IdtGate& gate = idt[vector];

        gate.offset_low = static_cast<uint16_t>(address);
        gate.selector = KERNEL_CODE_SELECTOR;
        gate.ist = 0;
        gate.attributes = attributes;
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

    static void pic_io_wait()
    {
        outb(0x80, 0);
    }

    static void remap_pic_and_enable_timer()
    {
        outb(PIC_MASTER_DATA, 0xFF);
        outb(PIC_SLAVE_DATA, 0xFF);

        outb(PIC_MASTER_COMMAND, 0x11);
        pic_io_wait();
        outb(PIC_SLAVE_COMMAND, 0x11);
        pic_io_wait();
        outb(PIC_MASTER_DATA, static_cast<uint8_t>(IRQ_VECTOR_BASE));
        pic_io_wait();
        outb(PIC_SLAVE_DATA, static_cast<uint8_t>(IRQ_VECTOR_BASE + 8));
        pic_io_wait();
        outb(PIC_MASTER_DATA, 0x04);
        pic_io_wait();
        outb(PIC_SLAVE_DATA, 0x02);
        pic_io_wait();
        outb(PIC_MASTER_DATA, 0x01);
        pic_io_wait();
        outb(PIC_SLAVE_DATA, 0x01);
        pic_io_wait();

        /* Only IRQ0 (PIT channel 0) is enabled in this first timer step. */
        outb(PIC_MASTER_DATA, 0xFE);
        outb(PIC_SLAVE_DATA, 0xFF);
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

        for (size_t irq = 0; irq < IRQ_VECTOR_COUNT; ++irq)
            set_gate(IRQ_VECTOR_BASE + irq, irq_stub_table[irq]);

        const IdtRegister idtr = {
            static_cast<uint16_t>(sizeof(idt) - 1),
            reinterpret_cast<uint64_t>(idt)
        };
        __asm__ __volatile__("lidt %0" : : "m"(idtr) : "memory");
        idt_initialized = true;
    }

    bool start_timer(uint32_t frequency_hz)
    {
        if (pit_started)
            return true;
        if (frequency_hz == 0 || frequency_hz > PIT_INPUT_HZ)
            return false;

        __asm__ __volatile__("cli" : : : "memory");
        remap_pic_and_enable_timer();

        uint16_t divisor = static_cast<uint16_t>(PIT_INPUT_HZ / frequency_hz);
        if (divisor == 0)
            divisor = 1;
        outb(PIT_COMMAND, 0x36); /* Channel 0, low/high bytes, mode 3. */
        outb(PIT_CHANNEL_0, static_cast<uint8_t>(divisor & 0xFF));
        outb(PIT_CHANNEL_0, static_cast<uint8_t>(divisor >> 8));

        pit_tick_count = 0;
        pit_frequency_hz = frequency_hz;
        Telemetry::reset_cpu_ticks();
        pit_started = true;
        __asm__ __volatile__("sti" : : : "memory");
        return true;
    }

    uint64_t timer_ticks()
    {
        return pit_tick_count;
    }

    uint32_t timer_frequency_hz()
    {
        return pit_frequency_hz;
    }

    bool enable_irq(uint8_t irq)
    {
        if (!pit_started || irq >= IRQ_VECTOR_COUNT)
            return false;

        uint64_t saved_flags = 0;
        __asm__ __volatile__("pushfq; pop %0; cli"
                             : "=r"(saved_flags)
                             :
                             : "memory");

        if (irq < 8)
        {
            const uint8_t mask = inb(PIC_MASTER_DATA);
            outb(PIC_MASTER_DATA,
                 static_cast<uint8_t>(mask & ~(1U << irq)));
        }
        else
        {
            const uint8_t slave_mask = inb(PIC_SLAVE_DATA);
            const uint8_t master_mask = inb(PIC_MASTER_DATA);
            outb(PIC_SLAVE_DATA,
                 static_cast<uint8_t>(slave_mask & ~(1U << (irq - 8))));
            outb(PIC_MASTER_DATA,
                 static_cast<uint8_t>(master_mask & ~(1U << 2)));
        }

        if (saved_flags & (1ULL << 9))
            __asm__ __volatile__("sti" : : : "memory");
        return true;
    }

    bool install_user_syscall_gate()
    {
        if (!idt_initialized)
            return false;

        /* Present 64-bit interrupt gate with DPL=3 for ring-3 syscalls. */
        set_gate(0x80, user_syscall_interrupt_stub, 0xEE);
        return true;
    }

}

extern "C" uint64_t __attribute__((sysv_abi))
    irq_dispatch(const ExceptionFrame* frame)
{
    bool terminate_protected_application = false;
    if (frame->vector >= 32 && frame->vector < 48)
    {
        const uint64_t irq = frame->vector - 32;
        if (irq == 0)
        {
            pit_tick_count = pit_tick_count + 1;
            const uint64_t process_id = Scheduler::current_process_id();
            Telemetry::record_cpu_tick(Scheduler::is_idle(), process_id != 0);
            if (process_id != 0)
                Process::record_current_cpu_tick();
            if (pit_tick_count % 100 == 0)
            {
                Heart::Instincts::observe_free_pages(
                    Memory::Physical::available_pages());
                Heart::Instincts::observe_ready_threads(
                    Scheduler::ready_count());
            }
        }
        else if (irq == 1)
            Keyboard::handle_interrupt();
        else if (irq == 12)
            Mouse::handle_interrupt();

        if (irq >= 8)
            outb(PIC_SLAVE_COMMAND, 0x20);
        outb(PIC_MASTER_COMMAND, 0x20);

        /* Acknowledge IRQ0 before a context switch suspends this handler. */
        if (irq == 0)
            Scheduler::on_timer_tick();
        else if (irq == 1)
            Scheduler::wake_one_blocked();

        if (irq == 0)
        {
            const Heart::State state = Heart::current_state();
            if ((state == Heart::State::Protect ||
                 state == Heart::State::Recovery) &&
                Process::current_is_untrusted_application())
            {
                terminate_protected_application =
                    Scheduler::record_current_user_exit(
                        Process::PROTECT_TERMINATION_EXIT_CODE);
            }
        }
    }

    return terminate_protected_application ? 1 : 0;
}

/* Returns nonzero only after a ring-3 fault was recorded as the process
   exit; the stub then returns to the kernel continuation. Every other
   exception is fatal and never returns. */
extern "C" uint64_t __attribute__((sysv_abi))
    exception_dispatch(const ExceptionFrame* frame)
{
    uint64_t page_fault_address = 0;
    if (frame->vector == 14)
        __asm__ __volatile__("mov %%cr2, %0" : "=r"(page_fault_address));

    if (FaultPolicy::should_terminate_user_process(frame->vector,
                                                   frame->cs) &&
        Scheduler::record_current_user_exit(
            Process::USER_FAULT_EXIT_CODE))
    {
        Serial::write("\n[USER FAULT] ring-3 exception; terminating process\n");
        Serial::write("pid=");
        serial_hex(Scheduler::current_process_id());
        Serial::write(" vector=");
        serial_hex(frame->vector);
        Serial::write(" error=");
        serial_hex(frame->error_code);
        Serial::write(" RIP=");
        serial_hex(frame->rip);
        if (frame->vector == 14)
        {
            Serial::write(" CR2=");
            serial_hex(page_fault_address);
        }
        Serial::write("\n");
        return 1;
    }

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
