#include "interrupts.hpp"

#include "fault_policy.hpp"

#include "../drivers/io.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/keyboard.hpp"
#include "../drivers/mouse.hpp"
#include "../process/scheduler.hpp"
#include "../process/process.hpp"
#include "../memory/physical.hpp"
#include "../memory/phys_access.hpp"
#include "../memory/virtual.hpp"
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
extern "C" void isr_msi_ahci();
extern "C" void lapic_spurious_stub();
extern "C" uint64_t __attribute__((sysv_abi))
    exception_dispatch(const ExceptionFrame* frame);
extern "C" uint64_t __attribute__((sysv_abi))
    irq_dispatch(const ExceptionFrame* frame);
extern "C" void __attribute__((sysv_abi))
    msi_dispatch(const ExceptionFrame* frame);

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

    /* Local APIC (xAPIC MMIO only). */
    constexpr uint32_t MSR_APIC_BASE = 0x1B;
    constexpr uint64_t APIC_BASE_X2APIC = 1ULL << 10;
    constexpr uint64_t APIC_BASE_ENABLE = 1ULL << 11;
    constexpr uint64_t APIC_BASE_ADDRESS_MASK = 0x000FFFFFFFFFF000ULL;
    constexpr uint64_t LAPIC_FIXED_ADDRESS = 0xFEE00000ULL;
    constexpr uint32_t LAPIC_ID = 0x20;
    constexpr uint32_t LAPIC_VERSION = 0x30;
    constexpr uint32_t LAPIC_TPR = 0x80;
    constexpr uint32_t LAPIC_EOI = 0xB0;
    constexpr uint32_t LAPIC_SVR = 0xF0;
    constexpr uint32_t LAPIC_LVT_LINT0 = 0x350;
    constexpr uint32_t LAPIC_SVR_ENABLE = 1U << 8;
    constexpr uint32_t LAPIC_LVT_MASKED = 1U << 16;
    constexpr uint32_t LAPIC_LVT_EXTINT_UNMASKED = 0x700U;
    constexpr uint32_t CPUID_EDX_APIC = 1U << 9;
    constexpr uint64_t TIMER_RECHECK_SPIN_LIMIT = 200000000ULL;

    static_assert(Interrupts::AHCI_MSI_VECTOR >= 48 &&
                  Interrupts::AHCI_MSI_VECTOR != 0x80 &&
                  Interrupts::AHCI_MSI_VECTOR != 0xFF,
                  "MSI vector must avoid exceptions, PIC and syscall");
    static_assert(Interrupts::LAPIC_SPURIOUS_VECTOR >= 48 &&
                  Interrupts::LAPIC_SPURIOUS_VECTOR != 0x80 &&
                  Interrupts::LAPIC_SPURIOUS_VECTOR != 0xFF &&
                  Interrupts::LAPIC_SPURIOUS_VECTOR !=
                      Interrupts::AHCI_MSI_VECTOR,
                  "spurious vector must be distinct and not catch-all");

    volatile uint32_t* volatile lapic_registers = nullptr;
    volatile Interrupts::MsiHandler ahci_msi_handler = nullptr;
    bool lapic_ready = false;
    uint8_t lapic_apic_id = 0;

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

    static uint32_t lapic_read(volatile uint32_t* base, uint32_t offset)
    {
        return base[offset / sizeof(uint32_t)];
    }

    static void lapic_write(volatile uint32_t* base, uint32_t offset,
                            uint32_t value)
    {
        base[offset / sizeof(uint32_t)] = value;
    }

    static uint64_t read_msr(uint32_t msr)
    {
        uint32_t low = 0;
        uint32_t high = 0;
        __asm__ __volatile__("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
        return (static_cast<uint64_t>(high) << 32) | low;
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

        /* Local-APIC vectors; inert until the LAPIC and a device use them. */
        set_gate(AHCI_MSI_VECTOR, isr_msi_ahci);
        set_gate(LAPIC_SPURIOUS_VECTOR, lapic_spurious_stub);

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

    bool local_apic_ready()
    {
        return lapic_ready;
    }

    uint8_t local_apic_id()
    {
        return lapic_apic_id;
    }

    bool set_msi_handler(uint8_t vector, MsiHandler handler)
    {
        if (vector != AHCI_MSI_VECTOR)
            return false;
        ahci_msi_handler = handler;
        __asm__ __volatile__("" : : : "memory");
        return true;
    }

    bool local_apic_initialize(const char** detail)
    {
        const char* reason = "";
        const auto fail = [&](const char* text) -> bool
        {
            reason = text;
            if (detail)
                *detail = reason;
            return false;
        };

        if (lapic_ready)
            return true;
        if (!idt_initialized || !pit_started)
            return fail("interrupt subsystem not ready (timer not started)");

        uint64_t rflags = 0;
        __asm__ __volatile__("pushfq; pop %0" : "=r"(rflags));
        if ((rflags & (1ULL << 9)) == 0)
            return fail("interrupts are disabled");

        uint32_t cpuid_eax = 1, cpuid_ebx = 0, cpuid_ecx = 0, cpuid_edx = 0;
        __asm__ __volatile__("cpuid"
                             : "+a"(cpuid_eax), "=b"(cpuid_ebx),
                               "=c"(cpuid_ecx), "=d"(cpuid_edx));
        if ((cpuid_edx & CPUID_EDX_APIC) == 0)
            return fail("CPUID reports no local APIC");

        const uint64_t apic_base_msr = read_msr(MSR_APIC_BASE);
        if ((apic_base_msr & APIC_BASE_ENABLE) == 0)
            return fail("local APIC is globally disabled");
        if ((apic_base_msr & APIC_BASE_X2APIC) != 0)
            return fail("x2APIC mode is active; MMIO access is unsafe");

        /* MSI messages always target 0xFEExxxxx, so a relocated LAPIC could
         * not receive them. */
        const uint64_t base = apic_base_msr & APIC_BASE_ADDRESS_MASK;
        if (base != LAPIC_FIXED_ADDRESS)
            return fail("local APIC is not at 0xFEE00000");

        uint64_t translated = 0;
        if (!Memory::Virtual::translate(base, &translated) ||
            translated != base)
        {
            return fail("local APIC page is not identity-mapped");
        }

        volatile uint32_t* const regs =
            reinterpret_cast<volatile uint32_t*>(
                Memory::phys_to_ptr(base));
        const uint32_t version = lapic_read(regs, LAPIC_VERSION) & 0xFFU;
        if (version < 0x10 || version > 0xFE)
            return fail("local APIC version register looks invalid");

        const uint32_t original_svr = lapic_read(regs, LAPIC_SVR);
        const uint32_t original_lint0 = lapic_read(regs, LAPIC_LVT_LINT0);
        const uint32_t original_tpr = lapic_read(regs, LAPIC_TPR);

        __asm__ __volatile__("cli" : : : "memory");
        lapic_write(regs, LAPIC_TPR, 0);
        lapic_write(regs, LAPIC_SVR,
                    (original_svr & ~0xFFU) | LAPIC_SVR_ENABLE |
                        LAPIC_SPURIOUS_VECTOR);
        if ((original_svr & LAPIC_SVR_ENABLE) == 0 &&
            (lapic_read(regs, LAPIC_LVT_LINT0) & LAPIC_LVT_MASKED) != 0)
        {
            /* Newly enabled LAPIC: keep 8259 interrupts flowing through
             * LINT0 in the standard virtual-wire (ExtINT) configuration. */
            lapic_write(regs, LAPIC_LVT_LINT0, LAPIC_LVT_EXTINT_UNMASKED);
        }
        const bool enabled =
            (lapic_read(regs, LAPIC_SVR) & LAPIC_SVR_ENABLE) != 0;
        if ((rflags & (1ULL << 9)) != 0)
            __asm__ __volatile__("sti" : : : "memory");

        bool timer_still_ticking = false;
        if (enabled)
        {
            const uint64_t start = pit_tick_count;
            for (uint64_t spin = 0; spin < TIMER_RECHECK_SPIN_LIMIT; ++spin)
            {
                if (pit_tick_count - start >= 2)
                {
                    timer_still_ticking = true;
                    break;
                }
                __asm__ __volatile__("pause");
            }
        }

        if (!enabled || !timer_still_ticking)
        {
            __asm__ __volatile__("cli" : : : "memory");
            lapic_write(regs, LAPIC_LVT_LINT0, original_lint0);
            lapic_write(regs, LAPIC_SVR, original_svr);
            lapic_write(regs, LAPIC_TPR, original_tpr);
            __asm__ __volatile__("sti" : : : "memory");
            return fail(enabled
                ? "timer interrupts stalled after LAPIC enable; restored"
                : "local APIC software enable did not stick");
        }

        lapic_apic_id = static_cast<uint8_t>(lapic_read(regs, LAPIC_ID) >> 24);
        lapic_registers = regs;
        lapic_ready = true;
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

/* Local-APIC delivered MSI. Interrupt context: no logging, allocation,
   blocking or scheduler calls. Always signals LAPIC EOI and never touches
   the 8259 PICs. */
extern "C" void __attribute__((sysv_abi))
    msi_dispatch(const ExceptionFrame* frame)
{
    if (frame->vector == Interrupts::AHCI_MSI_VECTOR)
    {
        const Interrupts::MsiHandler handler = ahci_msi_handler;
        if (handler)
            handler();
    }

    volatile uint32_t* const regs = lapic_registers;
    if (regs)
        lapic_write(regs, LAPIC_EOI, 0);
}

/* Returns 2 when a ring-3 anonymous-page fault was resolved, 1 after a
   ring-3 fault was recorded as process exit, and otherwise never returns. */
extern "C" uint64_t __attribute__((sysv_abi))
    exception_dispatch(const ExceptionFrame* frame)
{
    uint64_t page_fault_address = 0;
    if (frame->vector == 14)
        __asm__ __volatile__("mov %%cr2, %0" : "=r"(page_fault_address));

    if (frame->vector == 14 && (frame->cs & 3) == 3 &&
        Process::resolve_user_memory_fault(page_fault_address,
                                           frame->error_code))
    {
        return 2; /* Retry the user instruction after committing a zero page. */
    }

    if (FaultPolicy::should_terminate_user_process(frame->vector,
                                                   frame->cs) &&
        Scheduler::record_current_user_exit(
            Process::USER_FAULT_EXIT_CODE))
    {
        if (Process::current_expects_user_fault_self_test())
            Serial::write("\n[USER FAULT] expected kernel self-test fault; terminating test process\n");
        else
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
