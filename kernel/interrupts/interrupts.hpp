#pragma once

#include <stdint.h>

namespace Interrupts
{
    void init();
    bool start_timer(uint32_t frequency_hz);
    bool enable_irq(uint8_t irq);
    uint64_t timer_ticks();
    uint32_t timer_frequency_hz();
    bool install_user_syscall_gate();

    /* Dedicated local-APIC vectors: outside exceptions 0-31, PIC vectors
     * 32-47 and the syscall vector 0x80. */
    constexpr uint8_t AHCI_MSI_VECTOR = 0x50;
    constexpr uint8_t LAPIC_SPURIOUS_VECTOR = 0xEF;

    /* Runs in interrupt context: no logging, allocation, blocking or
     * scheduler calls. */
    typedef void (*MsiHandler)();

    /* Detects and enables the xAPIC. Call after start_timer() with
     * interrupts enabled. Returns false (and a static reason in *detail,
     * which may be null) if the LAPIC is absent, in x2APIC mode, not at
     * 0xFEE00000, not mapped, or if enabling disturbed timer interrupts, in
     * which case the original LAPIC state is restored. */
    bool local_apic_initialize(const char** detail);
    bool local_apic_ready();
    uint8_t local_apic_id();

    /* Installs (or, with nullptr, removes) the handler for the AHCI MSI
     * vector. Install it before enabling the device's MSI. */
    bool set_msi_handler(uint8_t vector, MsiHandler handler);
}
