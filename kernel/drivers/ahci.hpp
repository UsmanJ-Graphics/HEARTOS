#pragma once

#include <stdint.h>

namespace AHCI
{
    struct Summary
    {
        uint64_t mmio_base;
        uint32_t implemented_ports;
        uint32_t active_links;
        uint32_t sata_devices;
        uint32_t atapi_devices;
        uint32_t other_devices;
        uint32_t first_sata_port;
        bool sata_port_found;
        bool command_engine_ready;
        bool device_identified;
        bool lba48_supported;
        uint32_t logical_sector_size;
        uint64_t capacity_sectors;
    };

    struct FailureInfo
    {
        uint64_t lba;
        uint32_t stage;
        uint32_t task_file;
        uint32_t interrupt_status;
        uint32_t command_issue;
        uint32_t active;
    };

    /* Enables the first AHCI HBA, scans ports, and identifies its first SATA disk. */
    bool initialize();
    /* Reads or writes one sector. Call flush_cache() after writes as needed. */
    bool read_sector(uint64_t lba, uint8_t* destination);
    bool write_sector(uint64_t lba, const uint8_t* source);
    FailureInfo last_failure();
    /* Flushes the device's volatile write cache before reporting success. */
    bool flush_cache();
    bool self_test();
    /* Writes only the reserved scratch sector carrying the test marker. */
    bool write_sector_self_test();
    Summary summary();

    enum class MsiTestStatus : uint8_t
    {
        Passed,          /* the AHCI completion ISR ran and the data matched */
        NotApplicable,   /* MSI unsuitable or unavailable; polling retained */
        DeliveryFailed   /* MSI was enabled but no valid ISR completion */
    };

    struct MsiTestResult
    {
        MsiTestStatus status;
        const char* detail;       /* static text: reason or short summary */
        uint32_t isr_count;       /* AHCI MSI handler invocations observed */
        uint32_t port_status;     /* OR of PxIS bits seen by the handler */
        uint8_t vector;
        uint8_t apic_id;
    };

    /* Optional, bounded, read-only self-test: reads sector 0 with the
     * completion delivered by PCI MSI and checks it against a polled read.
     * MSI, the AHCI interrupt enables and the handler are always torn down
     * before returning, so all other I/O keeps polling. Must be called
     * after Interrupts::start_timer(). Never hangs on a missing interrupt. */
    MsiTestResult msi_read_self_test();
}
