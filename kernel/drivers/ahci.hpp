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

    /* Enables the first AHCI HBA, scans ports, and identifies its first SATA disk. */
    bool initialize();
    /* Reads or writes one sector. Call flush_cache() after writes as needed. */
    bool read_sector(uint64_t lba, uint8_t* destination);
    bool write_sector(uint64_t lba, const uint8_t* source);
    /* Flushes the device's volatile write cache before reporting success. */
    bool flush_cache();
    bool self_test();
    /* Writes only the reserved scratch sector carrying the test marker. */
    bool write_sector_self_test();
    Summary summary();
}
