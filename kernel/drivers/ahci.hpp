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
    /* Reads one 512-byte logical sector into a kernel buffer; no disk writes. */
    bool read_sector(uint64_t lba, uint8_t* destination);
    bool self_test();
    Summary summary();
}
