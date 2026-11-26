#pragma once

#include <stdint.h>

namespace PCI
{
    struct DeviceAddress
    {
        uint8_t bus;
        uint8_t device;
        uint8_t function;
    };

    struct AhciController
    {
        DeviceAddress address;
        uint16_t vendor_id;
        uint16_t device_id;
        uint32_t bar5;
        bool found;
    };

    struct Summary
    {
        uint32_t devices;
        uint32_t bridges;
        uint32_t mass_storage_controllers;
        uint32_t ahci_controllers;
        uint32_t usb_controllers;
        uint32_t xhci_controllers;
        AhciController ahci;
    };

    /* Scans PCI configuration mechanism #1, following PCI-to-PCI bridges. */
    bool initialize();
    bool self_test();
    Summary summary();
    bool enable_memory_and_bus_master(const DeviceAddress& address);
}
