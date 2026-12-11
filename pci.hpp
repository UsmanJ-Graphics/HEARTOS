#pragma once

#include <stdint.h>

#include "pci_capabilities.hpp"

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

    typedef Capabilities::Result CapabilityResult;

    /* Read-only walk of a function's standard capability list for MSI and
     * MSI-X. Discovery only: MSI/MSI-X stay disabled and nothing is written
     * or routed. Check result.status (Capabilities::list_is_valid) before
     * using result.msi / result.msix. A malformed list affects only this
     * result; enumeration is not touched. */
    CapabilityResult query_capabilities(const DeviceAddress& address);
}
