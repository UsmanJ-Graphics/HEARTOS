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

    /* Pure MSI setup/selection logic: no port I/O, so it is host-testable.
     * It validates a parsed capability and computes register offsets and the
     * message address/data; it does not prove interrupt delivery. */
    namespace Msi
    {
        constexpr uint32_t ADDRESS_BASE = 0xFEE00000U;
        constexpr uint16_t CONTROL_ENABLE = 1U << 0;
        constexpr uint16_t CONTROL_MME_MASK = 0x7U << 4;
        constexpr uint16_t COMMAND_INTX_DISABLE = 1U << 10;
        constexpr uint8_t FIRST_USABLE_VECTOR = 0x30;
        constexpr uint8_t SYSCALL_VECTOR = 0x80;
        constexpr uint8_t CATCH_ALL_VECTOR = 0xFF;

        enum class Reason : uint8_t
        {
            Ok,
            InvalidArgument,
            CapabilityListInvalid,
            NoMsiCapability,
            MsixAlreadyEnabled,
            UnsupportedLayout,
            BadVector,
            ConfigWriteFailed,
            ReadbackMismatch
        };

        struct Plan
        {
            Reason reason;
            uint8_t capability_offset;
            bool address_64bit;
            bool per_vector_masking;
            uint8_t control_offset;
            uint8_t address_low_offset;
            uint8_t address_high_offset; /* 0 when the layout is 32-bit */
            uint8_t data_offset;
            uint8_t mask_offset;         /* 0 without per-vector masking */
        };

        /* Excludes exceptions and PIC vectors (below 0x30), the syscall
         * vector, and the 0xFF catch-all stub. */
        inline bool vector_is_valid(uint8_t vector)
        {
            return vector >= FIRST_USABLE_VECTOR &&
                   vector != SYSCALL_VECTOR && vector != CATCH_ALL_VECTOR;
        }

        /* Fixed-destination, physical-mode, no redirection hint. */
        inline uint32_t message_address(uint8_t apic_id)
        {
            return ADDRESS_BASE | (static_cast<uint32_t>(apic_id) << 12);
        }

        /* Fixed delivery mode, edge triggered. */
        inline uint16_t message_data(uint8_t vector)
        {
            return vector;
        }

        inline Plan select(const Capabilities::Result& caps)
        {
            Plan plan{};
            if (!Capabilities::list_is_valid(caps))
            {
                plan.reason = Reason::CapabilityListInvalid;
                return plan;
            }
            if (caps.status != Capabilities::Status::Ok || !caps.has_msi)
            {
                plan.reason = Reason::NoMsiCapability;
                return plan;
            }
            /* MSI and MSI-X must not both be active; MSI-X is never touched. */
            if (caps.has_msix && caps.msix.enabled)
            {
                plan.reason = Reason::MsixAlreadyEnabled;
                return plan;
            }

            const Capabilities::MsiInfo& msi = caps.msi;
            const uint8_t expected_length = msi.address_64bit
                ? (msi.per_vector_masking ? 24 : 14)
                : (msi.per_vector_masking ? 20 : 10);
            if (msi.offset < Capabilities::LIST_START ||
                (msi.offset & 3U) != 0 || msi.length != expected_length ||
                static_cast<uint16_t>(msi.offset) + msi.length >
                    Capabilities::CONFIG_SPACE_SIZE ||
                msi.vectors_supported == 0)
            {
                plan.reason = Reason::UnsupportedLayout;
                return plan;
            }

            plan.capability_offset = msi.offset;
            plan.address_64bit = msi.address_64bit;
            plan.per_vector_masking = msi.per_vector_masking;
            plan.control_offset = static_cast<uint8_t>(msi.offset + 2);
            plan.address_low_offset = static_cast<uint8_t>(msi.offset + 4);
            if (msi.address_64bit)
            {
                plan.address_high_offset = static_cast<uint8_t>(msi.offset + 8);
                plan.data_offset = static_cast<uint8_t>(msi.offset + 12);
                plan.mask_offset = msi.per_vector_masking
                    ? static_cast<uint8_t>(msi.offset + 16) : 0;
            }
            else
            {
                plan.data_offset = static_cast<uint8_t>(msi.offset + 8);
                plan.mask_offset = msi.per_vector_masking
                    ? static_cast<uint8_t>(msi.offset + 12) : 0;
            }
            plan.reason = Reason::Ok;
            return plan;
        }

        inline const char* describe(Reason reason)
        {
            switch (reason)
            {
            case Reason::Ok: return "ok";
            case Reason::InvalidArgument: return "invalid argument";
            case Reason::CapabilityListInvalid: return "capability list invalid or unreadable";
            case Reason::NoMsiCapability: return "device has no MSI capability";
            case Reason::MsixAlreadyEnabled: return "MSI-X is already enabled";
            case Reason::UnsupportedLayout: return "unsupported MSI capability layout";
            case Reason::BadVector: return "vector not allowed for MSI";
            case Reason::ConfigWriteFailed: return "PCI configuration write did not stick";
            case Reason::ReadbackMismatch: return "MSI register readback mismatch";
            }
            return "unknown";
        }
    }

    /* State needed to undo enable_msi(). */
    struct MsiState
    {
        bool active;
        uint8_t control_offset;
        uint16_t original_command;
    };

    /* Programs and enables ONE MSI vector (fixed delivery, physical
     * destination apic_id) and sets the PCI Command INTx Disable bit so
     * legacy INTx is not also active. MSI-X is never modified. On any
     * failure everything written is rolled back and the reason is returned.
     * The caller must have registered a handler for `vector` and made the
     * local APIC ready first. */
    Msi::Reason enable_msi(const DeviceAddress& address, uint8_t vector,
                           uint8_t apic_id, MsiState* state);
    /* Clears the MSI enable bit and restores the INTx Disable bit. */
    void disable_msi(const DeviceAddress& address, MsiState* state);
}
