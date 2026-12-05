#include "pci.hpp"

#include "io.hpp"

namespace
{
    constexpr uint16_t CONFIG_ADDRESS = 0x0CF8;
    constexpr uint16_t CONFIG_DATA = 0x0CFC;
    constexpr uint32_t CONFIG_ENABLE = 0x80000000U;
    constexpr uint16_t MAX_BUSES = 256;

    PCI::Summary devices_found{};
    bool initialized = false;

    static uint32_t read_config32(uint8_t bus, uint8_t device,
                                  uint8_t function, uint8_t offset)
    {
        const uint32_t address = CONFIG_ENABLE |
            (static_cast<uint32_t>(bus) << 16) |
            (static_cast<uint32_t>(device) << 11) |
            (static_cast<uint32_t>(function) << 8) |
            (static_cast<uint32_t>(offset) & 0xFCU);
        outl(CONFIG_ADDRESS, address);
        return inl(CONFIG_DATA);
    }

    static uint16_t read_config16(uint8_t bus, uint8_t device,
                                  uint8_t function, uint8_t offset)
    {
        const uint32_t address = CONFIG_ENABLE |
            (static_cast<uint32_t>(bus) << 16) |
            (static_cast<uint32_t>(device) << 11) |
            (static_cast<uint32_t>(function) << 8) |
            (static_cast<uint32_t>(offset) & 0xFCU);
        outl(CONFIG_ADDRESS, address);
        return inw(static_cast<uint16_t>(CONFIG_DATA + (offset & 2U)));
    }

    static void write_config16(uint8_t bus, uint8_t device,
                               uint8_t function, uint8_t offset,
                               uint16_t value)
    {
        const uint32_t address = CONFIG_ENABLE |
            (static_cast<uint32_t>(bus) << 16) |
            (static_cast<uint32_t>(device) << 11) |
            (static_cast<uint32_t>(function) << 8) |
            (static_cast<uint32_t>(offset) & 0xFCU);
        outl(CONFIG_ADDRESS, address);
        outw(static_cast<uint16_t>(CONFIG_DATA + (offset & 2U)), value);
    }

    static void write_config32(uint8_t bus, uint8_t device,
                               uint8_t function, uint8_t offset,
                               uint32_t value)
    {
        const uint32_t address = CONFIG_ENABLE |
            (static_cast<uint32_t>(bus) << 16) |
            (static_cast<uint32_t>(device) << 11) |
            (static_cast<uint32_t>(function) << 8) |
            (static_cast<uint32_t>(offset) & 0xFCU);
        outl(CONFIG_ADDRESS, address);
        outl(CONFIG_DATA, value);
    }

    struct ConfigAddress
    {
        uint8_t bus;
        uint8_t device;
        uint8_t function;
    };

    /* Byte reader for the capability parser; read-only. */
    static bool read_config_byte(void* context, uint16_t offset,
                                 uint8_t* value)
    {
        if (context == nullptr || value == nullptr || offset > 0xFFU)
            return false;
        const ConfigAddress* address =
            static_cast<const ConfigAddress*>(context);
        const uint32_t dword = read_config32(
            address->bus, address->device, address->function,
            static_cast<uint8_t>(offset & 0xFCU));
        *value = static_cast<uint8_t>(dword >> ((offset & 3U) * 8U));
        return true;
    }

    static uint16_t vendor_id(uint32_t id_register)
    {
        return static_cast<uint16_t>(id_register & 0xFFFFU);
    }

    static bool device_present(uint32_t id_register)
    {
        const uint16_t vendor = vendor_id(id_register);
        return vendor != 0x0000 && vendor != 0xFFFF;
    }
}

namespace PCI
{
    bool initialize()
    {
        Summary discovered{};
        uint8_t bus_queue[MAX_BUSES]{};
        bool bus_queued[MAX_BUSES]{};
        uint16_t queue_tail = 1;

        bus_queue[0] = 0;
        bus_queued[0] = true;

        for (uint16_t queue_head = 0; queue_head < queue_tail; ++queue_head)
        {
            const uint8_t bus = bus_queue[queue_head];
            for (uint8_t device = 0; device < 32; ++device)
            {
                const uint32_t function0_id =
                    read_config32(bus, device, 0, 0x00);
                if (!device_present(function0_id))
                    continue;

                const uint8_t header_type = static_cast<uint8_t>(
                    (read_config32(bus, device, 0, 0x0C) >> 16) & 0xFFU);
                const uint8_t function_count =
                    (header_type & 0x80U) ? 8 : 1;

                for (uint8_t function = 0; function < function_count;
                     ++function)
                {
                    const uint32_t id_register = function == 0
                        ? function0_id
                        : read_config32(bus, device, function, 0x00);
                    if (!device_present(id_register))
                        continue;

                    ++discovered.devices;
                    const uint32_t class_register =
                        read_config32(bus, device, function, 0x08);
                    const uint8_t class_code = static_cast<uint8_t>(
                        class_register >> 24);
                    const uint8_t subclass = static_cast<uint8_t>(
                        class_register >> 16);
                    const uint8_t programming_interface = static_cast<uint8_t>(
                        class_register >> 8);

                    if (class_code == 0x01)
                    {
                        ++discovered.mass_storage_controllers;
                        if (subclass == 0x06)
                        {
                            ++discovered.ahci_controllers;
                            if (!discovered.ahci.found)
                            {
                                discovered.ahci.address = {bus, device,
                                                          function};
                                discovered.ahci.vendor_id =
                                    vendor_id(id_register);
                                discovered.ahci.device_id =
                                    static_cast<uint16_t>(id_register >> 16);
                                discovered.ahci.bar5 = read_config32(
                                    bus, device, function, 0x24);
                                discovered.ahci.found = true;
                            }
                        }
                    }
                    else if (class_code == 0x0C && subclass == 0x03)
                    {
                        ++discovered.usb_controllers;
                        if (programming_interface == 0x30)
                            ++discovered.xhci_controllers;
                    }

                    const uint8_t function_header = static_cast<uint8_t>(
                        (read_config32(bus, device, function, 0x0C) >> 16) &
                        0xFFU);
                    if (class_code != 0x06 || subclass != 0x04 ||
                        (function_header & 0x7FU) != 0x01)
                    {
                        continue;
                    }

                    ++discovered.bridges;
                    const uint32_t bus_numbers =
                        read_config32(bus, device, function, 0x18);
                    const uint8_t secondary_bus = static_cast<uint8_t>(
                        (bus_numbers >> 8) & 0xFFU);
                    if (secondary_bus != 0 && !bus_queued[secondary_bus] &&
                        queue_tail < MAX_BUSES)
                    {
                        bus_queued[secondary_bus] = true;
                        bus_queue[queue_tail++] = secondary_bus;
                    }
                }
            }
        }

        devices_found = discovered;
        initialized = true;
        return discovered.devices != 0;
    }

    bool self_test()
    {
        return initialized && devices_found.devices != 0;
    }

    Summary summary()
    {
        return devices_found;
    }

    bool enable_memory_and_bus_master(const DeviceAddress& address)
    {
        constexpr uint16_t MEMORY_SPACE_ENABLE = 1U << 1;
        constexpr uint16_t BUS_MASTER_ENABLE = 1U << 2;
        constexpr uint16_t ENABLE_BITS =
            MEMORY_SPACE_ENABLE | BUS_MASTER_ENABLE;

        const uint16_t command = read_config16(
            address.bus, address.device, address.function, 0x04);
        write_config16(address.bus, address.device, address.function, 0x04,
                       static_cast<uint16_t>(command | ENABLE_BITS));
        return (read_config16(address.bus, address.device,
                              address.function, 0x04) & ENABLE_BITS) ==
               ENABLE_BITS;
    }

    CapabilityResult query_capabilities(const DeviceAddress& address)
    {
        CapabilityResult result{};
        if (address.device >= 32 || address.function >= 8 ||
            !device_present(read_config32(address.bus, address.device,
                                          address.function, 0x00)))
        {
            result.status = Capabilities::Status::Unreadable;
            result.error = Capabilities::Error::ReadFailed;
            return result;
        }

        ConfigAddress config{address.bus, address.device, address.function};
        return Capabilities::parse(read_config_byte, &config);
    }

    Msi::Reason enable_msi(const DeviceAddress& address, uint8_t vector,
                           uint8_t apic_id, MsiState* state)
    {
        if (state == nullptr || address.device >= 32 || address.function >= 8)
            return Msi::Reason::InvalidArgument;
        *state = {};
        if (!Msi::vector_is_valid(vector))
            return Msi::Reason::BadVector;

        const Msi::Plan plan = Msi::select(query_capabilities(address));
        if (plan.reason != Msi::Reason::Ok)
            return plan.reason;

        const uint8_t bus = address.bus;
        const uint8_t dev = address.device;
        const uint8_t fn = address.function;
        const uint16_t command = read_config16(bus, dev, fn, 0x04);
        const uint16_t control =
            read_config16(bus, dev, fn, plan.control_offset);

        /* Step 1: make sure MSI is off and asks for exactly one vector
         * (Multiple Message Enable = 0) while the message is programmed. */
        const uint16_t quiesced = static_cast<uint16_t>(
            control & ~(Msi::CONTROL_ENABLE | Msi::CONTROL_MME_MASK));
        write_config16(bus, dev, fn, plan.control_offset, quiesced);
        if ((read_config16(bus, dev, fn, plan.control_offset) &
             (Msi::CONTROL_ENABLE | Msi::CONTROL_MME_MASK)) != 0)
        {
            return Msi::Reason::ConfigWriteFailed;
        }

        /* From here on, any failure must undo what was written. */
        state->control_offset = plan.control_offset;
        state->original_command = command;
        state->active = true;
        const uint32_t message_low = Msi::message_address(apic_id);
        const uint16_t message_data = Msi::message_data(vector);

        write_config32(bus, dev, fn, plan.address_low_offset, message_low);
        if (plan.address_64bit)
            write_config32(bus, dev, fn, plan.address_high_offset, 0);
        write_config16(bus, dev, fn, plan.data_offset, message_data);
        if (plan.per_vector_masking)
            write_config32(bus, dev, fn, plan.mask_offset, 0);

        bool verified =
            read_config32(bus, dev, fn, plan.address_low_offset) ==
                message_low &&
            read_config16(bus, dev, fn, plan.data_offset) == message_data;
        if (verified && plan.address_64bit)
        {
            verified = read_config32(bus, dev, fn,
                                     plan.address_high_offset) == 0;
        }
        if (!verified)
        {
            disable_msi(address, state);
            return Msi::Reason::ReadbackMismatch;
        }

        /* Step 2: silence legacy INTx, then enable MSI. */
        write_config16(bus, dev, fn, 0x04,
                       static_cast<uint16_t>(command |
                                             Msi::COMMAND_INTX_DISABLE));
        if ((read_config16(bus, dev, fn, 0x04) &
             Msi::COMMAND_INTX_DISABLE) == 0)
        {
            disable_msi(address, state);
            return Msi::Reason::ConfigWriteFailed;
        }

        write_config16(bus, dev, fn, plan.control_offset,
                       static_cast<uint16_t>(quiesced | Msi::CONTROL_ENABLE));
        if ((read_config16(bus, dev, fn, plan.control_offset) &
             Msi::CONTROL_ENABLE) == 0)
        {
            disable_msi(address, state);
            return Msi::Reason::ConfigWriteFailed;
        }
        return Msi::Reason::Ok;
    }

    void disable_msi(const DeviceAddress& address, MsiState* state)
    {
        if (state == nullptr || !state->active)
            return;

        const uint8_t bus = address.bus;
        const uint8_t dev = address.device;
        const uint8_t fn = address.function;
        const uint16_t control =
            read_config16(bus, dev, fn, state->control_offset);
        write_config16(bus, dev, fn, state->control_offset,
                       static_cast<uint16_t>(control & ~Msi::CONTROL_ENABLE));

        /* Restore only the INTx Disable bit; keep memory/bus-master bits. */
        const uint16_t command = read_config16(bus, dev, fn, 0x04);
        const uint16_t restored = static_cast<uint16_t>(
            (command & ~Msi::COMMAND_INTX_DISABLE) |
            (state->original_command & Msi::COMMAND_INTX_DISABLE));
        write_config16(bus, dev, fn, 0x04, restored);
        state->active = false;
    }
}
