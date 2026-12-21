#include "ahci.hpp"

#include "pci.hpp"
#include "../interrupts/interrupts.hpp"
#include "../memory/physical.hpp"
#include "../memory/phys_access.hpp"
#include "../memory/virtual.hpp"

namespace
{
    constexpr uint32_t HBA_CAP = 0x00;
    constexpr uint32_t HBA_GHC = 0x04;
    constexpr uint32_t HBA_IS = 0x08;
    constexpr uint32_t HBA_PI = 0x0C;
    constexpr uint32_t HBA_CAP2 = 0x24;
    constexpr uint32_t HBA_BOHC = 0x28;
    constexpr uint32_t HBA_PORTS = 0x100;
    constexpr uint32_t HBA_PORT_STRIDE = 0x80;

    constexpr uint32_t GHC_INTERRUPT_ENABLE = 1U << 1;
    constexpr uint32_t GHC_AHCI_ENABLE = 1U << 31;
    constexpr uint32_t CAP2_BIOS_HANDOFF = 1U << 0;
    constexpr uint32_t BOHC_BIOS_OWNED = 1U << 0;
    constexpr uint32_t BOHC_OS_OWNED = 1U << 1;

    constexpr uint32_t PORT_COMMAND_LIST_BASE = 0x00;
    constexpr uint32_t PORT_FIS_BASE = 0x08;
    constexpr uint32_t PORT_INTERRUPT_STATUS = 0x10;
    constexpr uint32_t PORT_INTERRUPT_ENABLE = 0x14;
    constexpr uint32_t PORT_COMMAND = 0x18;
    constexpr uint32_t PORT_TASK_FILE_DATA = 0x20;
    constexpr uint32_t PORT_SIGNATURE = 0x24;
    constexpr uint32_t PORT_SATA_STATUS = 0x28;
    constexpr uint32_t PORT_ERROR = 0x30;
    constexpr uint32_t PORT_ACTIVE = 0x34;
    constexpr uint32_t PORT_COMMAND_ISSUE = 0x38;

    constexpr uint32_t PORT_CMD_START = 1U << 0;
    constexpr uint32_t PORT_CMD_FIS_RECEIVE = 1U << 4;
    constexpr uint32_t PORT_CMD_COMMAND_RUNNING = 1U << 15;
    constexpr uint32_t PORT_CMD_FIS_RUNNING = 1U << 14;

    constexpr uint32_t PORT_IS_TASK_FILE_ERROR = 1U << 30;
    constexpr uint32_t PORT_IS_D2H_REGISTER_FIS = 1U << 0;
    constexpr uint32_t PORT_IS_FATAL_ERRORS =
        (1U << 30) | (1U << 29) | (1U << 28) | (1U << 27);
    constexpr uint32_t MSI_PORT_INTERRUPT_MASK =
        PORT_IS_D2H_REGISTER_FIS | PORT_IS_FATAL_ERRORS;
    constexpr uint32_t MSI_WAIT_TICKS = 100; /* 1 s at the 100 Hz PIT */
    constexpr uint64_t MSI_WAIT_SPIN_LIMIT = 300000000ULL;
    constexpr uint32_t SATA_SIGNATURE = 0x00000101U;
    constexpr uint32_t ATAPI_SIGNATURE = 0xEB140101U;
    constexpr uint8_t FIS_TYPE_REG_H2D = 0x27;
    constexpr uint8_t ATA_CMD_IDENTIFY = 0xEC;
    constexpr uint8_t ATA_CMD_READ_DMA = 0xC8;
    constexpr uint8_t ATA_CMD_READ_DMA_EXT = 0x25;
    constexpr uint8_t ATA_CMD_WRITE_DMA = 0xCA;
    constexpr uint8_t ATA_CMD_WRITE_DMA_EXT = 0x35;
    constexpr uint8_t ATA_CMD_FLUSH_CACHE = 0xE7;
    constexpr uint8_t ATA_CMD_FLUSH_CACHE_EXT = 0xEA;
    constexpr uint64_t WRITE_TEST_LBA = 40;

    constexpr uint64_t PAGE_SIZE = 0x1000;
    constexpr uint32_t SECTOR_SIZE = 512;
    constexpr uint32_t POLL_LIMIT = 50000000U;
    constexpr uint64_t DMA_WAIT_TICKS = 500; /* 5 s at the 100 Hz PIT */
    constexpr uint64_t DMA_WAIT_SPIN_LIMIT = 200000000ULL;

    struct CommandHeader
    {
        uint32_t flags_and_prdt_length;
        uint32_t transferred_bytes;
        uint32_t command_table_low;
        uint32_t command_table_high;
        uint32_t reserved[4];
    };
    static_assert(sizeof(CommandHeader) == 32,
                  "AHCI command header must be 32 bytes");

    struct PhysicalRegionDescriptor
    {
        uint32_t data_base_low;
        uint32_t data_base_high;
        uint32_t reserved;
        uint32_t byte_count_and_interrupt;
    };
    static_assert(sizeof(PhysicalRegionDescriptor) == 16,
                  "AHCI PRDT entry must be 16 bytes");

    struct CommandTable
    {
        uint8_t command_fis[64];
        uint8_t atapi_command[16];
        uint8_t reserved[48];
        PhysicalRegionDescriptor prdt[1];
    };

    struct RegisterFisH2D
    {
        uint8_t type;
        uint8_t flags;
        uint8_t command;
        uint8_t feature_low;
        uint8_t lba0;
        uint8_t lba1;
        uint8_t lba2;
        uint8_t device;
        uint8_t lba3;
        uint8_t lba4;
        uint8_t lba5;
        uint8_t feature_high;
        uint8_t count_low;
        uint8_t count_high;
        uint8_t icc;
        uint8_t control;
        uint8_t reserved[4];
    };
    static_assert(sizeof(RegisterFisH2D) == 20,
                  "AHCI register FIS must be 20 bytes");

    struct PortContext
    {
        volatile uint32_t* registers;
        uint64_t command_list_page;
        uint64_t fis_page;
        uint64_t command_table_page;
        uint64_t data_page;
        bool ready;
    };

    AHCI::Summary controller_summary{};
    PortContext disk_port{};
    bool controller_initialized = false;
    bool lba48_supported = false;
    AHCI::FailureInfo last_dma_failure{};

    static void record_failure(uint32_t stage, uint64_t lba,
                               uint32_t task_file, uint32_t interrupt_status,
                               uint32_t command_issue, uint32_t active)
    {
        last_dma_failure = {
            lba, stage, task_file, interrupt_status, command_issue, active};
    }

    /* Written by the MSI handler (interrupt context), read by the waiter. */
    volatile bool msi_armed = false;
    volatile bool msi_done = false;
    volatile bool msi_error = false;
    volatile uint32_t msi_isr_count = 0;
    volatile uint32_t msi_port_status = 0;
    volatile uint32_t* msi_hba = nullptr;

    static uint32_t read_register(volatile uint32_t* registers,
                                  uint32_t offset)
    {
        return registers[offset / sizeof(uint32_t)];
    }

    static void write_register(volatile uint32_t* registers,
                               uint32_t offset, uint32_t value)
    {
        registers[offset / sizeof(uint32_t)] = value;
    }

    static bool wait_register_mask(volatile uint32_t* registers,
                                   uint32_t offset, uint32_t mask,
                                   bool set)
    {
        for (uint32_t spin = 0; spin < POLL_LIMIT; ++spin)
        {
            const bool is_set =
                (read_register(registers, offset) & mask) != 0;
            if (is_set == set)
                return true;
            __asm__ __volatile__("pause");
        }
        return false;
    }

    static bool request_os_ownership(volatile uint32_t* hba)
    {
        if ((read_register(hba, HBA_CAP2) & CAP2_BIOS_HANDOFF) == 0)
            return true;

        uint32_t handoff = read_register(hba, HBA_BOHC);
        if ((handoff & BOHC_OS_OWNED) == 0)
        {
            handoff |= BOHC_OS_OWNED;
            write_register(hba, HBA_BOHC, handoff);
        }

        return wait_register_mask(hba, HBA_BOHC, BOHC_BIOS_OWNED, false);
    }

    static bool allocate_dma_page(uint64_t* page)
    {
        if (!page)
            return false;
        *page = Memory::Physical::allocate_page();
        if (*page == 0 || (*page & (PAGE_SIZE - 1)) != 0 ||
            *page > UINT32_MAX)
        {
            if (*page != 0)
            {
                Memory::Physical::free_page(*page);
                *page = 0;
            }
            return false;
        }

        uint64_t translated = 0;
        if (!Memory::Virtual::translate(*page, &translated) ||
            translated != *page)
        {
            Memory::Physical::free_page(*page);
            *page = 0;
            return false;
        }
        return true;
    }

    static void free_unpublished_pages(const uint64_t* pages,
                                      uint32_t count)
    {
        for (uint32_t index = 0; index < count; ++index)
        {
            if (pages[index] != 0)
                Memory::Physical::free_page(pages[index]);
        }
    }

    static bool prepare_port(uint32_t port_number)
    {
        const uint64_t port_offset = HBA_PORTS +
            static_cast<uint64_t>(port_number) * HBA_PORT_STRIDE;
        volatile uint32_t* const port = reinterpret_cast<volatile uint32_t*>(
            reinterpret_cast<uintptr_t>(
                reinterpret_cast<volatile uint8_t*>(
                    controller_summary.mmio_base) + port_offset));

        uint64_t pages[4]{};
        uint32_t allocated = 0;
        for (; allocated < 4; ++allocated)
        {
            if (!allocate_dma_page(&pages[allocated]))
            {
                free_unpublished_pages(pages, allocated);
                return false;
            }
        }

        uint32_t command = read_register(port, PORT_COMMAND);
        command &= ~PORT_CMD_START;
        write_register(port, PORT_COMMAND, command);
        if (!wait_register_mask(port, PORT_COMMAND,
                                PORT_CMD_COMMAND_RUNNING, false))
        {
            free_unpublished_pages(pages, allocated);
            return false;
        }

        command = read_register(port, PORT_COMMAND);
        command &= ~PORT_CMD_FIS_RECEIVE;
        write_register(port, PORT_COMMAND, command);
        if (!wait_register_mask(port, PORT_COMMAND,
                                PORT_CMD_FIS_RUNNING, false))
        {
            free_unpublished_pages(pages, allocated);
            return false;
        }

        disk_port.registers = port;
        disk_port.command_list_page = pages[0];
        disk_port.fis_page = pages[1];
        disk_port.command_table_page = pages[2];
        disk_port.data_page = pages[3];

        write_register(port, PORT_COMMAND_LIST_BASE,
                       static_cast<uint32_t>(pages[0]));
        write_register(port, PORT_COMMAND_LIST_BASE + 4, 0);
        write_register(port, PORT_FIS_BASE,
                       static_cast<uint32_t>(pages[1]));
        write_register(port, PORT_FIS_BASE + 4, 0);
        write_register(port, PORT_INTERRUPT_STATUS, 0xFFFFFFFFU);
        write_register(port, PORT_ERROR, 0xFFFFFFFFU);
        write_register(port, PORT_INTERRUPT_ENABLE, 0);

        command = read_register(port, PORT_COMMAND);
        command |= PORT_CMD_FIS_RECEIVE;
        write_register(port, PORT_COMMAND, command);
        if (!wait_register_mask(port, PORT_COMMAND,
                                PORT_CMD_FIS_RUNNING, true))
        {
            /* The controller now references these pages; keep them reserved. */
            return false;
        }

        command = read_register(port, PORT_COMMAND);
        command |= PORT_CMD_START;
        write_register(port, PORT_COMMAND, command);
        if (!wait_register_mask(port, PORT_COMMAND,
                                PORT_CMD_COMMAND_RUNNING, true))
        {
            /* The controller now references these pages; keep them reserved. */
            return false;
        }

        disk_port.ready = true;
        controller_summary.command_engine_ready = true;
        return true;
    }

    static bool issue_dma_command(uint8_t command, uint64_t lba,
                                  bool use_lba48, bool is_write,
                                  bool wait_for_msi = false)
    {
        if (!disk_port.ready)
        {
            record_failure(1, lba, 0, 0, 0, 0);
            return false;
        }

        const uint32_t busy_mask = (1U << 7) | (1U << 3);
        bool task_file_ready = false;
        uint32_t last_tfd = 0;
        for (uint32_t spin = 0; spin < POLL_LIMIT; ++spin)
        {
            const uint32_t task_file = read_register(
                disk_port.registers, PORT_TASK_FILE_DATA);
            last_tfd = task_file;
            if (task_file & 1U)
            {
                record_failure(2, lba, task_file,
                               read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                               read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                               read_register(disk_port.registers, PORT_ACTIVE));
                return false;
            }
            if ((task_file & busy_mask) == 0)
            {
                task_file_ready = true;
                break;
            }
            __asm__ __volatile__("pause");
        }
        if (!task_file_ready)
        {
            record_failure(3, lba, last_tfd,
                           read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                           read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                           read_register(disk_port.registers, PORT_ACTIVE));
            return false;
        }

        const uint32_t command_bit = 1U;
        const uint32_t pre_ci = read_register(disk_port.registers, PORT_COMMAND_ISSUE);
        const uint32_t pre_active = read_register(disk_port.registers, PORT_ACTIVE);
        if ((pre_ci & command_bit) != 0 || (pre_active & command_bit) != 0)
        {
            record_failure(4, lba, last_tfd,
                           read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                           pre_ci, pre_active);
            return false;
        }

        CommandHeader* const headers = reinterpret_cast<CommandHeader*>(
            Memory::phys_to_ptr(disk_port.command_list_page));
        CommandTable* const table = reinterpret_cast<CommandTable*>(
            Memory::phys_to_ptr(disk_port.command_table_page));
        RegisterFisH2D* const fis =
            reinterpret_cast<RegisterFisH2D*>(table->command_fis);

        headers[0] = {};
        headers[0].flags_and_prdt_length =
            5U | (1U << 16) | (is_write ? (1U << 6) : 0U);
        headers[0].command_table_low =
            static_cast<uint32_t>(disk_port.command_table_page);
        headers[0].command_table_high = 0;
        *table = {};
        table->prdt[0].data_base_low =
            static_cast<uint32_t>(disk_port.data_page);
        table->prdt[0].data_base_high = 0;
        table->prdt[0].byte_count_and_interrupt =
            (SECTOR_SIZE - 1U) | (1U << 31);

        fis->type = FIS_TYPE_REG_H2D;
        fis->flags = 1U << 7;
        fis->command = command;
        if (command != ATA_CMD_IDENTIFY)
        {
            fis->lba0 = static_cast<uint8_t>(lba);
            fis->lba1 = static_cast<uint8_t>(lba >> 8);
            fis->lba2 = static_cast<uint8_t>(lba >> 16);
            fis->device = 1U << 6;
            fis->count_low = 1;
            if (use_lba48)
            {
                fis->lba3 = static_cast<uint8_t>(lba >> 24);
                fis->lba4 = static_cast<uint8_t>(lba >> 32);
                fis->lba5 = static_cast<uint8_t>(lba >> 40);
                fis->count_high = 0;
            }
            else
            {
                fis->device |= static_cast<uint8_t>((lba >> 24) & 0x0FU);
            }
        }

        write_register(disk_port.registers, PORT_INTERRUPT_STATUS,
                       0xFFFFFFFFU);
        write_register(disk_port.registers, PORT_ERROR, 0xFFFFFFFFU);
        __asm__ __volatile__("sfence" ::: "memory");
        if (wait_for_msi)
        {
            msi_error = false;
            msi_done = false;
            msi_armed = true;
        }
        write_register(disk_port.registers, PORT_COMMAND_ISSUE, command_bit);

        if (wait_for_msi)
        {
            /* Completion must be reported by the MSI handler. Bounded by
             * both PIT ticks and a spin cap, so a missing interrupt (or a
             * stalled timer) cannot hang boot. */
            const uint64_t start_ticks = Interrupts::timer_ticks();
            for (uint64_t spin = 0; spin < MSI_WAIT_SPIN_LIMIT; ++spin)
            {
                if (msi_done ||
                    Interrupts::timer_ticks() - start_ticks >= MSI_WAIT_TICKS)
                {
                    break;
                }
                __asm__ __volatile__("pause");
            }
            msi_armed = false;
            if (!msi_done || msi_error)
                return false;
        }

        bool command_completed = false;
        const uint64_t poll_start_ticks = Interrupts::timer_ticks();
        for (uint64_t spin = 0; spin < DMA_WAIT_SPIN_LIMIT; ++spin)
        {
            const uint32_t is_val = read_register(
                disk_port.registers, PORT_INTERRUPT_STATUS);
            if ((is_val & PORT_IS_TASK_FILE_ERROR) != 0)
            {
                record_failure(6, lba,
                               read_register(disk_port.registers, PORT_TASK_FILE_DATA),
                               is_val,
                               read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                               read_register(disk_port.registers, PORT_ACTIVE));
                return false;
            }
            if ((read_register(disk_port.registers, PORT_COMMAND_ISSUE) &
                 command_bit) == 0)
            {
                command_completed = true;
                break;
            }
            const uint64_t elapsed_ticks =
                Interrupts::timer_ticks() - poll_start_ticks;
            if (elapsed_ticks >= DMA_WAIT_TICKS ||
                (elapsed_ticks == 0 && spin >= POLL_LIMIT))
            {
                break;
            }
            __asm__ __volatile__("pause");
        }
        if (!command_completed)
        {
            record_failure(7, lba,
                           read_register(disk_port.registers, PORT_TASK_FILE_DATA),
                           read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                           read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                           read_register(disk_port.registers, PORT_ACTIVE));
            return false;
        }

        __asm__ __volatile__("mfence" ::: "memory");
        const uint32_t task_file = read_register(
            disk_port.registers, PORT_TASK_FILE_DATA);
        if ((task_file & (1U | busy_mask)) != 0)
        {
            record_failure(8, lba, task_file,
                           read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                           read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                           read_register(disk_port.registers, PORT_ACTIVE));
            return false;
        }
        return true;
    }

    /* AHCI MSI completion handler. Interrupt context: register access and
     * volatile stores only. Port status is cleared write-one-to-clear
     * (PxIS first, then the matching HBA IS bit). */
    static void ahci_msi_handler()
    {
        volatile uint32_t* const hba = msi_hba;
        volatile uint32_t* const port = disk_port.registers;
        if (!hba || !port)
            return;

        const uint32_t port_bit = 1U << controller_summary.first_sata_port;
        if ((read_register(hba, HBA_IS) & port_bit) == 0)
            return; /* Not ours / nothing pending. */

        const uint32_t status = read_register(port, PORT_INTERRUPT_STATUS);
        write_register(port, PORT_INTERRUPT_STATUS, status);
        write_register(hba, HBA_IS, port_bit);

        msi_isr_count = msi_isr_count + 1;
        msi_port_status = msi_port_status | status;
        if (!msi_armed)
            return;
        if ((status & PORT_IS_FATAL_ERRORS) != 0)
        {
            msi_error = true;
            msi_done = true;
        }
        else if ((status & PORT_IS_D2H_REGISTER_FIS) != 0)
        {
            msi_done = true;
        }
    }

    /* Returns the HBA/port to the polling configuration: interrupts off at
     * the HBA and the port, all pending status cleared. */
    static void quiesce_ahci_interrupts()
    {
        volatile uint32_t* const hba = msi_hba;
        volatile uint32_t* const port = disk_port.registers;
        if (!hba || !port)
            return;
        write_register(hba, HBA_GHC,
                       read_register(hba, HBA_GHC) & ~GHC_INTERRUPT_ENABLE);
        write_register(port, PORT_INTERRUPT_ENABLE, 0);
        write_register(port, PORT_INTERRUPT_STATUS, 0xFFFFFFFFU);
        write_register(hba, HBA_IS, 0xFFFFFFFFU);
    }

    static bool issue_flush_cache_command(uint8_t command)
    {
        if (!disk_port.ready)
            return false;

        const uint32_t busy_mask = (1U << 7) | (1U << 3);
        bool task_file_ready = false;
        for (uint32_t spin = 0; spin < POLL_LIMIT; ++spin)
        {
            const uint32_t task_file = read_register(
                disk_port.registers, PORT_TASK_FILE_DATA);
            if (task_file & 1U)
                return false;
            if ((task_file & busy_mask) == 0)
            {
                task_file_ready = true;
                break;
            }
            __asm__ __volatile__("pause");
        }
        if (!task_file_ready)
            return false;

        const uint32_t command_bit = 1U;
        if ((read_register(disk_port.registers, PORT_COMMAND_ISSUE) &
             command_bit) != 0 ||
            (read_register(disk_port.registers, PORT_ACTIVE) & command_bit) != 0)
        {
            return false;
        }

        CommandHeader* const headers = reinterpret_cast<CommandHeader*>(
            Memory::phys_to_ptr(disk_port.command_list_page));
        CommandTable* const table = reinterpret_cast<CommandTable*>(
            Memory::phys_to_ptr(disk_port.command_table_page));
        *table = {};
        headers[0] = {};
        headers[0].flags_and_prdt_length = 5U;
        headers[0].command_table_low =
            static_cast<uint32_t>(disk_port.command_table_page);
        headers[0].command_table_high = 0;

        RegisterFisH2D* const fis =
            reinterpret_cast<RegisterFisH2D*>(table->command_fis);
        fis->type = FIS_TYPE_REG_H2D;
        fis->flags = 1U << 7;
        fis->command = command;

        write_register(disk_port.registers, PORT_INTERRUPT_STATUS,
                       0xFFFFFFFFU);
        write_register(disk_port.registers, PORT_ERROR, 0xFFFFFFFFU);
        __asm__ __volatile__("sfence" ::: "memory");
        write_register(disk_port.registers, PORT_COMMAND_ISSUE, command_bit);

        bool command_completed = false;
        for (uint32_t spin = 0; spin < POLL_LIMIT; ++spin)
        {
            const uint32_t is_val = read_register(
                disk_port.registers, PORT_INTERRUPT_STATUS);
            if ((is_val & PORT_IS_TASK_FILE_ERROR) != 0)
            {
                record_failure(6, 0,
                               read_register(disk_port.registers, PORT_TASK_FILE_DATA),
                               is_val,
                               read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                               read_register(disk_port.registers, PORT_ACTIVE));
                return false;
            }
            if ((read_register(disk_port.registers, PORT_COMMAND_ISSUE) &
                 command_bit) == 0)
            {
                command_completed = true;
                break;
            }
            __asm__ __volatile__("pause");
        }
        if (!command_completed)
        {
            record_failure(7, 0,
                           read_register(disk_port.registers, PORT_TASK_FILE_DATA),
                           read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                           read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                           read_register(disk_port.registers, PORT_ACTIVE));
            return false;
        }

        __asm__ __volatile__("mfence" ::: "memory");
        const uint32_t task_file = read_register(
            disk_port.registers, PORT_TASK_FILE_DATA);
        if ((task_file & (1U | busy_mask)) != 0)
        {
            record_failure(8, 0, task_file,
                           read_register(disk_port.registers, PORT_INTERRUPT_STATUS),
                           read_register(disk_port.registers, PORT_COMMAND_ISSUE),
                           read_register(disk_port.registers, PORT_ACTIVE));
            return false;
        }
        return true;
    }

    static bool identify_disk()
    {
        if (!issue_dma_command(ATA_CMD_IDENTIFY, 0, false, false))
            return false;

        const volatile uint16_t* const identify =
            reinterpret_cast<volatile const uint16_t*>(
                Memory::phys_to_ptr(disk_port.data_page));
        const uint16_t capabilities = identify[49];
        if ((capabilities & (1U << 8)) == 0)
            return false; /* This first block driver uses DMA commands. */

        const uint16_t command_sets_supported = identify[83];
        const uint16_t command_sets_enabled = identify[86];
        lba48_supported =
            (command_sets_supported & (1U << 10)) != 0 &&
            (command_sets_enabled & (1U << 10)) != 0;

        uint64_t sector_count = 0;
        if (lba48_supported)
        {
            sector_count = static_cast<uint64_t>(identify[100]) |
                (static_cast<uint64_t>(identify[101]) << 16) |
                (static_cast<uint64_t>(identify[102]) << 32) |
                (static_cast<uint64_t>(identify[103]) << 48);
        }
        else if (capabilities & (1U << 9))
        {
            sector_count = static_cast<uint64_t>(identify[60]) |
                (static_cast<uint64_t>(identify[61]) << 16);
        }
        if (sector_count == 0)
            return false;

        uint32_t logical_sector_size = SECTOR_SIZE;
        const uint16_t sector_info = identify[106];
        if ((sector_info & 0xC000U) == 0x4000U &&
            (sector_info & (1U << 12)) != 0)
        {
            const uint32_t logical_sector_words =
                static_cast<uint32_t>(identify[117]) |
                (static_cast<uint32_t>(identify[118]) << 16);
            if (logical_sector_words == 0 ||
                logical_sector_words > UINT32_MAX / 2)
            {
                return false;
            }
            logical_sector_size = logical_sector_words * 2;
        }
        if (logical_sector_size != SECTOR_SIZE)
            return false; /* Sector-size discovery is ready for 512-byte media. */

        controller_summary.capacity_sectors = sector_count;
        controller_summary.logical_sector_size = logical_sector_size;
        controller_summary.device_identified = true;
        return true;
    }
}

namespace AHCI
{
    bool initialize()
    {
        if (controller_initialized)
            return true;

        const PCI::Summary pci = PCI::summary();
        if (!pci.ahci.found)
            return false;

        const uint32_t raw_bar = pci.ahci.bar5;
        const uint32_t memory_type = (raw_bar >> 1) & 0x03U;
        if ((raw_bar & 1U) != 0 || memory_type >= 0x02U)
            return false;

        const uint64_t mmio_base = raw_bar & 0xFFFFFFF0U;
        constexpr uint64_t HBA_REGISTER_BYTES = 0x1100;
        if (mmio_base == 0 || mmio_base > 0x100000000ULL -
                                           HBA_REGISTER_BYTES ||
            !PCI::enable_memory_and_bus_master(pci.ahci.address))
        {
            return false;
        }

        uint64_t translated = 0;
        if (!Memory::Virtual::translate(mmio_base, &translated) ||
            translated != mmio_base)
        {
            return false;
        }

        volatile uint32_t* const hba =
            reinterpret_cast<volatile uint32_t*>(
                Memory::phys_to_ptr(mmio_base));
        if (!request_os_ownership(hba))
            return false;

        uint32_t global_control = read_register(hba, HBA_GHC);
        global_control &= ~GHC_INTERRUPT_ENABLE;
        global_control |= GHC_AHCI_ENABLE;
        write_register(hba, HBA_GHC, global_control);
        if ((read_register(hba, HBA_GHC) & GHC_AHCI_ENABLE) == 0)
            return false;

        controller_summary.mmio_base = mmio_base;
        const uint32_t capabilities = read_register(hba, HBA_CAP);
        const uint32_t ports_implemented = read_register(hba, HBA_PI);
        const uint32_t reported_ports = (capabilities & 0x1FU) + 1U;
        uint32_t first_sata_port = 0;

        for (uint32_t port = 0; port < reported_ports && port < 32; ++port)
        {
            if ((ports_implemented & (1U << port)) == 0)
                continue;

            ++controller_summary.implemented_ports;
            const uint64_t port_offset = HBA_PORTS +
                static_cast<uint64_t>(port) * HBA_PORT_STRIDE;
            volatile uint32_t* const port_registers =
                reinterpret_cast<volatile uint32_t*>(
                    Memory::phys_to_ptr(mmio_base + port_offset));
            const uint32_t status = read_register(
                port_registers, PORT_SATA_STATUS);
            if ((status & 0x0FU) != 0x03U ||
                ((status >> 8) & 0x0FU) != 0x01U)
            {
                continue;
            }

            ++controller_summary.active_links;
            const uint32_t signature = read_register(
                port_registers, PORT_SIGNATURE);
            if (signature == SATA_SIGNATURE)
            {
                ++controller_summary.sata_devices;
                if (!controller_summary.sata_port_found)
                {
                    first_sata_port = port;
                    controller_summary.first_sata_port = port;
                    controller_summary.sata_port_found = true;
                }
            }
            else if (signature == ATAPI_SIGNATURE)
            {
                ++controller_summary.atapi_devices;
            }
            else
            {
                ++controller_summary.other_devices;
            }
        }

        controller_initialized = true;
        if (controller_summary.sata_port_found &&
            prepare_port(first_sata_port) && identify_disk())
        {
            controller_summary.device_identified = true;
        }
        return true;
    }

    FailureInfo last_failure()
    {
        return last_dma_failure;
    }

    bool read_sector(uint64_t lba, uint8_t* destination)
    {
        if (!destination || !controller_initialized || !disk_port.ready ||
            !controller_summary.device_identified ||
            lba >= controller_summary.capacity_sectors)
        {
            record_failure(9, lba, 0, 0, 0, 0);
            return false;
        }

        uint8_t command = ATA_CMD_READ_DMA_EXT;
        if (lba48_supported)
        {
            if (lba >= (1ULL << 48))
                return false;
        }
        else
        {
            if (lba > 0x0FFFFFFFULL)
                return false;
            command = ATA_CMD_READ_DMA;
        }

        if (!issue_dma_command(command, lba, lba48_supported, false))
            return false;

        const volatile uint8_t* const source =
            reinterpret_cast<volatile const uint8_t*>(
                Memory::phys_to_ptr(disk_port.data_page));
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
            destination[index] = source[index];
        return true;
    }

    bool write_sector(uint64_t lba, const uint8_t* source)
    {
        if (!source || !controller_initialized || !disk_port.ready ||
            !controller_summary.device_identified ||
            lba >= controller_summary.capacity_sectors)
        {
            return false;
        }

        uint8_t command = ATA_CMD_WRITE_DMA_EXT;
        if (lba48_supported)
        {
            if (lba >= (1ULL << 48))
                return false;
        }
        else
        {
            if (lba > 0x0FFFFFFFULL)
                return false;
            command = ATA_CMD_WRITE_DMA;
        }

        volatile uint8_t* const destination =
            reinterpret_cast<volatile uint8_t*>(
                Memory::phys_to_ptr(disk_port.data_page));
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
            destination[index] = source[index];

        return issue_dma_command(command, lba, lba48_supported, true);
    }

    bool flush_cache()
    {
        if (!controller_initialized || !disk_port.ready ||
            !controller_summary.device_identified)
        {
            return false;
        }
        return issue_flush_cache_command(
            lba48_supported ? ATA_CMD_FLUSH_CACHE_EXT : ATA_CMD_FLUSH_CACHE);
    }

    bool write_sector_self_test()
    {
        if (controller_summary.capacity_sectors != 0x20000)
            return false;

        static const char marker[] = "HEARTOS AHCI WRITE TEST V1";
        uint8_t original[SECTOR_SIZE];
        uint8_t expected[SECTOR_SIZE]{};
        uint8_t pattern[SECTOR_SIZE];
        uint8_t observed[SECTOR_SIZE];
        for (uint32_t index = 0; index < sizeof(marker) - 1; ++index)
            expected[index] = static_cast<uint8_t>(marker[index]);

        if (!read_sector(WRITE_TEST_LBA, original))
            return false;
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
        {
            if (original[index] != expected[index])
                return false;
            pattern[index] = static_cast<uint8_t>(
                (index * 37U + 0xA5U) & 0xFFU);
        }

        const bool write_completed =
            write_sector(WRITE_TEST_LBA, pattern) && flush_cache();
        bool pattern_verified = write_completed &&
                                read_sector(WRITE_TEST_LBA, observed);
        for (uint32_t index = 0;
             pattern_verified && index < SECTOR_SIZE;
             ++index)
        {
            pattern_verified = observed[index] == pattern[index];
        }

        /* Restore even if the write or read-back check failed. */
        const bool restore_completed =
            write_sector(WRITE_TEST_LBA, original) && flush_cache();
        bool original_restored = restore_completed &&
                                 read_sector(WRITE_TEST_LBA, observed);
        for (uint32_t index = 0;
             original_restored && index < SECTOR_SIZE;
             ++index)
        {
            original_restored = observed[index] == original[index];
        }
        return pattern_verified && original_restored;
    }

    bool self_test()
    {
        if (!controller_summary.device_identified ||
            controller_summary.logical_sector_size != SECTOR_SIZE)
        {
            return false;
        }

        uint8_t sector[SECTOR_SIZE];
        return read_sector(0, sector);
    }

    Summary summary()
    {
        return controller_summary;
    }

    MsiTestResult msi_read_self_test()
    {
        MsiTestResult result{};
        result.status = MsiTestStatus::NotApplicable;
        result.vector = Interrupts::AHCI_MSI_VECTOR;

        if (!controller_initialized || !disk_port.ready ||
            !controller_summary.device_identified ||
            controller_summary.logical_sector_size != SECTOR_SIZE)
        {
            result.detail = "no usable AHCI disk";
            return result;
        }
        const PCI::Summary pci = PCI::summary();
        if (!pci.ahci.found)
        {
            result.detail = "no AHCI PCI function";
            return result;
        }

        /* Pure capability checks first; nothing is written yet. */
        const PCI::Msi::Plan plan =
            PCI::Msi::select(PCI::query_capabilities(pci.ahci.address));
        if (plan.reason != PCI::Msi::Reason::Ok)
        {
            result.detail = PCI::Msi::describe(plan.reason);
            return result;
        }

        const char* apic_detail = "";
        if (!Interrupts::local_apic_initialize(&apic_detail))
        {
            result.detail = apic_detail;
            return result;
        }
        result.apic_id = Interrupts::local_apic_id();

        /* Polled reference read, taken before any interrupt is enabled. */
        uint8_t polled[SECTOR_SIZE];
        uint8_t via_msi[SECTOR_SIZE];
        if (!read_sector(0, polled))
        {
            result.detail = "polled reference read failed";
            return result;
        }

        msi_hba = reinterpret_cast<volatile uint32_t*>(
            Memory::phys_to_ptr(controller_summary.mmio_base));
        msi_isr_count = 0;
        msi_port_status = 0;
        msi_armed = false;
        msi_done = false;
        msi_error = false;

        /* Order: handler registered, device quiet, MSI enabled, then (and
         * only then) the AHCI interrupt enables. */
        if (!Interrupts::set_msi_handler(Interrupts::AHCI_MSI_VECTOR,
                                         ahci_msi_handler))
        {
            result.detail = "could not register the MSI handler";
            return result;
        }
        quiesce_ahci_interrupts();

        PCI::MsiState msi_state{};
        const PCI::Msi::Reason enabled = PCI::enable_msi(
            pci.ahci.address, Interrupts::AHCI_MSI_VECTOR,
            result.apic_id, &msi_state);
        if (enabled != PCI::Msi::Reason::Ok)
        {
            Interrupts::set_msi_handler(Interrupts::AHCI_MSI_VECTOR, nullptr);
            result.detail = PCI::Msi::describe(enabled);
            return result;
        }

        write_register(disk_port.registers, PORT_INTERRUPT_ENABLE,
                       MSI_PORT_INTERRUPT_MASK);
        write_register(msi_hba, HBA_GHC,
                       read_register(msi_hba, HBA_GHC) | GHC_INTERRUPT_ENABLE);

        const bool read_ok = issue_dma_command(
            lba48_supported ? ATA_CMD_READ_DMA_EXT : ATA_CMD_READ_DMA, 0,
            lba48_supported, false, true);
        bool data_matches = false;
        if (read_ok)
        {
            const volatile uint8_t* const source =
                reinterpret_cast<volatile const uint8_t*>(
                    Memory::phys_to_ptr(disk_port.data_page));
            data_matches = true;
            for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
            {
                via_msi[index] = source[index];
                if (via_msi[index] != polled[index])
                    data_matches = false;
            }
        }

        /* Always return to polling, whatever happened. */
        quiesce_ahci_interrupts();
        PCI::disable_msi(pci.ahci.address, &msi_state);
        Interrupts::set_msi_handler(Interrupts::AHCI_MSI_VECTOR, nullptr);
        quiesce_ahci_interrupts();

        result.isr_count = msi_isr_count;
        result.port_status = msi_port_status;
        if (read_ok && data_matches && result.isr_count != 0)
        {
            result.status = MsiTestStatus::Passed;
            result.detail = "completion delivered through the MSI handler";
        }
        else
        {
            result.status = MsiTestStatus::DeliveryFailed;
            result.detail = result.isr_count == 0
                ? "MSI enabled but the completion ISR never ran"
                : (!read_ok ? "MSI read did not complete cleanly"
                            : "MSI read data differed from polled read");
        }
        return result;
    }
}
