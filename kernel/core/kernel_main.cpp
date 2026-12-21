#include "logger.hpp"
#include "shell.hpp"
#include "../cpu/segments.hpp"
#include "../cpu/user_mode.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/keyboard.hpp"
#include "../drivers/mouse.hpp"
#include "../drivers/pci.hpp"
#include "../drivers/ahci.hpp"
#include "../interrupts/interrupts.hpp"
#include "../memory/physical.hpp"
#include "../memory/phys_access.hpp"
#include "../memory/heap.hpp"
#include "../memory/virtual.hpp"
#include "../process/scheduler.hpp"
#include "../process/process.hpp"
#include "../process/pe_loader.hpp"
#include "../ipc/message_queue.hpp"
#include "../filesystem/vfs.hpp"
#include "../filesystem/partition_table.hpp"
#include "../filesystem/fat32.hpp"
#include "../security/valve_manager.hpp"
#include "../heart/state_machine.hpp"
#include "../heart/instincts.hpp"
#include "../telemetry/cpu_accounting.hpp"
#if defined(HEARTOS_ENABLE_USER_SHELL)
#include "../process/user_shell.hpp"
#endif
#include <stddef.h>

static_assert(sizeof(HeartOSBootInfo) == 192,
              "HeartOSBootInfo ABI v2 size changed");
static_assert(offsetof(HeartOSBootInfo, stack_base) == 160,
              "Assembly stack offset changed");
static_assert(offsetof(HeartOSBootInfo, stack_size) == 168,
              "Assembly stack-size offset changed");

extern "C" HeartOSBootInfo heartos_bios_boot_info = {
    HEARTOS_BOOT_MAGIC,
    HEARTOS_BOOT_VERSION,
    sizeof(HeartOSBootInfo),
    HEARTOS_BOOT_PROTOCOL_BIOS,
    0,

    {0, 0, 0, 0, 0, 0},

    0,
    0,
    0,
    0,
    0,

    0,
    0,

    0x10000,
    0x4000,
    0x10000,
    0,
    0,
    0,
    0,

    0x1E0000,
    0x10000,

    {0, 0, 0, 0}
};

namespace
{
    static void shell_thread_entry(void*)
    {
        Shell::run();
    }

    /*
     * Boot-time smoke test for PCI::query_capabilities(), run against the
     * AHCI function found by enumeration. Discovery is READ-ONLY: it does not
     * enable MSI/MSI-X, change PCI command bits, or route any interrupt.
     * Both "capabilities found" and "no capabilities" are valid outcomes, and
     * a defective optional capability list only produces a warning; it never
     * affects PCI enumeration or boot.
     */
    static void pci_capability_query_smoke_test(
        const PCI::DeviceAddress& address)
    {
        namespace Cap = PCI::Capabilities;

        const uint64_t bdf =
            (static_cast<uint64_t>(address.bus) << 16) |
            (static_cast<uint64_t>(address.device) << 8) |
            address.function;
        const PCI::CapabilityResult result = PCI::query_capabilities(address);

        if (!Cap::list_is_valid(result))
        {
            switch (result.status)
            {
            case Cap::Status::Malformed:
                Log::warn("PCI capability list is malformed; capability discovery skipped (non-fatal).");
                break;
            case Cap::Status::Unreadable:
                Log::warn("PCI capability list is unreadable; capability discovery skipped (non-fatal).");
                break;
            default:
                Log::warn("PCI capability list is unsupported; capability discovery skipped (non-fatal).");
                break;
            }
            Log::info(Cap::describe(result.error));
            Log::hex("PCI capability query BDF", bdf);
            Log::hex("PCI capability error offset", result.error_offset);
            return;
        }

        Log::info("PCI capability query self-test passed.");
        Log::info("PCI capability discovery is read-only; MSI/MSI-X remain disabled and no interrupts are routed.");
        Log::hex("PCI capability query BDF", bdf);
        Log::hex("PCI capability records visited", result.count);
        if (result.has_msi)
        {
            Log::info("PCI MSI capability: present.");
            Log::hex("PCI MSI vectors supported", result.msi.vectors_supported);
        }
        else
        {
            Log::info("PCI MSI capability: not present.");
        }
        if (result.has_msix)
        {
            Log::info("PCI MSI-X capability: present.");
            Log::hex("PCI MSI-X table size", result.msix.table_size);
        }
        else
        {
            Log::info("PCI MSI-X capability: not present.");
        }
    }

    /*
     * Optional AHCI MSI completion self-test. It reads sector 0 with the
     * completion delivered through PCI MSI and the local APIC, with a bounded
     * timeout. "Passed" is reported only if the AHCI completion ISR actually
     * ran. If MSI is unsuitable or no interrupt arrives, MSI is torn down and
     * the existing polling path remains in use (warning only, never an
     * error). Capability presence alone is never reported as MSI success.
     */
    static void ahci_msi_completion_self_test()
    {
        const AHCI::MsiTestResult result = AHCI::msi_read_self_test();
        switch (result.status)
        {
        case AHCI::MsiTestStatus::Passed:
            Log::info("AHCI MSI completion self-test passed; the AHCI completion ISR ran.");
            Log::hex("AHCI MSI vector", result.vector);
            Log::hex("AHCI MSI target APIC ID", result.apic_id);
            Log::hex("AHCI MSI ISR invocations", result.isr_count);
            Log::hex("AHCI MSI port interrupt status seen", result.port_status);
            Log::info("AHCI MSI was disabled again; ordinary disk I/O keeps using polling.");
            break;
        case AHCI::MsiTestStatus::NotApplicable:
            Log::info("AHCI MSI not used; polling fallback retained (existing DMA read path unchanged).");
            Log::info(result.detail ? result.detail : "no reason reported");
            break;
        default:
            Log::warn("AHCI MSI completion self-test did not pass; MSI disabled, polling fallback retained.");
            Log::info(result.detail ? result.detail : "no reason reported");
            Log::hex("AHCI MSI ISR invocations", result.isr_count);
            Log::hex("AHCI MSI port interrupt status seen", result.port_status);
            break;
        }
    }

    static void log_boot_diagnostic_summary()
    {
        const unsigned long long boot_errors = Log::error_count();
        const unsigned long long boot_warnings = Log::warning_count();
        Log::info("Boot diagnostic summary:");
        Log::hex("Boot errors", boot_errors);
        Log::hex("Boot warnings", boot_warnings);
        if (boot_errors == 0)
            Log::info("Boot completed without recorded errors.");
        else
            Log::info("Boot completed with recorded errors; review earlier diagnostics.");
    }
}

extern "C" void kmain(HeartOSBootInfo* boot)
{
    const bool valid =
        boot &&
        boot->magic == HEARTOS_BOOT_MAGIC &&
        boot->version >= HEARTOS_BOOT_VERSION &&
        boot->size >= sizeof(HeartOSBootInfo) &&
        (boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_BIOS ||
         boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI);

    if (!valid)
        boot = nullptr;

    /* Make serial available, then replace firmware interrupt state early. */
    Serial::init();
    Interrupts::init();

#if defined(HEARTOS_IDT_SELF_TEST)
    /* Test builds must stop here with vector 6 handled by HeartOS's IDT. */
    __asm__ __volatile__("ud2");
#endif

    Log::init(boot);
    Log::info("Kernel exception IDT installed.");

    Heart::initialize();
    Heart::Instincts::initialize();
    if (Heart::self_test())
        Log::info("Heart system state transition self-test passed.");
    else
        Log::error("Heart system state transition self-test failed.");

    if (Heart::record_self_test())
        Log::info("Heart cardiac record history self-test passed.");
    else
        Log::error("Heart cardiac record history self-test failed.");

    if (Heart::Instincts::self_test())
        Log::info("Heart Instinct Engine response self-test passed.");
    else
        Log::error("Heart Instinct Engine response self-test failed.");

    if (Heart::Instincts::unsupported_syscall_self_test())
        Log::info("Heart unsupported syscall monitor self-test passed.");
    else
        Log::error("Heart unsupported syscall monitor self-test failed.");

    if (Heart::Instincts::memory_pressure_self_test())
        Log::info("Heart memory pressure monitor self-test passed.");
    else
        Log::error("Heart memory pressure monitor self-test failed.");

    if (Heart::Instincts::run_queue_self_test())
        Log::info("Heart run-queue monitor self-test passed.");
    else
        Log::error("Heart run-queue monitor self-test failed.");

    if (Telemetry::cpu_accounting_self_test())
        Log::info("Heart CPU accounting self-test passed.");
    else
        Log::error("Heart CPU accounting self-test failed.");

    if (ValveManager::self_test())
        Log::info("ValveManager SAFE/CONFIRM/BLOCK policy self-test passed.");
    else
        Log::error("ValveManager safety policy self-test failed.");

    if (PCI::initialize() && PCI::self_test())
    {
        const PCI::Summary pci = PCI::summary();
        Log::info("PCI bus enumeration self-test passed.");
        Log::hex("PCI functions found", pci.devices);
        Log::hex("PCI-to-PCI bridges found", pci.bridges);
        Log::hex("PCI mass-storage controllers", pci.mass_storage_controllers);
        Log::hex("PCI AHCI controllers", pci.ahci_controllers);
        Log::hex("PCI USB controllers", pci.usb_controllers);
        Log::hex("PCI xHCI controllers", pci.xhci_controllers);
        if (pci.ahci.found)
        {
            const uint64_t bdf =
                (static_cast<uint64_t>(pci.ahci.address.bus) << 16) |
                (static_cast<uint64_t>(pci.ahci.address.device) << 8) |
                pci.ahci.address.function;
            Log::hex("AHCI controller BDF", bdf);
            Log::hex("AHCI controller BAR5", pci.ahci.bar5 & 0xFFFFFFF0U);
            pci_capability_query_smoke_test(pci.ahci.address);
        }
        else
        {
            Log::info("PCI capability query skipped; no AHCI controller to query.");
        }
    }
    else
    {
        Log::warn("PCI enumeration found no devices.");
    }

    if (Cpu::initialize_segments() && Cpu::segment_self_test())
        Log::info("Kernel GDT/TSS privilege setup self-test passed.");
    else
        Log::error("Kernel GDT/TSS privilege setup self-test failed.");

    if (Scheduler::initialize() && Scheduler::self_test())
        Log::info("Kernel ready queue self-test passed.");
    else
        Log::error("Kernel ready queue self-test failed.");

    if (Process::initialize())
        Log::info("Kernel process table initialized.");
    else
        Log::error("Kernel process table initialization failed.");

    if (IPC::message_queue_self_test())
        Log::info("Kernel IPC message queue self-test passed.");
    else
        Log::error("Kernel IPC message queue self-test failed.");

    if (VFS::self_test())
        Log::info("In-memory VFS file operation self-test passed.");
    else
        Log::error("In-memory VFS file operation self-test failed.");

    Log::info("HeartKernel entered.");
    Log::info("64-bit execution is active.");

    if (boot && boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI)
    {
        Log::info("UEFI boot handoff accepted.");
        Log::hex("Kernel physical base", boot->kernel_base);
        Log::hex("Boot memory map", boot->memory_map);
        Log::hex("GOP framebuffer", boot->framebuffer.base);
        Log::hex("GOP framebuffer bytes", boot->framebuffer.size);
        Log::hex("GOP pixel format", boot->framebuffer.format);
        Log::hex("ACPI RSDP", boot->rsdp);
    }
    else
    {
        Log::info("BIOS/Legacy boot handoff accepted.");
        Log::hex("Kernel physical base", 0x10000);
        Log::hex("VGA text memory", 0xB8000);
    }

    Log::hex("Kernel stack top",
             boot && boot->stack_size
                 ? boot->stack_base + boot->stack_size
                 : 0x1F0000);

    if (boot && boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI)
    {
        if (!Memory::Physical::initialize(boot))
        {
            Log::error("UEFI physical page allocator initialization failed.");
        }
        else
        {
            const uint64_t initial_pages = Memory::Physical::available_pages();
            Log::hex("Free physical pages below 4 GiB", initial_pages);

            const uint64_t test_page = Memory::Physical::allocate_page();
            bool self_test_passed = test_page != 0;
            if (self_test_passed)
            {
                volatile uint64_t* const words =
                    reinterpret_cast<volatile uint64_t*>(
                        Memory::phys_to_ptr(test_page));
                words[0] = 0x48454152544F5350ULL;
                self_test_passed = Memory::Physical::free_page(test_page);
            }

            if (self_test_passed)
            {
                const uint64_t reused_page = Memory::Physical::allocate_page();
                self_test_passed = reused_page == test_page && reused_page != 0;
                if (self_test_passed)
                {
                    const volatile uint64_t* const words =
                        reinterpret_cast<volatile const uint64_t*>(
                            Memory::phys_to_ptr(reused_page));
                    const bool page_was_zeroed = words[0] == 0;
                    const bool page_was_freed =
                        Memory::Physical::free_page(reused_page);
                    self_test_passed = page_was_zeroed && page_was_freed;
                }
                else if (reused_page != 0)
                {
                    Memory::Physical::free_page(reused_page);
                }
            }

            self_test_passed = self_test_passed &&
                Memory::Physical::available_pages() == initial_pages;
            if (self_test_passed)
                Log::info("Physical page allocate/free self-test passed.");
            else
                Log::error("Physical page allocate/free self-test failed.");

            if (self_test_passed)
            {
                const uint64_t heap_initial_pages =
                    Memory::Physical::available_pages();
                bool heap_test_passed = Memory::Heap::initialize();
                void* const first = Memory::Heap::allocate(24);
                void* const second = Memory::Heap::allocate(80);
                void* const third = Memory::Heap::allocate(192);

                heap_test_passed = heap_test_passed && first && second && third;
                if (first && second && third)
                {
                    heap_test_passed = heap_test_passed &&
                        (reinterpret_cast<uintptr_t>(first) & 0xF) == 0 &&
                        (reinterpret_cast<uintptr_t>(second) & 0xF) == 0 &&
                        (reinterpret_cast<uintptr_t>(third) & 0xF) == 0;

                    volatile uint8_t* first_bytes =
                        static_cast<volatile uint8_t*>(first);
                    volatile uint8_t* second_bytes =
                        static_cast<volatile uint8_t*>(second);
                    volatile uint8_t* third_bytes =
                        static_cast<volatile uint8_t*>(third);
                    for (size_t index = 0; index < 24; ++index)
                        first_bytes[index] = static_cast<uint8_t>(index ^ 0x31);
                    for (size_t index = 0; index < 80; ++index)
                        second_bytes[index] = static_cast<uint8_t>(index ^ 0x52);
                    for (size_t index = 0; index < 192; ++index)
                        third_bytes[index] = static_cast<uint8_t>(index ^ 0x73);
                    for (size_t index = 0; index < 24; ++index)
                        heap_test_passed = heap_test_passed &&
                            first_bytes[index] == static_cast<uint8_t>(index ^ 0x31);
                    for (size_t index = 0; index < 80; ++index)
                        heap_test_passed = heap_test_passed &&
                            second_bytes[index] == static_cast<uint8_t>(index ^ 0x52);
                    for (size_t index = 0; index < 192; ++index)
                        heap_test_passed = heap_test_passed &&
                            third_bytes[index] == static_cast<uint8_t>(index ^ 0x73);
                    heap_test_passed = heap_test_passed &&
                        Memory::Physical::available_pages() + 1 == heap_initial_pages;
                }

                const bool second_freed = !second || Memory::Heap::free(second);
                const bool first_freed = !first || Memory::Heap::free(first);
                const bool third_freed = !third || Memory::Heap::free(third);
                heap_test_passed = heap_test_passed && second_freed &&
                    first_freed && third_freed &&
                    Memory::Heap::live_allocations() == 0 &&
                    Memory::Physical::available_pages() == heap_initial_pages;

                if (heap_test_passed)
                    Log::info("Kernel heap allocate/free self-test passed.");
                else
                    Log::error("Kernel heap allocate/free self-test failed.");

                if (heap_test_passed)
                {
                    constexpr uint64_t test_virtual_address = 0x100000000ULL;
                    const uint64_t virtual_initial_pages =
                        Memory::Physical::available_pages();
                    bool virtual_test_passed = Memory::Virtual::initialize();
                    if (Memory::Virtual::nx_enabled())
                        Log::info("CPU NX supported; EFER.NXE enabled.");
                    else
                        Log::error("CPU NX unavailable; user mappings are disabled.");
                    uint64_t previous_mapping = 0;
                    const bool test_address_was_unmapped =
                        !Memory::Virtual::translate(test_virtual_address,
                                                    &previous_mapping);
                    const uint64_t virtual_test_page =
                        Memory::Physical::allocate_page();
                    bool mapping_installed = virtual_test_passed &&
                        test_address_was_unmapped && virtual_test_page != 0 &&
                        Memory::Virtual::map_page(test_virtual_address,
                                                  virtual_test_page, true);
                    virtual_test_passed = virtual_test_passed &&
                        test_address_was_unmapped && virtual_test_page != 0 &&
                        mapping_installed;

                    if (mapping_installed)
                    {
                        uint64_t translated = 0;
                        const bool translation_matches =
                            Memory::Virtual::translate(test_virtual_address,
                                                       &translated) &&
                            translated == virtual_test_page;
                        volatile uint64_t* const virtual_words =
                            reinterpret_cast<volatile uint64_t*>(
                                static_cast<uintptr_t>(test_virtual_address));
                        volatile uint64_t* const physical_words =
                            reinterpret_cast<volatile uint64_t*>(
                                Memory::phys_to_ptr(virtual_test_page));
                        virtual_words[0] = 0x4845415254564D31ULL;
                        const bool alias_matches =
                            physical_words[0] == 0x4845415254564D31ULL;
                        const bool mapping_removed =
                            Memory::Virtual::unmap_page(test_virtual_address);
                        const bool address_is_unmapped =
                            !Memory::Virtual::translate(test_virtual_address,
                                                        &translated);
                        virtual_test_passed = virtual_test_passed &&
                            translation_matches && alias_matches &&
                            mapping_removed && address_is_unmapped;
                    }

                    const bool test_page_freed = virtual_test_page != 0 &&
                        Memory::Physical::free_page(virtual_test_page);
                    virtual_test_passed = virtual_test_passed && test_page_freed &&
                        Memory::Physical::available_pages() ==
                            virtual_initial_pages;

                    if (virtual_test_passed)
                        Log::info("Virtual page map/unmap self-test passed.");
                    else
                        Log::error("Virtual page map/unmap self-test failed.");
                }
            }
        }
    }
    else
    {
        Log::warn("Physical page allocator requires a UEFI memory map.");
    }

    if (boot && boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI)
    {
        const bool address_space_test_passed =
            Memory::Virtual::address_space_self_test();
        if (address_space_test_passed)
            Log::info("Kernel address-space clone/switch self-test passed.");
        else
            Log::error("Kernel address-space clone/switch self-test failed.");

        const bool user_mapping_test_passed = address_space_test_passed &&
            Memory::Virtual::user_mapping_self_test();
        if (user_mapping_test_passed)
            Log::info("User-page isolation and NX/W^X permission self-test passed.");
        else
            Log::error("User-page mapping isolation self-test failed.");

        const bool ring3_test_passed = user_mapping_test_passed &&
            Cpu::scheduled_ring3_syscall_self_test();
        if (ring3_test_passed)
            Log::info("Scheduled ring-3 syscall/IPC fault-injection self-test passed.");
        else
            Log::error("Scheduled ring-3 syscall/IPC fault-injection self-test failed.");

        const uint64_t pages_before_context_test =
            Memory::Physical::available_pages();
        bool context_switch_test_passed =
            Scheduler::context_switch_self_test();
        const bool stacks_reclaimed =
            Memory::Physical::available_pages() == pages_before_context_test;
        context_switch_test_passed = context_switch_test_passed &&
                                     stacks_reclaimed;
        if (context_switch_test_passed)
            Log::info("Cooperative context-switch and mutex self-test passed.");
        else
            Log::error("Cooperative context-switch and mutex self-test failed.");

        const uint64_t pages_before_address_space_switch_test =
            Memory::Physical::available_pages();
        bool address_space_switch_test_passed =
            Scheduler::address_space_switch_self_test();
        address_space_switch_test_passed =
            address_space_switch_test_passed &&
            Memory::Physical::available_pages() ==
                pages_before_address_space_switch_test;
        if (address_space_switch_test_passed)
            Log::info("Scheduler address-space/TSS stack self-test passed.");
        else
            Log::error("Scheduler address-space/TSS stack self-test failed.");

        const uint64_t pages_before_blocking_test =
            Memory::Physical::available_pages();
        bool blocking_test_passed = Scheduler::blocking_self_test();
        blocking_test_passed = blocking_test_passed &&
            Memory::Physical::available_pages() == pages_before_blocking_test;
        if (blocking_test_passed)
            Log::info("Kernel thread block/wakeup self-test passed.");
        else
            Log::error("Kernel thread block/wakeup self-test failed.");

        const uint64_t pages_before_runtime_thread_test =
            Memory::Physical::available_pages();
        bool runtime_thread_test_passed =
            Scheduler::runtime_thread_self_test();
        runtime_thread_test_passed = runtime_thread_test_passed &&
            Memory::Physical::available_pages() ==
                pages_before_runtime_thread_test;
        if (runtime_thread_test_passed)
            Log::info("Runtime kernel thread creation self-test passed.");
        else
            Log::error("Runtime kernel thread creation self-test failed.");

        const uint64_t pages_before_thread_join_test =
            Memory::Physical::available_pages();
        bool thread_join_test_passed = Scheduler::thread_join_self_test();
        thread_join_test_passed = thread_join_test_passed &&
            Memory::Physical::available_pages() ==
                pages_before_thread_join_test;
        if (thread_join_test_passed)
            Log::info("Kernel thread exit/join self-test passed.");
        else
            Log::error("Kernel thread exit/join self-test failed.");

        const uint64_t pages_before_process_test =
            Memory::Physical::available_pages();
        bool process_test_passed = Process::self_test();
        process_test_passed = process_test_passed &&
            Memory::Physical::available_pages() == pages_before_process_test;
        if (process_test_passed)
            Log::info("Concurrent processes, IPC, and file descriptor self-test passed.");
        else
            Log::error("Concurrent process, IPC, and file descriptor self-test failed.");

        if (AHCI::initialize())
        {
            const AHCI::Summary ahci = AHCI::summary();
#if defined(HEARTOS_FAT32_WRITE_SELF_TEST)
            bool guarded_ahci_write_test_passed = false;
#endif
            Log::info("AHCI controller initialized.");
            Log::hex("AHCI implemented ports", ahci.implemented_ports);
            Log::hex("AHCI active links", ahci.active_links);
            Log::hex("AHCI SATA disks detected", ahci.sata_devices);
            Log::hex("AHCI ATAPI devices detected", ahci.atapi_devices);
            if (ahci.command_engine_ready)
                Log::info("AHCI command engine ready.");
            if (ahci.device_identified)
            {
                Log::hex("AHCI logical sector size", ahci.logical_sector_size);
                Log::hex("AHCI disk capacity in sectors", ahci.capacity_sectors);
                if (AHCI::self_test())
                {
                    Log::info("AHCI DMA sector read self-test passed.");
                    PartitionTable::Summary partitions{};
                    if (PartitionTable::scan_primary(
                            AHCI::read_sector, ahci.capacity_sectors,
                            &partitions))
                    {
                        Log::info("GPT primary header and entry CRCs validated.");
                        Log::hex("GPT partitions detected",
                                 partitions.partition_count);
#if defined(HEARTOS_AHCI_WRITE_SELF_TEST)
                        if (ahci.capacity_sectors == 0x20000 &&
                            partitions.partition_count == 1 &&
                            partitions.first_partition_start_lba == 2048 &&
                            partitions.first_partition_end_lba ==
                                ahci.capacity_sectors - 34)
                        {
                            const bool guarded_write_test_passed =
                                AHCI::write_sector_self_test();
#if defined(HEARTOS_FAT32_WRITE_SELF_TEST)
                            guarded_ahci_write_test_passed =
                                guarded_write_test_passed;
#endif
                            if (guarded_write_test_passed)
                                Log::info("AHCI guarded sector write/flush/restore self-test passed.");
                            else
                                Log::error("AHCI guarded sector write/flush/restore self-test failed.");
                        }
                        else
                        {
                            Log::warn("AHCI guarded write test skipped; disposable disk layout not detected.");
                        }
#endif
                        if (partitions.partition_count != 0)
                        {
                            Log::hex("GPT first partition start LBA",
                                     partitions.first_partition_start_lba);
                            Log::hex("GPT first partition end LBA",
                                     partitions.first_partition_end_lba);

                            FAT32::Volume volume{};
                            const uint64_t partition_sectors =
                                partitions.first_partition_end_lba -
                                partitions.first_partition_start_lba + 1;
                            if (FAT32::mount(
                                    AHCI::read_sector, ahci.capacity_sectors,
                                    partitions.first_partition_start_lba,
                                    partition_sectors, &volume))
                            {
                                Log::info("FAT32 test volume mounted read-only.");
                                Log::hex("FAT32 data clusters",
                                         volume.cluster_count);

#if defined(HEARTOS_FAT32_WRITE_SELF_TEST)
                                bool fat32_guarded_overwrite_test_passed = false;
                                if (guarded_ahci_write_test_passed)
                                {
                                    const char original[] =
                                        "HeartOS write test fixture: ORIGINAL.\r\n";
                                    constexpr size_t modified_size = 1300;
                                    uint8_t modified[modified_size];
                                    for (size_t index = 0;
                                         index < sizeof(modified); ++index)
                                    {
                                        modified[index] = static_cast<uint8_t>(
                                            (index * 37U + 0x5AU) & 0xFFU);
                                    }
                                    uint8_t observed[modified_size];
                                    size_t observed_size = 0;
                                    bool original_fixture_valid =
                                        FAT32::read_file_result(
                                            AHCI::read_sector, &volume,
                                            "/RWTEST.TXT", observed,
                                            sizeof(observed), &observed_size) ==
                                            FAT32::FileReadResult::Loaded &&
                                        observed_size == sizeof(original) - 1;
                                    for (size_t index = 0;
                                         original_fixture_valid &&
                                             index < sizeof(original) - 1;
                                         ++index)
                                    {
                                        original_fixture_valid =
                                            observed[index] ==
                                            static_cast<uint8_t>(original[index]);
                                    }

                                    bool overwrite_passed = false;
                                    bool modified_fixture_valid = false;
                                    bool restore_passed = false;
                                    bool restored_fixture_valid = false;
                                    if (original_fixture_valid)
                                    {
                                        overwrite_passed =
                                            FAT32::rewrite_file(
                                                AHCI::read_sector,
                                                AHCI::write_sector,
                                                AHCI::flush_cache, &volume,
                                                "/RWTEST.TXT",
                                                reinterpret_cast<const uint8_t*>(
                                                    modified),
                                                sizeof(modified));
                                        if (overwrite_passed)
                                        {
                                            observed_size = 0;
                                            modified_fixture_valid =
                                                FAT32::read_file_result(
                                                    AHCI::read_sector, &volume,
                                                    "/RWTEST.TXT", observed,
                                                    sizeof(observed),
                                                    &observed_size) ==
                                                    FAT32::FileReadResult::Loaded &&
                                                    observed_size ==
                                                    sizeof(modified);
                                            for (size_t index = 0;
                                                 modified_fixture_valid &&
                                                     index < sizeof(modified);
                                                 ++index)
                                            {
                                                modified_fixture_valid =
                                                    observed[index] ==
                                                    static_cast<uint8_t>(
                                                        modified[index]);
                                            }
                                        }

                                        /* Restore the fixture even if verification failed. */
                                        restore_passed =
                                            FAT32::rewrite_file(
                                                AHCI::read_sector,
                                                AHCI::write_sector,
                                                AHCI::flush_cache, &volume,
                                                "/RWTEST.TXT",
                                                reinterpret_cast<const uint8_t*>(
                                                    original),
                                                sizeof(original) - 1);
                                        if (restore_passed)
                                        {
                                            observed_size = 0;
                                            restored_fixture_valid =
                                                FAT32::read_file_result(
                                                    AHCI::read_sector, &volume,
                                                    "/RWTEST.TXT", observed,
                                                    sizeof(observed),
                                                    &observed_size) ==
                                                    FAT32::FileReadResult::Loaded &&
                                                observed_size == sizeof(original) - 1;
                                            for (size_t index = 0;
                                                 restored_fixture_valid &&
                                                     index < sizeof(original) - 1;
                                                 ++index)
                                            {
                                                restored_fixture_valid =
                                                    observed[index] ==
                                                    static_cast<uint8_t>(
                                                        original[index]);
                                            }
                                        }
                                    }

                                    if (original_fixture_valid &&
                                        overwrite_passed &&
                                        modified_fixture_valid &&
                                        restore_passed &&
                                        restored_fixture_valid)
                                    {
                                        fat32_guarded_overwrite_test_passed =
                                            FAT32::enable_guarded_overwrite(
                                                AHCI::read_sector,
                                                AHCI::write_sector,
                                                AHCI::flush_cache, &volume);
                                        if (!fat32_guarded_overwrite_test_passed)
                                        {
                                            Log::error("FAT32 guarded overwrite syscall setup failed.");
                                        }
                                    }
                                    if (original_fixture_valid &&
                                        overwrite_passed &&
                                        modified_fixture_valid &&
                                        restore_passed &&
                                        restored_fixture_valid &&
                                        fat32_guarded_overwrite_test_passed)
                                    {
                                        Log::info("FAT32 guarded multi-cluster rewrite/restore self-test passed.");
                                    }
                                    else
                                    {
                                        Log::hex("FAT32 write fixture valid",
                                                 original_fixture_valid ? 1 : 0);
                                        Log::hex("FAT32 multi-cluster rewrite passed",
                                                 overwrite_passed ? 1 : 0);
                                        Log::hex("FAT32 rewritten data valid",
                                                 modified_fixture_valid ? 1 : 0);
                                        Log::hex("FAT32 fixture restore passed",
                                                 restore_passed ? 1 : 0);
                                        Log::hex("FAT32 restored data valid",
                                                 restored_fixture_valid ? 1 : 0);
                                        Log::hex("FAT32 observed final size",
                                                 observed_size);
                                        Log::error("FAT32 guarded multi-cluster rewrite/restore self-test failed.");
                                    }
                                }
                                else
                                {
                                    Log::warn("FAT32 guarded overwrite test skipped; AHCI scratch write guard did not pass.");
                                }
#endif

                                const char expected_phrase[] =
                                    "HeartOS disk-backed FAT32 read works.\r\n";
                                constexpr size_t expected_repeats = 16;
                                constexpr size_t expected_size =
                                    (sizeof(expected_phrase) - 1) *
                                    expected_repeats;
                                uint8_t file_data[expected_size];
                                VFS::Handle file_handle = 0;
                                bool file_test_passed =
                                    FAT32::attach_read_only_vfs(
                                        AHCI::read_sector, &volume) &&
                                    VFS::open("/HELLO.TXT", VFS::READ,
                                              &file_handle) == 0 &&
                                    VFS::read(file_handle, file_data,
                                              sizeof(file_data)) ==
                                        static_cast<int64_t>(expected_size);
                                for (size_t index = 0;
                                     file_test_passed &&
                                         index < expected_size;
                                     ++index)
                                {
                                    file_test_passed =
                                        file_data[index] ==
                                        static_cast<uint8_t>(
                                            expected_phrase[index %
                                                (sizeof(expected_phrase) - 1)]);
                                }
                                if (file_handle)
                                    file_test_passed = VFS::close(file_handle) ==
                                                       0 && file_test_passed;

                                VFS::Handle write_handle = 0;
                                const bool write_rejected =
                                    VFS::open("/HELLO.TXT",
                                              VFS::READ | VFS::WRITE,
                                              &write_handle) == -13;
                                file_test_passed = file_test_passed &&
                                                   write_rejected;
                                if (file_test_passed)
                                    Log::info("Read-only FAT32 VFS file self-test passed.");
                                else
                                    Log::error("Read-only FAT32 VFS file self-test failed.");

                                const char nested_expected[] =
                                    "HeartOS nested FAT32 path read works.\r\n";
                                uint8_t nested_data[sizeof(nested_expected) - 1];
                                VFS::Handle nested_handle = 0;
                                bool nested_file_test_passed =
                                    VFS::open("/docs/readme.txt", VFS::READ,
                                              &nested_handle) == 0 &&
                                    VFS::read(nested_handle, nested_data,
                                              sizeof(nested_data)) ==
                                        static_cast<int64_t>(
                                            sizeof(nested_data));
                                for (size_t index = 0;
                                     nested_file_test_passed &&
                                         index < sizeof(nested_data);
                                     ++index)
                                {
                                    nested_file_test_passed =
                                        nested_data[index] ==
                                        static_cast<uint8_t>(
                                            nested_expected[index]);
                                }
                                if (nested_handle)
                                {
                                    nested_file_test_passed =
                                        VFS::close(nested_handle) == 0 &&
                                        nested_file_test_passed;
                                }
                                VFS::Handle nested_write_handle = 0;
                                nested_file_test_passed =
                                    nested_file_test_passed &&
                                    VFS::open("/DOCS/README.TXT",
                                              VFS::READ | VFS::WRITE,
                                              &nested_write_handle) == -13;
                                if (nested_file_test_passed)
                                    Log::info("Nested read-only FAT32 VFS file self-test passed.");
                                else
                                    Log::error("Nested read-only FAT32 VFS file self-test failed.");

                                const char long_name_expected[] =
                                    "HeartOS FAT32 long filename read works.\r\n";
                                uint8_t long_name_data[
                                    sizeof(long_name_expected) - 1];
                                VFS::Handle long_name_handle = 0;
                                bool long_name_test_passed =
                                    VFS::open("/DOCS/Long Notes File.txt",
                                              VFS::READ,
                                              &long_name_handle) == 0 &&
                                    VFS::read(long_name_handle,
                                              long_name_data,
                                              sizeof(long_name_data)) ==
                                        static_cast<int64_t>(
                                            sizeof(long_name_data));
                                for (size_t index = 0;
                                     long_name_test_passed &&
                                         index < sizeof(long_name_data);
                                     ++index)
                                {
                                    long_name_test_passed =
                                        long_name_data[index] ==
                                        static_cast<uint8_t>(
                                            long_name_expected[index]);
                                }
                                if (long_name_handle)
                                {
                                    long_name_test_passed =
                                        VFS::close(long_name_handle) == 0 &&
                                        long_name_test_passed;
                                }
                                if (long_name_test_passed)
                                    Log::info("FAT32 long filename read self-test passed.");
                                else
                                    Log::error("FAT32 long filename read self-test failed.");

                                VFS::Handle bad_lfn_handle = 0;
                                bool lfn_fallback_test_passed =
                                    VFS::open("/DOCS/Bad Checksum.txt",
                                              VFS::READ,
                                              &bad_lfn_handle) == -2 &&
                                    VFS::open("/DOCS/BADCHE~1.TXT",
                                              VFS::READ,
                                              &bad_lfn_handle) == 0;
                                if (bad_lfn_handle)
                                {
                                    lfn_fallback_test_passed =
                                        VFS::close(bad_lfn_handle) == 0 &&
                                        lfn_fallback_test_passed;
                                }
                                if (lfn_fallback_test_passed)
                                    Log::info("FAT32 invalid LFN alias fallback self-test passed.");
                                else
                                    Log::error("FAT32 invalid LFN alias fallback self-test failed.");

                                char nested_names[64];
                                const char nested_name[] =
                                    "README.TXT\0Long Notes File.txt\0BADCHE~1.TXT\0";
                                constexpr size_t nested_name_length =
                                    sizeof(nested_name) - 1;
                                const int64_t nested_listed_bytes =
                                    VFS::list_directory("/DOCS", nested_names,
                                                        sizeof(nested_names));
                                bool nested_listing_test_passed =
                                    nested_listed_bytes ==
                                        static_cast<int64_t>(
                                            nested_name_length);
                                for (size_t index = 0;
                                     nested_listing_test_passed &&
                                         index < nested_name_length;
                                     ++index)
                                {
                                    nested_listing_test_passed =
                                        nested_names[index] ==
                                        nested_name[index];
                                }
                                if (nested_listing_test_passed)
                                    Log::info("FAT32/VFS nested directory listing self-test passed.");
                                else
                                    Log::error("FAT32/VFS nested directory listing self-test failed.");

                                char listed_names[1024];
                                const char expected_base_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0";
                                const char expected_launcher_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0";
                                const char expected_probe_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0";
                                const char expected_capability_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0";
                                const char expected_pe_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0";
                                const char expected_memory_pe_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0";
                                const char expected_badwrite_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0";
                                const char expected_badptr_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0";
                                const char expected_lowbase_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0";
                                const char expected_realloc_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0";
                                const char expected_atom_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0";
                                const char expected_tls_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0";
                                const char expected_critical_section_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0";
                                const char expected_crt_string_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0";
                                const char expected_dbcs_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0";
                                const char expected_wide_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0";
                                const char expected_module_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0";
                                const char expected_virtualquery_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0";
                                const char expected_vprotect_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0";
                                const char expected_terminate_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0";
                                const char expected_tls_reject_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0";
                                const char expected_locale_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0";
                                const char expected_tls_init_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0";
                                const char expected_clock_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0";
                                const char expected_crt_startup_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0";
                                const char expected_crt_console_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0";
                                const char expected_crt_input_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0";
                                const char expected_crt_line_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0LINETEST.EXE\0";
                                const char expected_crt_file_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0LINETEST.EXE\0FILETEST.EXE\0";
                                const char expected_crt_ext_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0LINETEST.EXE\0FILETEST.EXE\0EXTTEST.EXE\0";
                                const char expected_p18_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0LINETEST.EXE\0FILETEST.EXE\0EXTTEST.EXE\0P18TEST.EXE\0";
                                const char expected_p19_names[] =
                                    "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0LINETEST.EXE\0FILETEST.EXE\0EXTTEST.EXE\0P18TEST.EXE\0P19TEST.EXE\0";
                                const int64_t listed_bytes = VFS::list_root(
                                    listed_names, sizeof(listed_names));
                                const char* const expected_options[] = {
                                    expected_base_names,
                                    expected_launcher_names,
                                    expected_probe_names,
                                    expected_capability_names,
                                    expected_pe_names,
                                    expected_memory_pe_names,
                                    expected_badwrite_names,
                                    expected_badptr_names,
                                    expected_lowbase_names,
                                    expected_realloc_names,
                                    expected_atom_names,
                                    expected_tls_names,
                                    expected_critical_section_names,
                                    expected_crt_string_names,
                                    expected_dbcs_names,
                                    expected_wide_names,
                                    expected_module_names,
                                    expected_virtualquery_names,
                                    expected_vprotect_names,
                                    expected_terminate_names,
                                    expected_tls_reject_names,
                                    expected_locale_names,
                                    expected_tls_init_names,
                                    expected_clock_names,
                                    expected_crt_startup_names,
                                    expected_crt_console_names,
                                    expected_crt_input_names,
                                    expected_crt_line_names,
                                    expected_crt_file_names,
                                    expected_crt_ext_names,
                                    expected_p18_names,
                                    expected_p19_names
                                };
                                const size_t expected_lengths[] = {
                                    sizeof(expected_base_names) - 1,
                                    sizeof(expected_launcher_names) - 1,
                                    sizeof(expected_probe_names) - 1,
                                    sizeof(expected_capability_names) - 1,
                                    sizeof(expected_pe_names) - 1,
                                    sizeof(expected_memory_pe_names) - 1,
                                    sizeof(expected_badwrite_names) - 1,
                                    sizeof(expected_badptr_names) - 1,
                                    sizeof(expected_lowbase_names) - 1,
                                    sizeof(expected_realloc_names) - 1,
                                    sizeof(expected_atom_names) - 1,
                                    sizeof(expected_tls_names) - 1,
                                    sizeof(expected_critical_section_names) - 1,
                                    sizeof(expected_crt_string_names) - 1,
                                    sizeof(expected_dbcs_names) - 1,
                                    sizeof(expected_wide_names) - 1,
                                    sizeof(expected_module_names) - 1,
                                    sizeof(expected_virtualquery_names) - 1,
                                    sizeof(expected_vprotect_names) - 1,
                                    sizeof(expected_terminate_names) - 1,
                                    sizeof(expected_tls_reject_names) - 1,
                                    sizeof(expected_locale_names) - 1,
                                    sizeof(expected_tls_init_names) - 1,
                                    sizeof(expected_clock_names) - 1,
                                    sizeof(expected_crt_startup_names) - 1,
                                    sizeof(expected_crt_console_names) - 1,
                                    sizeof(expected_crt_input_names) - 1,
                                    sizeof(expected_crt_line_names) - 1,
                                    sizeof(expected_crt_file_names) - 1,
                                    sizeof(expected_crt_ext_names) - 1,
                                    sizeof(expected_p18_names) - 1,
                                    sizeof(expected_p19_names) - 1
                                };
                                const char persisted_config_name[] =
                                    "HSHELL.CFG";
                                bool listing_test_passed = false;
                                for (size_t option = 0;
                                             option < sizeof(expected_options) / sizeof(expected_options[0]) &&
                                             !listing_test_passed;
                                     ++option)
                                {
                                    const size_t expected_length =
                                        expected_lengths[option];
                                    const bool has_persisted_config =
                                        listed_bytes == static_cast<int64_t>(
                                            expected_length +
                                            sizeof(persisted_config_name));
                                    if (listed_bytes != static_cast<int64_t>(
                                            expected_length) &&
                                        !has_persisted_config)
                                        continue;
                                    listing_test_passed = true;
                                    for (size_t index = 0;
                                         listing_test_passed &&
                                             index < expected_length;
                                         ++index)
                                    {
                                        listing_test_passed =
                                            listed_names[index] ==
                                            expected_options[option][index];
                                    }
                                    if (listing_test_passed &&
                                        has_persisted_config)
                                    {
                                        for (size_t index = 0;
                                             listing_test_passed &&
                                                 index < sizeof(
                                                     persisted_config_name);
                                             ++index)
                                        {
                                            listing_test_passed =
                                                listed_names[
                                                    expected_length + index] ==
                                                persisted_config_name[index];
                                        }
                                    }
                                }
                                // Phase 20 fixtures follow P19TEST in the root directory.
                                if (!listing_test_passed &&
                                    listed_bytes >= static_cast<int64_t>(
                                        sizeof(expected_p19_names) - 1) &&
                                    listed_bytes <= static_cast<int64_t>(sizeof(listed_names)))
                                {
                                    size_t cursor = sizeof(expected_p19_names) - 1;
                                    const size_t length = static_cast<size_t>(listed_bytes);
                                    bool matches = true;
                                    for (size_t index = 0; index < cursor; ++index)
                                        matches = matches &&
                                            listed_names[index] == expected_p19_names[index];

                                    const char* const phase20_names[] = {
                                        "P20TEST.EXE", "WINTST.EXE", "MSGTEST.EXE",
                                        "INPUTGUI.EXE", "GDITEST.EXE", "TEXTGUI.EXE",
                                        "CTRLTEST.EXE", "DLGTEST.EXE", "CLIPTEST.EXE",
                                        "MULTIWIN.EXE", "WINPAD.EXE"
                                    };
                                    for (size_t file = 0;
                                         matches && file < sizeof(phase20_names) / sizeof(phase20_names[0]) &&
                                             cursor < length;
                                         ++file)
                                    {
                                        const char* name = phase20_names[file];
                                        for (size_t index = 0; ; ++index)
                                        {
                                            if (cursor >= length ||
                                                listed_names[cursor++] != name[index])
                                            {
                                                matches = false;
                                                break;
                                            }
                                            if (name[index] == '\0')
                                                break;
                                        }
                                    }
                                    if (matches && cursor < length)
                                    {
                                        for (size_t index = 0;
                                             index < sizeof(persisted_config_name);
                                             ++index)
                                        {
                                            if (cursor >= length ||
                                                listed_names[cursor++] != persisted_config_name[index])
                                            {
                                                matches = false;
                                                break;
                                            }
                                        }
                                    }
                                    listing_test_passed = matches && cursor == length;
                                }

                                if (listing_test_passed)
                                    Log::info("FAT32/VFS root listing self-test passed.");
                                else
                                    Log::error("FAT32/VFS root listing self-test failed.");

                                VFS::Handle lowbase_handle = 0;
                                if (VFS::open("/LOWBASE.EXE", VFS::READ,
                                              &lowbase_handle) == 0)
                                {
                                    VFS::close(lowbase_handle);
                                    struct LowbaseLaunchTest
                                    {
                                        bool launched;
                                        int32_t exit_code;
                                        static void run(void* arg)
                                        {
                                            LowbaseLaunchTest* const state =
                                                static_cast<LowbaseLaunchTest*>(
                                                    arg);
                                            if (state)
                                            {
                                                state->launched =
                                                    Process::PE64::launch(
                                                        "/LOWBASE.EXE", "",
                                                        &state->exit_code);
                                            }
                                        }
                                    } lowbase_state{false, -1};
                                    const uint64_t pages_before_lowbase =
                                        Memory::Physical::available_pages();
                                    /* The low image reserves its full virtual
                                       span over the kernel's identity map. As
                                       the kernel grows, a low base may cease to
                                       be a safe test base. Skip that hardware
                                       launch when the allocator says the span
                                       overlaps reserved physical memory. */
                                    constexpr uint64_t LOWBASE_TEST_SPAN =
                                        0x9000; // 3 image + 2 stub + 1 cmd + 4 stack pages
                                    if (!Memory::Physical::is_low_user_range_safe(
                                            0x500000, LOWBASE_TEST_SPAN))
                                    {
                                        Log::warn("Low-base (0x500000) PE32+ launch self-test skipped; its identity-mapped span overlaps reserved physical memory.");
                                    }
                                    else
                                    {
                                        const bool scheduled =
                                            Scheduler::create_kernel_thread(
                                                LowbaseLaunchTest::run,
                                                &lowbase_state) &&
                                            Scheduler::run_until_idle();
                                        const bool reclaimed =
                                            Memory::Physical::available_pages() ==
                                            pages_before_lowbase;
                                        if (scheduled && lowbase_state.launched &&
                                            lowbase_state.exit_code == 0 &&
                                            reclaimed)
                                        {
                                            Log::info("Low-base (0x500000) PE32+ launch self-test passed.");
                                        }
                                        else
                                        {
                                            Log::error("Low-base (0x500000) PE32+ launch self-test failed.");
                                        }
                                    }
                                }
                            }
                            else
                            {
                                Log::warn("GPT partition is not a supported FAT32 volume.");
                            }
                        }
                    }
                    else
                    {
                        Log::warn("No valid primary GPT was found on the SATA disk.");
                    }
                }
                else
                    Log::error("AHCI disk identified, but its DMA sector read failed.");
            }
            else
                Log::warn("AHCI did not identify a usable 512-byte SATA disk.");
        }
        else
        {
            Log::error("AHCI controller initialization failed.");
        }
    }

    if (Interrupts::start_timer(100))
    {
        const uint64_t start_ticks = Interrupts::timer_ticks();
        uint64_t spin_count = 0;
        while (Interrupts::timer_ticks() - start_ticks < 5 &&
               spin_count < 500000000ULL)
        {
            __asm__ __volatile__("pause");
            ++spin_count;
        }

        if (Interrupts::timer_ticks() - start_ticks >= 5)
        {
            Log::info("PIT timer interrupt self-test passed.");
            Log::hex("PIT timer ticks", Interrupts::timer_ticks());

            const uint64_t pages_before_preemption_test =
                Memory::Physical::available_pages();
            bool preemption_test_passed =
                Scheduler::timer_preemption_self_test();
            preemption_test_passed = preemption_test_passed &&
                Memory::Physical::available_pages() ==
                    pages_before_preemption_test;
            if (preemption_test_passed)
                Log::info("PIT round-robin preemption self-test passed.");
            else
                Log::error("PIT round-robin preemption self-test failed.");
        }
        else
        {
            Log::error("PIT timer interrupt self-test timed out.");
        }

#if !defined(HEARTOS_DISABLE_AHCI_MSI_SELF_TEST)
        /* Needs the PIC remapped and interrupts enabled, so it follows the
         * timer start. Skipped if the timer self-test did not pass. */
        if (Interrupts::timer_ticks() - start_ticks >= 5)
            ahci_msi_completion_self_test();
        else
            Log::info("AHCI MSI self-test skipped because timer interrupts are not confirmed; polling retained.");
#endif
    }
    else
    {
        Log::error("PIT timer initialization failed.");
    }

    if (Keyboard::initialize())
        Log::info("PS/2 keyboard ready; type to echo input over serial.");
    else
        Log::warn("PS/2 keyboard unavailable; serial echo is disabled.");

    if (Mouse::initialize())
        Log::info("PS/2 mouse input ready.");
    else
        Log::warn("PS/2 mouse unavailable; mouse input is disabled.");

    Log::info("Kernel initialization complete.");
#if defined(HEARTOS_ENABLE_USER_SHELL)
    if (boot && boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI)
    {
        if (UserShell::launch())
        {
            Log::info("Starting HeartOS user shell in ring 3.");
            log_boot_diagnostic_summary();
            Scheduler::run_forever();
        }

        Log::error("Could not launch the user shell; using kernel shell.");
    }
#endif
    if (boot && boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI)
    {
        if (Scheduler::create_kernel_thread(shell_thread_entry, nullptr))
        {
            Log::info("Starting HeartOS shell under round-robin scheduling.");
            log_boot_diagnostic_summary();
            Scheduler::run_forever();
        }
        else
        {
            Log::error("Could not create the scheduled shell thread.");
        }
    }

    Log::info("Entering HeartOS command shell.");
    log_boot_diagnostic_summary();
    Shell::run();
}
