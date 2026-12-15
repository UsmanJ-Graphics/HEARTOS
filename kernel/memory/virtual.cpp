#include "virtual.hpp"

#include "physical.hpp"
#include "critical_section.hpp"
#include "nx.hpp"
#include "phys_access.hpp"

#include <stdint.h>

namespace
{
    constexpr uint64_t PRESENT = 1ULL;
    constexpr uint64_t WRITABLE = 1ULL << 1;
    constexpr uint64_t USER_ACCESSIBLE = 1ULL << 2;
    constexpr uint64_t NO_EXECUTE = 1ULL << 63;
    constexpr uint64_t LARGE_PAGE = 1ULL << 7;
    constexpr uint64_t OWNED_TABLE = 1ULL << 9;
    constexpr uint64_t ADDRESS_MASK = 0x000FFFFFFFFFF000ULL;
    constexpr uint64_t MAX_PHYSICAL_ADDRESS = 0x100000000ULL;
    constexpr uint64_t MAX_VIRTUAL_ADDRESS = 0x0000800000000000ULL;
    constexpr uint64_t USER_LOW_WINDOW_MIN = 0x400000ULL;
    constexpr uint64_t USER_LOW_WINDOW_MAX = 0x40000000ULL;
    constexpr uint64_t USER_MIN_ADDRESS = 0x100000000ULL;
    /* The current address-space clone isolates PML4 entry zero only. */
    constexpr uint64_t USER_MAX_ADDRESS = 0x0000008000000000ULL;

    static_assert(USER_LOW_WINDOW_MIN < USER_LOW_WINDOW_MAX &&
                      USER_LOW_WINDOW_MAX <= USER_MIN_ADDRESS,
                  "Low user window must stay below 4 GiB and keep the 4 MiB guard");

    bool is_user_address(uint64_t virtual_address)
    {
        return (virtual_address >= USER_LOW_WINDOW_MIN &&
                virtual_address < USER_LOW_WINDOW_MAX) ||
               (virtual_address >= USER_MIN_ADDRESS &&
                virtual_address < USER_MAX_ADDRESS);
    }

#if !defined(HEARTOS_HOST_TEST)
    constexpr unsigned int PHYS_DIRECT_MAP_PML4_INDEX = 510;
    static_assert(((Memory::PHYS_DIRECT_MAP_BASE >> 39) & 0x1FF) ==
                      PHYS_DIRECT_MAP_PML4_INDEX,
                  "Physical direct-map base must match PML4[510]");
    alignas(Memory::Virtual::PAGE_SIZE) uint64_t high_phys_pdpt[512] = {};
#endif

    uint64_t root_table_address = 0;
    bool paging_initialized = false;
    bool nx_active = false;
    Memory::IrqSpinLock page_table_lock;

    /* Privileged hardware operations. The kernel build executes the original
       instructions. Under HEARTOS_HOST_TEST they act on the simulated state in
       Memory::Virtual::HostTest::hardware, so a host test can drive the real
       page-table code without CR3, INVLPG, CPUID or MSR access. */
#if defined(HEARTOS_HOST_TEST)
    static void hw_cpuid(uint32_t leaf, uint32_t* a, uint32_t* b,
                         uint32_t* c, uint32_t* d)
    {
        const Memory::Virtual::HostTest::HardwareState& hw =
            Memory::Virtual::HostTest::hardware;
        *a = 0;
        *b = 0;
        *c = 0;
        *d = 0;
        if (leaf == 0x80000000u)
            *a = hw.cpuid_max_extended_leaf;
        else if (leaf == Memory::Virtual::CPUID_EXTENDED_FEATURES_LEAF &&
                 hw.cpuid_max_extended_leaf >= leaf)
            *d = hw.cpuid_extended_edx;
    }

    static uint64_t hw_read_efer()
    {
        return Memory::Virtual::HostTest::hardware.efer;
    }

    static void hw_write_efer(uint64_t value)
    {
        Memory::Virtual::HostTest::hardware.efer = value;
        ++Memory::Virtual::HostTest::hardware.efer_writes;
    }

    static uint64_t hw_read_cr3()
    {
        return Memory::Virtual::HostTest::hardware.cr3;
    }

    static void hw_write_cr3(uint64_t value)
    {
        Memory::Virtual::HostTest::hardware.cr3 = value;
        ++Memory::Virtual::HostTest::hardware.cr3_writes;
    }

    static void hw_invlpg(uint64_t virtual_address)
    {
        Memory::Virtual::HostTest::hardware.last_invlpg = virtual_address;
        ++Memory::Virtual::HostTest::hardware.invlpg_count;
    }
#else
    static void hw_cpuid(uint32_t leaf, uint32_t* a, uint32_t* b,
                         uint32_t* c, uint32_t* d)
    {
        __asm__ __volatile__("cpuid"
            : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
            : "a"(leaf), "c"(0));
    }

    static uint64_t hw_read_efer()
    {
        uint32_t efer_low = 0;
        uint32_t efer_high = 0;
        __asm__ __volatile__("rdmsr" : "=a"(efer_low), "=d"(efer_high)
                             : "c"(static_cast<uint32_t>(
                                 Memory::Virtual::EFER_MSR)));
        return static_cast<uint64_t>(efer_low) |
               (static_cast<uint64_t>(efer_high) << 32);
    }

    static void hw_write_efer(uint64_t value)
    {
        __asm__ __volatile__("wrmsr" : : "c"(static_cast<uint32_t>(
                                 Memory::Virtual::EFER_MSR)),
                             "a"(static_cast<uint32_t>(value)),
                             "d"(static_cast<uint32_t>(value >> 32))
                             : "memory");
    }

    static uint64_t hw_read_cr3()
    {
        uint64_t value = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(value));
        return value;
    }

    static void hw_write_cr3(uint64_t value)
    {
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(value) : "memory");
    }

    static void hw_invlpg(uint64_t virtual_address)
    {
        __asm__ __volatile__("invlpg (%0)" : : "r"(virtual_address)
                             : "memory");
    }
#endif

    static bool enable_cpu_nx()
    {
        uint32_t maximum_leaf = 0;
        uint32_t ignored_b = 0;
        uint32_t ignored_c = 0;
        uint32_t ignored_d = 0;
        hw_cpuid(0x80000000u, &maximum_leaf, &ignored_b, &ignored_c,
                 &ignored_d);
        if (maximum_leaf < Memory::Virtual::CPUID_EXTENDED_FEATURES_LEAF)
            return false;

        uint32_t features_a = 0;
        uint32_t features_b = 0;
        uint32_t features_c = 0;
        uint32_t features_d = 0;
        hw_cpuid(Memory::Virtual::CPUID_EXTENDED_FEATURES_LEAF, &features_a,
                 &features_b, &features_c, &features_d);
        (void)features_a;
        (void)features_b;
        (void)features_c;
        if (!Memory::Virtual::cpu_reports_nx(maximum_leaf, features_d))
            return false;

        uint64_t efer = hw_read_efer();
        efer = Memory::Virtual::enable_nx_in_efer(efer);
        hw_write_efer(efer);
        return Memory::Virtual::nx_is_enabled(efer);
    }

    static uint64_t current_cr3()
    {
        return hw_read_cr3() & ADDRESS_MASK;
    }

    static void invalidate(uint64_t virtual_address)
    {
        hw_invlpg(virtual_address);
    }

    static bool canonical(uint64_t address)
    {
        const uint64_t upper = address >> 48;
        return (address & (1ULL << 47)) == 0
            ? upper == 0
            : upper == 0xFFFF;
    }

    static volatile uint64_t* table_at(uint64_t physical_address)
    {
        /* Identity map on the kernel; simulated RAM in host tests. */
        return reinterpret_cast<volatile uint64_t*>(
            Memory::phys_to_ptr(physical_address & ADDRESS_MASK));
    }

    static void copy_table(uint64_t destination, uint64_t source)
    {
        volatile uint64_t* const to = table_at(destination);
        volatile uint64_t* const from = table_at(source);
        for (unsigned int index = 0; index < 512; ++index)
            to[index] = from[index];
    }

    static bool translate_root(uint64_t root_table,
                               uint64_t virtual_address,
                               uint64_t* physical_address)
    {
        if (!root_table || !physical_address || !canonical(virtual_address))
            return false;

        const unsigned int pml4_index =
            static_cast<unsigned int>((virtual_address >> 39) & 0x1FF);
        const unsigned int pdpt_index =
            static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
        const unsigned int pd_index =
            static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
        const unsigned int pt_index =
            static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);

        volatile uint64_t* const pml4 = table_at(root_table);
        const uint64_t pml4_entry = pml4[pml4_index];
        if (!(pml4_entry & PRESENT) || (pml4_entry & LARGE_PAGE))
            return false;
        volatile uint64_t* const pdpt = table_at(pml4_entry);

        const uint64_t pdpt_entry = pdpt[pdpt_index];
        if (!(pdpt_entry & PRESENT))
            return false;
        if (pdpt_entry & LARGE_PAGE)
        {
            constexpr uint64_t page_1g_mask = (1ULL << 30) - 1;
            *physical_address = (pdpt_entry & ADDRESS_MASK & ~page_1g_mask) |
                                (virtual_address & page_1g_mask);
            return true;
        }
        volatile uint64_t* const pd = table_at(pdpt_entry);

        const uint64_t pd_entry = pd[pd_index];
        if (!(pd_entry & PRESENT))
            return false;
        if (pd_entry & LARGE_PAGE)
        {
            constexpr uint64_t page_2m_mask = (1ULL << 21) - 1;
            *physical_address = (pd_entry & ADDRESS_MASK & ~page_2m_mask) |
                                (virtual_address & page_2m_mask);
            return true;
        }
        volatile uint64_t* const pt = table_at(pd_entry);

        const uint64_t pt_entry = pt[pt_index];
        if (!(pt_entry & PRESENT))
            return false;

        *physical_address = (pt_entry & ADDRESS_MASK) |
                            (virtual_address & (Memory::Virtual::PAGE_SIZE - 1));
        return true;
    }

    static bool translate_user_root_with_permissions(
        uint64_t root_table, uint64_t virtual_address,
        uint64_t* physical_address, bool require_writable)
    {
        if (!root_table || !is_user_address(virtual_address) ||
            !canonical(virtual_address))
            return false;
        const unsigned int pml4_index =
            static_cast<unsigned int>((virtual_address >> 39) & 0x1FF);
        const unsigned int pdpt_index =
            static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
        const unsigned int pd_index =
            static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
        const unsigned int pt_index =
            static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);
        volatile uint64_t* const pml4 = table_at(root_table);
        const uint64_t pml4e = pml4[pml4_index];
        if ((pml4e & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) ||
            (require_writable && !(pml4e & WRITABLE)) ||
            (pml4e & LARGE_PAGE))
            return false;
        volatile uint64_t* const pdpt = table_at(pml4e);
        const uint64_t pdpte = pdpt[pdpt_index];
        if ((pdpte & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) ||
            (require_writable && !(pdpte & WRITABLE)) ||
            (pdpte & LARGE_PAGE))
            return false;
        volatile uint64_t* const pd = table_at(pdpte);
        const uint64_t pde = pd[pd_index];
        if ((pde & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) ||
            (require_writable && !(pde & WRITABLE)) ||
            (pde & LARGE_PAGE))
            return false;
        volatile uint64_t* const pt = table_at(pde);
        const uint64_t pte = pt[pt_index];
        if ((pte & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) ||
            (require_writable && !(pte & WRITABLE)))
            return false;
        if (physical_address)
            *physical_address = (pte & ADDRESS_MASK) |
                                (virtual_address &
                                 (Memory::Virtual::PAGE_SIZE - 1));
        return true;
    }

    static bool valid_address_space(const Memory::Virtual::AddressSpace* space)
    {
        if (!space || !space->root_physical_address ||
            space->root_physical_address >= MAX_PHYSICAL_ADDRESS ||
            (space->root_physical_address & (Memory::Virtual::PAGE_SIZE - 1)) ||
            space->root_physical_address == root_table_address)
        {
            return false;
        }

        volatile uint64_t* const root = table_at(space->root_physical_address);
        const uint64_t first_entry = root[0];
        return (first_entry & (PRESENT | OWNED_TABLE)) ==
                   (PRESENT | OWNED_TABLE) &&
               !(first_entry & LARGE_PAGE);
    }

    static bool ensure_child_table(volatile uint64_t* parent_entry,
                                   volatile uint64_t** child,
                                   uint64_t* created_address,
                                   bool user_accessible = false)
    {
        const uint64_t entry = *parent_entry;
        if (entry & PRESENT)
        {
            if (entry & LARGE_PAGE)
                return false;
            if (user_accessible)
                *parent_entry = entry | USER_ACCESSIBLE;
            *child = table_at(entry);
            return true;
        }

        const uint64_t address = Memory::Physical::allocate_page();
        if (address == 0 || address >= MAX_PHYSICAL_ADDRESS)
            return false;

        *parent_entry = address | PRESENT | WRITABLE | OWNED_TABLE |
                        (user_accessible ? USER_ACCESSIBLE : 0);
        *created_address = address;
        *child = table_at(address);
        return true;
    }

    static void rollback_created_tables(volatile uint64_t** parent_entries,
                                        const uint64_t* created_addresses,
                                        unsigned int count)
    {
        while (count != 0)
        {
            --count;
            if (created_addresses[count] == 0)
                continue;
            *parent_entries[count] = 0;
            Memory::Physical::free_page(created_addresses[count]);
        }
    }

    static bool table_is_empty(volatile uint64_t* table)
    {
        for (unsigned int index = 0; index < 512; ++index)
        {
            if (table[index] & PRESENT)
                return false;
        }
        return true;
    }

    static bool release_owned_empty_table(volatile uint64_t* parent_entry,
                                          volatile uint64_t* child,
                                          uint64_t virtual_address,
                                          bool active_space)
    {
        const uint64_t entry = *parent_entry;
        if (!(entry & OWNED_TABLE) || !table_is_empty(child))
            return true;

        *parent_entry = 0;
        if (active_space)
            invalidate(virtual_address);
        if (Memory::Physical::free_page(entry & ADDRESS_MASK))
            return true;

        *parent_entry = entry;
        return false;
    }

    static bool free_owned_user_tables(volatile uint64_t* pdpt)
    {
        for (unsigned int pdpt_index = 0; pdpt_index < 512; ++pdpt_index)
        {
            const uint64_t pdpt_entry = pdpt[pdpt_index];
            if (!(pdpt_entry & PRESENT) || !(pdpt_entry & OWNED_TABLE))
                continue;
            if (pdpt_entry & LARGE_PAGE)
                return false;

            volatile uint64_t* const pd = table_at(pdpt_entry);
            for (unsigned int pd_index = 0; pd_index < 512; ++pd_index)
            {
                const uint64_t pd_entry = pd[pd_index];
                if (!(pd_entry & PRESENT) || !(pd_entry & OWNED_TABLE))
                    continue;
                if (pd_entry & LARGE_PAGE)
                    return false;

                if (!Memory::Physical::free_page(pd_entry & ADDRESS_MASK))
                    return false;
                pd[pd_index] = 0;
            }

            if (!Memory::Physical::free_page(pdpt_entry & ADDRESS_MASK))
                return false;
            pdpt[pdpt_index] = 0;
        }
        return true;
    }
}

namespace Memory
{
    namespace Virtual
    {
        bool initialize()
        {
#if !defined(HEARTOS_HOST_TEST)
            Memory::high_phys_window_enabled = false;
#endif
            nx_active = enable_cpu_nx();
            if (!nx_active)
            {
                paging_initialized = false;
                root_table_address = 0;
                return false;
            }
            const uint64_t root = current_cr3();
            if (root == 0 || root >= MAX_PHYSICAL_ADDRESS)
                return false;

            root_table_address = root;
            paging_initialized = true;

            uint64_t translated = 0;
            if (!translate(0x10000, &translated) || translated != 0x10000)
            {
                paging_initialized = false;
                root_table_address = 0;
                return false;
            }
#if !defined(HEARTOS_HOST_TEST)
            volatile uint64_t* const pml4 = table_at(root);
            const uint64_t pml4_entry0 = pml4[0];
            const uint64_t high_pdpt_phys =
                Memory::ptr_to_phys(high_phys_pdpt);
            if (!(pml4_entry0 & PRESENT) || (pml4_entry0 & LARGE_PAGE) ||
                high_pdpt_phys >= MAX_PHYSICAL_ADDRESS ||
                ((pml4[PHYS_DIRECT_MAP_PML4_INDEX] & PRESENT) != 0 &&
                 (pml4[PHYS_DIRECT_MAP_PML4_INDEX] & ADDRESS_MASK) !=
                     high_pdpt_phys))
            {
                paging_initialized = false;
                root_table_address = 0;
                return false;
            }

            volatile uint64_t* const kernel_pdpt = table_at(pml4_entry0);
            for (unsigned int index = 0; index < 512; ++index)
                high_phys_pdpt[index] = 0;
            for (unsigned int gigabyte = 0; gigabyte < 4; ++gigabyte)
            {
                if (kernel_pdpt[gigabyte] & PRESENT)
                {
                    high_phys_pdpt[gigabyte] =
                        kernel_pdpt[gigabyte] &
                        ~(OWNED_TABLE | USER_ACCESSIBLE);
                }
            }

            const uint64_t saved_direct_entry =
                pml4[PHYS_DIRECT_MAP_PML4_INDEX];
            pml4[PHYS_DIRECT_MAP_PML4_INDEX] =
                high_pdpt_phys | PRESENT | WRITABLE;
            hw_write_cr3(root);

            uint64_t direct_translated = 0;
            if (!translate(Memory::PHYS_DIRECT_MAP_BASE + 0x10000,
                           &direct_translated) ||
                direct_translated != 0x10000)
            {
                pml4[PHYS_DIRECT_MAP_PML4_INDEX] = saved_direct_entry;
                hw_write_cr3(root);
                paging_initialized = false;
                root_table_address = 0;
                return false;
            }
            Memory::high_phys_window_enabled = true;
#endif
            return true;
        }

        bool nx_enabled()
        {
            return nx_active;
        }

        bool map_page(uint64_t virtual_address,
                      uint64_t physical_address,
                      bool writable)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !canonical(virtual_address) ||
                (virtual_address & (PAGE_SIZE - 1)) != 0 ||
                physical_address >= MAX_PHYSICAL_ADDRESS ||
                (physical_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            const unsigned int pml4_index =
                static_cast<unsigned int>((virtual_address >> 39) & 0x1FF);
            const unsigned int pdpt_index =
                static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
            const unsigned int pd_index =
                static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
            const unsigned int pt_index =
                static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);

            volatile uint64_t* const pml4 = table_at(root_table_address);
            volatile uint64_t* const parent_entries[3] = {
                &pml4[pml4_index], nullptr, nullptr
            };
            volatile uint64_t* created_parent_entries[3] = {};
            uint64_t created_addresses[3] = {};
            volatile uint64_t* pdpt = nullptr;
            volatile uint64_t* pd = nullptr;
            volatile uint64_t* pt = nullptr;
            unsigned int created_count = 0;

            created_parent_entries[0] = parent_entries[0];
            if (!ensure_child_table(created_parent_entries[0], &pdpt,
                                    &created_addresses[0]))
                return false;
            if (created_addresses[0] != 0)
                created_count = 1;

            created_parent_entries[1] = &pdpt[pdpt_index];
            if (!ensure_child_table(created_parent_entries[1], &pd,
                                    &created_addresses[1]))
            {
                rollback_created_tables(created_parent_entries,
                                        created_addresses, created_count);
                return false;
            }
            if (created_addresses[1] != 0)
                created_count = 2;

            created_parent_entries[2] = &pd[pd_index];
            if (!ensure_child_table(created_parent_entries[2], &pt,
                                    &created_addresses[2]))
            {
                rollback_created_tables(created_parent_entries,
                                        created_addresses, created_count);
                return false;
            }
            if (created_addresses[2] != 0)
                created_count = 3;

            if (pt[pt_index] & PRESENT)
            {
                rollback_created_tables(created_parent_entries,
                                        created_addresses, created_count);
                return false;
            }

            pt[pt_index] = physical_address | PRESENT |
                           (writable ? WRITABLE : 0);
            invalidate(virtual_address);
            return true;
        }

        bool unmap_page(uint64_t virtual_address)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !canonical(virtual_address) ||
                (virtual_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            const unsigned int pml4_index =
                static_cast<unsigned int>((virtual_address >> 39) & 0x1FF);
            const unsigned int pdpt_index =
                static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
            const unsigned int pd_index =
                static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
            const unsigned int pt_index =
                static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);

            volatile uint64_t* const pml4 = table_at(root_table_address);
            volatile uint64_t* const pml4_entry = &pml4[pml4_index];
            if (!(*pml4_entry & PRESENT) || (*pml4_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pdpt = table_at(*pml4_entry);

            volatile uint64_t* const pdpt_entry = &pdpt[pdpt_index];
            if (!(*pdpt_entry & PRESENT) || (*pdpt_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pd = table_at(*pdpt_entry);

            volatile uint64_t* const pd_entry = &pd[pd_index];
            if (!(*pd_entry & PRESENT) || (*pd_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pt = table_at(*pd_entry);

            volatile uint64_t* const pt_entry = &pt[pt_index];
            if (!(*pt_entry & PRESENT))
                return false;

            *pt_entry = 0;
            invalidate(virtual_address);

            const bool active_kernel_root = current_cr3() == root_table_address;
            const bool pt_released = release_owned_empty_table(
                pd_entry, pt, virtual_address, active_kernel_root);
            const bool pd_released = pt_released &&
                release_owned_empty_table(pdpt_entry, pd, virtual_address,
                                          active_kernel_root);
            const bool pdpt_released = pd_released &&
                release_owned_empty_table(pml4_entry, pdpt, virtual_address,
                                          active_kernel_root);
            return pt_released && pd_released && pdpt_released;
        }

        bool translate(uint64_t virtual_address,
                       uint64_t* physical_address)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            return paging_initialized &&
                   translate_root(root_table_address, virtual_address,
                                  physical_address);
        }

        bool copy_from_user(void* destination, uint64_t source,
                            size_t length)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (length == 0)
                return true;
            if (!paging_initialized || !destination ||
                source > UINT64_MAX - (length - 1))
            {
                return false;
            }

            const uint64_t final_address = source + length - 1;
            uint64_t page_address = source & ~(PAGE_SIZE - 1);
            const uint64_t final_page = final_address & ~(PAGE_SIZE - 1);
            for (;;)
            {
                uint64_t translated = 0;
                if (!translate_user_root_with_permissions(
                        current_cr3(), page_address, &translated, false))
                {
                    return false;
                }
                if (page_address == final_page)
                    break;
                if (page_address > UINT64_MAX - PAGE_SIZE)
                    return false;
                page_address += PAGE_SIZE;
            }

            uint8_t* const kernel_bytes = static_cast<uint8_t*>(destination);
#if defined(HEARTOS_HOST_TEST)
            size_t copied = 0;
            while (copied < length)
            {
                const uint64_t user_address = source + copied;
                uint64_t physical_address = 0;
                if (!translate_user_root_with_permissions(
                        current_cr3(), user_address, &physical_address, false))
                    return false;
                const size_t page_remaining = PAGE_SIZE -
                    static_cast<size_t>(user_address & (PAGE_SIZE - 1));
                const size_t chunk = length - copied < page_remaining
                    ? length - copied : page_remaining;
                const volatile uint8_t* const user_bytes =
                    Memory::phys_to_ptr(physical_address);
                for (size_t index = 0; index < chunk; ++index)
                    kernel_bytes[copied + index] = user_bytes[index];
                copied += chunk;
            }
#else
            const volatile uint8_t* const user_bytes =
                reinterpret_cast<const volatile uint8_t*>(
                    static_cast<uintptr_t>(source));
            for (size_t index = 0; index < length; ++index)
                kernel_bytes[index] = user_bytes[index];
#endif
            return true;
        }

        bool user_range_writable(uint64_t destination, size_t length)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (length == 0)
                return true;
            if (!paging_initialized ||
                destination > UINT64_MAX - (length - 1))
            {
                return false;
            }

            const AddressSpace active_space = { current_cr3() };
            const uint64_t final_address = destination + length - 1;
            uint64_t page_address = destination & ~(PAGE_SIZE - 1);
            const uint64_t final_page = final_address & ~(PAGE_SIZE - 1);
            for (;;)
            {
                if (!translate_user_root_with_permissions(
                        active_space.root_physical_address, page_address,
                        nullptr, true))
                {
                    return false;
                }
                if (page_address == final_page)
                    break;
                if (page_address > UINT64_MAX - PAGE_SIZE)
                    return false;
                page_address += PAGE_SIZE;
            }

            return true;
        }

        bool user_range_readable(uint64_t source, size_t length)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (length == 0)
                return true;
            if (!paging_initialized || source > UINT64_MAX - (length - 1))
                return false;

            const uint64_t active_root = current_cr3();
            const uint64_t final_page =
                (source + length - 1) & ~(PAGE_SIZE - 1);
            uint64_t page_address = source & ~(PAGE_SIZE - 1);
            for (;;)
            {
                if (!translate_user_root_with_permissions(
                        active_root, page_address, nullptr, false))
                    return false;
                if (page_address == final_page)
                    break;
                page_address += PAGE_SIZE;
            }
            return true;
        }

        bool copy_to_user(uint64_t destination, const void* source,
                          size_t length)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (length == 0)
                return true;
            if (!source || destination > UINT64_MAX - (length - 1))
                return false;

            const uint64_t final_page =
                (destination + length - 1) & ~(PAGE_SIZE - 1);
            uint64_t page_address = destination & ~(PAGE_SIZE - 1);
            const uint64_t active_root = current_cr3();
            for (;;)
            {
                if (!translate_user_root_with_permissions(active_root,
                        page_address, nullptr, true))
                    return false;
                if (page_address == final_page)
                    break;
                page_address += PAGE_SIZE;
            }

#if defined(HEARTOS_HOST_TEST)
            size_t copied = 0;
            const uint8_t* const kernel_bytes =
                static_cast<const uint8_t*>(source);
            while (copied < length)
            {
                const uint64_t user_address = destination + copied;
                uint64_t physical_address = 0;
                if (!translate_user_root_with_permissions(
                        active_root, user_address, &physical_address, true))
                    return false;
                const size_t page_remaining = PAGE_SIZE -
                    static_cast<size_t>(user_address & (PAGE_SIZE - 1));
                const size_t chunk = length - copied < page_remaining
                    ? length - copied : page_remaining;
                volatile uint8_t* const user_bytes =
                    Memory::phys_to_ptr(physical_address);
                for (size_t index = 0; index < chunk; ++index)
                    user_bytes[index] = kernel_bytes[copied + index];
                copied += chunk;
            }
#else
            const uint8_t* const kernel_bytes =
                static_cast<const uint8_t*>(source);
            volatile uint8_t* const user_bytes =
                reinterpret_cast<volatile uint8_t*>(
                    static_cast<uintptr_t>(destination));
            for (size_t index = 0; index < length; ++index)
                user_bytes[index] = kernel_bytes[index];
#endif
            return true;
        }

        bool create_address_space(AddressSpace* address_space)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !address_space)
                return false;
            address_space->root_physical_address = 0;

            /* Always clone the clean kernel root. Cloning current CR3 here
               would copy the caller's user mappings into the new address
               space, where they can block or expose child mappings. */
            const uint64_t source_root = root_table_address;
            if (!source_root || source_root >= MAX_PHYSICAL_ADDRESS)
                return false;

            volatile uint64_t* const source = table_at(source_root);
            const uint64_t kernel_entry = source[0];
            if (!(kernel_entry & PRESENT) || (kernel_entry & LARGE_PAGE))
                return false;

            const uint64_t new_root = Memory::Physical::allocate_page();
            if (!new_root || new_root >= MAX_PHYSICAL_ADDRESS)
                return false;
            const uint64_t new_pdpt = Memory::Physical::allocate_page();
            if (!new_pdpt || new_pdpt >= MAX_PHYSICAL_ADDRESS)
            {
                Memory::Physical::free_page(new_root);
                return false;
            }

            copy_table(new_root, source_root);
            copy_table(new_pdpt, kernel_entry & ADDRESS_MASK);

            volatile uint64_t* const root = table_at(new_root);
            volatile uint64_t* const pdpt = table_at(new_pdpt);
            /* These entries point to shared kernel tables; never free them. */
            for (unsigned int index = 0; index < 512; ++index)
            {
                root[index] &= ~(OWNED_TABLE | USER_ACCESSIBLE);
                pdpt[index] &= ~(OWNED_TABLE | USER_ACCESSIBLE);
            }
            root[0] = new_pdpt |
                      (kernel_entry &
                       ~(ADDRESS_MASK | USER_ACCESSIBLE | OWNED_TABLE)) |
                      OWNED_TABLE;
            address_space->root_physical_address = new_root;
            return true;
        }

        bool activate_address_space(const AddressSpace* address_space)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !address_space ||
                !address_space->root_physical_address ||
                address_space->root_physical_address >= MAX_PHYSICAL_ADDRESS ||
                (address_space->root_physical_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            hw_write_cr3(address_space->root_physical_address);
            return true;
        }

        bool destroy_address_space(AddressSpace* address_space)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !address_space ||
                !address_space->root_physical_address)
            {
                return false;
            }

            const uint64_t root_address = address_space->root_physical_address;
            if (root_address == root_table_address ||
                root_address == current_cr3())
            {
                return false;
            }

            volatile uint64_t* const root = table_at(root_address);
            const uint64_t kernel_entry = root[0];
            if (!(kernel_entry & PRESENT) || !(kernel_entry & OWNED_TABLE))
                return false;

            const uint64_t pdpt_address = kernel_entry & ADDRESS_MASK;
            volatile uint64_t* const pdpt = table_at(pdpt_address);
            if (!free_owned_user_tables(pdpt))
                return false;
            if (!Memory::Physical::free_page(pdpt_address))
                return false;
            root[0] = 0;
            if (!Memory::Physical::free_page(root_address))
            {
                root[0] = kernel_entry;
                return false;
            }

            address_space->root_physical_address = 0;
            return true;
        }

        bool map_user_page(AddressSpace* address_space,
                           uint64_t virtual_address,
                           uint64_t physical_address,
                           UserPagePermissions permissions)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !nx_active ||
                !valid_user_page_permissions(permissions) ||
                !valid_address_space(address_space) ||
                !is_user_address(virtual_address) ||
                !canonical(virtual_address) ||
                (virtual_address & (PAGE_SIZE - 1)) != 0 ||
                physical_address >= MAX_PHYSICAL_ADDRESS ||
                (physical_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            const unsigned int pdpt_index =
                static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
            const unsigned int pd_index =
                static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
            const unsigned int pt_index =
                static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);

            volatile uint64_t* const root =
                table_at(address_space->root_physical_address);
            volatile uint64_t* const pdpt = table_at(root[0]);
            const uint64_t pte_value =
                physical_address | PRESENT | USER_ACCESSIBLE |
                (user_page_permission_has(permissions, UserPageWrite)
                    ? WRITABLE : 0) |
                (user_page_permission_has(permissions, UserPageExecute)
                    ? 0 : NO_EXECUTE);

            if (pdpt_index == 0)
            {
                if (Memory::Physical::is_low_user_range_reserved(
                        virtual_address, PAGE_SIZE))
                {
                    return false;
                }
                const uint64_t saved_pdpt0 = pdpt[0];
                uint64_t created_pd = 0;
                bool cloned_pd = false;
                volatile uint64_t* pd = nullptr;

                if ((saved_pdpt0 & PRESENT) && (saved_pdpt0 & OWNED_TABLE))
                {
                    if (saved_pdpt0 & LARGE_PAGE)
                        return false;
                    pd = table_at(saved_pdpt0);
                }
                else
                {
                    created_pd = Memory::Physical::allocate_page();
                    if (!created_pd || created_pd >= MAX_PHYSICAL_ADDRESS)
                        return false;
                    pd = table_at(created_pd);
                    if (saved_pdpt0 & PRESENT)
                    {
                        if (saved_pdpt0 & LARGE_PAGE)
                        {
                            const uint64_t base_1g = saved_pdpt0 & ADDRESS_MASK &
                                                     ~((1ULL << 30) - 1);
                            const uint64_t inherited =
                                PRESENT |
                                (saved_pdpt0 & (WRITABLE | NO_EXECUTE)) |
                                LARGE_PAGE;
                            for (unsigned int index = 0; index < 512; ++index)
                            {
                                pd[index] =
                                    (base_1g +
                                     static_cast<uint64_t>(index) *
                                         (1ULL << 21)) |
                                    inherited;
                            }
                        }
                        else
                        {
                            copy_table(created_pd, saved_pdpt0 & ADDRESS_MASK);
                            for (unsigned int index = 0; index < 512; ++index)
                                pd[index] &= ~(OWNED_TABLE | USER_ACCESSIBLE);
                        }
                    }
                    cloned_pd = true;
                }

                const uint64_t saved_pde = pd[pd_index];
                uint64_t created_pt = 0;
                volatile uint64_t* pt = nullptr;

                if ((saved_pde & PRESENT) && (saved_pde & OWNED_TABLE))
                {
                    if (saved_pde & LARGE_PAGE)
                    {
                        if (cloned_pd)
                            Memory::Physical::free_page(created_pd);
                        return false;
                    }
                    pt = table_at(saved_pde);
                    if ((pt[pt_index] & (PRESENT | USER_ACCESSIBLE)) ==
                        (PRESENT | USER_ACCESSIBLE))
                    {
                        if (cloned_pd)
                            Memory::Physical::free_page(created_pd);
                        return false;
                    }
                }
                else if ((saved_pde & PRESENT) && (saved_pde & LARGE_PAGE))
                {
                    created_pt = Memory::Physical::allocate_page();
                    if (!created_pt || created_pt >= MAX_PHYSICAL_ADDRESS)
                    {
                        if (cloned_pd)
                            Memory::Physical::free_page(created_pd);
                        return false;
                    }
                    pt = table_at(created_pt);
                    const uint64_t base_2m =
                        saved_pde & ADDRESS_MASK & ~((1ULL << 21) - 1);
                    const uint64_t inherited =
                        PRESENT | (saved_pde & (WRITABLE | NO_EXECUTE));
                    for (unsigned int index = 0; index < 512; ++index)
                    {
                        pt[index] =
                            (base_2m +
                             static_cast<uint64_t>(index) * PAGE_SIZE) |
                            inherited;
                    }
                }
                else if (saved_pde & PRESENT)
                {
                    if (cloned_pd)
                        Memory::Physical::free_page(created_pd);
                    return false;
                }
                else
                {
                    created_pt = Memory::Physical::allocate_page();
                    if (!created_pt || created_pt >= MAX_PHYSICAL_ADDRESS)
                    {
                        if (cloned_pd)
                            Memory::Physical::free_page(created_pd);
                        return false;
                    }
                    pt = table_at(created_pt);
                }

                pt[pt_index] = pte_value;
                if (created_pt != 0)
                {
                    pd[pd_index] = created_pt | PRESENT | WRITABLE |
                                   USER_ACCESSIBLE | OWNED_TABLE;
                }
                else
                {
                    pd[pd_index] |= USER_ACCESSIBLE | WRITABLE;
                }
                if (cloned_pd)
                {
                    pdpt[0] = created_pd | PRESENT | WRITABLE |
                              USER_ACCESSIBLE | OWNED_TABLE;
                }
                else
                {
                    pdpt[0] |= USER_ACCESSIBLE | WRITABLE;
                }
                root[0] |= USER_ACCESSIBLE | WRITABLE;
                if (current_cr3() == address_space->root_physical_address)
                    invalidate(virtual_address);
                return true;
            }

            /* Never make a pre-existing shared kernel subtree user-accessible. */
            if ((pdpt[pdpt_index] & PRESENT) &&
                !(pdpt[pdpt_index] & OWNED_TABLE))
            {
                return false;
            }
            volatile uint64_t* created_parent_entries[2] = {};
            uint64_t created_addresses[2] = {};
            volatile uint64_t* pd = nullptr;
            volatile uint64_t* pt = nullptr;
            unsigned int created_count = 0;

            created_parent_entries[0] = &pdpt[pdpt_index];
            if (!ensure_child_table(created_parent_entries[0], &pd,
                                    &created_addresses[0], true))
            {
                return false;
            }
            if (created_addresses[0] != 0)
                created_count = 1;

            created_parent_entries[1] = &pd[pd_index];
            if (!ensure_child_table(created_parent_entries[1], &pt,
                                    &created_addresses[1], true))
            {
                rollback_created_tables(created_parent_entries,
                                        created_addresses, created_count);
                return false;
            }
            if (created_addresses[1] != 0)
                created_count = 2;

            if (pt[pt_index] & PRESENT)
            {
                rollback_created_tables(created_parent_entries,
                                        created_addresses, created_count);
                return false;
            }

            pt[pt_index] = pte_value;
            root[0] |= USER_ACCESSIBLE | WRITABLE;
            if (current_cr3() == address_space->root_physical_address)
                invalidate(virtual_address);
            return true;
        }

        bool unmap_user_page(AddressSpace* address_space,
                             uint64_t virtual_address)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!paging_initialized || !valid_address_space(address_space) ||
                !is_user_address(virtual_address) ||
                !canonical(virtual_address) ||
                (virtual_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            const unsigned int pdpt_index =
                static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
            const unsigned int pd_index =
                static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
            const unsigned int pt_index =
                static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);

            volatile uint64_t* const root =
                table_at(address_space->root_physical_address);
            volatile uint64_t* const pdpt = table_at(root[0]);
            volatile uint64_t* const pdpt_entry = &pdpt[pdpt_index];
            if (!(*pdpt_entry & PRESENT) || (*pdpt_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pd = table_at(*pdpt_entry);

            volatile uint64_t* const pd_entry = &pd[pd_index];
            if (!(*pd_entry & PRESENT) || (*pd_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pt = table_at(*pd_entry);
            volatile uint64_t* const pt_entry = &pt[pt_index];
            if (!(*pt_entry & PRESENT) || !(*pt_entry & USER_ACCESSIBLE))
                return false;

            if (pdpt_index == 0)
            {
                if (!(*pdpt_entry & OWNED_TABLE) || !(*pd_entry & OWNED_TABLE))
                    return false;
                const bool active_space =
                    current_cr3() == address_space->root_physical_address;

                volatile uint64_t* const kernel_root =
                    table_at(root_table_address);
                uint64_t orig_pdpt0 = 0;
                if ((kernel_root[0] & PRESENT) &&
                    !(kernel_root[0] & LARGE_PAGE))
                {
                    orig_pdpt0 = table_at(kernel_root[0])[0] &
                                 ~(OWNED_TABLE | USER_ACCESSIBLE);
                }

                uint64_t orig_pde = 0;
                if ((orig_pdpt0 & PRESENT) && (orig_pdpt0 & LARGE_PAGE))
                {
                    const uint64_t base_1g =
                        orig_pdpt0 & ADDRESS_MASK & ~((1ULL << 30) - 1);
                    orig_pde =
                        (base_1g +
                         static_cast<uint64_t>(pd_index) * (1ULL << 21)) |
                        PRESENT | (orig_pdpt0 & (WRITABLE | NO_EXECUTE)) |
                        LARGE_PAGE;
                }
                else if (orig_pdpt0 & PRESENT)
                {
                    orig_pde = table_at(orig_pdpt0)[pd_index] &
                               ~(OWNED_TABLE | USER_ACCESSIBLE);
                }

                if ((orig_pde & PRESENT) && (orig_pde & LARGE_PAGE))
                {
                    const uint64_t base_2m =
                        orig_pde & ADDRESS_MASK & ~((1ULL << 21) - 1);
                    *pt_entry =
                        (base_2m +
                         static_cast<uint64_t>(pt_index) * PAGE_SIZE) |
                        PRESENT | (orig_pde & (WRITABLE | NO_EXECUTE));
                    if (active_space)
                        invalidate(virtual_address);

                    bool any_user_pte = false;
                    for (unsigned int index = 0; index < 512; ++index)
                    {
                        if ((pt[index] & (PRESENT | USER_ACCESSIBLE)) ==
                            (PRESENT | USER_ACCESSIBLE))
                        {
                            any_user_pte = true;
                            break;
                        }
                    }
                    if (!any_user_pte)
                    {
                        const uint64_t saved_pde = *pd_entry;
                        *pd_entry = orig_pde;
                        if (active_space)
                            invalidate(virtual_address);
                        if (!Memory::Physical::free_page(
                                saved_pde & ADDRESS_MASK))
                        {
                            *pd_entry = saved_pde;
                            return false;
                        }
                    }
                }
                else
                {
                    *pt_entry = 0;
                    if (active_space)
                        invalidate(virtual_address);
                    if (!release_owned_empty_table(pd_entry, pt,
                                                   virtual_address,
                                                   active_space))
                        return false;
                }

                bool any_owned_pt = false;
                for (unsigned int index = 0; index < 512; ++index)
                {
                    if ((pd[index] & OWNED_TABLE) != 0)
                    {
                        any_owned_pt = true;
                        break;
                    }
                }
                if (!any_owned_pt)
                {
                    if (orig_pdpt0 & PRESENT)
                    {
                        const uint64_t saved_pdpt0 = *pdpt_entry;
                        *pdpt_entry = orig_pdpt0;
                        if (active_space)
                            invalidate(virtual_address);
                        if (!Memory::Physical::free_page(
                                saved_pdpt0 & ADDRESS_MASK))
                        {
                            *pdpt_entry = saved_pdpt0;
                            return false;
                        }
                    }
                    else if (!release_owned_empty_table(pdpt_entry, pd,
                                                        virtual_address,
                                                        active_space))
                    {
                        return false;
                    }
                }
                return true;
            }

            const bool active_space =
                current_cr3() == address_space->root_physical_address;
            *pt_entry = 0;
            if (active_space)
                invalidate(virtual_address);

            const bool pt_released = release_owned_empty_table(
                pd_entry, pt, virtual_address, active_space);
            const bool pd_released = pt_released &&
                release_owned_empty_table(pdpt_entry, pd, virtual_address,
                                          active_space);
            return pt_released && pd_released;
        }

        bool translate_in_address_space(const AddressSpace* address_space,
                                       uint64_t virtual_address,
                                       uint64_t* physical_address)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            return paging_initialized && address_space &&
                   address_space->root_physical_address &&
                   translate_root(address_space->root_physical_address,
                                  virtual_address, physical_address);
        }

        bool translate_user_in_address_space(
            const AddressSpace* address_space, uint64_t virtual_address,
            uint64_t* physical_address, bool require_writable)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            return paging_initialized && address_space &&
                translate_user_root_with_permissions(
                    address_space->root_physical_address, virtual_address,
                    physical_address, require_writable);
        }

        bool user_page_permissions_in_address_space(
            const AddressSpace* address_space, uint64_t virtual_address,
            UserPagePermissions* permissions)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!permissions || !valid_address_space(address_space) ||
                !is_user_address(virtual_address) ||
                !canonical(virtual_address))
                return false;
            const unsigned int pml4_index =
                static_cast<unsigned int>((virtual_address >> 39) & 0x1FF);
            const unsigned int pdpt_index =
                static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
            const unsigned int pd_index =
                static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
            const unsigned int pt_index =
                static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);
            volatile uint64_t* const root =
                table_at(address_space->root_physical_address);
            const uint64_t pml4e = root[pml4_index];
            if ((pml4e & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) || (pml4e & LARGE_PAGE))
                return false;
            volatile uint64_t* const pdpt = table_at(pml4e);
            const uint64_t pdpte = pdpt[pdpt_index];
            if ((pdpte & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) || (pdpte & LARGE_PAGE))
                return false;
            volatile uint64_t* const pd = table_at(pdpte);
            const uint64_t pde = pd[pd_index];
            if ((pde & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) || (pde & LARGE_PAGE))
                return false;
            volatile uint64_t* const pt = table_at(pde);
            const uint64_t pte = pt[pt_index];
            if ((pte & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE))
                return false;
            *permissions = UserPageRead;
            if (pte & WRITABLE)
                *permissions |= UserPageWrite;
            if (!(pte & NO_EXECUTE))
                *permissions |= UserPageExecute;
            return true;
        }

        bool set_user_page_permissions(AddressSpace* address_space,
                                       uint64_t virtual_address,
                                       UserPagePermissions permissions)
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            if (!valid_user_page_permissions(permissions) ||
                !valid_address_space(address_space) ||
                !is_user_address(virtual_address) ||
                !canonical(virtual_address) ||
                (virtual_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }
            const unsigned int pml4_index =
                static_cast<unsigned int>((virtual_address >> 39) & 0x1FF);
            const unsigned int pdpt_index =
                static_cast<unsigned int>((virtual_address >> 30) & 0x1FF);
            const unsigned int pd_index =
                static_cast<unsigned int>((virtual_address >> 21) & 0x1FF);
            const unsigned int pt_index =
                static_cast<unsigned int>((virtual_address >> 12) & 0x1FF);
            volatile uint64_t* const root =
                table_at(address_space->root_physical_address);
            const uint64_t pml4e = root[pml4_index];
            if ((pml4e & (PRESENT | USER_ACCESSIBLE)) !=
                    (PRESENT | USER_ACCESSIBLE) ||
                (pml4e & LARGE_PAGE))
            {
                return false;
            }
            volatile uint64_t* const pdpt = table_at(pml4e);
            const uint64_t pdpte = pdpt[pdpt_index];
            if ((pdpte & (PRESENT | USER_ACCESSIBLE)) !=
                    (PRESENT | USER_ACCESSIBLE) ||
                (pdpte & LARGE_PAGE))
            {
                return false;
            }
            volatile uint64_t* const pd = table_at(pdpte);
            const uint64_t pde = pd[pd_index];
            if ((pde & (PRESENT | USER_ACCESSIBLE)) !=
                    (PRESENT | USER_ACCESSIBLE) ||
                (pde & LARGE_PAGE))
            {
                return false;
            }
            volatile uint64_t* const pt = table_at(pde);
            volatile uint64_t* const pt_entry = &pt[pt_index];
            if ((*pt_entry & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE))
            {
                return false;
            }
            *pt_entry = (*pt_entry & ADDRESS_MASK) | PRESENT |
                        USER_ACCESSIBLE |
                        (user_page_permission_has(permissions, UserPageWrite)
                             ? WRITABLE : 0) |
                        (user_page_permission_has(permissions, UserPageExecute)
                             ? 0 : NO_EXECUTE);
            if (current_cr3() == address_space->root_physical_address)
                invalidate(virtual_address);
            return true;
        }

        uint64_t active_root()
        {
            Memory::IrqSpinLockGuard lock_guard(page_table_lock);
            return current_cr3();
        }

        bool address_space_self_test()
        {
            if (!paging_initialized)
                return false;

            const uint64_t original_root = current_cr3();
            const uint64_t original_free_pages =
                Memory::Physical::available_pages();
            AddressSpace test_space{};
            if (!create_address_space(&test_space))
                return false;

            uint64_t physical = 0;
            bool passed = test_space.root_physical_address != original_root &&
                translate_in_address_space(&test_space, 0x10000, &physical) &&
                physical == 0x10000;

            if (passed)
                passed = activate_address_space(&test_space) &&
                         active_root() == test_space.root_physical_address;

            const AddressSpace original_space{original_root};
            const bool returned = activate_address_space(&original_space);
            if (!returned)
            {
                hw_write_cr3(original_root);
                passed = false;
            }

            passed = passed && active_root() == original_root &&
                destroy_address_space(&test_space) &&
                Memory::Physical::available_pages() == original_free_pages;
            return passed;
        }

        bool user_mapping_self_test()
        {
            if (!paging_initialized)
                return false;

            constexpr uint64_t test_virtual_address = 0x4000000000ULL;
            const uint64_t original_root = current_cr3();
            const uint64_t original_free_pages =
                Memory::Physical::available_pages();
            AddressSpace test_space{};
            bool passed = create_address_space(&test_space);
            const uint64_t test_page = passed
                ? Memory::Physical::allocate_page()
                : 0;

            uint64_t translated = 0;
            const bool kernel_initially_unmapped =
                !translate(test_virtual_address, &translated);
            const bool mapping_created = passed && test_page != 0 &&
                kernel_initially_unmapped &&
                map_user_page(&test_space, test_virtual_address, test_page,
                              USER_PAGE_READ_WRITE);
            UserPagePermissions actual_permissions = 0;
            const bool isolated_translation = mapping_created &&
                translate_in_address_space(&test_space, test_virtual_address,
                                          &translated) && translated == test_page &&
                !translate(test_virtual_address, &translated) &&
                user_page_permissions_in_address_space(
                    &test_space, test_virtual_address, &actual_permissions) &&
                actual_permissions == USER_PAGE_READ_WRITE;

            bool activated = false;
            if (isolated_translation && activate_address_space(&test_space))
            {
                activated = active_root() == test_space.root_physical_address;
#if !defined(HEARTOS_HOST_TEST)
                /* A host process cannot dereference the fake user VA, so
                   this hardware-aliasing check is boot/QEMU-only. */
                volatile uint64_t* const user_alias =
                    reinterpret_cast<volatile uint64_t*>(
                        static_cast<uintptr_t>(test_virtual_address));
                volatile uint64_t* const physical_alias =
                    reinterpret_cast<volatile uint64_t*>(
                        static_cast<uintptr_t>(test_page));
                user_alias[0] = 0x4845415254555352ULL;
                activated = activated &&
                    physical_alias[0] == 0x4845415254555352ULL;
#endif
            }

            /* Creating a process while a user address space is active must
               start from the clean kernel root, so the child can map the
               same user VA without inheriting the parent's page tables. */
            AddressSpace child_space{};
            const bool child_created = activated &&
                create_address_space(&child_space);
            const uint64_t child_page = child_created
                ? Memory::Physical::allocate_page()
                : 0;
            const bool child_mapping_created = child_page != 0 &&
                map_user_page(&child_space, test_virtual_address, child_page,
                              USER_PAGE_READ_WRITE);
            uint64_t parent_translation = 0;
            uint64_t child_translation = 0;
            const bool child_mapping_isolated = child_mapping_created &&
                translate_user_in_address_space(&test_space,
                    test_virtual_address, &parent_translation) &&
                translate_user_in_address_space(&child_space,
                    test_virtual_address, &child_translation) &&
                parent_translation == test_page &&
                child_translation == child_page &&
                parent_translation != child_translation;

            const bool invalid_wx_rejected = !map_user_page(
                &child_space, test_virtual_address + PAGE_SIZE, child_page,
                USER_PAGE_READ_WRITE | UserPageExecute);
            const uint64_t executable_page = child_created
                ? Memory::Physical::allocate_page()
                : 0;
            const bool executable_mapping_created = executable_page != 0 &&
                map_user_page(&child_space, test_virtual_address + PAGE_SIZE,
                              executable_page, USER_PAGE_READ_EXECUTE);
            UserPagePermissions executable_permissions = 0;
            const bool executable_flags_verified = executable_mapping_created &&
                user_page_permissions_in_address_space(
                    &child_space, test_virtual_address + PAGE_SIZE,
                    &executable_permissions) &&
                executable_permissions == USER_PAGE_READ_EXECUTE;
            const bool executable_mapping_removed = executable_mapping_created &&
                unmap_user_page(&child_space, test_virtual_address + PAGE_SIZE);

            const bool mapping_removed = mapping_created &&
                unmap_user_page(&test_space, test_virtual_address) &&
                !translate_in_address_space(&test_space, test_virtual_address,
                                            &translated);

            const AddressSpace original_space{original_root};
            if (!activate_address_space(&original_space))
            {
                hw_write_cr3(original_root);
                passed = false;
            }

            const bool space_destroyed = test_space.root_physical_address &&
                destroy_address_space(&test_space);
            const bool child_space_destroyed = child_space.root_physical_address &&
                destroy_address_space(&child_space);
            const bool page_freed = test_page != 0 &&
                Memory::Physical::free_page(test_page);
            const bool child_page_freed = child_page != 0 &&
                Memory::Physical::free_page(child_page);
            const bool executable_page_freed = executable_page != 0 &&
                Memory::Physical::free_page(executable_page);
            return passed && kernel_initially_unmapped && mapping_created &&
                   isolated_translation && activated && child_created &&
                   child_mapping_isolated && invalid_wx_rejected &&
                   executable_flags_verified && executable_mapping_removed &&
                   mapping_removed &&
                   space_destroyed && child_space_destroyed && page_freed &&
                   child_page_freed && executable_page_freed &&
                   Memory::Physical::available_pages() == original_free_pages;
        }
    }
}

#if defined(HEARTOS_HOST_TEST)
namespace Memory
{
    namespace Virtual
    {
        namespace HostTest
        {
            void reset_state()
            {
                paging_initialized = false;
                nx_active = false;
                root_table_address = 0;
                hardware = HardwareState{};
            }

            bool seed_active_root(uint64_t root_physical_address,
                                  bool nx_is_active)
            {
                if (root_physical_address == 0 ||
                    root_physical_address >= MAX_PHYSICAL_ADDRESS ||
                    (root_physical_address & (PAGE_SIZE - 1)) != 0)
                {
                    return false;
                }
                root_table_address = root_physical_address;
                hardware.cr3 = root_physical_address;
                nx_active = nx_is_active;
                if (nx_is_active)
                    hardware.efer = enable_nx_in_efer(hardware.efer);
                paging_initialized = true;
                return true;
            }
        }
    }
}
#endif
