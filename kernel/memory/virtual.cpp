#include "virtual.hpp"

#include "physical.hpp"
#include "critical_section.hpp"
#include "nx.hpp"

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
    constexpr uint64_t USER_MIN_ADDRESS = 0x100000000ULL;
    /* The current address-space clone isolates PML4 entry zero only. */
    constexpr uint64_t USER_MAX_ADDRESS = 0x0000008000000000ULL;

    uint64_t root_table_address = 0;
    bool paging_initialized = false;
    bool nx_active = false;

    static bool enable_cpu_nx()
    {
        uint32_t maximum_leaf = 0;
        uint32_t ignored_b = 0;
        uint32_t ignored_c = 0;
        uint32_t ignored_d = 0;
        __asm__ __volatile__("cpuid"
            : "=a"(maximum_leaf), "=b"(ignored_b), "=c"(ignored_c),
              "=d"(ignored_d)
            : "a"(0x80000000u), "c"(0));
        if (maximum_leaf < Memory::Virtual::CPUID_EXTENDED_FEATURES_LEAF)
            return false;

        uint32_t features_a = 0;
        uint32_t features_b = 0;
        uint32_t features_c = 0;
        uint32_t features_d = 0;
        __asm__ __volatile__("cpuid"
            : "=a"(features_a), "=b"(features_b), "=c"(features_c),
              "=d"(features_d)
            : "a"(Memory::Virtual::CPUID_EXTENDED_FEATURES_LEAF), "c"(0));
        (void)features_a;
        (void)features_b;
        (void)features_c;
        if (!Memory::Virtual::cpu_reports_nx(maximum_leaf, features_d))
            return false;

        uint32_t efer_low = 0;
        uint32_t efer_high = 0;
        __asm__ __volatile__("rdmsr" : "=a"(efer_low), "=d"(efer_high)
                             : "c"(static_cast<uint32_t>(
                                 Memory::Virtual::EFER_MSR)));
        uint64_t efer = static_cast<uint64_t>(efer_low) |
                        (static_cast<uint64_t>(efer_high) << 32);
        efer = Memory::Virtual::enable_nx_in_efer(efer);
        __asm__ __volatile__("wrmsr" : : "c"(static_cast<uint32_t>(
                                 Memory::Virtual::EFER_MSR)),
                             "a"(static_cast<uint32_t>(efer)),
                             "d"(static_cast<uint32_t>(efer >> 32))
                             : "memory");
        return Memory::Virtual::nx_is_enabled(efer);
    }

    static uint64_t current_cr3()
    {
        uint64_t value = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(value));
        return value & ADDRESS_MASK;
    }

    static void invalidate(uint64_t virtual_address)
    {
        __asm__ __volatile__("invlpg (%0)" : : "r"(virtual_address) : "memory");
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
        return reinterpret_cast<volatile uint64_t*>(
            static_cast<uintptr_t>(physical_address & ADDRESS_MASK));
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

    static bool translate_user_root(uint64_t root_table,
                                    uint64_t virtual_address,
                                    uint64_t* physical_address)
    {
        if (!root_table || !physical_address || !canonical(virtual_address) ||
            virtual_address < USER_MIN_ADDRESS ||
            virtual_address >= USER_MAX_ADDRESS)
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

        volatile uint64_t* const pml4 = table_at(root_table);
        const uint64_t pml4_entry = pml4[pml4_index];
        if ((pml4_entry & (PRESENT | USER_ACCESSIBLE)) !=
                (PRESENT | USER_ACCESSIBLE) || (pml4_entry & LARGE_PAGE))
        {
            return false;
        }
        volatile uint64_t* const pdpt = table_at(pml4_entry);

        const uint64_t pdpt_entry = pdpt[pdpt_index];
        if ((pdpt_entry & (PRESENT | USER_ACCESSIBLE)) !=
            (PRESENT | USER_ACCESSIBLE))
        {
            return false;
        }
        if (pdpt_entry & LARGE_PAGE)
        {
            constexpr uint64_t page_1g_mask = (1ULL << 30) - 1;
            *physical_address =
                (pdpt_entry & ADDRESS_MASK & ~page_1g_mask) |
                (virtual_address & page_1g_mask);
            return true;
        }
        volatile uint64_t* const pd = table_at(pdpt_entry);

        const uint64_t pd_entry = pd[pd_index];
        if ((pd_entry & (PRESENT | USER_ACCESSIBLE)) !=
            (PRESENT | USER_ACCESSIBLE))
        {
            return false;
        }
        if (pd_entry & LARGE_PAGE)
        {
            constexpr uint64_t page_2m_mask = (1ULL << 21) - 1;
            *physical_address = (pd_entry & ADDRESS_MASK & ~page_2m_mask) |
                                (virtual_address & page_2m_mask);
            return true;
        }
        volatile uint64_t* const pt = table_at(pd_entry);

        const uint64_t pt_entry = pt[pt_index];
        if ((pt_entry & (PRESENT | USER_ACCESSIBLE)) !=
            (PRESENT | USER_ACCESSIBLE))
        {
            return false;
        }

        *physical_address = (pt_entry & ADDRESS_MASK) |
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
                                          volatile uint64_t* child)
    {
        const uint64_t entry = *parent_entry;
        if (!(entry & OWNED_TABLE) || !table_is_empty(child))
            return true;

        *parent_entry = 0;
        invalidate(reinterpret_cast<uint64_t>(child));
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
            Memory::IrqGuard irq_guard;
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
            Memory::IrqGuard irq_guard;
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

            const bool pt_released = release_owned_empty_table(pd_entry, pt);
            const bool pd_released = pt_released &&
                release_owned_empty_table(pdpt_entry, pd);
            const bool pdpt_released = pd_released &&
                release_owned_empty_table(pml4_entry, pdpt);
            return pt_released && pd_released && pdpt_released;
        }

        bool translate(uint64_t virtual_address,
                       uint64_t* physical_address)
        {
            return paging_initialized &&
                   translate_root(root_table_address, virtual_address,
                                  physical_address);
        }

        bool copy_from_user(void* destination, uint64_t source,
                            size_t length)
        {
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
                if (!translate_user_root(current_cr3(), page_address,
                                         &translated))
                {
                    return false;
                }
                if (page_address == final_page)
                    break;
                if (page_address > UINT64_MAX - PAGE_SIZE)
                    return false;
                page_address += PAGE_SIZE;
            }

            const volatile uint8_t* const user_bytes =
                reinterpret_cast<const volatile uint8_t*>(
                    static_cast<uintptr_t>(source));
            uint8_t* const kernel_bytes = static_cast<uint8_t*>(destination);
            for (size_t index = 0; index < length; ++index)
                kernel_bytes[index] = user_bytes[index];
            return true;
        }

        bool user_range_writable(uint64_t destination, size_t length)
        {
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
                if (!translate_user_in_address_space(
                        &active_space, page_address, nullptr, true))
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

        bool copy_to_user(uint64_t destination, const void* source,
                          size_t length)
        {
            if (length == 0)
                return true;
            if (!source || !user_range_writable(destination, length))
                return false;

            const uint8_t* const kernel_bytes =
                static_cast<const uint8_t*>(source);
            volatile uint8_t* const user_bytes =
                reinterpret_cast<volatile uint8_t*>(
                    static_cast<uintptr_t>(destination));
            for (size_t index = 0; index < length; ++index)
                user_bytes[index] = kernel_bytes[index];
            return true;
        }

        bool create_address_space(AddressSpace* address_space)
        {
            Memory::IrqGuard irq_guard;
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
            Memory::IrqGuard irq_guard;
            if (!paging_initialized || !address_space ||
                !address_space->root_physical_address ||
                address_space->root_physical_address >= MAX_PHYSICAL_ADDRESS ||
                (address_space->root_physical_address & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            __asm__ __volatile__("mov %0, %%cr3" : : "r"(
                address_space->root_physical_address) : "memory");
            return true;
        }

        bool destroy_address_space(AddressSpace* address_space)
        {
            Memory::IrqGuard irq_guard;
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
            Memory::IrqGuard irq_guard;
            if (!paging_initialized || !nx_active ||
                !valid_user_page_permissions(permissions) ||
                !valid_address_space(address_space) ||
                virtual_address < USER_MIN_ADDRESS ||
                virtual_address >= USER_MAX_ADDRESS ||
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

            pt[pt_index] = physical_address | PRESENT | USER_ACCESSIBLE |
                (user_page_permission_has(permissions, UserPageWrite)
                    ? WRITABLE : 0) |
                (user_page_permission_has(permissions, UserPageExecute)
                    ? 0 : NO_EXECUTE);
            root[0] |= USER_ACCESSIBLE | WRITABLE;
            if (current_cr3() == address_space->root_physical_address)
                invalidate(virtual_address);
            return true;
        }

        bool unmap_user_page(AddressSpace* address_space,
                             uint64_t virtual_address)
        {
            Memory::IrqGuard irq_guard;
            if (!paging_initialized || !valid_address_space(address_space) ||
                virtual_address < USER_MIN_ADDRESS ||
                virtual_address >= USER_MAX_ADDRESS ||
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

            *pt_entry = 0;
            if (current_cr3() == address_space->root_physical_address)
                invalidate(virtual_address);

            const bool pt_released = release_owned_empty_table(pd_entry, pt);
            const bool pd_released = pt_released &&
                release_owned_empty_table(pdpt_entry, pd);
            return pt_released && pd_released;
        }

        bool translate_in_address_space(const AddressSpace* address_space,
                                       uint64_t virtual_address,
                                       uint64_t* physical_address)
        {
            return paging_initialized && address_space &&
                   address_space->root_physical_address &&
                   translate_root(address_space->root_physical_address,
                                  virtual_address, physical_address);
        }

        bool translate_user_in_address_space(
            const AddressSpace* address_space, uint64_t virtual_address,
            uint64_t* physical_address, bool require_writable)
        {
            if (!paging_initialized || !address_space ||
                !address_space->root_physical_address ||
                virtual_address < USER_MIN_ADDRESS ||
                virtual_address >= USER_MAX_ADDRESS ||
                !canonical(virtual_address))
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

            volatile uint64_t* const pml4 =
                table_at(address_space->root_physical_address);
            const uint64_t pml4_entry = pml4[pml4_index];
            if (!(pml4_entry & PRESENT) || !(pml4_entry & USER_ACCESSIBLE) ||
                (require_writable && !(pml4_entry & WRITABLE)))
                return false;
            volatile uint64_t* const pdpt = table_at(pml4_entry);
            const uint64_t pdpt_entry = pdpt[pdpt_index];
            if (!(pdpt_entry & PRESENT) || !(pdpt_entry & USER_ACCESSIBLE) ||
                (require_writable && !(pdpt_entry & WRITABLE)) ||
                (pdpt_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pd = table_at(pdpt_entry);
            const uint64_t pd_entry = pd[pd_index];
            if (!(pd_entry & PRESENT) || !(pd_entry & USER_ACCESSIBLE) ||
                (require_writable && !(pd_entry & WRITABLE)) ||
                (pd_entry & LARGE_PAGE))
                return false;
            volatile uint64_t* const pt = table_at(pd_entry);
            const uint64_t pt_entry = pt[pt_index];
            if (!(pt_entry & PRESENT) || !(pt_entry & USER_ACCESSIBLE) ||
                (require_writable && !(pt_entry & WRITABLE)))
                return false;

            if (physical_address)
                *physical_address = (pt_entry & ADDRESS_MASK) |
                                    (virtual_address & (PAGE_SIZE - 1));
            return true;
        }

        bool user_page_permissions_in_address_space(
            const AddressSpace* address_space, uint64_t virtual_address,
            UserPagePermissions* permissions)
        {
            if (!permissions || !valid_address_space(address_space) ||
                virtual_address < USER_MIN_ADDRESS ||
                virtual_address >= USER_MAX_ADDRESS ||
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

        uint64_t active_root()
        {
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
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(original_root)
                                     : "memory");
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
                volatile uint64_t* const user_alias =
                    reinterpret_cast<volatile uint64_t*>(
                        static_cast<uintptr_t>(test_virtual_address));
                volatile uint64_t* const physical_alias =
                    reinterpret_cast<volatile uint64_t*>(
                        static_cast<uintptr_t>(test_page));
                user_alias[0] = 0x4845415254555352ULL;
                activated = activated &&
                    physical_alias[0] == 0x4845415254555352ULL;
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
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(original_root)
                                     : "memory");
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
