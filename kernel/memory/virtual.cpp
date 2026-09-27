#include "virtual.hpp"

#include "physical.hpp"

#include <stdint.h>

namespace
{
    constexpr uint64_t PRESENT = 1ULL;
    constexpr uint64_t WRITABLE = 1ULL << 1;
    constexpr uint64_t LARGE_PAGE = 1ULL << 7;
    constexpr uint64_t OWNED_TABLE = 1ULL << 9;
    constexpr uint64_t ADDRESS_MASK = 0x000FFFFFFFFFF000ULL;
    constexpr uint64_t MAX_PHYSICAL_ADDRESS = 0x100000000ULL;
    constexpr uint64_t MAX_VIRTUAL_ADDRESS = 0x0000800000000000ULL;

    uint64_t root_table_address = 0;
    bool paging_initialized = false;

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

    static bool ensure_child_table(volatile uint64_t* parent_entry,
                                   volatile uint64_t** child,
                                   uint64_t* created_address)
    {
        const uint64_t entry = *parent_entry;
        if (entry & PRESENT)
        {
            if (entry & LARGE_PAGE)
                return false;
            *child = table_at(entry);
            return true;
        }

        const uint64_t address = Memory::Physical::allocate_page();
        if (address == 0 || address >= MAX_PHYSICAL_ADDRESS)
            return false;

        *parent_entry = address | PRESENT | WRITABLE | OWNED_TABLE;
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
}

namespace Memory
{
    namespace Virtual
    {
        bool initialize()
        {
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

        bool map_page(uint64_t virtual_address,
                      uint64_t physical_address,
                      bool writable)
        {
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
            if (!paging_initialized || !physical_address ||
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

            volatile uint64_t* const pml4 = table_at(root_table_address);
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
                                (virtual_address & (PAGE_SIZE - 1));
            return true;
        }
    }
}
