#pragma once

#include <stddef.h>
#include <stdint.h>
#include "user_permissions.hpp"

namespace Memory
{
    namespace Virtual
    {
        constexpr uint64_t PAGE_SIZE = 0x1000;

        struct AddressSpace
        {
            uint64_t root_physical_address;
        };

        /* Operates on the active x86_64 page tables; maps 4 KiB pages only. */
        bool initialize();
        bool nx_enabled();
        bool map_page(uint64_t virtual_address,
                      uint64_t physical_address,
                      bool writable);
        bool unmap_page(uint64_t virtual_address);
        bool translate(uint64_t virtual_address,
                       uint64_t* physical_address);
        bool copy_from_user(void* destination, uint64_t source,
                            size_t length);
        bool copy_to_user(uint64_t destination, const void* source,
                          size_t length);
        bool user_range_writable(uint64_t destination, size_t length);

        /* Clone the kernel mappings into a private page-table root. */
        bool create_address_space(AddressSpace* address_space);
        bool activate_address_space(const AddressSpace* address_space);
        bool destroy_address_space(AddressSpace* address_space);
        bool map_user_page(AddressSpace* address_space,
                           uint64_t virtual_address,
                           uint64_t physical_address,
                           UserPagePermissions permissions);
        bool unmap_user_page(AddressSpace* address_space,
                             uint64_t virtual_address);
        bool translate_in_address_space(const AddressSpace* address_space,
                                       uint64_t virtual_address,
                                       uint64_t* physical_address);
        bool translate_user_in_address_space(
            const AddressSpace* address_space, uint64_t virtual_address,
            uint64_t* physical_address, bool require_writable = false);
        bool user_page_permissions_in_address_space(
            const AddressSpace* address_space, uint64_t virtual_address,
            UserPagePermissions* permissions);
        uint64_t active_root();
        bool address_space_self_test();
        bool user_mapping_self_test();
    }
}
