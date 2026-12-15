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
        /* Validation only: true when copy_from_user would pass the page-table
           checks for this range in the active address space. */
        bool user_range_readable(uint64_t source, size_t length);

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
        /* Atomically changes the permission bits of one already-mapped user
           page without altering its physical frame. Rejects W+X. */
        bool set_user_page_permissions(AddressSpace* address_space,
                                       uint64_t virtual_address,
                                       UserPagePermissions permissions);
        uint64_t active_root();
        bool address_space_self_test();
        bool user_mapping_self_test();

#if defined(HEARTOS_HOST_TEST)
        /* Host-test seam. Compiled only into standard-library host tests; it
           is absent from the kernel build and adds no syscall or runtime
           feature. Physical page-table memory is reached through
           Memory::phys_to_ptr (simulated RAM). Only the privileged operations
           (CR3, INVLPG, CPUID, EFER MSR) act on this simulated state. */
        namespace HostTest
        {
            struct HardwareState
            {
                uint64_t cr3 = 0;
                uint32_t cpuid_max_extended_leaf = 0;
                uint32_t cpuid_extended_edx = 0;
                uint64_t efer = 0;
                unsigned cr3_writes = 0;
                unsigned efer_writes = 0;
                unsigned invlpg_count = 0;
                uint64_t last_invlpg = 0;
            };

            inline HardwareState hardware;

            /* Forget the active root, NX state and simulated hardware. */
            void reset_state();
            /* Install an existing page-aligned root (below 4 GiB, in
               simulated RAM) as the kernel root and active CR3. */
            bool seed_active_root(uint64_t root_physical_address,
                                  bool nx_is_active);
        }
#endif
    }
}
