#include "physical.hpp"

#include "critical_section.hpp"
#include "phys_access.hpp"

#include <stddef.h>
#include <stdint.h>

namespace
{
    constexpr uint64_t MAX_PHYSICAL_ADDRESS = 0x100000000ULL;
    constexpr uint64_t FIRST_MANAGED_ADDRESS = 0x100000ULL;
    constexpr uint64_t FRAME_COUNT = MAX_PHYSICAL_ADDRESS / Memory::Physical::PAGE_SIZE;
    constexpr size_t BITMAP_WORD_COUNT = static_cast<size_t>(FRAME_COUNT / 64);
    constexpr uint32_t EFI_CONVENTIONAL_MEMORY = 7;

    static_assert(sizeof(HeartOSMemoryMap) == 40,
                  "HeartOSMemoryMap must match the EFI descriptor prefix");
    static_assert(offsetof(HeartOSMemoryMap, physical_start) == 8,
                  "EFI descriptor physical-start offset changed");
    static_assert(offsetof(HeartOSMemoryMap, number_of_pages) == 24,
                  "EFI descriptor page-count offset changed");

    /* One bit per 4 KiB frame across the identity-mapped first 4 GiB. */
    uint64_t frame_bitmap[BITMAP_WORD_COUNT];
    HeartOSBootInfo stored_boot_info{};
    uint64_t boot_info_physical = 0;
    const HeartOSBootInfo* active_boot_info = nullptr;
    uint64_t free_page_count = 0;
    uint64_t managed_page_count = 0;
    uint32_t next_search_frame = static_cast<uint32_t>(
        FIRST_MANAGED_ADDRESS / Memory::Physical::PAGE_SIZE);
    bool allocator_initialized = false;
    Memory::IrqSpinLock allocator_lock;

    static bool overlaps(uint64_t page_address, uint64_t base, uint64_t size)
    {
        if (size == 0)
            return false;

        if (base > UINT64_MAX - size)
            return true; /* Treat malformed reservations as covering memory. */

        const uint64_t page_end = page_address + Memory::Physical::PAGE_SIZE;
        const uint64_t range_end = base + size;
        return page_address < range_end && base < page_end;
    }

    static bool is_reserved(uint64_t page_address)
    {
        const HeartOSBootInfo* boot = active_boot_info;
        if (!boot)
            return true;

        return overlaps(page_address, boot->kernel_base, boot->kernel_size) ||
               overlaps(page_address, boot->stack_base, boot->stack_size) ||
               overlaps(page_address, boot->framebuffer.base,
                        boot->framebuffer.size) ||
               overlaps(page_address, boot->memory_map, boot->memory_map_size) ||
               overlaps(page_address, boot_info_physical, sizeof(*boot));
    }

    static const uint8_t* memory_map_bytes(const HeartOSBootInfo* boot)
    {
        return Memory::phys_to_ptr(boot->memory_map);
    }

    static const HeartOSMemoryMap* descriptor_at(
        const HeartOSBootInfo* boot,
        uint64_t offset)
    {
        return reinterpret_cast<const HeartOSMemoryMap*>(
            memory_map_bytes(boot) + offset);
    }

    static bool descriptor_bounds(
        const HeartOSMemoryMap* descriptor,
        uint64_t* start,
        uint64_t* end)
    {
        if (descriptor->number_of_pages > UINT64_MAX / Memory::Physical::PAGE_SIZE)
            return false;

        const uint64_t bytes =
            descriptor->number_of_pages * Memory::Physical::PAGE_SIZE;
        if (descriptor->physical_start > UINT64_MAX - bytes)
            return false;

        *start = descriptor->physical_start;
        *end = descriptor->physical_start + bytes;
        return true;
    }

    static bool descriptor_contains_page(
        const HeartOSMemoryMap* descriptor,
        uint64_t page_address)
    {
        uint64_t start = 0;
        uint64_t end = 0;
        return descriptor->type == EFI_CONVENTIONAL_MEMORY &&
               descriptor_bounds(descriptor, &start, &end) &&
               start <= page_address &&
               page_address + Memory::Physical::PAGE_SIZE <= end;
    }

    static bool descriptor_overlaps_page(
        const HeartOSMemoryMap* descriptor,
        uint64_t page_address)
    {
        if (descriptor->number_of_pages == 0)
            return false;
        uint64_t start = 0;
        uint64_t end = 0;
        if (!descriptor_bounds(descriptor, &start, &end))
            return true;
        return start < page_address + Memory::Physical::PAGE_SIZE &&
               page_address < end;
    }

    static bool is_conventional_page(uint64_t page_address)
    {
        const HeartOSBootInfo* boot = active_boot_info;
        const uint64_t descriptor_size = boot->memory_map_descriptor_size;
        bool found_conventional = false;

        for (uint64_t offset = 0; offset < boot->memory_map_size;
             offset += descriptor_size)
        {
            const HeartOSMemoryMap* const descriptor =
                descriptor_at(boot, offset);
            if (descriptor->type == EFI_CONVENTIONAL_MEMORY)
            {
                if (descriptor_contains_page(descriptor, page_address))
                    found_conventional = true;
            }
            else if (descriptor_overlaps_page(descriptor, page_address))
            {
                return false;
            }
        }
        return found_conventional;
    }

    static bool overlaps_non_conventional_descriptor(uint64_t page_address)
    {
        const HeartOSBootInfo* boot = active_boot_info;
        const uint64_t descriptor_size = boot->memory_map_descriptor_size;

        for (uint64_t offset = 0; offset < boot->memory_map_size;
             offset += descriptor_size)
        {
            const HeartOSMemoryMap* const descriptor =
                descriptor_at(boot, offset);
            if (descriptor->type != EFI_CONVENTIONAL_MEMORY &&
                descriptor_overlaps_page(descriptor, page_address))
            {
                return true;
            }
        }
        return false;
    }

    static bool frame_is_used(uint32_t frame)
    {
        return (frame_bitmap[frame / 64] & (1ULL << (frame % 64))) != 0;
    }

    static void mark_frame_free(uint32_t frame)
    {
        frame_bitmap[frame / 64] &= ~(1ULL << (frame % 64));
    }

    static void mark_frame_used(uint32_t frame)
    {
        frame_bitmap[frame / 64] |= 1ULL << (frame % 64);
    }

    static void zero_page(uint64_t page_address)
    {
        volatile uint64_t* words = reinterpret_cast<volatile uint64_t*>(
            Memory::phys_to_ptr(page_address));
        for (size_t index = 0;
             index < Memory::Physical::PAGE_SIZE / sizeof(uint64_t);
             ++index)
        {
            words[index] = 0;
        }
    }
}

namespace Memory
{
    namespace Physical
    {
        bool initialize(const HeartOSBootInfo* boot_info)
        {
            IrqSpinLockGuard lock_guard(allocator_lock);
            allocator_initialized = false;
            stored_boot_info = {};
            boot_info_physical = 0;
            active_boot_info = nullptr;
            free_page_count = 0;
            managed_page_count = 0;
            next_search_frame = static_cast<uint32_t>(
                FIRST_MANAGED_ADDRESS / PAGE_SIZE);

            for (size_t word = 0; word < BITMAP_WORD_COUNT; ++word)
                frame_bitmap[word] = UINT64_MAX;

            if (!boot_info ||
                boot_info->magic != HEARTOS_BOOT_MAGIC ||
                boot_info->version < HEARTOS_BOOT_VERSION ||
                boot_info->size < sizeof(HeartOSBootInfo) ||
                boot_info->boot_protocol != HEARTOS_BOOT_PROTOCOL_UEFI ||
                boot_info->memory_map == 0 ||
                boot_info->memory_map_size == 0 ||
                boot_info->memory_map_descriptor_version == 0)
            {
                return false;
            }

            const uint64_t descriptor_size =
                boot_info->memory_map_descriptor_size;
            const uint64_t map_address = boot_info->memory_map;

            if (descriptor_size < sizeof(HeartOSMemoryMap) ||
                (descriptor_size & (sizeof(uint64_t) - 1)) != 0 ||
                boot_info->memory_map_size % descriptor_size != 0 ||
                map_address >= MAX_PHYSICAL_ADDRESS ||
                boot_info->memory_map_size > MAX_PHYSICAL_ADDRESS - map_address)
            {
                return false;
            }

            stored_boot_info = *boot_info;
            boot_info_physical =
                static_cast<uint64_t>(reinterpret_cast<uintptr_t>(boot_info));
            active_boot_info = &stored_boot_info;

            for (uint64_t offset = 0; offset < boot_info->memory_map_size;
                 offset += descriptor_size)
            {
                const HeartOSMemoryMap* descriptor =
                    descriptor_at(boot_info, offset);
                if (descriptor->type != EFI_CONVENTIONAL_MEMORY ||
                    descriptor->number_of_pages == 0)
                {
                    continue;
                }

                uint64_t region_start = 0;
                uint64_t region_end = 0;
                if (!descriptor_bounds(descriptor, &region_start, &region_end))
                {
                    active_boot_info = nullptr;
                    return false;
                }

                if (region_start >= MAX_PHYSICAL_ADDRESS)
                    continue;
                if (region_end > MAX_PHYSICAL_ADDRESS)
                    region_end = MAX_PHYSICAL_ADDRESS;
                if (region_start < FIRST_MANAGED_ADDRESS)
                    region_start = FIRST_MANAGED_ADDRESS;

                /* EFI descriptors are page aligned; reject malformed entries. */
                if ((region_start & (PAGE_SIZE - 1)) != 0 ||
                    (region_end & (PAGE_SIZE - 1)) != 0)
                {
                    active_boot_info = nullptr;
                    return false;
                }

                for (uint64_t address = region_start;
                     address < region_end;
                     address += PAGE_SIZE)
                {
                    if (is_reserved(address) ||
                        overlaps_non_conventional_descriptor(address))
                        continue;

                    const uint32_t frame = static_cast<uint32_t>(address / PAGE_SIZE);
                    if (frame_is_used(frame))
                    {
                        mark_frame_free(frame);
                        ++free_page_count;
                        ++managed_page_count;
                    }
                }
            }

            if (free_page_count == 0)
            {
                active_boot_info = nullptr;
                return false;
            }

            allocator_initialized = true;
            return true;
        }

        uint64_t allocate_page()
        {
            IrqSpinLockGuard lock_guard(allocator_lock);
            if (!allocator_initialized || free_page_count == 0)
                return 0;

            const uint32_t first_frame = static_cast<uint32_t>(
                FIRST_MANAGED_ADDRESS / PAGE_SIZE);

            for (uint32_t pass = 0; pass < 2; ++pass)
            {
                const uint32_t start = pass == 0 ? next_search_frame : first_frame;
                const uint32_t end = pass == 0
                    ? static_cast<uint32_t>(FRAME_COUNT)
                    : next_search_frame;

                for (uint32_t frame = start; frame < end; ++frame)
                {
                    if (frame_is_used(frame))
                        continue;

                    mark_frame_used(frame);
                    --free_page_count;
                    next_search_frame = frame + 1;
                    const uint64_t address =
                        static_cast<uint64_t>(frame) * PAGE_SIZE;
                    zero_page(address);
                    return address;
                }
            }

            return 0;
        }

        bool free_page(uint64_t physical_address)
        {
            IrqSpinLockGuard lock_guard(allocator_lock);
            if (!allocator_initialized ||
                physical_address < FIRST_MANAGED_ADDRESS ||
                physical_address >= MAX_PHYSICAL_ADDRESS ||
                (physical_address & (PAGE_SIZE - 1)) != 0 ||
                is_reserved(physical_address) ||
                !is_conventional_page(physical_address))
            {
                return false;
            }

            const uint32_t frame = static_cast<uint32_t>(physical_address / PAGE_SIZE);
            if (!frame_is_used(frame))
                return false; /* Reject a double free. */

            mark_frame_free(frame);
            ++free_page_count;
            if (frame < next_search_frame)
                next_search_frame = frame;
            return true;
        }

        uint64_t available_pages()
        {
            IrqSpinLockGuard lock_guard(allocator_lock);
            return allocator_initialized ? free_page_count : 0;
        }

        uint64_t total_pages()
        {
            IrqSpinLockGuard lock_guard(allocator_lock);
            return allocator_initialized ? managed_page_count : 0;
        }

        bool is_low_user_range_reserved(uint64_t virtual_base, uint64_t size)
        {
            constexpr uint64_t LOW_USER_MIN = 0x400000ULL;
            constexpr uint64_t LOW_USER_LIMIT = 0x40000000ULL;
            IrqSpinLockGuard lock_guard(allocator_lock);
            if (!allocator_initialized || !active_boot_info ||
                virtual_base < LOW_USER_MIN ||
                virtual_base >= LOW_USER_LIMIT ||
                size == 0 ||
                size > LOW_USER_LIMIT - virtual_base ||
                (virtual_base & (PAGE_SIZE - 1)) != 0 ||
                (size & (PAGE_SIZE - 1)) != 0)
            {
                return true;
            }

            const HeartOSBootInfo* const boot = active_boot_info;
            const uint64_t range_end = virtual_base + size;
            for (uint64_t page = virtual_base; page < range_end;
                 page += PAGE_SIZE)
            {
                if (is_reserved(page) ||
                    (boot->rsdp != 0 && overlaps(page, boot->rsdp, PAGE_SIZE)) ||
                    overlaps_non_conventional_descriptor(page))
                {
                    return true;
                }
            }
            return false;
        }

        bool is_low_user_range_safe(uint64_t virtual_base, uint64_t size)
        {
            constexpr uint64_t LOW_USER_MIN = 0x400000ULL;
            constexpr uint64_t LOW_USER_LIMIT = 0x40000000ULL;
            IrqSpinLockGuard lock_guard(allocator_lock);
            if (!allocator_initialized || !active_boot_info ||
                virtual_base < LOW_USER_MIN ||
                virtual_base >= LOW_USER_LIMIT ||
                size == 0 ||
                size > LOW_USER_LIMIT - virtual_base ||
                (virtual_base & (PAGE_SIZE - 1)) != 0 ||
                (size & (PAGE_SIZE - 1)) != 0)
            {
                return false;
            }

            const HeartOSBootInfo* const boot = active_boot_info;
            const uint64_t range_end = virtual_base + size;
            for (uint64_t page = virtual_base; page < range_end;
                 page += PAGE_SIZE)
            {
                if (is_reserved(page) ||
                    (boot->rsdp != 0 && overlaps(page, boot->rsdp, PAGE_SIZE)) ||
                    !is_conventional_page(page))
                {
                    return false;
                }
            }
            return true;
        }
    }
}
