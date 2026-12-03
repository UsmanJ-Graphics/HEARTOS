#include "user_shell.hpp"

#include "process.hpp"
#include "../core/logger.hpp"
#include "../memory/physical.hpp"
#include "../memory/virtual.hpp"

#include <stddef.h>
#include <stdint.h>

extern "C" const uint8_t _binary_user_shell_bin_start[];
extern "C" const uint8_t _binary_user_shell_bin_end[];

namespace
{
    constexpr uint64_t USER_IMAGE_BASE = 0x4000000000ULL;
    constexpr uint64_t USER_STACK_BASE = USER_IMAGE_BASE + 0x200000ULL;
    /* Leave room for the shell's command, history, and filesystem buffers. */
    constexpr size_t USER_STACK_PAGES = 6;
    constexpr size_t MAX_USER_IMAGE_SIZE = 0x100000;
    constexpr size_t MAX_USER_IMAGE_PAGES =
        MAX_USER_IMAGE_SIZE / Memory::Virtual::PAGE_SIZE;

    static uint64_t image_pages[MAX_USER_IMAGE_PAGES];
    static bool shell_launched = false;

    static void copy_page(uint64_t physical_page, const uint8_t* source,
                          size_t source_bytes)
    {
        volatile uint8_t* const destination =
            reinterpret_cast<volatile uint8_t*>(
                static_cast<uintptr_t>(physical_page));
        for (size_t index = 0; index < source_bytes; ++index)
            destination[index] = source[index];
    }

    static void cleanup_image(Memory::Virtual::AddressSpace* space,
                              size_t mapped_pages,
                              uint64_t* stack_pages,
                              size_t mapped_stack_pages)
    {
        for (size_t index = 0; index < mapped_stack_pages; ++index)
        {
            Memory::Virtual::unmap_user_page(
                space, USER_STACK_BASE - index * Memory::Virtual::PAGE_SIZE);
        }
        for (size_t index = 0; index < mapped_pages; ++index)
        {
            Memory::Virtual::unmap_user_page(
                space, USER_IMAGE_BASE +
                           index * Memory::Virtual::PAGE_SIZE);
        }
        if (space->root_physical_address)
            Memory::Virtual::destroy_address_space(space);
        for (size_t index = 0; index < mapped_stack_pages; ++index)
        {
            if (stack_pages[index])
                Memory::Physical::free_page(stack_pages[index]);
        }
        for (size_t index = 0; index < mapped_pages; ++index)
        {
            if (image_pages[index])
                Memory::Physical::free_page(image_pages[index]);
            image_pages[index] = 0;
        }
    }
}

namespace UserShell
{
    bool launch()
    {
        if (shell_launched)
            return false;
        const uintptr_t image_start = reinterpret_cast<uintptr_t>(
            _binary_user_shell_bin_start);
        const uintptr_t image_end = reinterpret_cast<uintptr_t>(
            _binary_user_shell_bin_end);
        if (image_end <= image_start ||
            image_end - image_start > MAX_USER_IMAGE_SIZE)
        {
            return false;
        }

        const size_t image_size = static_cast<size_t>(image_end - image_start);
        const size_t page_count = (image_size +
            Memory::Virtual::PAGE_SIZE - 1) / Memory::Virtual::PAGE_SIZE;
        Memory::Virtual::AddressSpace space{};
        if (!Memory::Virtual::create_address_space(&space))
            return false;

        size_t mapped_pages = 0;
        uint64_t stack_pages[USER_STACK_PAGES]{};
        size_t mapped_stack_pages = 0;
        const uint8_t* const image = _binary_user_shell_bin_start;
        for (; mapped_pages < page_count; ++mapped_pages)
        {
            image_pages[mapped_pages] = Memory::Physical::allocate_page();
            if (!image_pages[mapped_pages])
                break;

            const size_t offset =
                mapped_pages * Memory::Virtual::PAGE_SIZE;
            const size_t remaining = image_size - offset;
            const size_t bytes = remaining < Memory::Virtual::PAGE_SIZE
                ? remaining : Memory::Virtual::PAGE_SIZE;
            copy_page(image_pages[mapped_pages], image + offset, bytes);

            /* The embedded shell is one flat segment with writable globals. */
            if (!Memory::Virtual::map_user_page(
                    &space, USER_IMAGE_BASE + offset,
                    image_pages[mapped_pages], true))
            {
                break;
            }
        }

        if (mapped_pages == page_count)
        {
            for (; mapped_stack_pages < USER_STACK_PAGES;
                 ++mapped_stack_pages)
            {
                stack_pages[mapped_stack_pages] =
                    Memory::Physical::allocate_page();
                if (!stack_pages[mapped_stack_pages] ||
                    !Memory::Virtual::map_user_page(
                        &space,
                        USER_STACK_BASE - mapped_stack_pages *
                                              Memory::Virtual::PAGE_SIZE,
                        stack_pages[mapped_stack_pages], true))
                {
                    if (stack_pages[mapped_stack_pages])
                        Memory::Physical::free_page(
                            stack_pages[mapped_stack_pages]);
                    stack_pages[mapped_stack_pages] = 0;
                    break;
                }
            }
        }

        uint64_t process_id = 0;
        const bool created = mapped_pages == page_count &&
            mapped_stack_pages == USER_STACK_PAGES &&
            Process::create_user_process(
                &space, USER_IMAGE_BASE,
                USER_STACK_BASE + Memory::Virtual::PAGE_SIZE - 8,
                &process_id, Process::UserProcessKind::InteractiveShell);
        if (!created)
        {
            /* Include a newly allocated but unmapped page in the cleanup. */
            const size_t owned_pages = mapped_pages < page_count
                ? mapped_pages + (image_pages[mapped_pages] ? 1 : 0)
                : mapped_pages;
            cleanup_image(&space, owned_pages, stack_pages,
                          mapped_stack_pages);
            return false;
        }

        Security::CapabilitySet shell_capabilities =
            Security::NO_CAPABILITIES;
        shell_launched = process_id != 0 &&
            Process::get_capabilities(process_id, &shell_capabilities) &&
            shell_capabilities == Security::INTERACTIVE_SHELL_CAPABILITIES;
        if (shell_launched)
            Log::info("User shell capability profile self-test passed.");
        else
            Log::error("User shell capability profile self-test failed.");
        return shell_launched;
    }
}
