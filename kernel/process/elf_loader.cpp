#include "elf_loader.hpp"

#include "elf64.hpp"
#include "process.hpp"
#include "../filesystem/vfs.hpp"
#include "../core/logger.hpp"
#include "../memory/physical.hpp"
#include "../memory/virtual.hpp"

#include <stddef.h>
#include <stdint.h>

namespace
{
    constexpr size_t MAX_ELF_FILE_SIZE = VFS::MAX_FILE_SIZE;
    constexpr size_t MAX_IMAGE_PAGES =
        (Process::ELF64::USER_IMAGE_LIMIT -
         Process::ELF64::USER_IMAGE_BASE) / Memory::Virtual::PAGE_SIZE;
    constexpr size_t USER_STACK_PAGES = 4;
    constexpr size_t MAX_PROGRAM_ARGUMENTS = 8;
    constexpr size_t MAX_PROGRAM_ARGUMENT_LENGTH = 256;
    constexpr uint64_t USER_STACK_BASE =
        Process::ELF64::USER_IMAGE_BASE + 0x00200000ULL;
    constexpr uint64_t USER_STACK_TOP =
        USER_STACK_BASE + Memory::Virtual::PAGE_SIZE - 8;

    struct OwnedPage
    {
        uint64_t virtual_address;
        uint64_t physical_address;
        bool mapped;
    };

    uint8_t image_buffer[MAX_ELF_FILE_SIZE];
    OwnedPage owned_pages[MAX_IMAGE_PAGES + USER_STACK_PAGES];
    uint8_t launch_lock = 0;
    bool launch_poisoned = false;

    bool launch_error(const char* message)
    {
        Log::error(message);
        return false;
    }

    size_t text_length(const char* text)
    {
        size_t length = 0;
        while (text[length] != '\0')
            ++length;
        return length;
    }

    class LaunchGuard
    {
    public:
        LaunchGuard()
        {
            acquired_ = !__atomic_test_and_set(&launch_lock,
                                                __ATOMIC_ACQUIRE);
        }
        ~LaunchGuard()
        {
            if (acquired_)
                __atomic_clear(&launch_lock, __ATOMIC_RELEASE);
        }
        bool acquired() const { return acquired_; }
        LaunchGuard(const LaunchGuard&) = delete;
        LaunchGuard& operator=(const LaunchGuard&) = delete;

    private:
        bool acquired_ = false;
    };

    void copy_to_physical(uint64_t destination, const uint8_t* source,
                          size_t length)
    {
        volatile uint8_t* output = reinterpret_cast<volatile uint8_t*>(
            static_cast<uintptr_t>(destination));
        for (size_t index = 0; index < length; ++index)
            output[index] = source[index];
    }

    bool copy_to_child(Memory::Virtual::AddressSpace* address_space,
                       uint64_t destination, const void* source,
                       size_t length)
    {
        const uint8_t* bytes = static_cast<const uint8_t*>(source);
        while (length != 0)
        {
            uint64_t physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    address_space, destination, &physical, true))
                return false;
            const size_t page_remaining = Memory::Virtual::PAGE_SIZE -
                static_cast<size_t>(destination &
                    (Memory::Virtual::PAGE_SIZE - 1));
            const size_t chunk = length < page_remaining
                ? length : page_remaining;
            copy_to_physical(physical, bytes, chunk);
            destination += chunk;
            bytes += chunk;
            length -= chunk;
        }
        return true;
    }

    bool parse_arguments(const char* input,
                         char storage[MAX_PROGRAM_ARGUMENTS]
                                      [MAX_PROGRAM_ARGUMENT_LENGTH + 1],
                         size_t* argument_count)
    {
        if (!input || !storage || !argument_count)
            return false;
        size_t count = 1; /* argv[0] is the executable path. */
        const char* cursor = input;
        while (*cursor != '\0')
        {
            while (*cursor == ' ' || *cursor == '\t')
                ++cursor;
            if (*cursor == '\0')
                break;
            if (count >= MAX_PROGRAM_ARGUMENTS)
                return false;

            bool quoted = false;
            size_t length = 0;
            bool started = false;
            while (*cursor != '\0')
            {
                if (*cursor == '"')
                {
                    quoted = !quoted;
                    started = true;
                    ++cursor;
                    continue;
                }
                if (!quoted && (*cursor == ' ' || *cursor == '\t'))
                    break;
                if (length >= MAX_PROGRAM_ARGUMENT_LENGTH)
                    return false;
                storage[count][length++] = *cursor++;
                started = true;
            }
            if (quoted || !started)
                return false;
            storage[count][length] = '\0';
            ++count;
        }
        *argument_count = count;
        return true;
    }

    bool build_initial_stack(Memory::Virtual::AddressSpace* address_space,
                             const char* executable_path,
                             const char* argument_text,
                             uint64_t* initial_stack)
    {
        char argument_storage[MAX_PROGRAM_ARGUMENTS]
                             [MAX_PROGRAM_ARGUMENT_LENGTH + 1] = {};
        const size_t path_length = text_length(executable_path);
        if (path_length == 0 || path_length > VFS::MAX_PATH_LENGTH)
            return false;
        for (size_t index = 0; index <= path_length; ++index)
            argument_storage[0][index] = executable_path[index];

        size_t argument_count = 0;
        if (!parse_arguments(argument_text, argument_storage,
                             &argument_count))
            return false;

        uint64_t argument_pointers[MAX_PROGRAM_ARGUMENTS] = {};
        uint64_t cursor = USER_STACK_TOP;
        const uint64_t stack_bottom = USER_STACK_BASE -
            (USER_STACK_PAGES - 1) * Memory::Virtual::PAGE_SIZE;
        for (size_t index = argument_count; index != 0; --index)
        {
            const size_t argument_index = index - 1;
            const size_t length = text_length(
                argument_storage[argument_index]);
            if (cursor < stack_bottom + length + 1)
                return false;
            cursor -= length + 1;
            argument_pointers[argument_index] = cursor;
            if (!copy_to_child(address_space, cursor,
                               argument_storage[argument_index], length + 1))
                return false;
        }

        cursor &= ~0xFULL;
        const size_t word_count = argument_count + 3;
        if (cursor < stack_bottom + word_count * sizeof(uint64_t))
            return false;
        const uint64_t stack_pointer = (cursor -
            word_count * sizeof(uint64_t)) & ~0xFULL;
        uint64_t initial_words[MAX_PROGRAM_ARGUMENTS + 3] = {};
        initial_words[0] = argument_count;
        for (size_t index = 0; index < argument_count; ++index)
            initial_words[index + 1] = argument_pointers[index];
        /* The zero-initialized last two words terminate argv and envp. */
        if (!copy_to_child(address_space, stack_pointer, initial_words,
                           word_count * sizeof(uint64_t)))
            return false;
        *initial_stack = stack_pointer;
        return true;
    }

    void release_image(Memory::Virtual::AddressSpace* address_space,
                       size_t page_count)
    {
        for (size_t index = 0; index < page_count; ++index)
        {
            if (owned_pages[index].mapped)
            {
                Memory::Virtual::unmap_user_page(
                    address_space, owned_pages[index].virtual_address);
            }
        }
        if (address_space->root_physical_address)
            Memory::Virtual::destroy_address_space(address_space);
        for (size_t index = 0; index < page_count; ++index)
        {
            if (owned_pages[index].physical_address)
                Memory::Physical::free_page(
                    owned_pages[index].physical_address);
            owned_pages[index] = {};
        }
    }
}

namespace Process
{
namespace ELF64
{
    bool launch(const char* absolute_path, const char* argument_text,
                int32_t* exit_code)
    {
        if (exit_code)
            *exit_code = 0;
        if (!absolute_path || !argument_text || !exit_code)
            return launch_error("ELF launcher rejected invalid arguments.");

        LaunchGuard guard;
        if (!guard.acquired())
            return launch_error("ELF launcher is already busy.");
        if (launch_poisoned)
            return launch_error("ELF launcher stopped after an unsafe wait failure.");
        size_t image_size = 0;
        if (VFS::load_file(absolute_path, image_buffer,
                           sizeof(image_buffer), &image_size) !=
                VFS::FileLoadResult::Loaded ||
            image_size == 0)
        {
            return launch_error("ELF launcher could not read the requested VFS file.");
        }

        ImagePlan plan{};
        if (!inspect(image_buffer, image_size, &plan))
            return launch_error("ELF launcher rejected the executable format or segments.");

        Memory::Virtual::AddressSpace address_space{};
        if (!Memory::Virtual::create_address_space(&address_space))
            return launch_error("ELF launcher could not create a child address space.");

        size_t owned_count = 0;
        for (size_t segment_index = 0;
             segment_index < plan.segment_count; ++segment_index)
        {
            const LoadSegment& segment = plan.segments[segment_index];
            const uint64_t page_count = segment.memory_size /
                Memory::Virtual::PAGE_SIZE +
                ((segment.memory_size % Memory::Virtual::PAGE_SIZE) != 0);
            uint64_t copied = 0;
            for (uint64_t page_index = 0; page_index < page_count;
                 ++page_index)
            {
                if (owned_count >= MAX_IMAGE_PAGES + USER_STACK_PAGES)
                {
                    release_image(&address_space, owned_count);
                    return launch_error("ELF launcher image exceeds its page limit.");
                }
                const uint64_t physical = Memory::Physical::allocate_page();
                if (!physical)
                {
                    release_image(&address_space, owned_count);
                    return launch_error("ELF launcher could not allocate an image page.");
                }
                const uint64_t virtual_address = segment.virtual_address +
                    page_index * Memory::Virtual::PAGE_SIZE;
                OwnedPage& owned = owned_pages[owned_count++];
                owned = {virtual_address, physical, false};
                Memory::Virtual::UserPagePermissions permissions = 0;
                if (!Process::ELF64::page_permissions(
                        segment.flags, &permissions))
                {
                    release_image(&address_space, owned_count);
                    return launch_error("ELF segment has unsafe page permissions.");
                }
                if (!Memory::Virtual::map_user_page(
                        &address_space, virtual_address, physical, permissions))
                {
                    release_image(&address_space, owned_count);
                    return launch_error("ELF launcher could not map an image page.");
                }
                owned.mapped = true;

                const uint64_t remaining = segment.file_size - copied;
                const size_t chunk = remaining < Memory::Virtual::PAGE_SIZE
                    ? static_cast<size_t>(remaining)
                    : static_cast<size_t>(Memory::Virtual::PAGE_SIZE);
                if (chunk != 0)
                {
                    copy_to_physical(physical,
                        image_buffer + segment.file_offset + copied, chunk);
                    copied += chunk;
                }
            }
        }

        for (size_t index = 0; index < USER_STACK_PAGES; ++index)
        {
            const uint64_t physical = Memory::Physical::allocate_page();
            if (!physical)
            {
                release_image(&address_space, owned_count);
                return launch_error("ELF launcher could not allocate a user stack page.");
            }
            const uint64_t virtual_address = USER_STACK_BASE -
                index * Memory::Virtual::PAGE_SIZE;
            OwnedPage& owned = owned_pages[owned_count++];
            owned = {virtual_address, physical, false};
            if (!Memory::Virtual::map_user_page(
                    &address_space, virtual_address, physical,
                    Memory::Virtual::USER_PAGE_READ_WRITE))
            {
                release_image(&address_space, owned_count);
                return launch_error("ELF launcher could not map a user stack page.");
            }
            owned.mapped = true;
        }

        uint64_t initial_stack = 0;
        if (!build_initial_stack(&address_space, absolute_path,
                                 argument_text, &initial_stack))
        {
            release_image(&address_space, owned_count);
            return launch_error("ELF launcher could not build the user argument stack.");
        }

        uint64_t process_id = 0;
        if (!Process::create_user_process(&address_space, plan.entry,
                                          initial_stack, &process_id,
                                          Process::UserProcessKind::Application))
        {
            release_image(&address_space, owned_count);
            return launch_error("ELF launcher could not create the user process.");
        }

        int32_t child_status = 0;
        if (!Process::wait_for_process(process_id, &child_status))
        {
            /* Do not free pages that a child might still be executing from. */
            launch_poisoned = true;
            return launch_error("ELF launcher could not wait for or reap the user process.");
        }
        for (size_t index = 0; index < owned_count; ++index)
        {
            Memory::Physical::free_page(owned_pages[index].physical_address);
            owned_pages[index] = {};
        }
        *exit_code = child_status;
        return true;
    }
}
}
