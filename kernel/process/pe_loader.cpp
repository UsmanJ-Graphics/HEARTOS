#include "pe_loader.hpp"

#include "pe64.hpp"
#include "process.hpp"
#include "winapi_compat.hpp"
#include "../core/logger.hpp"
#include "../filesystem/vfs.hpp"
#include "../memory/physical.hpp"
#include "../memory/virtual.hpp"

#include <stddef.h>
#include <stdint.h>

namespace
{
    constexpr size_t PE_MAX_IMAGE_PAGES =
        Process::PE64::MAX_IMAGE_SIZE / Memory::Virtual::PAGE_SIZE;
    /* Disk-backed EXEs can be larger than RAM-VFS files. Keep this source
       buffer bounded while preparing a larger PE compatibility target. */
    constexpr size_t PE_MAX_FILE_SIZE = 256 * 1024;
    constexpr size_t PE_STACK_PAGES = 4;
    constexpr size_t PE_MAX_OWNED_PAGES = PE_MAX_IMAGE_PAGES + 2 + PE_STACK_PAGES;
    constexpr size_t PE_MAX_BASE_CANDIDATES = 128;
    constexpr uint64_t USER_ADDRESS_LIMIT = 0x0000008000000000ULL;

    struct OwnedPage
    {
        uint64_t virtual_address;
        uint64_t physical_address;
        bool mapped;
    };

    uint8_t pe_file_buffer[PE_MAX_FILE_SIZE];
    uint8_t pe_stub_page[Process::WinAPI::STUB_PAGE_SIZE];
    uint8_t pe_command_line_page[Process::WinAPI::STUB_PAGE_SIZE];
    Process::PE64::ImagePlan pe_plan;
    OwnedPage pe_owned_pages[PE_MAX_OWNED_PAGES];
    uint8_t pe_launch_lock = 0;
    bool pe_launcher_poisoned = false;

    class LaunchGuard
    {
    public:
        LaunchGuard()
            : acquired_(!__atomic_test_and_set(&pe_launch_lock,
                                                __ATOMIC_ACQUIRE))
        {
        }
        ~LaunchGuard()
        {
            if (acquired_)
                __atomic_clear(&pe_launch_lock, __ATOMIC_RELEASE);
        }
        bool acquired() const { return acquired_; }
        LaunchGuard(const LaunchGuard&) = delete;
        LaunchGuard& operator=(const LaunchGuard&) = delete;

    private:
        bool acquired_;
    };

    size_t text_length(const char* text)
    {
        size_t length = 0;
        while (text[length] != '\0')
            ++length;
        return length;
    }

    bool launch_error(const char* message)
    {
        Log::error(message);
        return false;
    }

    void copy_to_physical(uint64_t destination, const uint8_t* source,
                          size_t length)
    {
        volatile uint8_t* output = reinterpret_cast<volatile uint8_t*>(
            static_cast<uintptr_t>(destination));
        for (size_t i = 0; i < length; ++i)
            output[i] = source[i];
    }

    bool copy_to_child(Memory::Virtual::AddressSpace* address_space,
                       uint64_t destination, const void* source, size_t length)
    {
        const uint8_t* bytes = static_cast<const uint8_t*>(source);
        while (length != 0)
        {
            uint64_t physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    address_space, destination, &physical, false))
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

    bool section_page_writable(uint64_t page_rva)
    {
        for (size_t i = 0; i < pe_plan.section_count; ++i)
        {
            const Process::PE64::Section& section = pe_plan.sections[i];
            const uint32_t section_size = section.virtual_size > section.raw_size
                ? section.virtual_size : section.raw_size;
            if ((section.characteristics & 0x80000000u) != 0 &&
                page_rva < static_cast<uint64_t>(section.virtual_address) +
                               section_size &&
                section.virtual_address < page_rva +
                                               Memory::Virtual::PAGE_SIZE)
                return true;
        }
        return false;
    }

    bool iat_writable(uint64_t iat_rva)
    {
        for (size_t i = 0; i < pe_plan.section_count; ++i)
        {
            const Process::PE64::Section& section = pe_plan.sections[i];
            const uint32_t section_size = section.virtual_size > section.raw_size
                ? section.virtual_size : section.raw_size;
            if (iat_rva >= section.virtual_address &&
                iat_rva - section.virtual_address <= section_size &&
                sizeof(uint64_t) <= section_size -
                    (iat_rva - section.virtual_address) &&
                (section.characteristics & 0x80000000u) != 0)
                return true;
        }
        return false;
    }

    bool map_owned_page(Memory::Virtual::AddressSpace* address_space,
                        size_t* owned_count, uint64_t virtual_address,
                        bool writable)
    {
        if (!owned_count || *owned_count >= PE_MAX_OWNED_PAGES)
            return false;
        const uint64_t physical = Memory::Physical::allocate_page();
        if (!physical)
            return false;
        OwnedPage& page = pe_owned_pages[(*owned_count)++];
        page = {virtual_address, physical, false};
        if (!Memory::Virtual::map_user_page(address_space, virtual_address,
                                            physical, writable))
            return false;
        page.mapped = true;
        return true;
    }

    void release_image(Memory::Virtual::AddressSpace* address_space,
                       size_t owned_count)
    {
        for (size_t i = 0; i < owned_count; ++i)
        {
            if (pe_owned_pages[i].mapped)
                Memory::Virtual::unmap_user_page(
                    address_space, pe_owned_pages[i].virtual_address);
        }
        if (address_space->root_physical_address)
            Memory::Virtual::destroy_address_space(address_space);
        for (size_t i = 0; i < owned_count; ++i)
        {
            if (pe_owned_pages[i].physical_address)
                Memory::Physical::free_page(
                    pe_owned_pages[i].physical_address);
            pe_owned_pages[i] = {};
        }
    }

    bool preflight_imports(uint64_t stub_base)
    {
        for (size_t i = 0; i < pe_plan.import_count; ++i)
        {
            const Process::PE64::Import& import = pe_plan.imports[i];
            if (import.module_index >= pe_plan.import_module_count ||
                !iat_writable(import.iat_rva))
                return false;
            uint64_t ignored = 0;
            if (!Process::WinAPI::resolve_import(
                    pe_plan.import_modules[import.module_index], import,
                    stub_base, &ignored))
                return false;
        }
        return true;
    }

    bool make_image_layout(uint64_t image_base, uint32_t image_size,
                           uint64_t* image_end, uint64_t* stub_base,
                           uint64_t* command_line_page_base,
                           uint64_t* stack_base, uint64_t* stack_top)
    {
        if (!image_end || !stub_base || !command_line_page_base ||
            !stack_base || !stack_top ||
            image_base < 0x100000000ULL ||
            (image_base & 0xFFFF) != 0 ||
            image_base >= USER_ADDRESS_LIMIT ||
            image_size > USER_ADDRESS_LIMIT - image_base)
            return false;

        *image_end = image_base + image_size;
        if ((*image_end & (Memory::Virtual::PAGE_SIZE - 1)) != 0 ||
            *image_end > USER_ADDRESS_LIMIT -
                (2 + PE_STACK_PAGES) * Memory::Virtual::PAGE_SIZE)
            return false;
        *stub_base = *image_end;
        *command_line_page_base = *stub_base + Memory::Virtual::PAGE_SIZE;
        *stack_base = *command_line_page_base + Memory::Virtual::PAGE_SIZE;
        *stack_top = *stack_base + PE_STACK_PAGES *
            Memory::Virtual::PAGE_SIZE;
        return *stack_top <= USER_ADDRESS_LIMIT;
    }

    bool layout_is_free(Memory::Virtual::AddressSpace* address_space,
                        uint64_t image_base, uint32_t image_size,
                        uint64_t stub_base, uint64_t command_line_page_base,
                        uint64_t stack_base)
    {
        uint64_t ignored_physical = 0;
        for (uint64_t offset = 0; offset < image_size;
             offset += Memory::Virtual::PAGE_SIZE)
        {
            if (Memory::Virtual::translate_user_in_address_space(
                    address_space, image_base + offset,
                    &ignored_physical, false))
                return false;
        }
        if (Memory::Virtual::translate_user_in_address_space(
                address_space, stub_base, &ignored_physical, false))
            return false;
        if (Memory::Virtual::translate_user_in_address_space(
                address_space, command_line_page_base, &ignored_physical,
                false))
            return false;
        for (size_t index = 0; index < PE_STACK_PAGES; ++index)
        {
            if (Memory::Virtual::translate_user_in_address_space(
                    address_space,
                    stack_base + index * Memory::Virtual::PAGE_SIZE,
                    &ignored_physical, false))
                return false;
        }
        return true;
    }

    bool choose_image_layout(Memory::Virtual::AddressSpace* address_space,
                             const Process::PE64::ImagePlan& plan,
                             uint64_t* image_base, uint64_t* image_end,
                             uint64_t* stub_base,
                             uint64_t* command_line_page_base,
                             uint64_t* stack_base, uint64_t* stack_top)
    {
        if (!address_space || !image_base || !image_end || !stub_base ||
            !command_line_page_base || !stack_base || !stack_top)
            return false;

        const uint64_t span = static_cast<uint64_t>(plan.image_size) +
            (2 + PE_STACK_PAGES) * Memory::Virtual::PAGE_SIZE;
        const uint64_t candidate_stride = (span + 0xFFFFULL) & ~0xFFFFULL;
        if (candidate_stride < span)
            return false;

        uint64_t candidate = plan.preferred_base;
        for (size_t index = 0; index < PE_MAX_BASE_CANDIDATES; ++index)
        {
            uint64_t candidate_end = 0;
            uint64_t candidate_stub = 0;
            uint64_t candidate_command_line = 0;
            uint64_t candidate_stack = 0;
            uint64_t candidate_top = 0;
            if (make_image_layout(candidate, plan.image_size,
                                  &candidate_end, &candidate_stub,
                                  &candidate_command_line, &candidate_stack,
                                  &candidate_top) &&
                layout_is_free(address_space, candidate, plan.image_size,
                               candidate_stub, candidate_command_line,
                               candidate_stack))
            {
                if (candidate != plan.preferred_base &&
                    (plan.relocation_size == 0 ||
                     plan.relocation_count == 0))
                    return false;
                *image_base = candidate;
                *image_end = candidate_end;
                *stub_base = candidate_stub;
                *command_line_page_base = candidate_command_line;
                *stack_base = candidate_stack;
                *stack_top = candidate_top;
                return true;
            }

            if (candidate > USER_ADDRESS_LIMIT - candidate_stride)
                break;
            candidate += candidate_stride;
        }
        return false;
    }

    bool copy_from_child(Memory::Virtual::AddressSpace* address_space,
                         uint64_t source, void* destination, size_t length)
    {
        uint8_t* bytes = static_cast<uint8_t*>(destination);
        while (length != 0)
        {
            uint64_t physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    address_space, source, &physical, false))
                return false;
            const size_t page_remaining = Memory::Virtual::PAGE_SIZE -
                static_cast<size_t>(source &
                    (Memory::Virtual::PAGE_SIZE - 1));
            const size_t chunk = length < page_remaining
                ? length : page_remaining;
            const volatile uint8_t* input =
                reinterpret_cast<const volatile uint8_t*>(
                    static_cast<uintptr_t>(physical));
            for (size_t index = 0; index < chunk; ++index)
                bytes[index] = input[index];
            source += chunk;
            bytes += chunk;
            length -= chunk;
        }
        return true;
    }

    bool relocate_child_image(Memory::Virtual::AddressSpace* address_space,
                              uint64_t image_base,
                              const Process::PE64::ImagePlan& plan)
    {
        if (image_base == plan.preferred_base)
            return true;
        if (plan.relocation_size == 0 || plan.relocation_count == 0)
            return false;

        for (size_t index = 0; index < plan.relocation_count; ++index)
        {
            const Process::PE64::Relocation& relocation =
                plan.relocations[index];
            if (relocation.type != 10 ||
                relocation.target_rva > plan.image_size ||
                sizeof(uint64_t) > plan.image_size - relocation.target_rva)
                return false;
            uint64_t value = 0;
            if (!copy_from_child(address_space,
                    image_base + relocation.target_rva,
                    &value, sizeof(value)))
                return false;
            uint64_t adjusted = 0;
            if (!Process::PE64::relocate_value(
                    value, plan.preferred_base, image_base, &adjusted))
                return false;
            if (!copy_to_child(address_space,
                    image_base + relocation.target_rva,
                    &adjusted, sizeof(adjusted)))
                return false;
        }
        return true;
    }
}

namespace Process
{
namespace PE64
{
    bool has_exe_extension(const char* path)
    {
        if (!path)
            return false;
        const size_t length = text_length(path);
        if (length < 4)
            return false;
        const char* extension = path + length - 4;
        return extension[0] == '.' &&
            (extension[1] == 'e' || extension[1] == 'E') &&
            (extension[2] == 'x' || extension[2] == 'X') &&
            (extension[3] == 'e' || extension[3] == 'E');
    }

    bool launch(const char* absolute_path, const char* argument_text,
                int32_t* exit_code)
    {
        if (exit_code)
            *exit_code = 0;
        if (!absolute_path || !argument_text || !exit_code)
            return launch_error("PE launcher rejected invalid arguments.");
        LaunchGuard guard;
        if (!guard.acquired())
            return launch_error("PE launcher is already busy.");
        if (pe_launcher_poisoned)
            return launch_error("PE launcher stopped after an unsafe wait failure.");

        size_t file_size = 0;
        const VFS::FileLoadResult file_result = VFS::load_file(
            absolute_path, pe_file_buffer, sizeof(pe_file_buffer), &file_size);
        if (file_result == VFS::FileLoadResult::TooLarge)
            return launch_error("PE executable exceeds the 256 KiB load limit.");
        if (file_result != VFS::FileLoadResult::Loaded || file_size == 0)
            return launch_error("PE launcher could not read the requested VFS file.");
        if (!inspect(pe_file_buffer, file_size, &pe_plan))
            return launch_error("PE launcher rejected the PE32+ image.");

        Memory::Virtual::AddressSpace address_space{};
        if (!Memory::Virtual::create_address_space(&address_space))
            return launch_error("PE launcher could not create a child address space.");

        uint64_t image_base = 0;
        uint64_t image_end = 0;
        uint64_t stub_base = 0;
        uint64_t command_line_page_base = 0;
        uint64_t stack_base = 0;
        uint64_t stack_top = 0;
        if (!choose_image_layout(&address_space, pe_plan, &image_base,
                                 &image_end, &stub_base,
                                 &command_line_page_base, &stack_base,
                                 &stack_top) ||
            !preflight_imports(stub_base))
        {
            release_image(&address_space, 0);
            return launch_error("PE image has no free supported layout or imports.");
        }

        size_t owned_count = 0;
        const size_t image_page_count = pe_plan.image_size /
                                       Memory::Virtual::PAGE_SIZE;
        for (size_t i = 0; i < image_page_count; ++i)
        {
            const uint64_t page_rva = i * Memory::Virtual::PAGE_SIZE;
            if (!map_owned_page(&address_space, &owned_count,
                                image_base + page_rva,
                                section_page_writable(page_rva)))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not map the image pages.");
            }
        }
        if (!map_owned_page(&address_space, &owned_count, stub_base, false))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not map the KERNEL32 stub page.");
        }
        if (!map_owned_page(&address_space, &owned_count,
                            command_line_page_base, false))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not map the command-line page.");
        }
        for (size_t i = 0; i < PE_STACK_PAGES; ++i)
        {
            if (!map_owned_page(&address_space, &owned_count,
                                stack_base + i * Memory::Virtual::PAGE_SIZE,
                                true))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not map the Windows stack.");
            }
        }

        if (!copy_to_child(&address_space, image_base, pe_file_buffer,
                           pe_plan.headers_size))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not copy image headers.");
        }
        for (size_t i = 0; i < pe_plan.section_count; ++i)
        {
            const Section& section = pe_plan.sections[i];
            if (section.raw_size != 0 &&
                !copy_to_child(&address_space,
                    image_base + section.virtual_address,
                    pe_file_buffer + section.raw_offset, section.raw_size))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not copy an image section.");
            }
        }

        if (!relocate_child_image(&address_space, image_base, pe_plan))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not apply the image base relocations.");
        }

        if (!WinAPI::build_command_line_page(
                pe_command_line_page, sizeof(pe_command_line_page),
                absolute_path, argument_text) ||
            !copy_to_child(&address_space, command_line_page_base,
                           pe_command_line_page,
                           sizeof(pe_command_line_page)) ||
            !WinAPI::build_stub_page(pe_stub_page, sizeof(pe_stub_page),
                                     image_base, absolute_path, stub_base,
                                     command_line_page_base) ||
            !copy_to_child(&address_space, stub_base, pe_stub_page,
                           sizeof(pe_stub_page)))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not install KERNEL32 stubs.");
        }
        for (size_t i = 0; i < pe_plan.import_count; ++i)
        {
            const Import& import = pe_plan.imports[i];
            uint64_t import_address = 0;
            if (!WinAPI::resolve_import(
                    pe_plan.import_modules[import.module_index], import,
                    stub_base, &import_address) ||
                !copy_to_child(&address_space,
                    image_base + import.iat_rva, &import_address,
                    sizeof(import_address)))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not bind a KERNEL32 import.");
            }
        }

        const uint64_t initial_stack = stack_top - 40;
        const uint64_t return_thunk =
            stub_base + WinAPI::RETURN_TO_EXIT_OFFSET;
        if (!copy_to_child(&address_space, initial_stack, &return_thunk,
                           sizeof(return_thunk)))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not initialize the Windows stack.");
        }

        uint64_t process_id = 0;
        const uint64_t user_entry = image_base +
            (pe_plan.entry - pe_plan.preferred_base);
        if (!Process::create_user_process(&address_space, user_entry,
                                          initial_stack, &process_id,
                                          Process::UserProcessKind::Application))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not create the user process.");
        }
        int32_t child_status = 0;
        if (!Process::wait_for_process(process_id, &child_status))
        {
            pe_launcher_poisoned = true;
            return launch_error("PE launcher could not wait for or reap the user process.");
        }
        for (size_t i = 0; i < owned_count; ++i)
        {
            Memory::Physical::free_page(pe_owned_pages[i].physical_address);
            pe_owned_pages[i] = {};
        }
        *exit_code = child_status;
        return true;
    }
}
}
