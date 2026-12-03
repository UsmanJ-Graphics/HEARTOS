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
    constexpr size_t PE_STACK_PAGES = 4;
    constexpr size_t PE_MAX_OWNED_PAGES = PE_MAX_IMAGE_PAGES + 1 + PE_STACK_PAGES;
    constexpr uint64_t USER_ADDRESS_LIMIT = 0x0000008000000000ULL;

    struct OwnedPage
    {
        uint64_t virtual_address;
        uint64_t physical_address;
        bool mapped;
    };

    uint8_t pe_file_buffer[VFS::MAX_FILE_SIZE];
    uint8_t pe_stub_page[Process::WinAPI::STUB_PAGE_SIZE];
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
        if (argument_text[0] != '\0')
            return launch_error("PE launcher does not yet support command-line arguments.");

        LaunchGuard guard;
        if (!guard.acquired())
            return launch_error("PE launcher is already busy.");
        if (pe_launcher_poisoned)
            return launch_error("PE launcher stopped after an unsafe wait failure.");

        size_t file_size = 0;
        if (VFS::load_file(absolute_path, pe_file_buffer,
                           sizeof(pe_file_buffer), &file_size) !=
                VFS::FileLoadResult::Loaded || file_size == 0)
            return launch_error("PE launcher could not read the requested VFS file.");
        if (!inspect(pe_file_buffer, file_size, &pe_plan))
            return launch_error("PE launcher rejected the PE32+ image.");

        const uint64_t image_base = pe_plan.preferred_base;
        const uint64_t image_end = image_base + pe_plan.image_size;
        const uint64_t stub_base = image_end;
        const uint64_t stack_base = stub_base + Memory::Virtual::PAGE_SIZE;
        const uint64_t stack_top = stack_base +
            PE_STACK_PAGES * Memory::Virtual::PAGE_SIZE;
        if (image_end < image_base || stack_top >= USER_ADDRESS_LIMIT ||
            (stub_base & (Memory::Virtual::PAGE_SIZE - 1)) != 0 ||
            !preflight_imports(stub_base))
            return launch_error("PE image address layout or imports are unsupported.");

        Memory::Virtual::AddressSpace address_space{};
        if (!Memory::Virtual::create_address_space(&address_space))
            return launch_error("PE launcher could not create a child address space.");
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

        if (!WinAPI::build_stub_page(pe_stub_page, sizeof(pe_stub_page)) ||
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
        if (!Process::create_user_process(&address_space, pe_plan.entry,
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
