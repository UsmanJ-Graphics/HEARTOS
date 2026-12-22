#include "pe_loader.hpp"

#include "pe64.hpp"
#include "process.hpp"
#include "virtual_query.hpp"
#include "winapi_compat.hpp"
#include "win64_peb_teb.hpp"
#include "win64_phase19.hpp"
#include "../core/logger.hpp"
#ifndef HEARTOS_HOST_TEST
#include "../drivers/ahci.hpp"
#endif
#include "../filesystem/vfs.hpp"
#include "../memory/phys_access.hpp"
#include "../memory/physical.hpp"
#include "../memory/virtual.hpp"

#include <stddef.h>
#include <stdint.h>

namespace
{
    constexpr size_t PE_MAX_IMAGE_PAGES =
        Process::PE64::MAX_IMAGE_SIZE / Memory::Virtual::PAGE_SIZE;
    /* Stream disk-backed EXEs into transient 4 KiB physical frames (capped at
       4 MiB) rather than pinning megabytes inside permanent kernel .bss. */
    constexpr size_t PE_MAX_FILE_SIZE = 4 * 1024 * 1024;
    constexpr size_t PE_MAX_FILE_PAGES =
        PE_MAX_FILE_SIZE / Memory::Virtual::PAGE_SIZE;
    constexpr size_t PE_MIN_FREE_PAGES_RESERVE = 64;
    constexpr size_t PE_STACK_PAGES = 4;
    constexpr size_t PE_CRT_PAGES = 10; // state RW, code1 RX, code2 RX, p18 RX, peb RW, teb RW, p19 RX, p19data RW, p20_u32 RX, p20_g32 RX
    constexpr size_t PE_TLS_PAGES = 2; // template RW, startup RX (TEB always mapped)
    constexpr size_t PE_MAX_OWNED_PAGES =
        PE_MAX_IMAGE_PAGES + 2 + PE_STACK_PAGES + PE_CRT_PAGES + PE_TLS_PAGES;
    constexpr size_t PE_MAX_BASE_CANDIDATES = 128;
    constexpr uint64_t USER_ADDRESS_LIMIT = 0x0000008000000000ULL;

    struct OwnedPage
    {
        uint64_t virtual_address;
        uint64_t physical_address;
        bool mapped;
    };

    uint64_t pe_file_pages[PE_MAX_FILE_PAGES];
    const uint8_t* pe_file_page_ptrs[PE_MAX_FILE_PAGES];
    size_t pe_file_page_count = 0;
    uint8_t pe_stub_page[Process::WinAPI::STUB_PAGE_SIZE];
    uint8_t pe_command_line_page[Process::WinAPI::STUB_PAGE_SIZE];
    Process::PE64::ImagePlan pe_plan;
    OwnedPage pe_owned_pages[PE_MAX_OWNED_PAGES];
    uint8_t pe_launch_lock = 0;
    bool pe_launcher_poisoned = false;

    class FilePageGuard
    {
    public:
        ~FilePageGuard() { release(); }

        void release()
        {
            while (pe_file_page_count != 0)
            {
                --pe_file_page_count;
                if (pe_file_pages[pe_file_page_count] != 0)
                    Memory::Physical::free_page(
                        pe_file_pages[pe_file_page_count]);
                pe_file_pages[pe_file_page_count] = 0;
                pe_file_page_ptrs[pe_file_page_count] = nullptr;
            }
        }
    };

    struct FileStreamContext
    {
        bool out_of_memory;
        size_t last_offset;
        size_t last_length;
        uint32_t chunks;
    };

    bool write_pe_file_chunk(size_t offset, const uint8_t* data, size_t length,
                             void* context)
    {
        FileStreamContext* const stream =
            static_cast<FileStreamContext*>(context);
        if (!stream || (!data && length != 0) ||
            offset > PE_MAX_FILE_SIZE || length > PE_MAX_FILE_SIZE - offset)
            return false;
        stream->last_offset = offset;
        stream->last_length = length;
        ++stream->chunks;
        if (length == 0)
            return true;

        size_t cursor = offset;
        size_t remaining = length;
        const uint8_t* input = data;
        while (remaining != 0)
        {
            const size_t page_index = cursor / Memory::Virtual::PAGE_SIZE;
            const size_t page_offset = cursor % Memory::Virtual::PAGE_SIZE;
            if (page_index >= PE_MAX_FILE_PAGES)
                return false;
            while (pe_file_page_count <= page_index)
            {
                if (pe_file_page_count >= PE_MAX_FILE_PAGES ||
                    Memory::Physical::available_pages() <=
                        PE_MIN_FREE_PAGES_RESERVE)
                {
                    stream->out_of_memory = true;
                    return false;
                }
                const uint64_t physical = Memory::Physical::allocate_page();
                if (!physical)
                {
                    stream->out_of_memory = true;
                    return false;
                }
                pe_file_pages[pe_file_page_count] = physical;
                pe_file_page_ptrs[pe_file_page_count] =
                    Memory::phys_to_ptr(physical);
                ++pe_file_page_count;
            }

            const size_t page_remaining = Memory::Virtual::PAGE_SIZE -
                page_offset;
            const size_t chunk = remaining < page_remaining
                ? remaining : page_remaining;
            uint8_t* const page = Memory::phys_to_ptr(pe_file_pages[page_index]);
            for (size_t i = 0; i < chunk; ++i)
                page[page_offset + i] = input[i];
            input += chunk;
            cursor += chunk;
            remaining -= chunk;
        }
        return true;
    }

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

    constexpr size_t PE_IMPORT_ERROR_MAX = 160;

    void append_literal(char* out, size_t capacity, size_t* length,
                        const char* text, bool* truncated)
    {
        if (!out || !length || !text || capacity == 0)
            return;
        for (size_t i = 0; text[i] != '\0'; ++i)
        {
            if (*length + 1 >= capacity)
            {
                if (truncated)
                    *truncated = true;
                break;
            }
            out[(*length)++] = text[i];
        }
        out[*length] = '\0';
    }

    void append_sanitized_field(char* out, size_t capacity, size_t* length,
                                const char* field, size_t field_size,
                                bool* truncated)
    {
        if (!out || !length || capacity == 0)
            return;
        if (!field || field_size == 0 || field[0] == '\0')
        {
            append_literal(out, capacity, length, "<unknown>", truncated);
            return;
        }
        bool saw_nul = false;
        for (size_t i = 0; i < field_size; ++i)
        {
            const uint8_t byte = static_cast<uint8_t>(field[i]);
            if (byte == 0)
            {
                saw_nul = true;
                break;
            }
            if (*length + 1 >= capacity)
            {
                if (truncated)
                    *truncated = true;
                break;
            }
            const bool printable = byte >= 0x20 && byte <= 0x7E;
            out[(*length)++] = printable ? static_cast<char>(byte) : '?';
        }
        if (!saw_nul && *length + 1 >= capacity && truncated)
            *truncated = true;
        out[*length] = '\0';
    }

    void append_u16_decimal(char* out, size_t capacity, size_t* length,
                            uint16_t value, bool* truncated)
    {
        if (!out || !length || capacity == 0)
            return;
        char digits[5];
        size_t count = 0;
        uint16_t remaining = value;
        do
        {
            digits[count++] = static_cast<char>('0' + (remaining % 10));
            remaining = static_cast<uint16_t>(remaining / 10);
        } while (remaining != 0);
        while (count != 0)
        {
            if (*length + 1 >= capacity)
            {
                if (truncated)
                    *truncated = true;
                break;
            }
            out[(*length)++] = digits[--count];
        }
        out[*length] = '\0';
    }

    bool report_import_failure(const char* prefix,
                               const Process::PE64::ImportModule& module,
                               const Process::PE64::Import& import)
    {
        char message[PE_IMPORT_ERROR_MAX];
        message[0] = '\0';
        size_t length = 0;
        bool truncated = false;
        append_literal(message, sizeof(message), &length, prefix, &truncated);
        append_sanitized_field(message, sizeof(message), &length,
                               module.name, sizeof(module.name), &truncated);
        if (import.by_ordinal)
        {
            append_literal(message, sizeof(message), &length, "#", &truncated);
            append_u16_decimal(message, sizeof(message), &length,
                               import.ordinal, &truncated);
        }
        else
        {
            append_literal(message, sizeof(message), &length, "!", &truncated);
            append_sanitized_field(message, sizeof(message), &length,
                                   import.name, sizeof(import.name),
                                   &truncated);
        }
        if (truncated && sizeof(message) >= 4)
        {
            message[sizeof(message) - 4] = '.';
            message[sizeof(message) - 3] = '.';
            message[sizeof(message) - 2] = '.';
        }
        message[sizeof(message) - 1] = '\0';
        return launch_error(message);
    }

    void copy_to_physical(uint64_t destination, const uint8_t* source,
                          size_t length)
    {
        volatile uint8_t* output = Memory::phys_to_ptr(destination);
        for (size_t i = 0; i < length; ++i)
            output[i] = source[i];
    }

    bool copy_view_to_child(Memory::Virtual::AddressSpace* address_space,
                            uint64_t destination,
                            const Process::PE64::FileView& view,
                            size_t source_offset, size_t length)
    {
        while (length != 0)
        {
            uint64_t physical = 0;
            if (!Memory::Virtual::translate_user_in_address_space(
                    address_space, destination, &physical, false))
                return false;
            const size_t page_remaining = Memory::Virtual::PAGE_SIZE -
                static_cast<size_t>(destination &
                    (Memory::Virtual::PAGE_SIZE - 1));
            uint8_t chunk_buffer[256];
            size_t chunk = length < page_remaining ? length : page_remaining;
            if (chunk > sizeof(chunk_buffer))
                chunk = sizeof(chunk_buffer);
            if (!Process::PE64::copy_from_file_view(
                    view, source_offset, chunk_buffer, chunk))
                return false;
            copy_to_physical(physical, chunk_buffer, chunk);
            destination += chunk;
            source_offset += chunk;
            length -= chunk;
        }
        return true;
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
                        Memory::Virtual::UserPagePermissions permissions)
    {
        if (!owned_count || *owned_count >= PE_MAX_OWNED_PAGES)
            return false;
        const uint64_t physical = Memory::Physical::allocate_page();
        if (!physical)
            return false;
        OwnedPage& page = pe_owned_pages[(*owned_count)++];
        page = {virtual_address, physical, false};
        if (!Memory::Virtual::map_user_page(address_space, virtual_address,
                                            physical, permissions))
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
            if (import.module_index >= pe_plan.import_module_count)
                return launch_error(
                    "PE launcher rejected an invalid import module index.");
            const Process::PE64::ImportModule& module =
                pe_plan.import_modules[import.module_index];
            if (!iat_writable(import.iat_rva))
                return report_import_failure(
                    "PE non-writable import IAT: ", module, import);
            uint64_t ignored = 0;
            if (!Process::WinAPI::resolve_import(
                    module, import, stub_base, &ignored))
                return report_import_failure(
                    "PE unsupported import: ", module, import);
        }
        return true;
    }

    size_t tls_extra_pages() { return pe_plan.static_tls.present ? PE_TLS_PAGES : 0; }

    bool make_image_layout(uint64_t image_base, uint32_t image_size,
                           uint64_t* image_end, uint64_t* stub_base,
                           uint64_t* command_line_page_base,
                           uint64_t* stack_base, uint64_t* stack_top)
    {
        if (!image_end || !stub_base || !command_line_page_base ||
            !stack_base || !stack_top ||
            (image_base & 0xFFFF) != 0 || image_size == 0)
            return false;

        const uint64_t extra_bytes =
            (2 + PE_STACK_PAGES + PE_CRT_PAGES + tls_extra_pages()) * Memory::Virtual::PAGE_SIZE;
        const bool low_window =
            image_base >= Process::PE64::LOW_USER_MIN_ADDRESS &&
            image_base < Process::PE64::LOW_USER_MAX_ADDRESS;
        const uint64_t range_limit = low_window
            ? Process::PE64::LOW_USER_MAX_ADDRESS
            : USER_ADDRESS_LIMIT;
        if ((!low_window &&
             image_base < Process::PE64::HIGH_USER_MIN_ADDRESS) ||
            image_base >= range_limit ||
            image_size > range_limit - image_base)
            return false;

        *image_end = image_base + image_size;
        if ((*image_end & (Memory::Virtual::PAGE_SIZE - 1)) != 0 ||
            *image_end > range_limit - extra_bytes)
            return false;
        *stub_base = *image_end;
        *command_line_page_base = *stub_base + Memory::Virtual::PAGE_SIZE;
        *stack_base = *command_line_page_base + Memory::Virtual::PAGE_SIZE;
        *stack_top = *stack_base + PE_STACK_PAGES *
            Memory::Virtual::PAGE_SIZE;
        return *stack_top <= range_limit - (PE_CRT_PAGES + tls_extra_pages()) * Memory::Virtual::PAGE_SIZE;
    }

    bool layout_is_free(Memory::Virtual::AddressSpace* address_space,
                        uint64_t image_base, uint32_t image_size,
                        uint64_t stub_base, uint64_t command_line_page_base,
                        uint64_t stack_base)
    {
        if (image_base < Process::PE64::HIGH_USER_MIN_ADDRESS)
        {
            const uint64_t total_span =
                static_cast<uint64_t>(image_size) +
                (2 + PE_STACK_PAGES + PE_CRT_PAGES + tls_extra_pages()) * Memory::Virtual::PAGE_SIZE;
            if (!Memory::Physical::is_low_user_range_safe(image_base,
                                                          total_span))
                return false;
        }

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
        for (size_t index = 0; index < PE_STACK_PAGES + PE_CRT_PAGES + tls_extra_pages(); ++index)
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
            (2 + PE_STACK_PAGES + PE_CRT_PAGES + tls_extra_pages()) * Memory::Virtual::PAGE_SIZE;
        const uint64_t candidate_stride = (span + 0xFFFFULL) & ~0xFFFFULL;
        if (candidate_stride < span)
            return false;

        constexpr size_t MAX_LOW_WINDOW_CANDIDATES =
            PE_MAX_BASE_CANDIDATES / 2;
        const bool has_relocations =
            plan.relocation_size != 0 && plan.relocation_count != 0;
        uint64_t candidate = plan.preferred_base;
        size_t low_attempts = 0;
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
                if (candidate != plan.preferred_base && !has_relocations)
                    return false;
                *image_base = candidate;
                *image_end = candidate_end;
                *stub_base = candidate_stub;
                *command_line_page_base = candidate_command_line;
                *stack_base = candidate_stack;
                *stack_top = candidate_top;
                return true;
            }

            if (!has_relocations)
                return false;

            if (candidate < Process::PE64::LOW_USER_MAX_ADDRESS)
            {
                ++low_attempts;
                if (low_attempts >= MAX_LOW_WINDOW_CANDIDATES ||
                    candidate >= Process::PE64::LOW_USER_MAX_ADDRESS -
                                     candidate_stride)
                {
                    candidate = Process::PE64::HIGH_USER_MIN_ADDRESS;
                    continue;
                }
            }
            else if (candidate > USER_ADDRESS_LIMIT - candidate_stride)
            {
                break;
            }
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
            const volatile uint8_t* input = Memory::phys_to_ptr(physical);
            for (size_t index = 0; index < chunk; ++index)
                bytes[index] = input[index];
            source += chunk;
            bytes += chunk;
            length -= chunk;
        }
        return true;
    }

    bool initialize_static_tls(Memory::Virtual::AddressSpace* space,
                               uint64_t image_base, uint64_t stack_base,
                               uint64_t stack_top, uint64_t data,
                               uint64_t teb, uint64_t startup, uint64_t entry)
    {
        const auto& tls = pe_plan.static_tls;
        constexpr size_t PAGE = Memory::Virtual::PAGE_SIZE;
        // Allocated physical pages are zeroed. Copy just the initialized bytes;
        // the declared zero-fill tail (and the rest of the page) stays zero.
        if (tls.template_size > PAGE || tls.zero_fill > PAGE - tls.template_size ||
            tls.callback_count > Process::PE64::MAX_STATIC_TLS_CALLBACKS ||
            !copy_from_child(space, image_base + tls.template_rva,
                             pe_stub_page, tls.template_size) ||
            !copy_to_child(space, data, pe_stub_page, tls.template_size))
            return false;
        const uint32_t index = 0;
        // Minimal x64 NT_TIB / ThreadLocalStoragePointer. The static TLS
        // vector is distinct from the dynamic TlsAlloc/TlsGetValue namespace.
        const uint64_t vector = teb + 0x100;
        if (!copy_to_child(space, image_base + tls.index_rva, &index, sizeof(index)) ||
            !copy_to_child(space, teb + 0x08, &stack_top, 8) ||
            !copy_to_child(space, teb + 0x10, &stack_base, 8) ||
            !copy_to_child(space, teb + 0x30, &teb, 8) ||
            !copy_to_child(space, teb + 0x58, &vector, 8) ||
            !copy_to_child(space, vector, &data, 8))
            return false;

        // Only validated image RVAs enter this RX user-mode thunk. A Win64
        // entry RSP is 8 mod 16; subtract 40 for alignment and 32-byte home
        // space. Call each DLL_PROCESS_ATTACH callback in array order, then
        // restore the original entry stack and tail-jump to the PE entry.
        size_t n = 0;
        auto byte = [&](uint8_t value) { pe_stub_page[n++] = value; };
        auto imm64 = [&](uint64_t value) {
            for (unsigned i = 0; i < 8; ++i) byte(static_cast<uint8_t>(value >> (8 * i)));
        };
        static_assert(4 + Process::PE64::MAX_STATIC_TLS_CALLBACKS * 30 + 16 <= PAGE,
                      "static TLS startup must fit in one RX page");
        byte(0x48); byte(0x83); byte(0xEC); byte(0x28); // sub rsp,40
        for (size_t i = 0; i < tls.callback_count; ++i)
        {
            byte(0x48); byte(0xB9); imm64(image_base); // mov rcx,image base
            byte(0xBA); byte(1); byte(0); byte(0); byte(0); // edx=DLL_PROCESS_ATTACH
            byte(0x45); byte(0x31); byte(0xC0); // xor r8d,r8d (reserved=NULL)
            byte(0x48); byte(0xB8); imm64(image_base + tls.callback_rvas[i]);
            byte(0xFF); byte(0xD0); // call rax
        }
        byte(0x48); byte(0x83); byte(0xC4); byte(0x28); // add rsp,40
        byte(0x48); byte(0xB8); imm64(entry);
        byte(0xFF); byte(0xE0); // jmp rax
        return copy_to_child(space, startup, pe_stub_page, n);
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

        FilePageGuard file_pages_guard;
        FileStreamContext stream_context{};
        size_t file_size = 0;
        const VFS::FileLoadResult file_result = VFS::load_file_stream(
            absolute_path, PE_MAX_FILE_SIZE, write_pe_file_chunk,
            &stream_context, &file_size);
        if (file_result == VFS::FileLoadResult::TooLarge)
            return launch_error("PE executable exceeds the 4 MiB load limit.");
        if (stream_context.out_of_memory)
            return launch_error("PE loader ran out of physical pages while reading the executable.");
        if (file_result == VFS::FileLoadResult::NotFound)
            return launch_error("PE launcher could not find the requested VFS file.");
        if (file_result != VFS::FileLoadResult::Loaded)
        {
            Log::hex("PE stream fail last_offset", stream_context.last_offset);
            Log::hex("PE stream fail last_length", stream_context.last_length);
            Log::hex("PE stream fail chunks", stream_context.chunks);
            Log::hex("PE stream fail pages", pe_file_page_count);
#ifndef HEARTOS_HOST_TEST
            const AHCI::FailureInfo ahci_fail = AHCI::last_failure();
            Log::hex("AHCI fail stage", ahci_fail.stage);
            Log::hex("AHCI fail lba", ahci_fail.lba);
            Log::hex("AHCI fail tfd", ahci_fail.task_file);
            Log::hex("AHCI fail is", ahci_fail.interrupt_status);
            Log::hex("AHCI fail ci", ahci_fail.command_issue);
            Log::hex("AHCI fail sact", ahci_fail.active);
#endif
            return launch_error("PE launcher hit a VFS/FAT32 read error while reading the executable.");
        }
        if (file_size == 0)
            return launch_error("PE launcher read an empty VFS file.");
        const Process::PE64::FileView file_view =
            Process::PE64::make_paged_file_view(
                pe_file_page_ptrs, pe_file_page_count,
                Memory::Virtual::PAGE_SIZE, file_size);
        Process::PE64::Error inspect_error = Process::PE64::Error::None;
        if (!inspect(file_view, &pe_plan, &inspect_error, true))
        {
            if (inspect_error == Process::PE64::Error::TooManyImports)
                return launch_error(
                    "PE image exceeds the 256-import or 8-DLL loader limit.");
            if (inspect_error == Process::PE64::Error::InvalidStaticTlsDirectory)
                return launch_error("PE image has an invalid static TLS directory.");
            if (inspect_error == Process::PE64::Error::UnsupportedStaticTls)
                return launch_error("PE static TLS initialization is unsupported.");
            return launch_error("PE launcher rejected the PE32+ image.");
        }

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
                                 &stack_top))
        {
            const uint64_t total_span =
                static_cast<uint64_t>(pe_plan.image_size) +
                (2 + PE_STACK_PAGES + PE_CRT_PAGES + tls_extra_pages()) *
                    Memory::Virtual::PAGE_SIZE;
            Log::hex("PE layout failed: preferred_base=", pe_plan.preferred_base);
            Log::hex("PE layout failed: total_span=", total_span);
            Log::hex("PE layout failed: has_relocs=",
                     (pe_plan.relocation_size != 0 && pe_plan.relocation_count != 0) ? 1 : 0);
            release_image(&address_space, 0);
            return launch_error("PE image has no free supported layout.");
        }
        if (!preflight_imports(stub_base))
        {
            release_image(&address_space, 0);
            return false;
        }

        size_t owned_count = 0;
        const size_t image_page_count = pe_plan.image_size /
                                       Memory::Virtual::PAGE_SIZE;
        for (size_t i = 0; i < image_page_count; ++i)
        {
            const uint64_t page_rva = i * Memory::Virtual::PAGE_SIZE;
            Memory::Virtual::UserPagePermissions permissions = 0;
            if (!Process::PE64::page_permissions(
                    &pe_plan, static_cast<uint32_t>(page_rva), &permissions) ||
                !map_owned_page(&address_space, &owned_count,
                                image_base + page_rva, permissions))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not map the image pages.");
            }
        }
        if (!map_owned_page(&address_space, &owned_count, stub_base,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not map the KERNEL32 stub page.");
        }
        if (!map_owned_page(&address_space, &owned_count,
                            command_line_page_base,
                            Memory::Virtual::USER_PAGE_READ))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not map the command-line page.");
        }
        for (size_t i = 0; i < PE_STACK_PAGES; ++i)
        {
            if (!map_owned_page(&address_space, &owned_count,
                                stack_base + i * Memory::Virtual::PAGE_SIZE,
                                Memory::Virtual::USER_PAGE_READ_WRITE))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not map the Windows stack.");
            }
        }

        if (!copy_view_to_child(&address_space, image_base, file_view, 0,
                                pe_plan.headers_size))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not copy image headers.");
        }
        for (size_t i = 0; i < pe_plan.section_count; ++i)
        {
            const Section& section = pe_plan.sections[i];
            if (section.raw_size != 0 &&
                !copy_view_to_child(&address_space,
                    image_base + section.virtual_address, file_view,
                    section.raw_offset, section.raw_size))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not copy an image section.");
            }
        }
        file_pages_guard.release();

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
        // CRT state is always present for MSVCRT data exports and dynamic
        // procedure lookup, even in an image with no static CRT imports.
        const uint64_t crt_state = stub_base + WinAPI::CRT_STATE_OFFSET;
        const uint64_t crt_code = stub_base + WinAPI::CRT_CODE_OFFSET;
        const uint64_t crt_code2 = stub_base + WinAPI::CRT_CODE2_OFFSET;
        const uint64_t p18_code = stub_base + WinAPI::PHASE18_CODE_OFFSET;
        const uint64_t peb_va = stub_base + WinAPI::PEB_OFFSET;
        const uint64_t teb_va = stub_base + WinAPI::TEB_OFFSET;
        const uint64_t p19_code = stub_base + WinAPI::PHASE19_CODE_OFFSET;
        const uint64_t p19_data = stub_base + WinAPI::PHASE19_DATA_OFFSET;
        const uint64_t p20_u32 = stub_base + WinAPI::PHASE20_USER32_OFFSET;
        const uint64_t p20_g32 = stub_base + WinAPI::PHASE20_GDI32_OFFSET;
        if (crt_state != stack_top ||
            crt_code != stack_top + Memory::Virtual::PAGE_SIZE ||
            crt_code2 != stack_top + 2 * Memory::Virtual::PAGE_SIZE ||
            p18_code != stack_top + 3 * Memory::Virtual::PAGE_SIZE ||
            peb_va != stack_top + 4 * Memory::Virtual::PAGE_SIZE ||
            teb_va != stack_top + 5 * Memory::Virtual::PAGE_SIZE ||
            p19_code != stack_top + 6 * Memory::Virtual::PAGE_SIZE ||
            p19_data != stack_top + 7 * Memory::Virtual::PAGE_SIZE ||
            p20_u32 != stack_top + 8 * Memory::Virtual::PAGE_SIZE ||
            p20_g32 != stack_top + 9 * Memory::Virtual::PAGE_SIZE ||
            !map_owned_page(&address_space, &owned_count, crt_state,
                            Memory::Virtual::USER_PAGE_READ_WRITE) ||
            !map_owned_page(&address_space, &owned_count, crt_code,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
            !map_owned_page(&address_space, &owned_count, crt_code2,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
            !map_owned_page(&address_space, &owned_count, p18_code,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
            !map_owned_page(&address_space, &owned_count, peb_va,
                            Memory::Virtual::USER_PAGE_READ_WRITE) ||
            !map_owned_page(&address_space, &owned_count, teb_va,
                            Memory::Virtual::USER_PAGE_READ_WRITE) ||
            !map_owned_page(&address_space, &owned_count, p19_code,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
            !map_owned_page(&address_space, &owned_count, p19_data,
                            Memory::Virtual::USER_PAGE_READ_WRITE) ||
            !map_owned_page(&address_space, &owned_count, p20_u32,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
            !map_owned_page(&address_space, &owned_count, p20_g32,
                            Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
            !WinAPI::build_crt_state_page(pe_stub_page, sizeof(pe_stub_page),
                                         pe_command_line_page, sizeof(pe_command_line_page), crt_state) ||
            !copy_to_child(&address_space, crt_state, pe_stub_page, sizeof(pe_stub_page)) ||
            !WinAPI::build_crt_code_page(pe_stub_page, sizeof(pe_stub_page)) ||
            !copy_to_child(&address_space, crt_code, pe_stub_page, sizeof(pe_stub_page)) ||
            !WinAPI::build_crt_code2_page(pe_stub_page, sizeof(pe_stub_page)) ||
            !copy_to_child(&address_space, crt_code2, pe_stub_page, sizeof(pe_stub_page)) ||
            !WinAPI::build_phase18_code_page(pe_stub_page, sizeof(pe_stub_page)) ||
            !copy_to_child(&address_space, p18_code, pe_stub_page, sizeof(pe_stub_page)) ||
            !WinAPI::build_phase19_code_page(pe_stub_page, sizeof(pe_stub_page)) ||
            !copy_to_child(&address_space, p19_code, pe_stub_page, sizeof(pe_stub_page)) ||
            !Win64::build_p19_data_page(pe_stub_page, sizeof(pe_stub_page), p19_data) ||
            !copy_to_child(&address_space, p19_data, pe_stub_page, sizeof(pe_stub_page)) ||
            !WinAPI::build_phase20_user32_page(pe_stub_page, sizeof(pe_stub_page)) ||
            !copy_to_child(&address_space, p20_u32, pe_stub_page, sizeof(pe_stub_page)) ||
            !WinAPI::build_phase20_gdi32_page(pe_stub_page, sizeof(pe_stub_page)) ||
            !copy_to_child(&address_space, p20_g32, pe_stub_page, sizeof(pe_stub_page)))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not initialize CRT startup state.");
        }
        {
            uint16_t cmd_w_chars = 0;
            while (cmd_w_chars < WinAPI::COMMAND_LINE_MAX_CHARS &&
                   (pe_command_line_page[WinAPI::COMMAND_LINE_WIDE_OFFSET + cmd_w_chars * 2] ||
                    pe_command_line_page[WinAPI::COMMAND_LINE_WIDE_OFFSET + cmd_w_chars * 2 + 1]))
                ++cmd_w_chars;
            if (!Win64::build_peb_page(pe_stub_page, sizeof(pe_stub_page), peb_va, image_base,
                                       command_line_page_base + WinAPI::COMMAND_LINE_WIDE_OFFSET,
                                       static_cast<uint16_t>(cmd_w_chars * 2),
                                       crt_state + WinAPI::CRT_ENV))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not initialize PEB/TEB state.");
            }
            /* Phase 19: point PEB->Ldr at the process-local PEB_LDR_DATA64 header. */
            Win64::write_u64(pe_stub_page, Win64::PEB_LDR_OFFSET,
                             p19_data + Win64::P19_LDR_DATA_OFFSET);
            if (!copy_to_child(&address_space, peb_va, pe_stub_page, sizeof(pe_stub_page)) ||
                !Win64::build_teb_page(pe_stub_page, sizeof(pe_stub_page), teb_va, peb_va,
                                       stack_top, stack_base, 0, 0, 0) ||
                !copy_to_child(&address_space, teb_va, pe_stub_page, sizeof(pe_stub_page)))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not initialize PEB/TEB state.");
            }
        }
        for (size_t i = 0; i < pe_plan.import_count; ++i)
        {
            const Import& import = pe_plan.imports[i];
            if (import.module_index >= pe_plan.import_module_count)
            {
                release_image(&address_space, owned_count);
                return launch_error(
                    "PE launcher rejected an invalid import module index.");
            }
            const ImportModule& module =
                pe_plan.import_modules[import.module_index];
            uint64_t import_address = 0;
            if (!WinAPI::resolve_import(module, import, stub_base,
                                        &import_address))
            {
                release_image(&address_space, owned_count);
                return report_import_failure(
                    "PE unsupported import: ", module, import);
            }
            if (!copy_to_child(&address_space, image_base + import.iat_rva,
                               &import_address, sizeof(import_address)))
            {
                release_image(&address_space, owned_count);
                return report_import_failure(
                    "PE failed to bind import: ", module, import);
            }
        }

        uint64_t user_entry = image_base + (pe_plan.entry - pe_plan.preferred_base);
        uint64_t user_gs_base = teb_va;
        if (pe_plan.static_tls.present)
        {
            constexpr uint64_t PAGE = Memory::Virtual::PAGE_SIZE;
            const uint64_t tls_data = stack_top + PE_CRT_PAGES * PAGE;
            const uint64_t startup = tls_data + PAGE;
            if (image_base != pe_plan.preferred_base ||
                !map_owned_page(&address_space, &owned_count, tls_data,
                                Memory::Virtual::USER_PAGE_READ_WRITE) ||
                !map_owned_page(&address_space, &owned_count, startup,
                                Memory::Virtual::USER_PAGE_READ_EXECUTE) ||
                !initialize_static_tls(&address_space, image_base, stack_base,
                                       stack_top, tls_data, teb_va, startup, user_entry))
            {
                release_image(&address_space, owned_count);
                return launch_error("PE launcher could not initialize static TLS.");
            }
            user_entry = startup;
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

        /* Build the region list from the actual page-table permissions while
           the loader still owns the address space (create_user_process
           transfers ownership and resets the process control block). Regions
           describe real mappings: PE image pages split where permissions
           differ, the command-line page, the WinAPI stub page, and the stack. */
        Process::WinAPI::TrackedRegion pending[
            Process::WinAPI::MAX_TRACKED_REGIONS];
        size_t pending_count = 0;
        bool regions_prepared = false;
        {
            constexpr uint64_t PAGE = Memory::Virtual::PAGE_SIZE;
            const uint64_t image_end = image_base + pe_plan.image_size;
            uint64_t run_base = 0;
            Memory::Virtual::UserPagePermissions run_perms = 0;
            bool run_active = false;
            auto protect_for = [](Memory::Virtual::UserPagePermissions perms)
                -> uint32_t
            {
                using P = Memory::Virtual::UserPagePermission;
                if (perms ==
                    (static_cast<uint8_t>(P::UserPageRead) |
                     static_cast<uint8_t>(P::UserPageExecute)))
                    return Process::WinAPI::PAGE_EXECUTE_READ;
                if (perms ==
                    (static_cast<uint8_t>(P::UserPageRead) |
                     static_cast<uint8_t>(P::UserPageWrite)))
                    return Process::WinAPI::PAGE_READWRITE;
                if (perms == static_cast<uint8_t>(P::UserPageRead))
                    return Process::WinAPI::PAGE_READONLY;
                return Process::WinAPI::PAGE_NOACCESS;
            };
            auto add_run = [&](uint64_t run_base, uint64_t run_end,
                               uint32_t protect, uint32_t type) -> bool
            {
                if (protect == Process::WinAPI::PAGE_NOACCESS ||
                    pending_count >= Process::WinAPI::MAX_TRACKED_REGIONS)
                    return false;
                pending[pending_count++] = {run_base, image_base,
                    run_end - run_base, protect, type};
                return true;
            };
            bool loop_ok = true;
            for (uint64_t page_rva = 0; page_rva < pe_plan.image_size;
                 page_rva += PAGE)
            {
                Memory::Virtual::UserPagePermissions perms = 0;
                if (!Memory::Virtual::user_page_permissions_in_address_space(
                        &address_space, image_base + page_rva, &perms) ||
                    !Memory::Virtual::valid_user_page_permissions(perms))
                {
                    loop_ok = false;
                    break;
                }
                if (!run_active)
                {
                    run_base = image_base + page_rva;
                    run_perms = perms;
                    run_active = true;
                }
                else if (perms != run_perms)
                {
                    if (!add_run(run_base, image_base + page_rva,
                                 protect_for(run_perms),
                                 Process::WinAPI::MEM_IMAGE))
                    {
                        loop_ok = false;
                        break;
                    }
                    run_base = image_base + page_rva;
                    run_perms = perms;
                }
            }
            regions_prepared = loop_ok &&
                add_run(run_base, image_end, protect_for(run_perms),
                        Process::WinAPI::MEM_IMAGE);
            if (regions_prepared)
                regions_prepared =
                    add_run(stub_base, stub_base + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_EXECUTE_READ,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(command_line_page_base,
                            command_line_page_base + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_READONLY,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(stack_base,
                            stack_base +
                                PE_STACK_PAGES * Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_READWRITE,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(crt_state, crt_state + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_READWRITE,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(crt_code, p18_code + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_EXECUTE_READ,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(peb_va, teb_va + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_READWRITE,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(p19_code, p19_code + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_EXECUTE_READ,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(p19_data, p19_data + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_READWRITE,
                            Process::WinAPI::MEM_PRIVATE) &&
                    add_run(p20_u32, p20_g32 + Memory::Virtual::PAGE_SIZE,
                            Process::WinAPI::PAGE_EXECUTE_READ,
                            Process::WinAPI::MEM_PRIVATE);
        }
        if (regions_prepared && pe_plan.static_tls.present)
        {
            constexpr uint64_t PAGE = Memory::Virtual::PAGE_SIZE;
            // Static TLS template is private RW; callback trampoline is private RX.
            if (pending_count + 2 > Process::WinAPI::MAX_TRACKED_REGIONS)
                regions_prepared = false;
            else
            {
                pending[pending_count++] = {stack_top + PE_CRT_PAGES * PAGE, image_base, PAGE,
                    Process::WinAPI::PAGE_READWRITE, Process::WinAPI::MEM_PRIVATE};
                pending[pending_count++] = {stack_top + (PE_CRT_PAGES + 1) * PAGE, image_base, PAGE,
                    Process::WinAPI::PAGE_EXECUTE_READ, Process::WinAPI::MEM_PRIVATE};
            }
        }
        if (!regions_prepared)
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not prepare tracked regions.");
        }

        if (!Process::create_user_process(&address_space, user_entry,
                                          initial_stack, &process_id,
                                          Process::UserProcessKind::Application,
                                          user_gs_base, pending, pending_count,
                                          image_base))
        {
            release_image(&address_space, owned_count);
            return launch_error("PE launcher could not create the user process.");
        }
#if !defined(HEARTOS_HOST_TEST)
        Process::set_process_peb_address(process_id, peb_va);
        Process::set_process_exception_metadata(
            process_id, image_base, pe_plan.image_size,
            pe_plan.exception_rva, pe_plan.exception_size);
        Process::register_main_module(
            process_id, absolute_path, image_base, pe_plan.image_size,
            pe_plan.entry, pe_plan.export_rva, pe_plan.export_size,
            stub_base);
#endif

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
