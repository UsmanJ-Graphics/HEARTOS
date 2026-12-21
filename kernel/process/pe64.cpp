#include "pe64.hpp"
#include "winapi_compat.hpp"

namespace
{
    constexpr size_t DOS_HEADER_SIZE = 64;
    constexpr size_t COFF_HEADER_SIZE = 20;
    constexpr size_t PE32_PLUS_FIXED_SIZE = 112;
    constexpr size_t SECTION_HEADER_SIZE = 40;
    constexpr size_t TLS_DIRECTORY_INDEX = 9;
    constexpr uint32_t TLS64_DIRECTORY_SIZE = 40;
    using Process::PE64::MAX_STATIC_TLS_CALLBACKS;
    constexpr uint16_t IMAGE_FILE_MACHINE_AMD64 = 0x8664;
    constexpr uint16_t IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002;
    constexpr uint16_t IMAGE_FILE_DLL = 0x2000;
    constexpr uint16_t IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B;
    constexpr uint32_t IMAGE_SCN_MEM_EXECUTE = 0x20000000;
    constexpr uint32_t IMAGE_SCN_MEM_READ = 0x40000000;
    constexpr uint32_t IMAGE_SCN_MEM_WRITE = 0x80000000;
    constexpr uint64_t USER_CANONICAL_LIMIT = 0x0000800000000000ULL;

    bool is_supported_image_range(uint64_t base, uint64_t size,
                                  uint64_t high_limit)
    {
        if ((base & 0xFFFF) != 0 || size == 0)
            return false;
        if (base >= Process::PE64::LOW_USER_MIN_ADDRESS &&
            base < Process::PE64::LOW_USER_MAX_ADDRESS)
        {
            return size <= Process::PE64::LOW_USER_MAX_ADDRESS - base;
        }
        return base >= Process::PE64::HIGH_USER_MIN_ADDRESS &&
               base < high_limit &&
               size <= high_limit - base;
    }

    uint16_t read_u16(const uint8_t* bytes)
    {
        return static_cast<uint16_t>(bytes[0]) |
               static_cast<uint16_t>(bytes[1]) << 8;
    }

    uint32_t read_u32(const uint8_t* bytes)
    {
        return static_cast<uint32_t>(bytes[0]) |
               static_cast<uint32_t>(bytes[1]) << 8 |
               static_cast<uint32_t>(bytes[2]) << 16 |
               static_cast<uint32_t>(bytes[3]) << 24;
    }

    uint64_t read_u64(const uint8_t* bytes)
    {
        return static_cast<uint64_t>(read_u32(bytes)) |
               static_cast<uint64_t>(read_u32(bytes + 4)) << 32;
    }

    bool view_valid(const Process::PE64::FileView& view)
    {
        if (view.contiguous)
            return view.pages == nullptr;
        if (!view.pages || view.page_size == 0)
            return false;
        if (view.total_size == 0)
            return true;
        const size_t required_pages =
            (view.total_size - 1) / view.page_size + 1;
        return view.page_count >= required_pages;
    }

    bool read_view_u16(const Process::PE64::FileView& view, size_t offset,
                       uint16_t* value)
    {
        uint8_t bytes[2];
        if (!value || !Process::PE64::copy_from_file_view(view, offset, bytes, 2))
            return false;
        *value = read_u16(bytes);
        return true;
    }

    bool read_view_u32(const Process::PE64::FileView& view, size_t offset,
                       uint32_t* value)
    {
        uint8_t bytes[4];
        if (!value || !Process::PE64::copy_from_file_view(view, offset, bytes, 4))
            return false;
        *value = read_u32(bytes);
        return true;
    }

    bool read_view_u64(const Process::PE64::FileView& view, size_t offset,
                       uint64_t* value)
    {
        uint8_t bytes[8];
        if (!value || !Process::PE64::copy_from_file_view(view, offset, bytes, 8))
            return false;
        *value = read_u64(bytes);
        return true;
    }

    bool fail(Process::PE64::Error value, Process::PE64::Error* error)
    {
        if (error)
            *error = value;
        return false;
    }

    bool overlaps(uint64_t a_start, uint64_t a_size,
                  uint64_t b_start, uint64_t b_size)
    {
        return a_start < b_start + b_size && b_start < a_start + a_size;
    }

    bool rva_to_file_offset(size_t image_size,
                            const Process::PE64::ImagePlan& plan,
                            uint32_t rva, size_t length, size_t* offset)
    {
        if (!offset)
            return false;
        if (rva < plan.headers_size && length <= plan.headers_size - rva &&
            rva <= image_size && length <= image_size - rva)
        {
            *offset = rva;
            return true;
        }
        for (size_t i = 0; i < plan.section_count; ++i)
        {
            const Process::PE64::Section& section = plan.sections[i];
            if (rva < section.virtual_address)
                continue;
            const uint32_t delta = rva - section.virtual_address;
            if (delta > section.raw_size || length > section.raw_size - delta ||
                section.raw_offset > image_size ||
                delta > image_size - section.raw_offset ||
                length > image_size - section.raw_offset - delta)
                continue;
            *offset = static_cast<size_t>(section.raw_offset) + delta;
            return true;
        }
        return false;
    }

    // Convert untrusted preferred-image VAs to bounded RVAs; never dereference
    // guest addresses. The entire requested range must be in one mapped section.
    bool tls_range(const Process::PE64::ImagePlan& plan, uint64_t va,
                   uint64_t length, uint32_t flags, uint32_t* rva)
    {
        if (va < plan.preferred_base || length == 0)
            return false;
        const uint64_t relative = va - plan.preferred_base;
        if (relative >= plan.image_size || length > plan.image_size - relative)
            return false;
        for (size_t i = 0; i < plan.section_count; ++i)
        {
            const auto& section = plan.sections[i];
            const uint64_t size = section.virtual_size > section.raw_size
                ? section.virtual_size : section.raw_size;
            if (relative >= section.virtual_address &&
                relative - section.virtual_address < size &&
                length <= size - (relative - section.virtual_address) &&
                (section.characteristics & flags) == flags)
            {
                *rva = static_cast<uint32_t>(relative);
                return true;
            }
        }
        return false;
    }

    // Validate static TLS metadata before considering runtime support.
    // Index may be in BSS; nonempty template and callback vector must be
    // file-backed. The callback vector is limited to 64 entries plus NUL.
    bool validate_static_tls(const Process::PE64::FileView& view,
                             Process::PE64::ImagePlan& plan,
                             size_t directory_offset)
    {
        uint8_t directory[TLS64_DIRECTORY_SIZE];
        if (!Process::PE64::copy_from_file_view(view, directory_offset,
                                               directory, sizeof(directory)))
            return false;
        const uint64_t start = read_u64(directory);
        const uint64_t end = read_u64(directory + 8);
        const uint64_t index = read_u64(directory + 16);
        const uint64_t callbacks = read_u64(directory + 24);
        const uint32_t zero_fill = read_u32(directory + 32);
        const uint32_t characteristics = read_u32(directory + 36);
        if (end < start || end - start > Process::PE64::MAX_IMAGE_SIZE ||
            zero_fill > Process::PE64::MAX_IMAGE_SIZE - (end - start) ||
            (characteristics & ~uint32_t(0x00F00000)) != 0 ||
            (characteristics & 0x00F00000) == 0x00F00000)
            return false;
        uint32_t rva = 0;
        size_t file_offset = 0;
        auto& tls = plan.static_tls;
        tls.present = true;
        tls.template_size = static_cast<uint32_t>(end - start);
        tls.zero_fill = zero_fill;
        const uint32_t alignment_code = (characteristics >> 20) & 15;
        tls.alignment = alignment_code ? (1u << (alignment_code - 1)) : 1;
        if (end != start)
        {
            if (!tls_range(plan, start, end - start, IMAGE_SCN_MEM_READ, &rva) ||
                !rva_to_file_offset(view.total_size, plan, rva,
                                    static_cast<size_t>(end - start), &file_offset))
                return false;
            tls.template_rva = rva;
        }
        else if (start != 0 && (start < plan.preferred_base ||
                 start - plan.preferred_base > plan.image_size))
            return false;
        if ((index & 3) || !tls_range(plan, index, 4, IMAGE_SCN_MEM_WRITE, &rva))
            return false;
        tls.index_rva = rva;
        if (callbacks == 0)
            return true;
        if (callbacks & 7)
            return false;
        for (uint64_t n = 0; n <= MAX_STATIC_TLS_CALLBACKS; ++n)
        {
            if (callbacks > UINT64_MAX - n * 8 ||
                !tls_range(plan, callbacks + n * 8, 8, IMAGE_SCN_MEM_READ, &rva) ||
                !rva_to_file_offset(view.total_size, plan, rva, 8, &file_offset))
                return false;
            uint64_t callback = 0;
            if (!read_view_u64(view, file_offset, &callback))
                return false;
            if (callback == 0)
                return true;
            if (n == MAX_STATIC_TLS_CALLBACKS || !tls_range(plan, callback, 1,
                                       IMAGE_SCN_MEM_EXECUTE, &rva) ||
                !rva_to_file_offset(view.total_size, plan, rva, 1, &file_offset))
                return false;
            tls.callback_rvas[tls.callback_count++] = rva;
        }
        return false;
    }

    bool read_c_string(const Process::PE64::FileView& view,
                       const Process::PE64::ImagePlan& plan, uint32_t rva,
                       char* output, size_t capacity)
    {
        if (!output || capacity == 0)
            return false;
        for (size_t i = 0; i < capacity; ++i)
        {
            if (rva > UINT32_MAX - i)
                return false;
            size_t offset = 0;
            uint8_t byte = 0;
            if (!rva_to_file_offset(view.total_size, plan,
                                    rva + static_cast<uint32_t>(i), 1, &offset) ||
                !Process::PE64::copy_from_file_view(view, offset, &byte, 1))
                return false;
            const char value = static_cast<char>(byte);
            output[i] = value;
            if (value == '\0')
                return i != 0;
        }
        output[capacity - 1] = '\0';
        return false;
    }

    bool parse_imports(const Process::PE64::FileView& view,
                       Process::PE64::ImagePlan* plan,
                       Process::PE64::Error* error)
    {
        if (plan->import_rva == 0)
            return true;
        /* Each IMAGE_IMPORT_DESCRIPTOR is exactly 20 bytes. */
        if (plan->import_size < 20)
            return fail(Process::PE64::Error::InvalidHeader, error);
        /* The PE import-directory size may cover the containing .idata range,
           not just the descriptor array. Scan only the bounded maximum number
           of descriptors and require its null terminator within that range. */
        const size_t directory_descriptors = plan->import_size / 20;
        const size_t descriptor_count =
            directory_descriptors < Process::PE64::MAX_IMPORT_MODULES + 1
                ? directory_descriptors
                : Process::PE64::MAX_IMPORT_MODULES + 1;
        bool terminated = false;
        for (size_t descriptor_index = 0;
             descriptor_index < descriptor_count; ++descriptor_index)
        {
            const uint64_t descriptor_rva64 =
                static_cast<uint64_t>(plan->import_rva) + descriptor_index * 20;
            if (descriptor_rva64 > UINT32_MAX)
                return fail(Process::PE64::Error::InvalidHeader, error);
            size_t descriptor_offset = 0;
            uint8_t descriptor[20];
            if (!rva_to_file_offset(view.total_size, *plan,
                                    static_cast<uint32_t>(descriptor_rva64),
                                    20, &descriptor_offset) ||
                !Process::PE64::copy_from_file_view(view, descriptor_offset,
                                                    descriptor, 20))
                return fail(Process::PE64::Error::InvalidHeader, error);
            const uint32_t original_thunk = read_u32(descriptor);
            const uint32_t name_rva = read_u32(descriptor + 12);
            const uint32_t first_thunk = read_u32(descriptor + 16);
            if (original_thunk == 0 && name_rva == 0 && first_thunk == 0)
            {
                terminated = true;
                break;
            }
            if (name_rva == 0 || first_thunk == 0)
                return fail(Process::PE64::Error::InvalidHeader, error);
            if (plan->import_module_count >= Process::PE64::MAX_IMPORT_MODULES)
                return fail(Process::PE64::Error::TooManyImports, error);

            const size_t module_index = plan->import_module_count++;
            Process::PE64::ImportModule& module =
                plan->import_modules[module_index];
            module.first_import = plan->import_count;
            if (!read_c_string(view, *plan, name_rva,
                               module.name, sizeof(module.name)))
                return fail(Process::PE64::Error::InvalidHeader, error);

            const uint32_t lookup_rva = original_thunk
                ? original_thunk : first_thunk;
            for (size_t thunk_index = 0;
                 thunk_index <= Process::PE64::MAX_IMPORTS;
                 ++thunk_index)
            {
                const uint64_t lookup_rva64 = static_cast<uint64_t>(lookup_rva) +
                                               thunk_index * 8;
                const uint64_t iat_rva64 = static_cast<uint64_t>(first_thunk) +
                                            thunk_index * 8;
                if (lookup_rva64 > UINT32_MAX || iat_rva64 > UINT32_MAX)
                    return fail(Process::PE64::Error::InvalidHeader, error);
                size_t lookup_offset = 0;
                size_t iat_offset = 0;
                uint64_t thunk = 0;
                if (!rva_to_file_offset(view.total_size, *plan,
                                        static_cast<uint32_t>(lookup_rva64),
                                        8, &lookup_offset) ||
                    !rva_to_file_offset(view.total_size, *plan,
                                        static_cast<uint32_t>(iat_rva64),
                                        8, &iat_offset) ||
                    !read_view_u64(view, lookup_offset, &thunk))
                    return fail(Process::PE64::Error::InvalidHeader, error);
                if (thunk == 0)
                {
                    module.import_count = plan->import_count -
                                          module.first_import;
                    if (module.import_count == 0)
                        return fail(Process::PE64::Error::InvalidHeader, error);
                    break;
                }
                if (plan->import_count >= Process::PE64::MAX_IMPORTS)
                    return fail(Process::PE64::Error::TooManyImports, error);
                /* Reject distinct thunks targeting overlapping 8-byte IAT slots
                   so one descriptor cannot overwrite another's bound stub. */
                for (size_t prev = 0; prev < plan->import_count; ++prev)
                {
                    const uint64_t prev_iat = plan->imports[prev].iat_rva;
                    if ((iat_rva64 < prev_iat && prev_iat - iat_rva64 < 8) ||
                        (iat_rva64 >= prev_iat && iat_rva64 - prev_iat < 8))
                        return fail(Process::PE64::Error::InvalidHeader, error);
                }
                Process::PE64::Import& import =
                    plan->imports[plan->import_count++];
                import.module_index = module_index;
                import.iat_rva = iat_rva64;
                import.by_ordinal = (thunk >> 63) != 0;
                if (import.by_ordinal)
                {
                    if ((thunk & 0x7FFFFFFFFFFF0000ULL) != 0)
                        return fail(Process::PE64::Error::InvalidHeader, error);
                    import.ordinal = static_cast<uint16_t>(thunk);
                }
                else
                {
                    if (thunk > UINT32_MAX)
                        return fail(Process::PE64::Error::InvalidHeader, error);
                    size_t hint_offset = 0;
                    if (!rva_to_file_offset(view.total_size, *plan,
                                            static_cast<uint32_t>(thunk), 2,
                                            &hint_offset) ||
                        !read_c_string(view, *plan,
                                       static_cast<uint32_t>(thunk) + 2,
                                       import.name, sizeof(import.name)))
                        return fail(Process::PE64::Error::InvalidHeader, error);
                }
                if (thunk_index == Process::PE64::MAX_IMPORTS)
                    return fail(Process::PE64::Error::TooManyImports, error);
            }
            if (module.import_count == 0)
                return fail(Process::PE64::Error::InvalidHeader, error);
        }
        if (!terminated)
            return fail(Process::PE64::Error::InvalidHeader, error);
        return true;
    }

    bool parse_relocations(const Process::PE64::FileView& view,
                           Process::PE64::ImagePlan* plan,
                           Process::PE64::Error* error)
    {
        if (plan->relocation_rva == 0)
            return true;
        size_t consumed = 0;
        while (consumed < plan->relocation_size)
        {
            if (plan->relocation_size - consumed < 8 ||
                static_cast<uint64_t>(plan->relocation_rva) + consumed > UINT32_MAX)
                return fail(Process::PE64::Error::InvalidRelocations, error);
            size_t block_offset = 0;
            uint8_t block[8];
            if (!rva_to_file_offset(view.total_size, *plan,
                    plan->relocation_rva + static_cast<uint32_t>(consumed),
                    8, &block_offset) ||
                !Process::PE64::copy_from_file_view(view, block_offset, block, 8))
                return fail(Process::PE64::Error::InvalidRelocations, error);
            const uint32_t page_rva = read_u32(block);
            const uint32_t block_size = read_u32(block + 4);
            if ((page_rva & 0xFFF) != 0 || page_rva >= plan->image_size ||
                block_size < 8 || (block_size & 1) != 0 ||
                block_size > plan->relocation_size - consumed)
                return fail(Process::PE64::Error::InvalidRelocations, error);

            const size_t entry_count = (block_size - 8) / 2;
            for (size_t i = 0; i < entry_count; ++i)
            {
                const uint64_t entry_rva64 = static_cast<uint64_t>(
                    plan->relocation_rva) + consumed + 8 + i * 2;
                if (entry_rva64 > UINT32_MAX)
                    return fail(Process::PE64::Error::InvalidRelocations, error);
                size_t entry_offset = 0;
                uint16_t item = 0;
                if (!rva_to_file_offset(view.total_size, *plan,
                        static_cast<uint32_t>(entry_rva64), 2, &entry_offset) ||
                    !read_view_u16(view, entry_offset, &item))
                    return fail(Process::PE64::Error::InvalidRelocations, error);
                const uint8_t type = static_cast<uint8_t>(item >> 12);
                if (type == 0) /* IMAGE_REL_BASED_ABSOLUTE padding */
                    continue;
                if (type != 10) /* IMAGE_REL_BASED_DIR64 */
                    return fail(Process::PE64::Error::UnsupportedRelocation, error);
                if (plan->relocation_count >= Process::PE64::MAX_RELOCATIONS)
                    return fail(Process::PE64::Error::TooManyRelocations, error);
                const uint32_t target = page_rva + (item & 0x0FFF);
                if (target >= plan->image_size || 8 > plan->image_size - target)
                    return fail(Process::PE64::Error::InvalidRelocations, error);
                for (size_t prior = 0; prior < plan->relocation_count; ++prior)
                {
                    if (plan->relocations[prior].target_rva == target)
                        return fail(Process::PE64::Error::InvalidRelocations, error);
                }
                plan->relocations[plan->relocation_count++] = {target, type};
            }
            consumed += block_size;
        }
        return consumed == plan->relocation_size;
    }
}

namespace Process
{
namespace PE64
{
    bool copy_from_file_view(const FileView& view, size_t offset,
                             void* destination, size_t length)
    {
        if (!view_valid(view) || offset > view.total_size ||
            length > view.total_size - offset)
            return false;
        if (length == 0)
            return true;
        if (!destination)
            return false;

        uint8_t* output = static_cast<uint8_t*>(destination);
        if (view.contiguous)
        {
            for (size_t i = 0; i < length; ++i)
                output[i] = view.contiguous[offset + i];
            return true;
        }

        size_t remaining = length;
        size_t cursor = offset;
        while (remaining != 0)
        {
            const size_t page_index = cursor / view.page_size;
            const size_t page_offset = cursor % view.page_size;
            if (page_index >= view.page_count || !view.pages[page_index])
                return false;
            const size_t page_remaining = view.page_size - page_offset;
            const size_t chunk = remaining < page_remaining
                ? remaining : page_remaining;
            const uint8_t* const page = view.pages[page_index];
            for (size_t i = 0; i < chunk; ++i)
                output[i] = page[page_offset + i];
            output += chunk;
            cursor += chunk;
            remaining -= chunk;
        }
        return true;
    }

    bool inspect(const FileView& view, ImagePlan* plan, Error* error,
                 bool allow_static_tls, bool allow_dll)
    {
        if (error)
            *error = Error::None;
        if (!view_valid(view) || !plan)
            return fail(Error::InvalidArgument, error);
        const size_t image_size = view.total_size;
        /* Keep the freestanding kernel parser independent of libc memset. */
        volatile uint8_t* plan_bytes =
            reinterpret_cast<volatile uint8_t*>(plan);
        for (size_t i = 0; i < sizeof(*plan); ++i)
            plan_bytes[i] = 0;
        if (image_size < DOS_HEADER_SIZE)
            return fail(Error::TruncatedDosHeader, error);
        uint8_t dos_magic[2];
        if (!copy_from_file_view(view, 0, dos_magic, 2))
            return fail(Error::InvalidArgument, error);
        if (dos_magic[0] != 'M' || dos_magic[1] != 'Z')
            return fail(Error::InvalidDosSignature, error);

        uint32_t pe_offset = 0;
        if (!read_view_u32(view, 0x3C, &pe_offset))
            return fail(Error::InvalidPEOffset, error);
        if (pe_offset < DOS_HEADER_SIZE || pe_offset > image_size)
            return fail(Error::InvalidPEOffset, error);
        if (image_size - pe_offset < 4 + COFF_HEADER_SIZE)
            return fail(Error::TruncatedPEHeader, error);
        uint32_t pe_signature = 0;
        if (!read_view_u32(view, pe_offset, &pe_signature) ||
            pe_signature != 0x00004550)
            return fail(Error::InvalidPESignature, error);

        uint8_t coff[COFF_HEADER_SIZE];
        if (!copy_from_file_view(view, static_cast<size_t>(pe_offset) + 4,
                                 coff, COFF_HEADER_SIZE))
            return fail(Error::TruncatedPEHeader, error);
        if (read_u16(coff) != IMAGE_FILE_MACHINE_AMD64)
            return fail(Error::UnsupportedMachine, error);
        const uint16_t section_count = read_u16(coff + 2);
        const uint16_t optional_size = read_u16(coff + 16);
        const uint16_t characteristics = read_u16(coff + 18);
        const size_t optional_offset = static_cast<size_t>(pe_offset) + 4 +
                                       COFF_HEADER_SIZE;
        if (optional_size < PE32_PLUS_FIXED_SIZE ||
            optional_offset > image_size ||
            optional_size > image_size - optional_offset)
            return fail(Error::TruncatedPEHeader, error);
        uint8_t optional[PE32_PLUS_FIXED_SIZE];
        if (!copy_from_file_view(view, optional_offset, optional,
                                 PE32_PLUS_FIXED_SIZE))
            return fail(Error::TruncatedPEHeader, error);
        if (read_u16(optional) != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            return fail(Error::UnsupportedOptionalHeader, error);
        if ((characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0 ||
            (!allow_dll && (characteristics & IMAGE_FILE_DLL) != 0))
            return fail(Error::InvalidHeader, error);
        plan->is_dll = (characteristics & IMAGE_FILE_DLL) != 0;
        if (section_count == 0 || section_count > MAX_SECTIONS)
            return fail(Error::TooManySections, error);

        const uint32_t entry_rva = read_u32(optional + 16);
        const uint64_t preferred_base = read_u64(optional + 24);
        const uint32_t section_alignment = read_u32(optional + 32);
        const uint32_t file_alignment = read_u32(optional + 36);
        const uint32_t image_size_field = read_u32(optional + 56);
        const uint32_t headers_size = read_u32(optional + 60);
        const uint32_t directory_count = read_u32(optional + 108);
        if (!is_supported_image_range(preferred_base, image_size_field,
                                      USER_CANONICAL_LIMIT) ||
            section_alignment < 4096 ||
            (section_alignment & (section_alignment - 1)) != 0 ||
            file_alignment == 0 ||
            (file_alignment & (file_alignment - 1)) != 0 ||
            image_size_field > MAX_IMAGE_SIZE ||
            image_size_field % section_alignment != 0 ||
            headers_size == 0 || headers_size > image_size ||
            headers_size > image_size_field ||
            directory_count > (optional_size - PE32_PLUS_FIXED_SIZE) / 8)
            return fail(Error::InvalidHeader, error);

        const size_t section_table = optional_offset + optional_size;
        const size_t table_bytes = static_cast<size_t>(section_count) *
                                   SECTION_HEADER_SIZE;
        if (section_table > image_size || table_bytes > image_size - section_table ||
            section_table + table_bytes > headers_size)
            return fail(Error::InvalidSectionTable, error);

        plan->preferred_base = preferred_base;
        plan->entry = preferred_base + entry_rva;
        plan->image_size = image_size_field;
        plan->headers_size = headers_size;
        if (directory_count > 0)
        {
            if (!read_view_u32(view, optional_offset + PE32_PLUS_FIXED_SIZE,
                               &plan->export_rva) ||
                !read_view_u32(view, optional_offset + PE32_PLUS_FIXED_SIZE + 4,
                               &plan->export_size))
                return fail(Error::TruncatedPEHeader, error);
            if ((plan->export_rva == 0) != (plan->export_size == 0) ||
                (plan->export_rva != 0 &&
                 (plan->export_size < 40 ||
                  plan->export_rva >= image_size_field ||
                  plan->export_size > image_size_field - plan->export_rva)))
                return fail(Error::InvalidHeader, error);
        }
        if (directory_count > 1)
        {
            if (!read_view_u32(view, optional_offset + PE32_PLUS_FIXED_SIZE + 8,
                               &plan->import_rva) ||
                !read_view_u32(view, optional_offset + PE32_PLUS_FIXED_SIZE + 12,
                               &plan->import_size))
                return fail(Error::TruncatedPEHeader, error);
        }
        if (directory_count > 3)
        {
            if (!read_view_u32(view,
                               optional_offset + PE32_PLUS_FIXED_SIZE + 3 * 8,
                               &plan->exception_rva) ||
                !read_view_u32(view,
                               optional_offset + PE32_PLUS_FIXED_SIZE + 3 * 8 + 4,
                               &plan->exception_size))
                return fail(Error::TruncatedPEHeader, error);
            if ((plan->exception_rva == 0) != (plan->exception_size == 0) ||
                (plan->exception_rva != 0 &&
                 (plan->exception_rva >= image_size_field ||
                  plan->exception_size > image_size_field - plan->exception_rva ||
                  (plan->exception_size % 12u) != 0)))
                return fail(Error::InvalidHeader, error);
        }
        if (directory_count > 5)
        {
            if (!read_view_u32(view,
                               optional_offset + PE32_PLUS_FIXED_SIZE + 5 * 8,
                               &plan->relocation_rva) ||
                !read_view_u32(view,
                               optional_offset + PE32_PLUS_FIXED_SIZE + 5 * 8 + 4,
                               &plan->relocation_size))
                return fail(Error::TruncatedPEHeader, error);
        }
        if ((plan->import_rva == 0) != (plan->import_size == 0) ||
            (plan->relocation_rva == 0) != (plan->relocation_size == 0) ||
            (plan->import_rva != 0 &&
             (plan->import_rva >= image_size_field ||
              plan->import_size > image_size_field - plan->import_rva)) ||
            (plan->relocation_rva != 0 &&
             (plan->relocation_rva >= image_size_field ||
              plan->relocation_size > image_size_field - plan->relocation_rva)))
            return fail(Error::InvalidHeader, error);

        bool entry_is_executable = false;
        for (uint16_t i = 0; i < section_count; ++i)
        {
            uint8_t header[SECTION_HEADER_SIZE];
            if (!copy_from_file_view(
                    view, section_table + static_cast<size_t>(i) * SECTION_HEADER_SIZE,
                    header, SECTION_HEADER_SIZE))
                return fail(Error::InvalidSectionTable, error);
            const uint32_t virtual_size = read_u32(header + 8);
            const uint32_t virtual_address = read_u32(header + 12);
            const uint32_t raw_size = read_u32(header + 16);
            const uint32_t raw_offset = read_u32(header + 20);
            const uint32_t flags = read_u32(header + 36);
            const uint32_t mapped_size = virtual_size > raw_size
                ? virtual_size : raw_size;
            if (mapped_size == 0 || virtual_address < headers_size ||
                virtual_address >= image_size_field ||
                mapped_size > image_size_field - virtual_address ||
                (raw_size != 0 &&
                 (raw_offset < headers_size || raw_offset > image_size ||
                  raw_size > image_size - raw_offset)) ||
                ((flags & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE |
                           IMAGE_SCN_MEM_EXECUTE)) == 0) ||
                ((flags & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) ==
                 (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)))
                return fail(Error::InvalidSection, error);
            if ((virtual_address % section_alignment) != 0 ||
                (raw_size != 0 && raw_offset % file_alignment != 0))
                return fail(Error::InvalidSection, error);

            for (size_t prior = 0; prior < plan->section_count; ++prior)
            {
                const Section& section = plan->sections[prior];
                const uint32_t prior_size = section.virtual_size > section.raw_size
                    ? section.virtual_size : section.raw_size;
                const uint64_t prior_page_start =
                    section.virtual_address & ~uint64_t(4095);
                const uint64_t prior_page_end =
                    (static_cast<uint64_t>(section.virtual_address) + prior_size +
                     4095) & ~uint64_t(4095);
                const uint64_t page_start = virtual_address & ~uint64_t(4095);
                const uint64_t page_end =
                    (static_cast<uint64_t>(virtual_address) + mapped_size +
                     4095) & ~uint64_t(4095);
                if (overlaps(page_start, page_end - page_start,
                             prior_page_start, prior_page_end - prior_page_start) ||
                    (raw_size != 0 && section.raw_size != 0 &&
                     overlaps(raw_offset, raw_size, section.raw_offset,
                              section.raw_size)))
                    return fail(Error::OverlappingSections, error);
            }

            Section& section = plan->sections[plan->section_count++];
            section = {virtual_address, virtual_size, raw_offset, raw_size, flags};
            if ((flags & IMAGE_SCN_MEM_EXECUTE) != 0 &&
                entry_rva >= virtual_address &&
                entry_rva - virtual_address < mapped_size)
                entry_is_executable = true;
        }

        if ((!plan->is_dll && entry_rva == 0) ||
            (entry_rva != 0 && (entry_rva >= image_size_field || !entry_is_executable)))
            return fail(Error::InvalidEntryPoint, error);
        /* Dynamic TLS APIs do not initialize an image's static TLS template,
           index/vector or callbacks. Require explicit opt-in before accepting
           the bounded fixed-base subset. Validate the directory envelope
           and bounded inner metadata as file data, never as live pointers. */
        if (directory_count > TLS_DIRECTORY_INDEX)
        {
            const size_t entry = optional_offset + PE32_PLUS_FIXED_SIZE +
                                 TLS_DIRECTORY_INDEX * 8;
            uint32_t tls_rva = 0, tls_size = 0;
            if (!read_view_u32(view, entry, &tls_rva) ||
                !read_view_u32(view, entry + 4, &tls_size))
                return fail(Error::TruncatedPEHeader, error);
            if (tls_rva != 0 || tls_size != 0)
            {
                size_t file_offset = 0;
                if (tls_rva == 0 || tls_size < TLS64_DIRECTORY_SIZE ||
                    tls_rva >= image_size_field ||
                    tls_size > image_size_field - tls_rva ||
                    !rva_to_file_offset(image_size, *plan, tls_rva,
                                        tls_size, &file_offset) ||
                    !validate_static_tls(view, *plan, file_offset))
                    return fail(Error::InvalidStaticTlsDirectory, error);
                const auto& tls = plan->static_tls;
                if (!allow_static_tls || plan->relocation_size != 0 ||
                    tls.alignment > MAX_STATIC_TLS_BYTES ||
                    tls.template_size > MAX_STATIC_TLS_BYTES ||
                    tls.zero_fill > MAX_STATIC_TLS_BYTES - tls.template_size)
                    return fail(Error::UnsupportedStaticTls, error);
            }
        }
        if (!parse_imports(view, plan, error))
            return false;
        if (!parse_relocations(view, plan, error))
            return false;
        return true;
    }

    bool inspect(const uint8_t* image, size_t image_size, ImagePlan* plan,
                 Error* error, bool allow_static_tls, bool allow_dll)
    {
        return inspect(make_file_view(image, image_size), plan, error,
                       allow_static_tls, allow_dll);
    }

    bool find_export(const uint8_t* mapped_image, size_t mapped_size,
                     uint32_t export_rva, uint32_t export_size,
                     const char* name, uint16_t ordinal, bool by_ordinal,
                     uint32_t* out_rva, bool* is_forwarder,
                     char* forwarder_out, size_t forwarder_capacity)
    {
        if (out_rva) *out_rva = 0;
        if (is_forwarder) *is_forwarder = false;
        if (forwarder_out && forwarder_capacity) forwarder_out[0] = '\0';
        if (!mapped_image || export_rva == 0 || export_size < 40 ||
            export_rva >= mapped_size || export_size > mapped_size - export_rva ||
            (!by_ordinal && (!name || !name[0])) || !out_rva || !is_forwarder)
            return false;

        constexpr uint32_t MAX_EXPORTS_SCAN = 4096;
        const uint8_t* dir = mapped_image + export_rva;
        const uint32_t ord_base = read_u32(dir + 16);
        const uint32_t num_funcs = read_u32(dir + 20);
        const uint32_t num_names = read_u32(dir + 24);
        const uint32_t addr_funcs = read_u32(dir + 28);
        const uint32_t addr_names = read_u32(dir + 32);
        const uint32_t addr_ords = read_u32(dir + 36);
        if (num_funcs == 0 || num_funcs > MAX_EXPORTS_SCAN ||
            num_names > MAX_EXPORTS_SCAN ||
            addr_funcs >= mapped_size ||
            static_cast<uint64_t>(num_funcs) * 4 > mapped_size - addr_funcs)
            return false;

        uint32_t func_index = UINT32_MAX;
        if (by_ordinal)
        {
            if (ordinal < ord_base) return false;
            const uint32_t idx = static_cast<uint32_t>(ordinal) - ord_base;
            if (idx >= num_funcs) return false;
            func_index = idx;
        }
        else
        {
            if (num_names == 0 || addr_names >= mapped_size || addr_ords >= mapped_size ||
                static_cast<uint64_t>(num_names) * 4 > mapped_size - addr_names ||
                static_cast<uint64_t>(num_names) * 2 > mapped_size - addr_ords)
                return false;
            for (uint32_t i = 0; i < num_names; ++i)
            {
                const uint32_t nrva = read_u32(mapped_image + addr_names + i * 4);
                if (nrva >= mapped_size) return false;
                size_t j = 0;
                bool match = true;
                while (true)
                {
                    if (nrva + j >= mapped_size || j >= 128) { match = false; break; }
                    const char a = static_cast<char>(mapped_image[nrva + j]);
                    const char b = name[j];
                    if (a != b) { match = false; break; }
                    if (a == '\0') break;
                    ++j;
                }
                if (match)
                {
                    const uint16_t ord_idx = read_u16(mapped_image + addr_ords + i * 2);
                    if (ord_idx >= num_funcs) return false;
                    func_index = ord_idx;
                    break;
                }
            }
        }
        if (func_index == UINT32_MAX) return false;
        const uint32_t rva = read_u32(mapped_image + addr_funcs + func_index * 4);
        if (rva == 0 || rva >= mapped_size) return false;
        if (rva >= export_rva && rva < export_rva + export_size)
        {
            *is_forwarder = true;
            if (forwarder_out && forwarder_capacity > 1)
            {
                size_t k = 0;
                while (k + 1 < forwarder_capacity && rva + k < export_rva + export_size)
                {
                    const char c = static_cast<char>(mapped_image[rva + k]);
                    forwarder_out[k] = c;
                    if (c == '\0') break;
                    ++k;
                }
                forwarder_out[k] = '\0';
            }
            return true;
        }
        *out_rva = rva;
        return true;
    }

    bool page_permissions(const ImagePlan* plan, uint32_t page_rva,
                          Memory::Virtual::UserPagePermissions* permissions)
    {
        constexpr uint32_t PAGE_SIZE = 0x1000;
        if (!plan || !permissions || (page_rva & (PAGE_SIZE - 1)) != 0 ||
            page_rva >= plan->image_size ||
            PAGE_SIZE > plan->image_size - page_rva)
            return false;
        uint8_t result = Memory::Virtual::UserPageRead;
        const uint64_t page_end = static_cast<uint64_t>(page_rva) + PAGE_SIZE;
        for (size_t index = 0; index < plan->section_count; ++index)
        {
            const Section& section = plan->sections[index];
            const uint32_t section_size = section.virtual_size > section.raw_size
                ? section.virtual_size : section.raw_size;
            const uint64_t section_end =
                static_cast<uint64_t>(section.virtual_address) + section_size;
            if (page_rva >= section_end || section.virtual_address >= page_end)
                continue;
            if (section.characteristics & IMAGE_SCN_MEM_WRITE)
                result |= Memory::Virtual::UserPageWrite;
            if (section.characteristics & IMAGE_SCN_MEM_EXECUTE)
                result |= Memory::Virtual::UserPageExecute;
        }
        if (!Memory::Virtual::valid_user_page_permissions(result))
            return false;
        *permissions = result;
        return true;
    }

    bool materialize(const FileView& view, const ImagePlan* plan,
                     uint8_t* mapped_image, size_t mapped_capacity)
    {
        if (!view_valid(view) || !plan || !mapped_image ||
            mapped_capacity < plan->image_size ||
            plan->image_size > MAX_IMAGE_SIZE ||
            plan->headers_size > view.total_size)
            return false;
        for (size_t i = 0; i < plan->image_size; ++i)
            mapped_image[i] = 0;
        if (!copy_from_file_view(view, 0, mapped_image, plan->headers_size))
            return false;
        for (size_t section_index = 0;
             section_index < plan->section_count; ++section_index)
        {
            const Section& section = plan->sections[section_index];
            if (section.raw_size == 0)
                continue;
            if (section.raw_offset > view.total_size ||
                section.raw_size > view.total_size - section.raw_offset ||
                section.virtual_address > plan->image_size ||
                section.raw_size > plan->image_size - section.virtual_address)
                return false;
            if (!copy_from_file_view(view, section.raw_offset,
                                     mapped_image + section.virtual_address,
                                     section.raw_size))
                return false;
        }
        return true;
    }

    bool materialize(const uint8_t* file, size_t file_size,
                     const ImagePlan* plan, uint8_t* mapped_image,
                     size_t mapped_capacity)
    {
        return materialize(make_file_view(file, file_size), plan, mapped_image,
                           mapped_capacity);
    }

    bool relocate_value(uint64_t value, uint64_t preferred_base,
                        uint64_t load_base, uint64_t* relocated_value)
    {
        if (!relocated_value)
            return false;
        if (load_base > preferred_base)
        {
            const uint64_t delta = load_base - preferred_base;
            if (value > UINT64_MAX - delta)
                return false;
            *relocated_value = value + delta;
        }
        else
        {
            const uint64_t delta = preferred_base - load_base;
            if (value < delta)
                return false;
            *relocated_value = value - delta;
        }
        return true;
    }

    bool apply_relocations(uint8_t* mapped_image, size_t mapped_size,
                           const ImagePlan* plan, uint64_t load_base)
    {
        if (!mapped_image || !plan || mapped_size < plan->image_size ||
            !is_supported_image_range(load_base, plan->image_size,
                                      USER_CANONICAL_LIMIT))
            return false;
        if (load_base == plan->preferred_base)
            return true;
        if (plan->relocation_size == 0)
            return false;

        for (size_t i = 0; i < plan->relocation_count; ++i)
        {
            const Relocation& relocation = plan->relocations[i];
            if (relocation.type != 10 || relocation.target_rva > mapped_size ||
                8 > mapped_size - relocation.target_rva)
                return false;
            const uint64_t value = read_u64(mapped_image + relocation.target_rva);
            uint64_t adjusted = 0;
            if (!relocate_value(value, plan->preferred_base, load_base,
                                &adjusted))
                return false;
            for (size_t byte = 0; byte < 8; ++byte)
                mapped_image[relocation.target_rva + byte] =
                    static_cast<uint8_t>(adjusted >> (byte * 8));
        }
        return true;
    }

    bool bind_imports(uint8_t* mapped_image, size_t mapped_size,
                      const ImagePlan* plan, uint64_t stub_page)
    {
        if (!mapped_image || !plan || mapped_size < plan->image_size)
            return false;
        for (size_t i = 0; i < plan->import_count; ++i)
        {
            const Import& import = plan->imports[i];
            if (import.module_index >= plan->import_module_count ||
                import.iat_rva > mapped_size ||
                sizeof(uint64_t) > mapped_size - import.iat_rva)
                return false;

            bool iat_is_writable = false;
            for (size_t section_index = 0;
                 section_index < plan->section_count; ++section_index)
            {
                const Section& section = plan->sections[section_index];
                const uint32_t section_size = section.virtual_size > section.raw_size
                    ? section.virtual_size : section.raw_size;
                if (import.iat_rva >= section.virtual_address &&
                    import.iat_rva - section.virtual_address <= section_size &&
                    sizeof(uint64_t) <= section_size -
                        (import.iat_rva - section.virtual_address) &&
                    (section.characteristics & IMAGE_SCN_MEM_WRITE) != 0)
                {
                    iat_is_writable = true;
                    break;
                }
            }
            if (!iat_is_writable)
                return false;

            uint64_t address = 0;
            if (!WinAPI::resolve_import(plan->import_modules[import.module_index],
                                        import, stub_page, &address))
                return false;
            for (size_t byte = 0; byte < sizeof(address); ++byte)
                mapped_image[import.iat_rva + byte] =
                    static_cast<uint8_t>(address >> (byte * 8));
        }
        return true;
    }
}
}
