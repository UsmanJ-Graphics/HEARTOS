#pragma once

#include <stddef.h>
#include <stdint.h>
#include "../memory/user_permissions.hpp"

namespace Process
{
namespace PE64
{
    constexpr size_t MAX_SECTIONS = 32;
    constexpr size_t MAX_IMPORT_MODULES = 8;
    /* Each resolved import patches an 8-byte IAT slot inside the PE image's
       writable section while sharing one fixed 4 KiB WinAPI stub page; raising
       this bound to 256 grows only the static `.bss` ImagePlan (~16.5 KiB). */
    constexpr size_t MAX_IMPORTS = 256;
    constexpr size_t MAX_RELOCATIONS = 256;
    constexpr size_t IMPORT_MODULE_NAME_LENGTH = 32;
    constexpr size_t IMPORT_NAME_LENGTH = 64;
    constexpr uint64_t MAX_IMAGE_SIZE = 32ULL * 1024 * 1024;
    constexpr uint64_t LOW_USER_MIN_ADDRESS = 0x400000ULL;
    constexpr uint64_t LOW_USER_MAX_ADDRESS = 0x40000000ULL;
    constexpr uint64_t HIGH_USER_MIN_ADDRESS = 0x100000000ULL;

    enum class Error : uint8_t
    {
        None,
        InvalidArgument,
        TruncatedDosHeader,
        InvalidDosSignature,
        InvalidPEOffset,
        TruncatedPEHeader,
        InvalidPESignature,
        UnsupportedMachine,
        UnsupportedOptionalHeader,
        InvalidHeader,
        TooManySections,
        InvalidSectionTable,
        InvalidSection,
        OverlappingSections,
        InvalidEntryPoint,
        InvalidRelocations,
        UnsupportedRelocation,
        TooManyRelocations,
        TooManyImports,
        InvalidStaticTlsDirectory,
        UnsupportedStaticTls
    };

    struct Section
    {
        uint32_t virtual_address;
        uint32_t virtual_size;
        uint32_t raw_offset;
        uint32_t raw_size;
        uint32_t characteristics;
    };

    struct ImportModule
    {
        char name[IMPORT_MODULE_NAME_LENGTH];
        size_t first_import;
        size_t import_count;
    };

    struct Import
    {
        char name[IMPORT_NAME_LENGTH];
        uint16_t ordinal;
        bool by_ordinal;
        size_t module_index;
        uint64_t iat_rva;
    };

    struct Relocation
    {
        uint32_t target_rva;
        uint8_t type;
    };

    constexpr size_t MAX_STATIC_TLS_CALLBACKS = 64;
    constexpr uint32_t MAX_STATIC_TLS_BYTES = 4096;

    struct StaticTlsPlan
    {
        bool present;
        uint32_t template_rva;
        uint32_t template_size;
        uint32_t zero_fill;
        uint32_t index_rva;
        uint32_t alignment;
        size_t callback_count;
        uint32_t callback_rvas[MAX_STATIC_TLS_CALLBACKS];
    };

    struct ImagePlan
    {
        uint64_t preferred_base;
        uint64_t entry;
        uint32_t image_size;
        uint32_t headers_size;
        uint32_t import_rva;
        uint32_t import_size;
        uint32_t exception_rva;
        uint32_t exception_size;
        uint32_t export_rva;
        uint32_t export_size;
        uint32_t relocation_rva;
        uint32_t relocation_size;
        bool is_dll;
        StaticTlsPlan static_tls;
        size_t section_count;
        Section sections[MAX_SECTIONS];
        size_t import_module_count;
        ImportModule import_modules[MAX_IMPORT_MODULES];
        size_t import_count;
        Import imports[MAX_IMPORTS];
        size_t relocation_count;
        Relocation relocations[MAX_RELOCATIONS];
    };

    /* Read-only view over either one contiguous buffer or noncontiguous 4 KiB
       physical/host pages, keeping bounds checks explicit across page splits. */
    struct FileView
    {
        const uint8_t* contiguous;
        const uint8_t* const* pages;
        size_t page_count;
        size_t page_size;
        size_t total_size;
    };

    inline FileView make_file_view(const uint8_t* bytes, size_t size)
    {
        return FileView{bytes, nullptr, 0, 0, size};
    }

    inline FileView make_paged_file_view(const uint8_t* const* pages,
                                         size_t page_count, size_t page_size,
                                         size_t total_size)
    {
        return FileView{nullptr, pages, page_count, page_size, total_size};
    }

    bool copy_from_file_view(const FileView& view, size_t offset,
                             void* destination, size_t length);

    /* Safely inspects the supported PE32+ x86-64 loader subset. Declared
       static TLS requires explicit opt-in to the bounded fixed-base subset.
       DLL images require explicit allow_dll opt-in. */
    bool inspect(const FileView& view, ImagePlan* plan,
                 Error* error = nullptr, bool allow_static_tls = false,
                 bool allow_dll = false);
    bool inspect(const uint8_t* image, size_t image_size, ImagePlan* plan,
                 Error* error = nullptr, bool allow_static_tls = false,
                 bool allow_dll = false);

    /* Export directory lookup over a validated mapped image (RVA layout).
       Returns true on hit; if forwarded, sets *is_forwarder=true and fills
       forwarder_out ("MOD.Symbol" or "MOD.#ord"). Otherwise sets *export_rva. */
    bool find_export(const uint8_t* mapped_image, size_t mapped_size,
                     uint32_t export_rva, uint32_t export_size,
                     const char* name, uint16_t ordinal, bool by_ordinal,
                     uint32_t* out_rva, bool* is_forwarder,
                     char* forwarder_out, size_t forwarder_capacity);

    /* Builds an in-memory RVA-layout image and applies DIR64 base relocations. */
    bool materialize(const FileView& view, const ImagePlan* plan,
                     uint8_t* mapped_image, size_t mapped_capacity);
    bool materialize(const uint8_t* file, size_t file_size,
                     const ImagePlan* plan, uint8_t* mapped_image,
                     size_t mapped_capacity);
    bool apply_relocations(uint8_t* mapped_image, size_t mapped_size,
                           const ImagePlan* plan, uint64_t load_base);
    bool relocate_value(uint64_t value, uint64_t preferred_base,
                        uint64_t load_base, uint64_t* relocated_value);
    bool bind_imports(uint8_t* mapped_image, size_t mapped_size,
                      const ImagePlan* plan, uint64_t stub_page);
    /* Returns the effective permission union for one image page, rejecting W+X. */
    bool page_permissions(const ImagePlan* plan, uint32_t page_rva,
                          Memory::Virtual::UserPagePermissions* permissions);
}
}
