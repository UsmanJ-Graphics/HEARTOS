#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace PE64
{
    constexpr size_t MAX_SECTIONS = 16;
    constexpr uint64_t MAX_IMAGE_SIZE = 32ULL * 1024 * 1024;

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
        InvalidEntryPoint
    };

    struct Section
    {
        uint32_t virtual_address;
        uint32_t virtual_size;
        uint32_t raw_offset;
        uint32_t raw_size;
        uint32_t characteristics;
    };

    struct ImagePlan
    {
        uint64_t preferred_base;
        uint64_t entry;
        uint32_t image_size;
        uint32_t headers_size;
        uint32_t import_rva;
        uint32_t import_size;
        uint32_t relocation_rva;
        uint32_t relocation_size;
        size_t section_count;
        Section sections[MAX_SECTIONS];
    };

    /* Safely inspects PE32+ x86-64 layout. This does not execute Win32 APIs. */
    bool inspect(const uint8_t* image, size_t image_size, ImagePlan* plan,
                 Error* error = nullptr);
}
}
