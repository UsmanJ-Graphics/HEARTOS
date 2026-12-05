#pragma once

#include <stddef.h>
#include <stdint.h>
#include "../memory/user_permissions.hpp"

namespace Process
{
namespace ELF64
{
    constexpr size_t MAX_LOAD_SEGMENTS = 8;
    constexpr uint64_t USER_IMAGE_BASE = 0x0000004000000000ULL;
    constexpr uint64_t USER_IMAGE_LIMIT = USER_IMAGE_BASE + 0x00100000ULL;

    enum class Error : uint8_t
    {
        None,
        InvalidArgument,
        TruncatedHeader,
        InvalidMagic,
        UnsupportedFormat,
        InvalidHeader,
        InvalidProgramTable,
        UnsupportedProgramType,
        TooManySegments,
        InvalidSegment,
        SegmentOutOfRange,
        OverlappingSegments,
        EntryNotExecutable
    };

    struct LoadSegment
    {
        uint64_t file_offset;
        uint64_t virtual_address;
        uint64_t file_size;
        uint64_t memory_size;
        uint32_t flags;
    };

    struct ImagePlan
    {
        uint64_t entry;
        size_t segment_count;
        LoadSegment segments[MAX_LOAD_SEGMENTS];
    };

    /* Validates a deliberately small, static x86-64 ET_EXEC subset. */
    bool inspect(const uint8_t* image, size_t image_size, ImagePlan* plan,
                 Error* error = nullptr);
    bool page_permissions(uint32_t segment_flags,
                          Memory::Virtual::UserPagePermissions* permissions);
}
}
