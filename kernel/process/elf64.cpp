#include "elf64.hpp"

namespace
{
    constexpr uint32_t PT_NULL = 0;
    constexpr uint32_t PT_LOAD = 1;
    constexpr uint32_t PT_DYNAMIC = 2;
    constexpr uint32_t PT_INTERP = 3;
    constexpr uint32_t PT_TLS = 7;
    constexpr uint32_t PF_X = 1;
    constexpr uint32_t PF_W = 2;
    constexpr uint32_t PF_R = 4;
    constexpr uint64_t PAGE_SIZE = 4096;
    constexpr size_t ELF_HEADER_SIZE = 64;
    constexpr size_t PROGRAM_HEADER_SIZE = 56;
    constexpr size_t MAX_PROGRAM_HEADERS = 16;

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

    bool fail(Process::ELF64::Error value, Process::ELF64::Error* error)
    {
        if (error)
            *error = value;
        return false;
    }

    bool is_power_of_two(uint64_t value)
    {
        return value != 0 && (value & (value - 1)) == 0;
    }
}

namespace Process
{
namespace ELF64
{
    bool page_permissions(
        uint32_t segment_flags,
        Memory::Virtual::UserPagePermissions* permissions)
    {
        constexpr uint32_t PF_X_FLAG = 1;
        constexpr uint32_t PF_W_FLAG = 2;
        constexpr uint32_t PF_R_FLAG = 4;
        if (!permissions || (segment_flags & ~(PF_R_FLAG | PF_W_FLAG |
                                                PF_X_FLAG)) != 0 ||
            (segment_flags & PF_R_FLAG) == 0)
            return false;
        uint8_t result = Memory::Virtual::UserPageRead;
        if (segment_flags & PF_W_FLAG)
            result |= Memory::Virtual::UserPageWrite;
        if (segment_flags & PF_X_FLAG)
            result |= Memory::Virtual::UserPageExecute;
        if (!Memory::Virtual::valid_user_page_permissions(result))
            return false;
        *permissions = result;
        return true;
    }

    bool inspect(const uint8_t* image, size_t image_size, ImagePlan* plan,
                 Error* error)
    {
        if (error)
            *error = Error::None;
        if (!image || !plan)
            return fail(Error::InvalidArgument, error);
        *plan = {};
        if (image_size < ELF_HEADER_SIZE)
            return fail(Error::TruncatedHeader, error);
        if (image[0] != 0x7F || image[1] != 'E' || image[2] != 'L' ||
            image[3] != 'F')
        {
            return fail(Error::InvalidMagic, error);
        }
        if (image[4] != 2 || image[5] != 1 || image[6] != 1 ||
            read_u16(image + 16) != 2 || read_u16(image + 18) != 0x3E ||
            read_u32(image + 20) != 1)
        {
            return fail(Error::UnsupportedFormat, error);
        }
        if (read_u16(image + 52) != ELF_HEADER_SIZE ||
            read_u16(image + 54) != PROGRAM_HEADER_SIZE)
        {
            return fail(Error::InvalidHeader, error);
        }

        const uint64_t entry = read_u64(image + 24);
        const uint64_t program_offset = read_u64(image + 32);
        const uint16_t program_count = read_u16(image + 56);
        if (program_count == 0 || program_count > MAX_PROGRAM_HEADERS ||
            program_offset > image_size ||
            program_count > (image_size - program_offset) /
                                PROGRAM_HEADER_SIZE)
        {
            return fail(Error::InvalidProgramTable, error);
        }

        bool entry_is_executable = false;
        for (uint16_t index = 0; index < program_count; ++index)
        {
            const uint8_t* const header = image + program_offset +
                static_cast<uint64_t>(index) * PROGRAM_HEADER_SIZE;
            const uint32_t type = read_u32(header);
            if (type == PT_NULL)
                continue;
            if (type == PT_DYNAMIC || type == PT_INTERP || type == PT_TLS)
                return fail(Error::UnsupportedProgramType, error);
            if (type != PT_LOAD)
                continue;
            if (plan->segment_count >= MAX_LOAD_SEGMENTS)
                return fail(Error::TooManySegments, error);

            const uint32_t flags = read_u32(header + 4);
            const uint64_t file_offset = read_u64(header + 8);
            const uint64_t virtual_address = read_u64(header + 16);
            const uint64_t file_size = read_u64(header + 32);
            const uint64_t memory_size = read_u64(header + 40);
            const uint64_t alignment = read_u64(header + 48);
            if (memory_size == 0 || file_size > memory_size ||
                (flags & ~(PF_R | PF_W | PF_X)) != 0 ||
                (flags & PF_R) == 0 || (flags & (PF_W | PF_X)) == (PF_W | PF_X))
            {
                return fail(Error::InvalidSegment, error);
            }
            if (virtual_address < USER_IMAGE_BASE ||
                virtual_address >= USER_IMAGE_LIMIT ||
                memory_size > USER_IMAGE_LIMIT - virtual_address ||
                (file_size != 0 &&
                 (file_offset > image_size ||
                  file_size > image_size - file_offset)))
            {
                return fail(Error::SegmentOutOfRange, error);
            }
            if ((virtual_address & (PAGE_SIZE - 1)) != 0 ||
                (file_offset & (PAGE_SIZE - 1)) != 0 ||
                (alignment > 1 &&
                 (!is_power_of_two(alignment) ||
                  (virtual_address & (alignment - 1)) !=
                      (file_offset & (alignment - 1)))))
            {
                return fail(Error::InvalidSegment, error);
            }

            const uint64_t page_count =
                memory_size / PAGE_SIZE +
                ((memory_size % PAGE_SIZE) != 0 ? 1 : 0);
            if (page_count > (UINT64_MAX - virtual_address) / PAGE_SIZE)
                return fail(Error::SegmentOutOfRange, error);
            const uint64_t segment_end = virtual_address +
                                         page_count * PAGE_SIZE;
            for (size_t prior = 0; prior < plan->segment_count; ++prior)
            {
                const LoadSegment& segment = plan->segments[prior];
                const uint64_t prior_pages = segment.memory_size / PAGE_SIZE +
                    ((segment.memory_size % PAGE_SIZE) != 0 ? 1 : 0);
                const uint64_t prior_end = segment.virtual_address +
                                           prior_pages * PAGE_SIZE;
                if (virtual_address < prior_end && segment.virtual_address <
                    segment_end)
                {
                    return fail(Error::OverlappingSegments, error);
                }
            }

            LoadSegment& segment = plan->segments[plan->segment_count++];
            segment.file_offset = file_offset;
            segment.virtual_address = virtual_address;
            segment.file_size = file_size;
            segment.memory_size = memory_size;
            segment.flags = flags;
            if ((flags & PF_X) != 0 && entry >= virtual_address &&
                entry < virtual_address + file_size)
            {
                entry_is_executable = true;
            }
        }

        if (plan->segment_count == 0)
            return fail(Error::InvalidProgramTable, error);
        if (!entry_is_executable)
            return fail(Error::EntryNotExecutable, error);
        plan->entry = entry;
        return true;
    }
}
}
