#include "kernel/process/elf64.hpp"

#include <cstdio>
#include <cstring>

namespace
{
    constexpr size_t IMAGE_SIZE = 0x3000;
    constexpr size_t PROGRAM_TABLE_OFFSET = 64;
    constexpr size_t PROGRAM_HEADER_SIZE = 56;
    constexpr uint64_t CODE_ADDRESS = Process::ELF64::USER_IMAGE_BASE;
    uint8_t image[IMAGE_SIZE];

    void write_u16(size_t offset, uint16_t value)
    {
        image[offset] = static_cast<uint8_t>(value);
        image[offset + 1] = static_cast<uint8_t>(value >> 8);
    }

    void write_u32(size_t offset, uint32_t value)
    {
        for (size_t byte = 0; byte < 4; ++byte)
            image[offset + byte] = static_cast<uint8_t>(value >> (byte * 8));
    }

    void write_u64(size_t offset, uint64_t value)
    {
        for (size_t byte = 0; byte < 8; ++byte)
            image[offset + byte] = static_cast<uint8_t>(value >> (byte * 8));
    }

    void write_program_header(size_t index, uint32_t type, uint32_t flags,
                              uint64_t file_offset, uint64_t virtual_address,
                              uint64_t file_size, uint64_t memory_size,
                              uint64_t alignment)
    {
        const size_t offset = PROGRAM_TABLE_OFFSET +
                              index * PROGRAM_HEADER_SIZE;
        write_u32(offset, type);
        write_u32(offset + 4, flags);
        write_u64(offset + 8, file_offset);
        write_u64(offset + 16, virtual_address);
        write_u64(offset + 24, virtual_address);
        write_u64(offset + 32, file_size);
        write_u64(offset + 40, memory_size);
        write_u64(offset + 48, alignment);
    }

    void make_valid_image()
    {
        std::memset(image, 0, sizeof(image));
        image[0] = 0x7F;
        image[1] = 'E';
        image[2] = 'L';
        image[3] = 'F';
        image[4] = 2; /* ELFCLASS64 */
        image[5] = 1; /* little endian */
        image[6] = 1; /* ELF version */
        write_u16(16, 2); /* ET_EXEC */
        write_u16(18, 0x3E); /* EM_X86_64 */
        write_u32(20, 1);
        write_u64(24, CODE_ADDRESS + 0x08);
        write_u64(32, PROGRAM_TABLE_OFFSET);
        write_u16(52, 64);
        write_u16(54, PROGRAM_HEADER_SIZE);
        write_u16(56, 2);
        write_program_header(0, 1, 5, 0x1000, CODE_ADDRESS,
                             16, 0x1000, 0x1000);
        write_program_header(1, 1, 6, 0x2000, CODE_ADDRESS + 0x2000,
                             8, 0x2000, 0x1000);
        image[0x1010] = 0xC3;
        image[0x2000] = 0x48;
    }

    bool expect_valid(const char* label)
    {
        Process::ELF64::ImagePlan plan{};
        Process::ELF64::Error error = Process::ELF64::Error::InvalidArgument;
        if (!Process::ELF64::inspect(image, sizeof(image), &plan, &error) ||
            error != Process::ELF64::Error::None || plan.entry != CODE_ADDRESS + 0x08 ||
            plan.segment_count != 2 ||
            plan.segments[0].file_offset != 0x1000 ||
            plan.segments[0].memory_size != 0x1000 ||
            plan.segments[1].virtual_address != CODE_ADDRESS + 0x2000 ||
            plan.segments[1].memory_size != 0x2000)
        {
            std::fprintf(stderr, "FAIL: %s\n", label);
            return false;
        }
        return true;
    }

    bool expect_rejected(const char* label,
                         Process::ELF64::Error expected_error)
    {
        Process::ELF64::ImagePlan plan{};
        Process::ELF64::Error error = Process::ELF64::Error::None;
        if (Process::ELF64::inspect(image, sizeof(image), &plan, &error) ||
            error != expected_error)
        {
            std::fprintf(stderr, "FAIL: %s (error=%u)\n", label,
                         static_cast<unsigned int>(error));
            return false;
        }
        return true;
    }
}

int main()
{
    using Process::ELF64::Error;
    Memory::Virtual::UserPagePermissions permissions = 0;
    if (!Process::ELF64::page_permissions(5, &permissions) ||
        permissions != Memory::Virtual::USER_PAGE_READ_EXECUTE ||
        !Process::ELF64::page_permissions(6, &permissions) ||
        permissions != Memory::Virtual::USER_PAGE_READ_WRITE ||
        Process::ELF64::page_permissions(7, &permissions) ||
        Process::ELF64::page_permissions(2, &permissions))
    {
        std::fputs("FAIL: derive ELF PT_LOAD permissions and reject W+X\n", stderr);
        return 1;
    }
    make_valid_image();
    if (!expect_valid("accept a valid static x86-64 load plan"))
        return 1;

    make_valid_image();
    image[0] = 0;
    if (!expect_rejected("reject invalid ELF magic", Error::InvalidMagic))
        return 1;

    make_valid_image();
    image[4] = 1;
    if (!expect_rejected("reject ELF32", Error::UnsupportedFormat))
        return 1;

    make_valid_image();
    write_u16(16, 3);
    if (!expect_rejected("reject relocatable/dynamic image type",
                         Error::UnsupportedFormat))
        return 1;

    make_valid_image();
    write_u16(18, 3);
    if (!expect_rejected("reject non-x86-64 image", Error::UnsupportedFormat))
        return 1;

    make_valid_image();
    write_u64(32, IMAGE_SIZE);
    if (!expect_rejected("reject truncated program-header table",
                         Error::InvalidProgramTable))
        return 1;

    make_valid_image();
    write_program_header(0, 2, 4, 0, CODE_ADDRESS, 0, 0, 1);
    if (!expect_rejected("reject dynamic linking", Error::UnsupportedProgramType))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 5, IMAGE_SIZE - 4, CODE_ADDRESS,
                         16, 0x1000, 0x1000);
    if (!expect_rejected("reject file range beyond image",
                         Error::SegmentOutOfRange))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 5, 0x1000, CODE_ADDRESS,
                         0x1001, 0x1000, 0x1000);
    if (!expect_rejected("reject filesz larger than memsz",
                         Error::InvalidSegment))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 7, 0x1000, CODE_ADDRESS,
                         16, 0x1000, 0x1000);
    if (!expect_rejected("reject writable executable pages",
                         Error::InvalidSegment))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 2, 0x1000, CODE_ADDRESS,
                         16, 0x1000, 0x1000);
    if (!expect_rejected("reject a segment without read permission",
                         Error::InvalidSegment))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 5, 0x1000, CODE_ADDRESS - 0x1000,
                         16, 0x1000, 0x1000);
    if (!expect_rejected("reject mappings below the user image window",
                         Error::SegmentOutOfRange))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 5, 0x1000,
                         Process::ELF64::USER_IMAGE_LIMIT - 0x1000,
                         16, 0x2000, 0x1000);
    if (!expect_rejected("reject mappings beyond the user image window",
                         Error::SegmentOutOfRange))
        return 1;

    make_valid_image();
    write_program_header(0, 1, 5, 0x1000, CODE_ADDRESS + 1,
                         16, 0x1000, 0x1000);
    if (!expect_rejected("reject unaligned segment mappings",
                         Error::InvalidSegment))
        return 1;

    make_valid_image();
    write_program_header(1, 1, 6, 0x2000, CODE_ADDRESS,
                         8, 0x1000, 0x1000);
    if (!expect_rejected("reject overlapping load pages",
                         Error::OverlappingSegments))
        return 1;

    make_valid_image();
    write_u64(24, CODE_ADDRESS + 0x2000);
    if (!expect_rejected("reject entry point in non-executable segment",
                         Error::EntryNotExecutable))
        return 1;

    make_valid_image();
    write_u64(24, CODE_ADDRESS + 0x800);
    write_program_header(0, 1, 5, 0x1000, CODE_ADDRESS,
                         16, 0x1000, 0x1000);
    if (!expect_rejected("reject entry point in executable segment BSS",
                         Error::EntryNotExecutable))
        return 1;

    Process::ELF64::ImagePlan plan{};
    if (Process::ELF64::inspect(image, 32, &plan))
    {
        std::fputs("FAIL: accept truncated ELF header\n", stderr);
        return 1;
    }

    std::puts("PASS: static ELF64 load-plan validation and malformed-image rejection");
    return 0;
}
