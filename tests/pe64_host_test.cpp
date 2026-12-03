#include "kernel/process/pe64.hpp"

#include <cstdio>
#include <cstring>

namespace
{
    constexpr size_t IMAGE_SIZE = 0x800;
    constexpr size_t PE_OFFSET = 0x80;
    constexpr size_t OPTIONAL_OFFSET = PE_OFFSET + 4 + 20;
    constexpr size_t OPTIONAL_SIZE = 0xF0;
    constexpr size_t SECTION_TABLE = OPTIONAL_OFFSET + OPTIONAL_SIZE;
    uint8_t image[IMAGE_SIZE];

    void put16(size_t offset, uint16_t value)
    {
        image[offset] = static_cast<uint8_t>(value);
        image[offset + 1] = static_cast<uint8_t>(value >> 8);
    }
    void put32(size_t offset, uint32_t value)
    {
        for (size_t i = 0; i < 4; ++i)
            image[offset + i] = static_cast<uint8_t>(value >> (i * 8));
    }
    void put64(size_t offset, uint64_t value)
    {
        put32(offset, static_cast<uint32_t>(value));
        put32(offset + 4, static_cast<uint32_t>(value >> 32));
    }

    void valid_image()
    {
        std::memset(image, 0, sizeof(image));
        image[0] = 'M'; image[1] = 'Z';
        put32(0x3C, PE_OFFSET);
        put32(PE_OFFSET, 0x00004550);
        const size_t coff = PE_OFFSET + 4;
        put16(coff, 0x8664);
        put16(coff + 2, 2);
        put16(coff + 16, OPTIONAL_SIZE);
        put16(coff + 18, 0x0002);
        put16(OPTIONAL_OFFSET, 0x20B);
        put32(OPTIONAL_OFFSET + 16, 0x1000);
        put64(OPTIONAL_OFFSET + 24, 0x140000000ULL);
        put32(OPTIONAL_OFFSET + 32, 0x1000);
        put32(OPTIONAL_OFFSET + 36, 0x200);
        put32(OPTIONAL_OFFSET + 56, 0x3000);
        put32(OPTIONAL_OFFSET + 60, 0x200);
        put32(OPTIONAL_OFFSET + 108, 16);

        const size_t text = SECTION_TABLE;
        put32(text + 8, 0x1000);
        put32(text + 12, 0x1000);
        put32(text + 16, 0x200);
        put32(text + 20, 0x200);
        put32(text + 36, 0x60000020);
        const size_t data = SECTION_TABLE + 40;
        put32(data + 8, 0x1000);
        put32(data + 12, 0x2000);
        put32(data + 16, 0x200);
        put32(data + 20, 0x400);
        put32(data + 36, 0xC0000040);
        image[0x200] = 0xC3;
    }

    bool rejected(const char* label, Process::PE64::Error expected)
    {
        Process::PE64::ImagePlan plan{};
        Process::PE64::Error actual{};
        if (Process::PE64::inspect(image, sizeof(image), &plan, &actual) ||
            actual != expected)
        {
            std::fprintf(stderr, "FAIL: %s (error=%u)\n", label,
                         static_cast<unsigned>(actual));
            return false;
        }
        return true;
    }
}

int main()
{
    using Process::PE64::Error;
    Process::PE64::ImagePlan plan{};
    Process::PE64::Error error{};
    valid_image();
    if (!Process::PE64::inspect(image, sizeof(image), &plan, &error) ||
        error != Error::None || plan.preferred_base != 0x140000000ULL ||
        plan.entry != 0x140001000ULL || plan.image_size != 0x3000 ||
        plan.section_count != 2 || plan.sections[1].virtual_address != 0x2000)
    {
        std::fputs("FAIL: inspect valid PE32+ x86-64 image\n", stderr);
        return 1;
    }

    valid_image(); image[0] = 0;
    if (!rejected("bad DOS signature", Error::InvalidDosSignature)) return 1;
    valid_image(); put16(PE_OFFSET + 4, 0x14C);
    if (!rejected("reject PE32/i386", Error::UnsupportedMachine)) return 1;
    valid_image(); put16(OPTIONAL_OFFSET, 0x10B);
    if (!rejected("reject PE32 optional header", Error::UnsupportedOptionalHeader)) return 1;
    valid_image(); put32(0x3C, 0xFFFFFFF0);
    if (!rejected("reject out-of-file PE header offset", Error::InvalidPEOffset)) return 1;
    valid_image(); put32(OPTIONAL_OFFSET + 56, 0xFFFFFFFF);
    if (!rejected("reject oversized virtual image", Error::InvalidHeader)) return 1;
    valid_image(); put32(SECTION_TABLE + 36, 0x40000040);
    if (!rejected("reject entry outside executable section", Error::InvalidEntryPoint)) return 1;
    valid_image(); put32(SECTION_TABLE + 36, 0xE0000020);
    if (!rejected("reject writable executable section", Error::InvalidSection)) return 1;
    valid_image(); put32(SECTION_TABLE + 40 + 12, 0x1000);
    if (!rejected("reject overlapping virtual sections", Error::OverlappingSections)) return 1;
    valid_image(); put32(SECTION_TABLE + 20, IMAGE_SIZE - 0x100);
    if (!rejected("reject raw section extending past file", Error::InvalidSection)) return 1;

    std::puts("PASS: PE32+ x86-64 header and section validation");
    return 0;
}
