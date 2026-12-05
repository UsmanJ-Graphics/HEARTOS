#include "kernel/process/pe64.hpp"
#include "kernel/process/winapi_compat.hpp"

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
    uint8_t mapped_image[0x3000];
    void valid_image();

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

    void make_import_image()
    {
        valid_image();
        put32(OPTIONAL_OFFSET + 112 + 8, 0x2100);
        put32(OPTIONAL_OFFSET + 112 + 12, 40);
        const size_t descriptor = 0x500;
        put32(descriptor, 0x2040);       // OriginalFirstThunk
        put32(descriptor + 12, 0x2020);  // DLL name
        put32(descriptor + 16, 0x2050); // FirstThunk / IAT
        std::memcpy(image + 0x420, "KERNEL32.dll", 13);
        put64(0x440, 0x2060);
        put64(0x450, 0x2060);
        put16(0x460, 0); // Hint
        std::memcpy(image + 0x462, "ExitProcess", 12);
    }

    void make_relocated_image()
    {
        valid_image();
        put32(OPTIONAL_OFFSET + 112 + 5 * 8, 0x2080);
        put32(OPTIONAL_OFFSET + 112 + 5 * 8 + 4, 10);
        put64(0x420, 0x140001000ULL);
        put32(0x480, 0x2000); // relocation page RVA
        put32(0x484, 10);     // block header plus one entry
        put16(0x488, 0xA020); // DIR64 at RVA 0x2020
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
    uint64_t relocated_value = 0;
    if (!Process::PE64::relocate_value(0x140001000ULL, 0x140000000ULL,
                                      0x180000000ULL, &relocated_value) ||
        relocated_value != 0x180001000ULL ||
        !Process::PE64::relocate_value(0x180001000ULL, 0x180000000ULL,
                                      0x140000000ULL, &relocated_value) ||
        relocated_value != 0x140001000ULL ||
        Process::PE64::relocate_value(UINT64_MAX, 0, 1, &relocated_value) ||
        Process::PE64::relocate_value(0, 1, 0, &relocated_value) ||
        Process::PE64::relocate_value(1, 1, 1, nullptr))
    {
        std::fputs("FAIL: checked positive and negative DIR64 base deltas\n", stderr);
        return 1;
    }
    valid_image();
    if (!Process::PE64::inspect(image, sizeof(image), &plan, &error) ||
        error != Error::None || plan.preferred_base != 0x140000000ULL ||
        plan.entry != 0x140001000ULL || plan.image_size != 0x3000 ||
        plan.section_count != 2 || plan.sections[1].virtual_address != 0x2000)
    {
        std::fputs("FAIL: inspect valid PE32+ x86-64 image\n", stderr);
        return 1;
    }
    Memory::Virtual::UserPagePermissions page_permissions = 0;
    if (!Process::PE64::page_permissions(&plan, 0, &page_permissions) ||
        page_permissions != Memory::Virtual::USER_PAGE_READ ||
        !Process::PE64::page_permissions(&plan, 0x1000, &page_permissions) ||
        page_permissions != Memory::Virtual::USER_PAGE_READ_EXECUTE ||
        !Process::PE64::page_permissions(&plan, 0x2000, &page_permissions) ||
        page_permissions != Memory::Virtual::USER_PAGE_READ_WRITE ||
        Process::PE64::page_permissions(&plan, 0x3000, &page_permissions))
    {
        std::fputs("FAIL: derive safe PE header/code/data page permissions\n", stderr);
        return 1;
    }
    Process::PE64::ImagePlan overlapping_page_plan = plan;
    overlapping_page_plan.sections[1].virtual_address = 0x1800;
    if (Process::PE64::page_permissions(&overlapping_page_plan, 0x1000,
                                       &page_permissions))
    {
        std::fputs("FAIL: reject a PE page whose overlapping sections create W+X\n",
                   stderr);
        return 1;
    }

    make_relocated_image();
    if (!Process::PE64::inspect(image, sizeof(image), &plan, &error) ||
        plan.relocation_count != 1 ||
        plan.relocations[0].target_rva != 0x2020 ||
        !Process::PE64::materialize(image, sizeof(image), &plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::apply_relocations(mapped_image, sizeof(mapped_image),
                                          &plan, 0x180000000ULL) ||
        (static_cast<uint64_t>(mapped_image[0x2020]) |
         static_cast<uint64_t>(mapped_image[0x2021]) << 8 |
         static_cast<uint64_t>(mapped_image[0x2022]) << 16 |
         static_cast<uint64_t>(mapped_image[0x2023]) << 24 |
         static_cast<uint64_t>(mapped_image[0x2024]) << 32 |
         static_cast<uint64_t>(mapped_image[0x2025]) << 40 |
         static_cast<uint64_t>(mapped_image[0x2026]) << 48 |
         static_cast<uint64_t>(mapped_image[0x2027]) << 56) != 0x180001000ULL)
    {
        std::fputs("FAIL: materialize PE image and apply DIR64 relocation\n", stderr);
        return 1;
    }

    make_import_image();
    if (!Process::PE64::inspect(image, sizeof(image), &plan, &error) ||
        plan.import_module_count != 1 || plan.import_count != 1 ||
        std::strcmp(plan.import_modules[0].name, "KERNEL32.dll") != 0 ||
        std::strcmp(plan.imports[0].name, "ExitProcess") != 0 ||
        plan.imports[0].by_ordinal || plan.imports[0].iat_rva != 0x2050)
    {
        std::fprintf(stderr, "FAIL: inspect named DLL import and IAT location (error=%u modules=%zu imports=%zu)\n",
                     static_cast<unsigned>(error), plan.import_module_count,
                     plan.import_count);
        return 1;
    }

    make_import_image();
    if (!Process::PE64::inspect(image, sizeof(image), &plan, &error) ||
        !Process::PE64::materialize(image, sizeof(image), &plan,
                                    mapped_image, sizeof(mapped_image)))
    {
        std::fputs("FAIL: prepare PE image for import binding\n", stderr);
        return 1;
    }
    uint8_t stub_page[Process::WinAPI::STUB_PAGE_SIZE]{};
    if (!Process::WinAPI::build_stub_page(stub_page, sizeof(stub_page)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &plan, 0x50000000) ||
        (static_cast<uint64_t>(mapped_image[0x2050]) |
         static_cast<uint64_t>(mapped_image[0x2051]) << 8 |
         static_cast<uint64_t>(mapped_image[0x2052]) << 16 |
         static_cast<uint64_t>(mapped_image[0x2053]) << 24 |
         static_cast<uint64_t>(mapped_image[0x2054]) << 32 |
         static_cast<uint64_t>(mapped_image[0x2055]) << 40 |
         static_cast<uint64_t>(mapped_image[0x2056]) << 48 |
         static_cast<uint64_t>(mapped_image[0x2057]) << 56) !=
            0x50000000ULL + Process::WinAPI::EXIT_PROCESS_OFFSET)
    {
        std::fputs("FAIL: resolve KERNEL32 import and patch PE IAT\n", stderr);
        return 1;
    }

    make_import_image();
    std::memcpy(image + 0x462, "CreateFileW", 12);
    if (!Process::PE64::inspect(image, sizeof(image), &plan, &error) ||
        !Process::PE64::materialize(image, sizeof(image), &plan,
                                    mapped_image, sizeof(mapped_image)) ||
        Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                    &plan, 0x50000000))
    {
        std::fputs("FAIL: reject unsupported import while binding IAT\n", stderr);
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
    make_import_image(); put32(0x500 + 12, 0x2FFF);
    if (!rejected("reject import DLL name outside mapped file data", Error::InvalidHeader)) return 1;
    make_import_image(); put32(OPTIONAL_OFFSET + 112 + 12, 20);
    if (!rejected("reject import thunk table without a terminator", Error::InvalidHeader)) return 1;
    make_relocated_image(); put16(0x488, 0x3020);
    if (!rejected("reject unsupported base relocation type", Error::UnsupportedRelocation)) return 1;
    make_relocated_image(); put32(0x484, 9);
    if (!rejected("reject malformed relocation block size", Error::InvalidRelocations)) return 1;

    std::puts("PASS: PE32+ x86-64 imports, image materialization, and DIR64 relocations");
    return 0;
}
