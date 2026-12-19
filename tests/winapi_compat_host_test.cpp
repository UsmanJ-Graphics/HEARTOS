#include "kernel/process/winapi_compat.hpp"
#include "kernel/process/winapi_codepage.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace
{
    bool check_rel32_target(const uint8_t* page, uint32_t branch_offset,
                            uint32_t instruction_size, uint8_t expected_opcode,
                            uint32_t expected_target)
    {
        if (page[branch_offset] != expected_opcode)
            return false;
        const uint32_t disp_offset = branch_offset + instruction_size - 4;
        uint32_t raw = 0;
        for (size_t i = 0; i < 4; ++i)
            raw |= static_cast<uint32_t>(page[disp_offset + i]) << (i * 8);
        const int32_t disp = static_cast<int32_t>(raw);
        const int64_t target = static_cast<int64_t>(branch_offset) +
            static_cast<int64_t>(instruction_size) + static_cast<int64_t>(disp);
        return target == static_cast<int64_t>(expected_target);
    }

    bool check_rel8_target(const uint8_t* page, uint32_t branch_offset,
                           uint8_t expected_opcode, uint32_t expected_target)
    {
        if (page[branch_offset] != expected_opcode)
            return false;
        const int8_t displacement =
            static_cast<int8_t>(page[branch_offset + 1]);
        return static_cast<int64_t>(branch_offset + 2) + displacement ==
               static_cast<int64_t>(expected_target);
    }

    bool check_command_line(const char* module_path, const char* arguments,
                            const std::string& expected, bool should_build)
    {
        uint8_t page[Process::WinAPI::STUB_PAGE_SIZE];
        const bool built = Process::WinAPI::build_command_line_page(
            page, sizeof(page), module_path, arguments);
        if (built != should_build)
            return false;
        if (!built)
            return true;
        if (std::strcmp(reinterpret_cast<const char*>(page),
                        expected.c_str()) != 0)
            return false;
        const size_t length = expected.size();
        if (page[length] != 0)
            return false;
        for (size_t index = 0; index <= length; ++index)
        {
            const size_t wide =
                Process::WinAPI::COMMAND_LINE_WIDE_OFFSET + index * 2;
            if (page[wide] != static_cast<uint8_t>(expected[index]) ||
                page[wide + 1] != 0)
                return false;
        }
        return true;
    }
}

namespace
{
    struct MockMemory
    {
        static constexpr size_t SIZE = 65536;
        uint8_t data[SIZE]{};
        bool fail_read = false;
        bool fail_write = false;
        bool fail_writable = false;

        static bool in_range(uint64_t address, size_t length)
        {
            return address <= SIZE && length <= SIZE - address;
        }

        static bool read(void* context, void* destination, uint64_t source,
                         size_t length)
        {
            MockMemory* const memory = static_cast<MockMemory*>(context);
            if (memory->fail_read || !in_range(source, length))
                return false;
            std::memcpy(destination, memory->data + source, length);
            return true;
        }

        static bool write(void* context, uint64_t destination,
                          const void* source, size_t length)
        {
            MockMemory* const memory = static_cast<MockMemory*>(context);
            if (memory->fail_write || !in_range(destination, length))
                return false;
            std::memcpy(memory->data + destination, source, length);
            return true;
        }

        static bool writable(void* context, uint64_t destination,
                             size_t length)
        {
            MockMemory* const memory = static_cast<MockMemory*>(context);
            return !memory->fail_writable && in_range(destination, length);
        }

        Process::WinAPI::CodePage::GuestAccess access()
        {
            return {read, write, writable, this};
        }

        void put(uint64_t address, const void* source, size_t length)
        {
            std::memcpy(data + address, source, length);
        }

        uint16_t unit(uint64_t address) const
        {
            uint16_t value = 0;
            std::memcpy(&value, data + address, sizeof(value));
            return value;
        }
    };

    bool codepage_check(bool condition, const char* expression, int line)
    {
        if (condition)
            return true;
        std::fprintf(stderr, "FAIL: codepage %s (line %d)\n", expression,
                     line);
        return false;
    }

#define CODEPAGE_CHECK(expression) \
    do { if (!codepage_check((expression), #expression, __LINE__)) return false; } while (0)

    bool run_codepage_tests()
    {
        namespace CP = Process::WinAPI::CodePage;
        MockMemory memory;
        CP::Scratch scratch{};
        CP::GuestAccess access = memory.access();

        const uint8_t utf8[] = {0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC,
                                0xF0, 0x9F, 0x98, 0x80};
        memory.put(0x1000, utf8, sizeof(utf8));
        CP::CallResult result = CP::multi_byte_to_wide(
            access, scratch, CP::CP_UTF8, 0, 0x1000,
            static_cast<int32_t>(sizeof(utf8)), 0x2000, 8);
        CODEPAGE_CHECK(result.error == 0 && result.count == 5);
        CODEPAGE_CHECK(memory.unit(0x2000) == 0x0041);
        CODEPAGE_CHECK(memory.unit(0x2002) == 0x00E9);
        CODEPAGE_CHECK(memory.unit(0x2004) == 0x20AC);
        CODEPAGE_CHECK(memory.unit(0x2006) == 0xD83D);
        CODEPAGE_CHECK(memory.unit(0x2008) == 0xDE00);

        result = CP::multi_byte_to_wide(
            access, scratch, CP::CP_UTF8, 0, 0x1000,
            static_cast<int32_t>(sizeof(utf8)), 0, 0);
        CODEPAGE_CHECK(result.error == 0 && result.count == 5);

        uint8_t terminated[sizeof(utf8) + 1]{};
        std::memcpy(terminated, utf8, sizeof(utf8));
        memory.put(0x1100, terminated, sizeof(terminated));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1100, -1, 0x2100, 8);
        CODEPAGE_CHECK(result.error == 0 && result.count == 6);
        CODEPAGE_CHECK(memory.unit(0x210A) == 0);

        const uint16_t sentinel = 0x5A5A;
        memory.put(0x2200, &sentinel, sizeof(sentinel));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, 10, 0x2200, 4);
        CODEPAGE_CHECK(result.error == CP::ERROR_INSUFFICIENT_BUFFER &&
                       result.count == 0);
        CODEPAGE_CHECK(memory.unit(0x2200) == sentinel);

        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, 10, 0x70000, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS && result.count == 0);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0, 10, 0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, 10, 0, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, 10, 0x2200, -1);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, 0, 0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, -2, 0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x1000, 4097, 0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, 932, 0, 0x1000, 10,
                                        0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0x10,
                                        0x1000, 10, 0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_FLAGS);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP1252,
                                        CP::MB_ERR_INVALID_CHARS, 0x1000, 10,
                                        0x2200, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_FLAGS);

        const uint8_t malformed[] = {0xC3, 0x28};
        memory.put(0x3000, malformed, sizeof(malformed));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8,
                                        CP::MB_ERR_INVALID_CHARS, 0x3000, 2,
                                        0x3100, 4);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION &&
                       result.count == 0);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x3000, 2, 0x3100, 4);
        CODEPAGE_CHECK(result.error == 0 && result.count == 2);
        CODEPAGE_CHECK(memory.unit(0x3100) == 0xFFFD);
        CODEPAGE_CHECK(memory.unit(0x3102) == 0x0028);

        const uint8_t overlong[] = {0xC0, 0xAF};
        memory.put(0x3200, overlong, sizeof(overlong));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8,
                                        CP::MB_ERR_INVALID_CHARS, 0x3200, 2,
                                        0x3300, 4);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x3200, 2, 0x3300, 4);
        CODEPAGE_CHECK(result.error == 0 && result.count == 2);

        const uint8_t surrogate[] = {0xED, 0xA0, 0x80};
        memory.put(0x3400, surrogate, sizeof(surrogate));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8,
                                        CP::MB_ERR_INVALID_CHARS, 0x3400, 3,
                                        0x3500, 4);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);

        const uint8_t too_high[] = {0xF4, 0x90, 0x80, 0x80};
        memory.put(0x3600, too_high, sizeof(too_high));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8,
                                        CP::MB_ERR_INVALID_CHARS, 0x3600, 4,
                                        0x3700, 4);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);

        const uint8_t truncated[] = {0xE2, 0x82};
        memory.put(0x3800, truncated, sizeof(truncated));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8,
                                        CP::MB_ERR_INVALID_CHARS, 0x3800, 2,
                                        0x3900, 4);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x3800, 2, 0x3900, 4);
        CODEPAGE_CHECK(result.error == 0 && result.count == 2);

        const uint8_t max_code_point[] = {0xF4, 0x8F, 0xBF, 0xBF};
        memory.put(0x3A00, max_code_point, sizeof(max_code_point));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x3A00, 4, 0x3B00, 4);
        CODEPAGE_CHECK(result.error == 0 && result.count == 2);
        CODEPAGE_CHECK(memory.unit(0x3B00) == 0xDBFF);
        CODEPAGE_CHECK(memory.unit(0x3B02) == 0xDFFF);

        const uint8_t lowest_supplementary[] = {0xF0, 0x90, 0x80, 0x80};
        memory.put(0x3C00, lowest_supplementary,
                   sizeof(lowest_supplementary));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x3C00, 4, 0x3D00, 4);
        CODEPAGE_CHECK(result.error == 0 && result.count == 2);
        CODEPAGE_CHECK(memory.unit(0x3D00) == 0xD800);
        CODEPAGE_CHECK(memory.unit(0x3D02) == 0xDC00);

        const uint16_t wide_utf8[] = {0x0041, 0x00E9, 0x20AC, 0xD83D, 0xDE00};
        memory.put(0x4000, wide_utf8, sizeof(wide_utf8));
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == 0 && result.count == 10);
        CODEPAGE_CHECK(std::memcmp(memory.data + 0x4100, utf8,
                                   sizeof(utf8)) == 0);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0, 0, 0, 0);
        CODEPAGE_CHECK(result.error == 0 && result.count == 10);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, 9, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INSUFFICIENT_BUFFER &&
                       result.count == 0);

        uint16_t wide_terminated[6]{};
        std::memcpy(wide_terminated, wide_utf8, sizeof(wide_utf8));
        memory.put(0x4200, wide_terminated, sizeof(wide_terminated));
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4200, -1, 0x4300, 16, 0, 0);
        CODEPAGE_CHECK(result.error == 0 && result.count == 11);
        CODEPAGE_CHECK(memory.data[0x4300 + 10] == 0);

        const uint16_t unpaired_high[] = {0xD800};
        memory.put(0x4400, unpaired_high, sizeof(unpaired_high));
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8,
                                        CP::WC_ERR_INVALID_CHARS, 0x4400, 1,
                                        0x4500, 8, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4400, 1, 0x4500, 8, 0, 0);
        CODEPAGE_CHECK(result.error == 0 && result.count == 3);
        CODEPAGE_CHECK(memory.data[0x4500] == 0xEF &&
                       memory.data[0x4501] == 0xBF &&
                       memory.data[0x4502] == 0xBD);

        const uint16_t unpaired_low[] = {0xDC00};
        memory.put(0x4600, unpaired_low, sizeof(unpaired_low));
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8,
                                        CP::WC_ERR_INVALID_CHARS, 0x4600, 1,
                                        0x4700, 8, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);

        const uint16_t high_then_ascii[] = {0xD800, 0x0041};
        memory.put(0x4800, high_then_ascii, sizeof(high_then_ascii));
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8,
                                        CP::WC_ERR_INVALID_CHARS, 0x4800, 2,
                                        0x4900, 8, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NO_UNICODE_TRANSLATION);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4800, 2, 0x4900, 8, 0, 0);
        CODEPAGE_CHECK(result.error == 0 && result.count == 4);
        CODEPAGE_CHECK(memory.data[0x4903] == 0x41);

        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8,
                                        CP::WC_NO_BEST_FIT_CHARS, 0x4000, 5,
                                        0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_FLAGS);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252,
                                        CP::WC_ERR_INVALID_CHARS, 0x4000, 5,
                                        0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_FLAGS);
        result = CP::wide_to_multi_byte(access, scratch, 932, 0, 0x4000, 5,
                                        0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0, 5, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 0, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, -1, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_INVALID_PARAMETER);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x70000, 5, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x70000, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, 16, 0, 0x70000);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);

        memory.fail_writable = true;
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        memory.fail_writable = false;
        memory.fail_write = true;
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        memory.fail_write = false;
        memory.fail_read = true;
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0x4000, 5, 0x4100, 16, 0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        memory.fail_read = false;

        const uint8_t cp1252_high_bytes[] = {0x80, 0x81, 0x8D, 0x8F, 0x90,
                                             0x9D, 0xA0, 0xFF};
        memory.put(0x5000, cp1252_high_bytes, sizeof(cp1252_high_bytes));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP1252, 0,
                                        0x5000, 8, 0x5100, 8);
        CODEPAGE_CHECK(result.error == 0 && result.count == 8);
        const uint16_t cp1252_expected[] = {0x20AC, 0x0081, 0x008D, 0x008F,
                                            0x0090, 0x009D, 0x00A0, 0x00FF};
        for (size_t index = 0; index < 8; ++index)
            CODEPAGE_CHECK(memory.unit(0x5100 + index * 2) ==
                           cp1252_expected[index]);

        const uint16_t cp1252_wide[] = {0x20AC, 0x0081, 0x00E9, 0x0100};
        memory.put(0x5200, cp1252_wide, sizeof(cp1252_wide));
        uint32_t used = 0xFFFFFFFFu;
        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252, 0,
                                        0x5200, 4, 0x5300, 8, 0, 0x5400);
        CODEPAGE_CHECK(result.error == 0 && result.count == 4);
        CODEPAGE_CHECK(memory.data[0x5300] == 0x80);
        CODEPAGE_CHECK(memory.data[0x5301] == 0x81);
        CODEPAGE_CHECK(memory.data[0x5302] == 0xE9);
        CODEPAGE_CHECK(memory.data[0x5303] == 0x3F);
        std::memcpy(&used, memory.data + 0x5400, sizeof(used));
        CODEPAGE_CHECK(used == 1);

        const uint8_t custom_default = 0x5F;
        memory.put(0x5500, &custom_default, sizeof(custom_default));
        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252, 0,
                                        0x5200, 4, 0x5300, 8, 0x5500, 0x5400);
        CODEPAGE_CHECK(result.error == 0 && memory.data[0x5303] == 0x5F);

        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252, 0,
                                        0x5200, 4, 0, 0, 0, 0x5400);
        CODEPAGE_CHECK(result.error == 0 && result.count == 4);
        std::memcpy(&used, memory.data + 0x5400, sizeof(used));
        CODEPAGE_CHECK(used == 1);

        const uint16_t cp1252_supplementary[] = {0xD83D, 0xDE00};
        memory.put(0x5600, cp1252_supplementary,
                   sizeof(cp1252_supplementary));
        used = 0;
        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252, 0,
                                        0x5600, 2, 0x5700, 4, 0, 0x5800);
        CODEPAGE_CHECK(result.error == 0 && result.count == 1);
        CODEPAGE_CHECK(memory.data[0x5700] == 0x3F);
        std::memcpy(&used, memory.data + 0x5800, sizeof(used));
        CODEPAGE_CHECK(used == 1);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252, 0,
                                        0x5600, 2, 0x5700, 4, 0, 0x5800);
        std::memcpy(&used, memory.data + 0x5800, sizeof(used));
        CODEPAGE_CHECK(result.count == 1 && used == 1);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP1252,
                                        CP::WC_NO_BEST_FIT_CHARS, 0x5600, 2,
                                        0x5700, 4, 0, 0x5800);
        CODEPAGE_CHECK(result.error == 0 && result.count == 1);

        for (uint16_t value = 0; value <= 0xFF; ++value)
        {
            const uint8_t byte = static_cast<uint8_t>(value);
            memory.put(0x6000, &byte, sizeof(byte));
            result = CP::multi_byte_to_wide(access, scratch, CP::CP1252, 0,
                                            0x6000, 1, 0x6100, 1);
            CODEPAGE_CHECK(result.error == 0 && result.count == 1);
            used = 0xFFFFFFFFu;
            result = CP::wide_to_multi_byte(access, scratch, CP::CP1252, 0,
                                            0x6100, 1, 0x6200, 1, 0, 0x6300);
            CODEPAGE_CHECK(result.error == 0 && result.count == 1);
            CODEPAGE_CHECK(memory.data[0x6200] == byte);
            std::memcpy(&used, memory.data + 0x6300, sizeof(used));
            CODEPAGE_CHECK(used == 0);
        }

        uint8_t ascii_limit[4096];
        std::memset(ascii_limit, 'A', sizeof(ascii_limit));
        memory.put(0x6400, ascii_limit, sizeof(ascii_limit));
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0xFFFFFFFFFFFFFFFEull, -1, 0x6500, 8);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        result = CP::wide_to_multi_byte(access, scratch, CP::CP_UTF8, 0,
                                        0xFFFFFFFFFFFFFFFEull, -1, 0x6500, 16,
                                        0, 0);
        CODEPAGE_CHECK(result.error == CP::ERROR_NOACCESS);
        result = CP::multi_byte_to_wide(access, scratch, CP::CP_UTF8, 0,
                                        0x6400, 4096, 0x6500, 4096);
        CODEPAGE_CHECK(result.error == 0 && result.count == 4096);

        return true;
    }
}

int main()
{
    if (!run_codepage_tests())
        return 1;
    {
        using namespace Process::WinAPI;
        Process::PE64::ImportModule crt{};
        Process::PE64::Import symbol{};
        std::strcpy(symbol.name, "isspace");
        uint64_t address = 0;
        Error error{};
        std::strcpy(crt.name, "msvcrt.dll");
        if (!resolve_import(crt, symbol, 0x50000000, &address, &error) ||
            address != 0x50000000 + CRT_ISSPACE_OFFSET || error != Error::None ||
            !resolve_export("MSVCRT.dll", "isspace",
                                    0x50000000, &address, &error) ||
            address != 0x50000000 + CRT_ISSPACE_OFFSET)
            return std::fputs("FAIL: MSVCRT isspace resolver\n", stderr), 1;
        for (const char* name : {"KERNEL32.dll", "KERNELBASE.dll", "UCRTBASE.dll",
                                 "api-ms-win-crt-string-l1-1-0"})
        {
            std::strcpy(crt.name, name);
            if (resolve_import(crt, symbol, 0x50000000, &address, &error) ||
                error != Error::UnsupportedImport ||
                resolve_export(name, "isspace", 0x50000000, &address, &error) ||
                error != Error::UnsupportedImport)
                return std::fputs("FAIL: isspace wrong DLL\n", stderr), 1;
        }
        std::strcpy(crt.name, "MSVCRT.dll");
        symbol.by_ordinal = true;
        if (resolve_import(crt, symbol, 0x50000000, &address, &error) ||
            error != Error::UnsupportedOrdinal)
            return std::fputs("FAIL: isspace ordinal\n", stderr), 1;
        uint8_t page[STUB_PAGE_SIZE]{};
        const uint8_t expected[] = {0x31,0xC0,0x8D,0x51,0xF7,0x83,0xFA,0x04,
            0x0F,0x96,0xC0,0x83,0xF9,0x20,0x0F,0x94,0xC2,0x08,0xD0,
            0xC1,0xE0,0x03,0xC3};
        if (CRT_ISSPACE_OFFSET != 0x9A0 ||
            !build_stub_page(page, sizeof(page)) ||
            std::memcmp(page + CRT_ISSPACE_OFFSET, expected, sizeof(expected)) ||
            CRT_ISSPACE_OFFSET + sizeof(expected) > CRT_MALLOC_OFFSET)
            return std::fputs("FAIL: isspace stub layout\n", stderr), 1;
        std::puts("PASS: bounded MSVCRT isspace import and Win64 stub layout");
        const struct { const char* name; uint32_t offset; } locale[] = {
            {"strcoll", CRT_STRCMP_OFFSET}, {"wcscoll", CRT_WCSCOLL_OFFSET},
            {"strxfrm", CRT_STRXFRM_OFFSET}, {"wcsxfrm", CRT_WCSXFRM_OFFSET},
            {"towlower", CRT_TOWLOWER_OFFSET}, {"towupper", CRT_TOWUPPER_OFFSET},
            {"_initterm", CRT_INITTERM_OFFSET},
            {"setlocale", CRT_SETLOCALE_OFFSET}, {"localeconv", CRT_LOCALECONV_OFFSET},
            {"fopen", CRT_FOPEN_OFFSET},
            {"fclose", CRT_FCLOSE_OFFSET},
            {"fread", CRT_FREAD_OFFSET},
            {"fgetpos", CRT_FGETPOS_OFFSET},
            {"fsetpos", CRT_FSETPOS_OFFSET},
            {"fseek", CRT_FSEEK_OFFSET},
            {"ftell", CRT_FTELL_OFFSET},
            {"rewind", CRT_REWIND_OFFSET},
            {"feof", CRT_FEOF_OFFSET},
            {"ferror", CRT_FERROR_OFFSET},
            {"clearerr", CRT_CLEARERR_OFFSET},
        };
        for (const auto& item : locale)
        {
            std::strcpy(crt.name, "MSVCRT.dll");
            std::strcpy(symbol.name, item.name);
            symbol.by_ordinal = false;
            if (!resolve_import(crt, symbol, 0x50000000, &address, &error) ||
                address != 0x50000000 + item.offset ||
                !resolve_export("MSVCRT.dll", item.name, 0x50000000, &address, &error) ||
                address != 0x50000000 + item.offset)
                return std::fputs("FAIL: CRT static/dynamic resolution\n", stderr), 1;
            // The fixed import-module field holds at most 31 characters plus NUL.
            // Exercise a representable API-set name through both paths, and
            // the full overlong name only through the bounded string resolver.
            for (const char* name : {"KERNEL32.dll", "UCRTBASE.dll", "api-ms-win-crt-string-l1-1-0"})
            {
                const size_t length = std::strlen(name);
                if (length >= sizeof(crt.name))
                    return std::fputs("FAIL: C-locale test module name too long\n", stderr), 1;
                std::memcpy(crt.name, name, length + 1);
                if (resolve_import(crt, symbol, 0x50000000, &address, &error) ||
                    error != Error::UnsupportedImport ||
                    resolve_export(name, item.name, 0x50000000, &address, &error) ||
                    error != Error::UnsupportedImport)
                    return std::fputs("FAIL: CRT wrong DLL\n", stderr), 1;
            }
            constexpr char overlong_module[] = "api-ms-win-crt-string-l1-1-0.dll";
            static_assert(sizeof(overlong_module) == sizeof(crt.name) + 1,
                          "test must cover the first unrepresentable name length");
            if (resolve_export(overlong_module, item.name, 0x50000000, &address, &error) ||
                error != Error::UnsupportedModule)
                return std::fputs("FAIL: C-locale overlong DLL\n", stderr), 1;
        }
        std::puts("PASS: C-locale, _initterm and file-stream static/dynamic resolution");
    }
    Process::PE64::ImportModule module{};
    Process::PE64::Import import{};
    std::memcpy(module.name, "KERNEL32.DLL", 13);
    std::memcpy(import.name, "WriteFile", 10);
    uint64_t address = 0;
    Process::WinAPI::Error error{};
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::WRITE_FILE_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve supported case-insensitive KERNEL32 import\n", stderr);
        return 1;
    }

    std::strcpy(import.name, "GetStartupInfoA");
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 +
            Process::WinAPI::GET_STARTUP_INFO_A_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve KERNEL32 GetStartupInfoA\n", stderr);
        return 1;
    }
    Process::PE64::ImportModule kernelbase{};
    std::strcpy(kernelbase.name, "KERNELBASE.dll");
    if (Process::WinAPI::resolve_import(kernelbase, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject non-KERNEL32 GetStartupInfoA\n", stderr);
        return 1;
    }
    Process::PE64::ImportModule apiset{};
    /* PE64::ImportModule names are capped at 31 bytes plus NUL. Keep this
       API-set-prefixed fixture within that bound instead of overflowing it. */
    std::strcpy(apiset.name, "api-ms-win-core-processthreads");
    if (Process::WinAPI::resolve_import(apiset, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject API-set GetStartupInfoA\n", stderr);
        return 1;
    }

    const struct ThreadQueryImport
    {
        const char* name;
        uint32_t offset;
    } thread_query_imports[] = {
        {"GetCurrentThread", Process::WinAPI::GET_CURRENT_THREAD_OFFSET},
        {"GetThreadPriority", Process::WinAPI::GET_THREAD_PRIORITY_OFFSET},
        {"GetProcessAffinityMask",
         Process::WinAPI::GET_PROCESS_AFFINITY_MASK_OFFSET},
        {"SetProcessAffinityMask",
         Process::WinAPI::SET_PROCESS_AFFINITY_MASK_OFFSET},
    };
    for (const ThreadQueryImport& entry : thread_query_imports)
    {
        std::memset(import.name, 0, sizeof(import.name));
        std::strcpy(import.name, entry.name);
        if (!Process::WinAPI::resolve_import(
                module, import, 0x50000000, &address, &error) ||
            address != 0x50000000 + entry.offset ||
            error != Process::WinAPI::Error::None)
        {
            std::fprintf(stderr, "FAIL: resolve KERNEL32 %s\n", entry.name);
            return 1;
        }
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::strcpy(import.name, "IsDBCSLeadByteEx");
    std::strcpy(module.name, "KERNEL32.dll");
    if (!Process::WinAPI::resolve_import(
            module, import, 0x50000000, &address, &error) ||
        address != 0x50000000 +
                       Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve KERNEL32 IsDBCSLeadByteEx\n", stderr);
        return 1;
    }
    for (const char* unsupported_module : {
             "KERNELBASE.dll", "api-ms-win-core-nls-l1-1-0.dll",
             "MSVCRT.dll"})
    {
        std::memset(module.name, 0, sizeof(module.name));
        std::strcpy(module.name, unsupported_module);
        if (Process::WinAPI::resolve_import(
                module, import, 0x50000000, &address, &error) ||
            error != Process::WinAPI::Error::UnsupportedImport)
        {
            std::fprintf(stderr,
                "FAIL: reject IsDBCSLeadByteEx from %s\n",
                unsupported_module);
            return 1;
        }
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::strcpy(import.name, "SetProcessAffinityMask");
    for (const char* unsupported_module : {
             "KERNELBASE.dll", "api-ms-win-core-proc",
             "MSVCRT.dll"})
    {
        std::memset(module.name, 0, sizeof(module.name));
        std::strcpy(module.name, unsupported_module);
        if (Process::WinAPI::resolve_import(
                module, import, 0x50000000, &address, &error) ||
            error != Process::WinAPI::Error::UnsupportedImport)
        {
            std::fprintf(stderr,
                "FAIL: reject SetProcessAffinityMask from %s\n",
                unsupported_module);
            return 1;
        }
    }
    std::memset(module.name, 0, sizeof(module.name));
    std::strcpy(module.name, "KERNEL32.dll");
    const struct HandleInformationImport
    {
        const char* name;
        uint32_t offset;
    } handle_information_imports[] = {
        {"GetHandleInformation",
         Process::WinAPI::GET_HANDLE_INFORMATION_OFFSET},
        {"DuplicateHandle", Process::WinAPI::DUPLICATE_HANDLE_OFFSET},
    };
    for (const HandleInformationImport& entry : handle_information_imports)
    {
        std::memset(import.name, 0, sizeof(import.name));
        std::strcpy(import.name, entry.name);
        std::strcpy(module.name, "KERNEL32.dll");
        if (!Process::WinAPI::resolve_import(
                module, import, 0x50000000, &address, &error) ||
            address != 0x50000000 + entry.offset ||
            error != Process::WinAPI::Error::None)
        {
            std::fprintf(stderr,
                "FAIL: resolve KERNEL32 %s\n", entry.name);
            return 1;
        }
        std::strcpy(module.name, "KERNELBASE.dll");
        if (Process::WinAPI::resolve_import(
                module, import, 0x50000000, &address, &error) ||
            error != Process::WinAPI::Error::UnsupportedImport)
        {
            std::fprintf(stderr,
                "FAIL: reject non-KERNEL32 %s\n", entry.name);
            return 1;
        }
    }
    std::strcpy(module.name, "KERNEL32.dll");

    std::memcpy(import.name, "WriteConsoleA", 14);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::WRITE_CONSOLE_A_OFFSET)
    {
        std::fputs("FAIL: resolve WriteConsoleA alias\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "VirtualAlloc", 13);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::VIRTUAL_ALLOC_OFFSET)
    {
        std::fputs("FAIL: resolve bounded VirtualAlloc import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "VirtualFree", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::VIRTUAL_FREE_OFFSET)
    {
        std::fputs("FAIL: resolve bounded VirtualFree import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetProcessHeap", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_PROCESS_HEAP_OFFSET)
    {
        std::fputs("FAIL: resolve bounded GetProcessHeap import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "HeapAlloc", 10);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::HEAP_ALLOC_OFFSET)
    {
        std::fputs("FAIL: resolve bounded HeapAlloc import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "HeapFree", 9);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::HEAP_FREE_OFFSET)
    {
        std::fputs("FAIL: resolve bounded HeapFree import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "CreateFileA", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::CREATE_FILE_A_OFFSET)
    {
        std::fputs("FAIL: resolve read-only CreateFileA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "ReadFile", 9);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::READ_FILE_OFFSET)
    {
        std::fputs("FAIL: resolve bounded ReadFile import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "CloseHandle", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::CLOSE_HANDLE_OFFSET)
    {
        std::fputs("FAIL: resolve CloseHandle import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "SetFilePointer", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::SET_FILE_POINTER_OFFSET)
    {
        std::fputs("FAIL: resolve SetFilePointer import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetFileSize", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_FILE_SIZE_OFFSET)
    {
        std::fputs("FAIL: resolve GetFileSize import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetFileSizeEx", 14);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_FILE_SIZE_EX_OFFSET)
    {
        std::fputs("FAIL: resolve GetFileSizeEx import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetFileAttributesA", 19);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 +
                       Process::WinAPI::GET_FILE_ATTRIBUTES_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetFileAttributesA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "SetLastError", 13);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::SET_LAST_ERROR_OFFSET)
    {
        std::fputs("FAIL: resolve SetLastError import\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "GetModuleHandleA", 17);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_HANDLE_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleHandleA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetModuleHandleW", 17);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_HANDLE_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleHandleW import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetProcAddress", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_PROC_ADDRESS_OFFSET)
    {
        std::fputs("FAIL: resolve GetProcAddress import\n", stderr);
        return 1;
    }
    Process::PE64::ImportModule wrong_gpa_module{};
    std::memcpy(wrong_gpa_module.name, "KERNELBASE.dll", 15);
    if (Process::WinAPI::resolve_import(wrong_gpa_module, import,
                                        0x50000000, &address))
    {
        std::fputs("FAIL: GetProcAddress must be KERNEL32-only\n", stderr);
        return 1;
    }
    {
        using Process::WinAPI::BuiltinModule;
        const uint64_t pid = 0x12345;
        const uint64_t handle = Process::WinAPI::builtin_module_handle(
            pid, BuiltinModule::Kernel32);
        BuiltinModule decoded{};
        char name[32]{};
        uint64_t export_address = 0;
        Process::WinAPI::Error resolve_error{};
        if (!handle || !Process::WinAPI::builtin_module_from_handle(
                           pid, handle, &decoded) ||
            decoded != BuiltinModule::Kernel32 ||
            Process::WinAPI::builtin_module_from_handle(pid + 1, handle,
                                                        &decoded) ||
            !Process::WinAPI::builtin_module_name(decoded, name,
                                                   sizeof(name)) ||
            std::strcmp(name, "KERNEL32.dll") != 0 ||
            !Process::WinAPI::resolve_export(
                name, "GetTickCount64", 0x50000000, &export_address,
                &resolve_error) ||
            export_address != 0x50000000 +
                                  Process::WinAPI::GET_TICK_COUNT64_OFFSET ||
            Process::WinAPI::resolve_export(
                name, "NotAnExport", 0x50000000, &export_address,
                &resolve_error) ||
            resolve_error != Process::WinAPI::Error::UnsupportedImport ||
            Process::WinAPI::resolve_export(
                "MSVCRT.dll", "GetTickCount64", 0x50000000,
                &export_address, &resolve_error) ||
            resolve_error != Process::WinAPI::Error::UnsupportedImport ||
            !Process::WinAPI::resolve_export(
                "UCRTBASE.dll", "memcpy", 0x50000000, &export_address,
                &resolve_error) ||
            export_address != 0x50000000 +
                                  Process::WinAPI::CRT_MEMCPY_OFFSET ||
            Process::WinAPI::resolve_export(
                name, "GetTickCount64", 0x50000001, &export_address,
                &resolve_error) ||
            resolve_error != Process::WinAPI::Error::InvalidArgument)
        {
            std::fputs("FAIL: pseudo module handles/export lookup\n", stderr);
            return 1;
        }
    }
    std::memcpy(import.name, "GetModuleFileNameA", 18);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleFileNameA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetModuleFileNameW", 18);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_FILE_NAME_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleFileNameW import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetFileAttributesW", 18);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 +
                       Process::WinAPI::GET_FILE_ATTRIBUTES_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetFileAttributesW import\n", stderr);
        return 1;
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::memcpy(import.name, "SetFilePointerEx", sizeof("SetFilePointerEx"));
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 +
                       Process::WinAPI::SET_FILE_POINTER_EX_OFFSET)
    {
        std::fputs("FAIL: resolve SetFilePointerEx import\n", stderr);
        return 1;
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::memcpy(import.name, "GetCommandLineA", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_COMMAND_LINE_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetCommandLineA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetCommandLineW", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_COMMAND_LINE_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetCommandLineW import\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "CreateFileW", 12);
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject unsupported Win32 import\n", stderr);
        return 1;
    }

    std::memcpy(module.name, "MSVCRT.dll", 11);
    std::memcpy(import.name, "memcpy", 7);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::CRT_MEMCPY_OFFSET)
    {
        std::fputs("FAIL: resolve MSVCRT memcpy import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "calloc", 7);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::CRT_CALLOC_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve MSVCRT calloc import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "realloc", 8);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::CRT_REALLOC_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve MSVCRT realloc import\n", stderr);
        return 1;
    }
    const struct
    {
        const char* name;
        uint32_t offset;
    } crt_string_imports[] = {
        {"memchr", Process::WinAPI::CRT_MEMCHR_OFFSET},
        {"strncmp", Process::WinAPI::CRT_STRNCMP_OFFSET},
        {"_strnicmp", Process::WinAPI::CRT_STRNICMP_OFFSET},
        {"wcslen", Process::WinAPI::CRT_WCSLEN_OFFSET},
    };
    const char* const supported_crt_modules[] = {
        /* ImportModule::name has room for 31 characters plus NUL. The
           resolver accepts the API-set family prefix, so keep the fixture
           bounded while still exercising that path. */
        "MSVCRT.dll", "UCRTBASE.dll", "api-ms-win-crt-string"
    };
    for (const auto& entry : crt_string_imports)
    {
        std::memset(import.name, 0, sizeof(import.name));
        std::strcpy(import.name, entry.name);
        for (const char* crt_module : supported_crt_modules)
        {
            std::memset(module.name, 0, sizeof(module.name));
            std::strcpy(module.name, crt_module);
            if (!Process::WinAPI::resolve_import(
                    module, import, 0x50000000, &address, &error) ||
                address != 0x50000000 + entry.offset ||
                error != Process::WinAPI::Error::None)
            {
                std::fprintf(stderr,
                    "FAIL: resolve CRT string import %s from %s\n",
                    entry.name, crt_module);
                return 1;
            }
        }
        std::memset(module.name, 0, sizeof(module.name));
        std::strcpy(module.name, "KERNEL32.dll");
        if (Process::WinAPI::resolve_import(
                module, import, 0x50000000, &address, &error) ||
            error != Process::WinAPI::Error::UnsupportedImport)
        {
            std::fprintf(stderr,
                "FAIL: reject CRT string import %s from KERNEL32\n",
                entry.name);
            return 1;
        }
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::strcpy(import.name, "realloc");
    std::memcpy(module.name, "UCRTBASE.dll", 13);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::CRT_REALLOC_OFFSET)
    {
        std::fputs("FAIL: resolve UCRTBASE realloc import\n", stderr);
        return 1;
    }
    std::memcpy(module.name, "api-ms-win-crt-heap-l1-1-0.dll", 31);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::CRT_REALLOC_OFFSET)
    {
        std::fputs("FAIL: resolve API-set CRT realloc import\n", stderr);
        return 1;
    }
    std::memcpy(module.name, "KERNEL32.dll", 13);
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject CRT realloc from KERNEL32.dll\n", stderr);
        return 1;
    }
    std::memcpy(module.name, "MSVCRT.dll", 11);
    std::memcpy(import.name, "ExitProcess", 12);
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject kernel import from CRT module\n", stderr);
        return 1;
    }

    std::memcpy(module.name, "KERNEL32.dll", 13);
    import.by_ordinal = true;
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedOrdinal)
    {
        std::fputs("FAIL: reject ordinal import\n", stderr);
        return 1;
    }

    std::memset(import.name, 0, sizeof(import.name));
    std::strcpy(import.name, "TerminateProcess");
    import.by_ordinal = false;
    std::memset(module.name, 0, sizeof(module.name));
    std::strcpy(module.name, "KERNEL32.dll");
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::TERMINATE_PROCESS_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve KERNEL32 TerminateProcess\n", stderr);
        return 1;
    }
    std::strcpy(module.name, "KERNELBASE.dll");
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject TerminateProcess outside KERNEL32.dll\n", stderr);
        return 1;
    }
    std::strcpy(module.name, "MSVCRT.dll");
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject CRT TerminateProcess import\n", stderr);
        return 1;
    }

    uint8_t page[Process::WinAPI::STUB_PAGE_SIZE]{};
    if (!Process::WinAPI::build_stub_page(page, sizeof(page)))
    {
        std::fputs("FAIL: could not build bounded Win64 stub page\n", stderr);
        return 1;
    }
    {
        const uint8_t expected_prefix[] = {0x48, 0x83, 0xF9, 0xFF, 0x75, 0x07,
                                           0x89, 0xD1, 0xE9};
        const uint32_t off = Process::WinAPI::TERMINATE_PROCESS_OFFSET;
        if (std::memcmp(page + off, expected_prefix, sizeof(expected_prefix)) != 0 ||
            !check_rel32_target(page, off + 8, 5, 0xE9,
                                Process::WinAPI::EXIT_PROCESS_OFFSET) ||
            page[off + 13] != 0x6A || page[off + 14] != 0xF7 ||
            page[off + 15] != 0x58 ||
            !check_rel32_target(page, off + 16, 5, 0xE9,
                                Process::WinAPI::SET_LAST_ERROR_OFFSET + 10))
        {
            std::fputs("FAIL: TerminateProcess stub layout/branch targets\n", stderr);
            return 1;
        }
    }
    {
        const uint8_t expected_get_handle_information[] = {
            0x57, 0x56, 0x48, 0x89, 0xCF, 0x48, 0x89, 0xD6,
            0x6A, 0x48, 0x58, 0xCD, 0x80, 0x5E, 0x5F, 0xC3
        };
        const uint8_t expected_duplicate_handle[] = {
            0x57, 0x56, 0x53, 0x48, 0x89, 0xCF, 0x48, 0x89,
            0xD6, 0x4C, 0x89, 0xC2, 0x4C, 0x89, 0xCB, 0x44,
            0x8B, 0x44, 0x24, 0x50, 0x44, 0x8B, 0x54, 0x24,
            0x48, 0x49, 0xC1, 0xE2, 0x20, 0x4D, 0x09, 0xD0,
            0x6A, 0x49, 0x58, 0xCD, 0x80, 0x5B, 0x5E, 0x5F,
            0xC3
        };
        if (std::memcmp(page + Process::WinAPI::GET_HANDLE_INFORMATION_OFFSET,
                        expected_get_handle_information,
                        sizeof(expected_get_handle_information)) != 0 ||
            std::memcmp(page + Process::WinAPI::DUPLICATE_HANDLE_OFFSET,
                        expected_duplicate_handle,
                        sizeof(expected_duplicate_handle)) != 0)
        {
            std::fputs("FAIL: handle-information/duplication stub layout\n",
                       stderr);
            return 1;
        }
    }
    {
        std::strcpy(module.name, "KERNEL32.dll");
        import.by_ordinal = false;
        const struct
        {
            const char* name;
            uint32_t offset;
        } imports[] = {
            {"InitializeCriticalSection",
             Process::WinAPI::INITIALIZE_CRITICAL_SECTION_OFFSET},
            {"DeleteCriticalSection",
             Process::WinAPI::DELETE_CRITICAL_SECTION_OFFSET},
            {"EnterCriticalSection",
             Process::WinAPI::ENTER_CRITICAL_SECTION_OFFSET},
            {"LeaveCriticalSection",
             Process::WinAPI::LEAVE_CRITICAL_SECTION_OFFSET},
            {"TryEnterCriticalSection",
             Process::WinAPI::TRY_ENTER_CRITICAL_SECTION_OFFSET},
            {"SetCriticalSectionSpinCount",
             Process::WinAPI::SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET},
            {"GetHandleInformation",
             Process::WinAPI::GET_HANDLE_INFORMATION_OFFSET},
            {"DuplicateHandle", Process::WinAPI::DUPLICATE_HANDLE_OFFSET},
        };
        for (const auto& entry : imports)
        {
            std::memset(import.name, 0, sizeof(import.name));
            std::strcpy(import.name, entry.name);
            if (!Process::WinAPI::resolve_import(
                    module, import, 0x50000000, &address, &error) ||
                address != 0x50000000 + entry.offset ||
                error != Process::WinAPI::Error::None)
            {
                std::fprintf(stderr,
                    "FAIL: resolve critical-section import %s\n", entry.name);
                return 1;
            }
        }
        {
            const uint32_t current_thread =
                Process::WinAPI::GET_CURRENT_THREAD_OFFSET;
            const uint32_t thread_priority =
                Process::WinAPI::GET_THREAD_PRIORITY_OFFSET;
            const uint32_t affinity =
                Process::WinAPI::GET_PROCESS_AFFINITY_MASK_OFFSET;
            const uint32_t set_affinity =
                    Process::WinAPI::SET_PROCESS_AFFINITY_MASK_OFFSET;
            const uint32_t tail_err_ret0 =
                Process::WinAPI::SET_LAST_ERROR_OFFSET + 10;
            if (page[current_thread] != 0x48 ||
                page[current_thread + 3] != 0xFE ||
                page[current_thread + 7] != 0xC3 ||
                page[thread_priority] != 0x57 ||
                !check_rel8_target(page, thread_priority + 5, 0x75,
                                   thread_priority + 11) ||
                page[thread_priority + 7] != 0x31 ||
                page[thread_priority + 11] != 0x6A ||
                page[thread_priority + 12] != 0x06 ||
                page[thread_priority + 17] != 0xCD ||
                page[thread_priority + 18] != 0x80 ||
                page[thread_priority + 20] != 0xB8 ||
                page[thread_priority + 21] != 0xFF ||
                page[thread_priority + 24] != 0x7F ||
                page[thread_priority + 25] != 0xC3 ||
                !check_rel8_target(page, affinity + 4, 0x75, affinity + 34) ||
                !check_rel8_target(page, affinity + 9, 0x74, affinity + 42) ||
                !check_rel8_target(page, affinity + 14, 0x74, affinity + 42) ||
                !check_rel32_target(page, affinity + 37, 5, 0xE9,
                                    tail_err_ret0) ||
                !check_rel32_target(page, affinity + 45, 5, 0xE9,
                                    tail_err_ret0))
            {
                std::fputs("FAIL: current-thread/priority/affinity stub ABI or branches\n",
                           stderr);
                return 1;
            }
            const uint8_t expected_set_affinity_prefix[] = {
                0x48, 0x83, 0xF9, 0xFF, 0x75, 0x0A,
                0x48, 0x83, 0xFA, 0x01, 0x75, 0x0C,
                0x6A, 0x01, 0x58, 0xC3,
                0x6A, 0xF7, 0x58
            };
            const uint8_t expected_set_affinity_invalid_parameter[] = {
                0x6A, 0xEA, 0x58
            };
            if (std::memcmp(page + set_affinity, expected_set_affinity_prefix,
                            sizeof(expected_set_affinity_prefix)) != 0 ||
                page[set_affinity + 19] != 0xE9 ||
                std::memcmp(page + set_affinity + 24,
                            expected_set_affinity_invalid_parameter,
                            sizeof(expected_set_affinity_invalid_parameter)) != 0 ||
                page[set_affinity + 27] != 0xE9 ||
                !check_rel8_target(page, set_affinity + 4, 0x75,
                                   set_affinity + 16) ||
                !check_rel8_target(page, set_affinity + 10, 0x75,
                                   set_affinity + 24) ||
                !check_rel32_target(page, set_affinity + 19, 5, 0xE9,
                                    tail_err_ret0) ||
                !check_rel32_target(page, set_affinity + 27, 5, 0xE9,
                                    tail_err_ret0))
            {
                std::fputs("FAIL: SetProcessAffinityMask stub ABI or branches\n",
                           stderr);
                return 1;
            }
        }

        const uint32_t offsets[] = {
            Process::WinAPI::INITIALIZE_CRITICAL_SECTION_OFFSET,
            Process::WinAPI::DELETE_CRITICAL_SECTION_OFFSET,
            Process::WinAPI::ENTER_CRITICAL_SECTION_OFFSET,
            Process::WinAPI::LEAVE_CRITICAL_SECTION_OFFSET,
            Process::WinAPI::TRY_ENTER_CRITICAL_SECTION_OFFSET,
            Process::WinAPI::SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET,
        };
        const uint8_t syscall_numbers[] = {0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
        for (size_t index = 0; index < 5; ++index)
        {
            const uint32_t offset = offsets[index];
            if (page[offset] != 0x57 ||
                page[offset + 4] != 0x6A ||
                page[offset + 5] != syscall_numbers[index] ||
                page[offset + 7] != 0xCD || page[offset + 8] != 0x80 ||
                !check_rel8_target(page, offset + 13, 0x79, offset + 20) ||
                !check_rel32_target(
                    page, offset + 15, 5, 0xE9,
                    Process::WinAPI::CRITICAL_SECTION_FAILFAST_OFFSET))
            {
                std::fputs("FAIL: critical-section stub ABI or error branch\n",
                           stderr);
                return 1;
            }
        }
        const uint32_t spin_offset = offsets[5];
        if (page[spin_offset] != 0x57 || page[spin_offset + 1] != 0x56 ||
            page[spin_offset + 7] != 0x6A ||
            page[spin_offset + 8] != syscall_numbers[5] ||
            page[spin_offset + 10] != 0xCD ||
            page[spin_offset + 11] != 0x80 ||
            page[spin_offset + 12] != 0x5E ||
            page[spin_offset + 13] != 0x5F ||
            !check_rel8_target(page, spin_offset + 17, 0x79,
                               spin_offset + 24) ||
            !check_rel32_target(
                page, spin_offset + 19, 5, 0xE9,
                Process::WinAPI::CRITICAL_SECTION_FAILFAST_OFFSET) ||
            page[Process::WinAPI::CRITICAL_SECTION_FAILFAST_OFFSET] != 0xBF ||
            page[Process::WinAPI::CRITICAL_SECTION_FAILFAST_OFFSET + 5] != 0xB8 ||
            page[Process::WinAPI::CRITICAL_SECTION_FAILFAST_OFFSET + 6] != 2)
        {
            std::fputs("FAIL: critical-section spin-count stub or fail-fast helper\n",
                       stderr);
            return 1;
        }
    }
    static const uint8_t expected_calloc_stub[] = {
        0x48, 0x85, 0xC9, 0x74, 0x18,       // zero count -> null
        0x48, 0x85, 0xD2, 0x74, 0x13,       // zero size -> null
        0x48, 0x89, 0xC8, 0x48, 0xF7, 0xE2, // unsigned count*size
        0x72, 0x0B,                         // overflow -> null
        0x57, 0x48, 0x89, 0xC7,             // preserve RDI; size -> arg1
        0x6A, 0x25, 0x58, 0xCD, 0x80,       // allocate syscall 37
        0x5F, 0xC3,                         // preserve syscall result
        0x31, 0xC0, 0xC3                    // null: return zero
    };
    static const uint8_t expected_memchr_stub[] = {
        0x4D, 0x85, 0xC0, 0x74, 0x12,
        0x48, 0x89, 0xC8, 0x0F, 0xB6, 0xD2,
        0x38, 0x10, 0x74, 0x0B, 0x48, 0xFF, 0xC0,
        0x49, 0xFF, 0xC8, 0x75, 0xF4, 0x31, 0xC0,
        0xC3, 0xC3
    };
    static const uint8_t expected_strncmp_stub[] = {
        0x4D, 0x85, 0xC0, 0x74, 0x1B,
        0x0F, 0xB6, 0x01, 0x44, 0x0F, 0xB6, 0x12,
        0x44, 0x39, 0xD0, 0x75, 0x12, 0x85, 0xC0, 0x74, 0x0B,
        0x48, 0xFF, 0xC1, 0x48, 0xFF, 0xC2,
        0x49, 0xFF, 0xC8, 0x75, 0xE5, 0x31, 0xC0, 0xC3,
        0x44, 0x29, 0xD0, 0xC3
    };
    static const uint8_t expected_wcslen_stub[] = {
        0x31, 0xC0, 0x66, 0x83, 0x3C, 0x41, 0x00,
        0x74, 0x05, 0x48, 0xFF, 0xC0, 0xEB, 0xF4, 0xC3
    };
    static const uint8_t expected_dbcs_stub[] = {
        0x81, 0xE9, 0xA4, 0x03, 0x00, 0x00, 0x83, 0xF9, 0x12,
        0x77, 0x8A, 0xB8, 0x11, 0x00, 0x06, 0x00, 0x0F, 0xA3,
        0xC8, 0x73, 0x80, 0x85, 0xC9, 0x74, 0x22, 0xE9, 0x1B,
        0x01, 0x00, 0x00
    };
    static const uint8_t expected_dbcs_error[] = {
        0x6A, 0xEA, 0x58, 0xE9, 0xCC, 0x00, 0x00, 0x00
    };
    static const uint8_t expected_dbcs_cp932[] = {
        0x80, 0xFA, 0x81, 0x72, 0x15, 0x80, 0xFA, 0x9F, 0x76, 0x0A,
        0x80, 0xFA, 0xE0, 0x72, 0x0B, 0x80, 0xFA, 0xFC, 0x77, 0x06,
        0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x31, 0xC0, 0xC3
    };
    static const uint8_t expected_dbcs_generic[] = {
        0x31, 0xC0, 0x80, 0xFA, 0x81, 0x0F, 0x93, 0xC0, 0x80,
        0xFA, 0xFE, 0x0F, 0x96, 0xC1, 0x20, 0xC8, 0xC3
    };
    static const uint8_t expected_strnicmp_stub[] = {
        0x49, 0x89, 0xD3, 0x4D, 0x85, 0xC0, 0x74, 0x21,
        0x0F, 0xB6, 0x01, 0x41, 0x8A, 0x13, 0x0F, 0xB6,
        0xD2, 0xE9, 0xF9, 0x01, 0x00, 0x00, 0x85, 0xC0,
        0x75, 0x12, 0x84, 0xD2, 0x74, 0x0E, 0x48, 0xFF,
        0xC1, 0x49, 0xFF, 0xC3, 0x49, 0xFF, 0xC8, 0x75,
        0xDF, 0x31, 0xC0, 0xC3, 0xC3
    };
    static const uint8_t expected_strnicmp_helper[] = {
        0x3C, 0x41, 0x72, 0x06, 0x3C, 0x5A, 0x77, 0x02,
        0x0C, 0x20, 0x80, 0xFA, 0x41, 0x72, 0x08, 0x80,
        0xFA, 0x5A, 0x77, 0x03, 0x80, 0xCA, 0x20, 0x29,
        0xD0, 0xE9, 0xE9, 0xFD, 0xFF, 0xFF
    };
    static const uint8_t expected_startup_info_stub[] = {
        0x57, 0x48, 0x89, 0xCF, 0x48, 0x89, 0xCA, 0x31, 0xC0,
        0xB9, 0x0D, 0x00, 0x00, 0x00, 0xF3, 0x48, 0xAB,
        0xC7, 0x02, 0x68, 0x00, 0x00, 0x00,
        0xC7, 0x42, 0x50, 0x01, 0x00, 0x00, 0x00,
        0xC7, 0x42, 0x58, 0x01, 0x00, 0x00, 0x00,
        0xC7, 0x42, 0x60, 0x01, 0x00, 0x00, 0x00,
        0x5F, 0xC3
    };
    if (std::memcmp(page + Process::WinAPI::CRT_MEMCHR_OFFSET,
                    expected_memchr_stub, sizeof(expected_memchr_stub)) != 0 ||
        std::memcmp(page + Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET,
                    expected_dbcs_stub, sizeof(expected_dbcs_stub)) != 0 ||
        std::memcmp(page + Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET,
                    expected_dbcs_error, sizeof(expected_dbcs_error)) != 0 ||
        std::memcmp(
            page + Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET,
            expected_dbcs_cp932, sizeof(expected_dbcs_cp932)) != 0 ||
        std::memcmp(
            page + Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET,
            expected_dbcs_generic, sizeof(expected_dbcs_generic)) != 0 ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET + 9,
            0x77, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET) ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET + 19,
            0x73, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET) ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET + 23,
            0x74, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET) ||
        !check_rel32_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET + 25,
            5, 0xE9, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET) ||
        !check_rel32_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET + 3,
            5, 0xE9,
            Process::WinAPI::SET_LAST_ERROR_OFFSET + 10) ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 3,
            0x72,
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 26) ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 8,
            0x76,
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 20) ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 13,
            0x72,
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 26) ||
        !check_rel8_target(
            page, Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 18,
            0x77,
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 26) ||
        !check_rel8_target(page, Process::WinAPI::CRT_MEMCHR_OFFSET + 3,
                           0x74, Process::WinAPI::CRT_MEMCHR_OFFSET + 23) ||
        !check_rel8_target(page, Process::WinAPI::CRT_MEMCHR_OFFSET + 13,
                           0x74, Process::WinAPI::CRT_MEMCHR_OFFSET + 26) ||
        !check_rel8_target(page, Process::WinAPI::CRT_MEMCHR_OFFSET + 21,
                           0x75, Process::WinAPI::CRT_MEMCHR_OFFSET + 11) ||
        std::memcmp(page + Process::WinAPI::CRT_STRNCMP_OFFSET,
                    expected_strncmp_stub, sizeof(expected_strncmp_stub)) != 0 ||
        !check_rel8_target(page, Process::WinAPI::CRT_STRNCMP_OFFSET + 3,
                           0x74, Process::WinAPI::CRT_STRNCMP_OFFSET + 32) ||
        !check_rel8_target(page, Process::WinAPI::CRT_STRNCMP_OFFSET + 15,
                           0x75, Process::WinAPI::CRT_STRNCMP_OFFSET + 35) ||
        !check_rel8_target(page, Process::WinAPI::CRT_STRNCMP_OFFSET + 19,
                           0x74, Process::WinAPI::CRT_STRNCMP_OFFSET + 32) ||
        !check_rel8_target(page, Process::WinAPI::CRT_STRNCMP_OFFSET + 30,
                           0x75, Process::WinAPI::CRT_STRNCMP_OFFSET + 5) ||
        std::memcmp(page + Process::WinAPI::CRT_WCSLEN_OFFSET,
                    expected_wcslen_stub, sizeof(expected_wcslen_stub)) != 0 ||
        !check_rel8_target(page, Process::WinAPI::CRT_WCSLEN_OFFSET + 7,
                           0x74, Process::WinAPI::CRT_WCSLEN_OFFSET + 14) ||
        !check_rel8_target(page, Process::WinAPI::CRT_WCSLEN_OFFSET + 12,
                           0xEB, Process::WinAPI::CRT_WCSLEN_OFFSET + 2) ||
        std::memcmp(page + Process::WinAPI::CRT_STRNICMP_OFFSET,
                    expected_strnicmp_stub,
                    sizeof(expected_strnicmp_stub)) != 0 ||
        !check_rel8_target(page,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 6,
                           0x74,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 41) ||
        !check_rel8_target(page,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 24,
                           0x75,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 44) ||
        !check_rel8_target(page,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 28,
                           0x74,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 44) ||
        !check_rel8_target(page,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 39,
                           0x75,
                           Process::WinAPI::CRT_STRNICMP_OFFSET + 8) ||
        !check_rel32_target(
            page, Process::WinAPI::CRT_STRNICMP_OFFSET + 17, 5, 0xE9,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET) ||
        std::memcmp(
            page + Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET,
            expected_strnicmp_helper,
            sizeof(expected_strnicmp_helper)) != 0 ||
        !check_rel8_target(
            page,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 2,
            0x72,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 10) ||
        !check_rel8_target(
            page,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 6,
            0x77,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 10) ||
        !check_rel8_target(
            page,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 13,
            0x72,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 23) ||
        !check_rel8_target(
            page,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 18,
            0x77,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 23) ||
        !check_rel32_target(
            page,
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 25,
            5, 0xE9, Process::WinAPI::CRT_STRNICMP_OFFSET + 22) ||
        page[Process::WinAPI::CRT_MEMCHR_OFFSET +
             sizeof(expected_memchr_stub)] != 0 ||
        page[Process::WinAPI::CRT_STRNCMP_OFFSET +
             sizeof(expected_strncmp_stub)] != 0 ||
        page[Process::WinAPI::CRT_WCSLEN_OFFSET +
             sizeof(expected_wcslen_stub)] != 0 ||
        page[Process::WinAPI::CRT_STRNICMP_OFFSET +
             sizeof(expected_strnicmp_stub)] != 0 ||
        page[Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET +
             sizeof(expected_strnicmp_helper)] != 0 ||
        std::memcmp(page + Process::WinAPI::GET_STARTUP_INFO_A_OFFSET,
                    expected_startup_info_stub,
                    sizeof(expected_startup_info_stub)) != 0 ||
        page[Process::WinAPI::GET_STARTUP_INFO_A_OFFSET +
             sizeof(expected_startup_info_stub)] != 0)
    {
        std::fputs("FAIL: CRT string or startup-info stub layout\n", stderr);
        return 1;
    }
    const uint32_t calloc_null =
        Process::WinAPI::CRT_CALLOC_OFFSET + 29;
    static const uint8_t expected_realloc_stub[] = {
        0x48, 0x85, 0xC9, 0x74, 0x15,             // ptr == NULL -> .null_ptr
        0x48, 0x85, 0xD2, 0x74, 0x20,             // size == 0 -> .zero_size
        0x57, 0x56, 0x48, 0x89, 0xCF, 0x48, 0x89, 0xD6,
        0x6A, 0x32, 0x58, 0xCD, 0x80,             // USER_MEMORY_REALLOCATE (50)
        0x5E, 0x5F, 0xC3,
        0x48, 0x85, 0xD2, 0x74, 0x15,             // .null_ptr: size == 0 -> NULL
        0x57, 0x48, 0x89, 0xD7, 0x6A, 0x25, 0x58, 0xCD, 0x80, 0x5F, 0xC3,
        0x57, 0x48, 0x89, 0xCF, 0x6A, 0x26, 0x58, 0xCD, 0x80, 0x5F,
        0x31, 0xC0, 0xC3
    };
    const uint32_t realloc_null_ptr =
        Process::WinAPI::CRT_REALLOC_OFFSET + 26;
    const uint32_t realloc_zero_size =
        Process::WinAPI::CRT_REALLOC_OFFSET + 42;
    const uint32_t realloc_ret_null =
        Process::WinAPI::CRT_REALLOC_OFFSET + 52;
    if (std::memcmp(page + Process::WinAPI::CRT_CALLOC_OFFSET,
                    expected_calloc_stub, sizeof(expected_calloc_stub)) != 0 ||
        !check_rel8_target(page, Process::WinAPI::CRT_CALLOC_OFFSET + 3,
                           0x74, calloc_null) ||
        !check_rel8_target(page, Process::WinAPI::CRT_CALLOC_OFFSET + 8,
                           0x74, calloc_null) ||
        !check_rel8_target(page, Process::WinAPI::CRT_CALLOC_OFFSET + 16,
                           0x72, calloc_null) ||
        std::memcmp(page + Process::WinAPI::CRT_REALLOC_OFFSET,
                    expected_realloc_stub,
                    sizeof(expected_realloc_stub)) != 0 ||
        !check_rel8_target(page, Process::WinAPI::CRT_REALLOC_OFFSET + 3,
                           0x74, realloc_null_ptr) ||
        !check_rel8_target(page, Process::WinAPI::CRT_REALLOC_OFFSET + 8,
                           0x74, realloc_zero_size) ||
        !check_rel8_target(page, Process::WinAPI::CRT_REALLOC_OFFSET + 29,
                           0x74, realloc_ret_null) ||
        page[Process::WinAPI::CRT_REALLOC_OFFSET +
             sizeof(expected_realloc_stub)] != 0 ||
        page[Process::WinAPI::CRT_MALLOC_OFFSET] != 0x48 ||
        page[Process::WinAPI::CRT_FREE_OFFSET] != 0x48)
    {
        std::fputs("FAIL: calloc/realloc stub layout\n", stderr);
        return 1;
    }
    constexpr uint32_t tail_err_ret0 =
        Process::WinAPI::SET_LAST_ERROR_OFFSET + 10;
    constexpr uint32_t tail_err_ret_dword_m1 =
        Process::WinAPI::SET_LAST_ERROR_OFFSET + 26;
    constexpr uint32_t tail_err_ret_qword_m1 =
        Process::WinAPI::SET_LAST_ERROR_OFFSET + 45;

    if (page[Process::WinAPI::EXIT_PROCESS_OFFSET] != 0x48 ||
        page[Process::WinAPI::GET_STD_HANDLE_OFFSET] != 0xB8 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET] != 0x57 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 5] != 0x44 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 6] != 0x89 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 7] != 0xC6 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 15] != 0xCD ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 16] != 0x80 ||
        page[Process::WinAPI::GET_LAST_ERROR_OFFSET] != 0xB8 ||
        page[Process::WinAPI::SET_LAST_ERROR_OFFSET] != 0x57 ||
        page[Process::WinAPI::SET_LAST_ERROR_FROM_ERRNO_OFFSET] != 0x57 ||
        page[Process::WinAPI::GET_FILE_ATTRIBUTES_A_OFFSET] != 0x48 ||
        page[Process::WinAPI::GET_FILE_ATTRIBUTES_W_OFFSET] != 0x57 ||
        page[Process::WinAPI::GET_COMMAND_LINE_A_OFFSET] != 0x48 ||
        page[Process::WinAPI::GET_COMMAND_LINE_W_OFFSET] != 0x48 ||
        page[Process::WinAPI::SET_FILE_POINTER_OFFSET] != 0x4D ||
        page[Process::WinAPI::SET_FILE_POINTER_EX_OFFSET] != 0x53 ||
        page[Process::WinAPI::SET_FILE_POINTER_EX_OFFSET + 35] != 0xCD ||
        page[Process::WinAPI::SET_FILE_POINTER_EX_OFFSET + 36] != 0x80 ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET] != 0x48 ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET + 32] != 0xCD ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET + 33] != 0x80 ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET] != 0x48 ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET + 26] != 0xCD ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET + 27] != 0x80 ||
        page[Process::WinAPI::GET_PROCESS_HEAP_OFFSET] != 0xB8 ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET] != 0x48 ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET + 27] != 0xCD ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET + 28] != 0x80 ||
        page[Process::WinAPI::HEAP_FREE_OFFSET] != 0x48 ||
        page[Process::WinAPI::HEAP_FREE_OFFSET + 17] != 0xCD ||
        page[Process::WinAPI::HEAP_FREE_OFFSET + 18] != 0x80 ||
        page[Process::WinAPI::CREATE_FILE_A_OFFSET] != 0x48 ||
        page[Process::WinAPI::CREATE_FILE_A_OFFSET + 36] != 0xCD ||
        page[Process::WinAPI::CREATE_FILE_A_OFFSET + 37] != 0x80 ||
        page[Process::WinAPI::READ_FILE_OFFSET] != 0x48 ||
        page[Process::WinAPI::READ_FILE_OFFSET + 22] != 0xCD ||
        page[Process::WinAPI::READ_FILE_OFFSET + 23] != 0x80 ||
        page[Process::WinAPI::CLOSE_HANDLE_OFFSET] != 0x57 ||
        page[Process::WinAPI::CLOSE_HANDLE_OFFSET + 9] != 0xCD ||
        page[Process::WinAPI::CLOSE_HANDLE_OFFSET + 10] != 0x80 ||
        page[Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET + 29] != 0x48 ||
        page[Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET + 30] != 0x83 ||
        page[Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET + 31] != 0xEC ||
        page[Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET + 32] != 0x28 ||
        !check_rel32_target(
            page, Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET + 33, 5, 0xE8,
            Process::WinAPI::CRT_STRCPY_OFFSET) ||
        !check_rel32_target(
            page, Process::WinAPI::SET_LAST_ERROR_OFFSET + 14, 5, 0xE8,
            Process::WinAPI::SET_LAST_ERROR_FROM_ERRNO_OFFSET) ||
        !check_rel32_target(
            page, Process::WinAPI::SET_LAST_ERROR_OFFSET + 30, 5, 0xE8,
            Process::WinAPI::SET_LAST_ERROR_FROM_ERRNO_OFFSET) ||
        !check_rel32_target(
            page, Process::WinAPI::SET_LAST_ERROR_OFFSET + 49, 5, 0xE8,
            Process::WinAPI::SET_LAST_ERROR_FROM_ERRNO_OFFSET) ||
        !check_rel32_target(
            page, Process::WinAPI::CREATE_FILE_A_OFFSET + 46, 5, 0xE9,
            tail_err_ret_qword_m1) ||
        !check_rel32_target(
            page, Process::WinAPI::READ_FILE_OFFSET + 43, 5, 0xE9,
            tail_err_ret0) ||
        !check_rel32_target(
            page, Process::WinAPI::CLOSE_HANDLE_OFFSET + 21, 5, 0xE9,
            tail_err_ret0) ||
        !check_rel32_target(
            page, Process::WinAPI::SET_FILE_POINTER_OFFSET + 35, 5, 0xE9,
            tail_err_ret_dword_m1) ||
        !check_rel32_target(
            page, Process::WinAPI::SET_FILE_POINTER_EX_OFFSET + 55, 5, 0xE9,
            tail_err_ret0) ||
        !check_rel32_target(
            page, Process::WinAPI::GET_FILE_SIZE_EX_OFFSET + 28, 5, 0xE9,
            tail_err_ret0) ||
        !check_rel32_target(
            page, Process::WinAPI::GET_FILE_SIZE_OFFSET + 23, 5, 0xE9,
            tail_err_ret_dword_m1) ||
        !check_rel32_target(
            page, Process::WinAPI::GET_FILE_ATTRIBUTES_A_OFFSET + 45, 5, 0xE9,
            tail_err_ret_dword_m1) ||
        !check_rel32_target(
            page, Process::WinAPI::GET_FILE_ATTRIBUTES_W_OFFSET + 122, 5, 0xE9,
            tail_err_ret_dword_m1) ||
        !check_rel32_target(
            page, Process::WinAPI::RETURN_TO_EXIT_OFFSET + 2, 5, 0xE9,
            Process::WinAPI::EXIT_PROCESS_OFFSET) ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET] != 0x4D ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 1] != 0x89 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 2] != 0xC1 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 3] != 0x49 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 4] != 0x89 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 5] != 0xD0 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 6] != 0x31 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 7] != 0xD2 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET] != 0x4D ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 1] != 0x89 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 2] != 0xC1 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 3] != 0x49 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 4] != 0x89 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 5] != 0xD0 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 6] != 0x31 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 7] != 0xD2 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 8] != 0xB8 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 9] != 0x4E ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 10] != 0x00 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 11] != 0x00 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 12] != 0x00 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 13] != 0xCD ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 14] != 0x80 ||
        page[Process::WinAPI::VIRTUALQUERY_OFFSET + 15] != 0xC3 ||
        Process::WinAPI::build_stub_page(page, 32))
    {
        std::fputs("FAIL: build bounded Win64 compatibility stub page\n", stderr);
        return 1;
    }

    const std::string short_prefix = "C:\\MEMTEST.EXE ";
    const std::string args255(255, 'a');
    const std::string args256(256, 'a');
    const std::string args257(257, 'a');
    const std::string max_path =
        "/" + std::string(48, 'A') + "/MEMTEST.EXE";
    const std::string max_expected =
        "C:\\" + std::string(48, 'A') + "\\MEMTEST.EXE " + args256;
    const std::string long_path =
        "/" + std::string(305, 'A') + "/MEMTEST.EXE";
    const std::string long_expected =
        "C:\\" + std::string(305, 'A') + "\\MEMTEST.EXE";
    const std::string too_long_path =
        "/" + std::string(306, 'A') + "/MEMTEST.EXE";
    if (!check_command_line("/MEMTEST.EXE", "", "C:\\MEMTEST.EXE", true) ||
        !check_command_line("/MEMTEST.EXE", "marker-123",
                            "C:\\MEMTEST.EXE marker-123", true) ||
        !check_command_line("/TEST DIR/MEMTEST.EXE", "alpha beta",
                            "\"C:\\TEST DIR\\MEMTEST.EXE\" alpha beta", true) ||
        !check_command_line("/MEMTEST.EXE", "one two three",
                            "C:\\MEMTEST.EXE one two three", true) ||
        !check_command_line("/MEMTEST.EXE", args255.c_str(),
                            short_prefix + args255, true) ||
        !check_command_line("/MEMTEST.EXE", args256.c_str(),
                            short_prefix + args256, true) ||
        !check_command_line("/MEMTEST.EXE", args257.c_str(), "", false) ||
        !check_command_line(max_path.c_str(), args256.c_str(),
                            max_expected, true) ||
        !check_command_line(long_path.c_str(), "", long_expected, true) ||
        !check_command_line(too_long_path.c_str(), "", "", false) ||
        !check_command_line("/MEMTEST.EXE", "\x7f", "", false))
    {
        std::fputs("FAIL: build exact GetCommandLineA/W content\n", stderr);
        return 1;
    }

    // Stub-page overflow and boundary checks: STUB_PAGE_SIZE (4096) bounds,
    // module path overflow inside fixed stub-page data slots, RIP-relative
    // command-line reachability, and stub_page + offset overflow.
    {
        uint8_t bounded[Process::WinAPI::STUB_PAGE_SIZE + 1]{};
        bounded[Process::WinAPI::STUB_PAGE_SIZE] = 0x5A;
        if (!Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                "/TEST.EXE", 0x50000000ULL, 0x50001000ULL) ||
            bounded[Process::WinAPI::STUB_PAGE_SIZE] != 0x5A ||
            Process::WinAPI::build_stub_page(nullptr,
                                             Process::WinAPI::STUB_PAGE_SIZE) ||
            Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE - 1) ||
            !Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                ("/" + std::string(188, 'A')).c_str(), 0x50000000ULL,
                0x50001000ULL) ||
            Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                ("/" + std::string(190, 'A')).c_str(), 0x50000000ULL,
                0x50001000ULL) ||
            Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                "/TEST.EXE", 0x50000000ULL, 0ULL) ||
            Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                "/TEST.EXE", 0x50000000ULL, 0x50000000ULL + 0x90000000ULL) ||
            Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                "/TEST.EXE", 0xFFFFFFFFFFFFF000ULL, 0xFFFFFFFFFFFFE000ULL) ==
                false)
        {
            std::fputs("FAIL: stub-page boundary checks\n", stderr);
            return 1;
        }
        // Explicitly test >2 GiB negative distance and high address wraparound.
        if (Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                "/TEST.EXE", 0x100000000ULL, 0x70000000ULL) ||
            Process::WinAPI::build_stub_page(
                bounded, Process::WinAPI::STUB_PAGE_SIZE, 0x140000000ULL,
                "/TEST.EXE", UINT64_MAX - 0x0FFFULL, 0x1000ULL))
        {
            std::fputs("FAIL: stub-page RIP-relative or address overflow should fail\n", stderr);
            return 1;
        }
        // Verify fixed offsets fit below STUB_PAGE_SIZE and never exceed 4 KiB
        // across repeated resolve_import calls (including duplicate symbols).
        if (Process::WinAPI::CRT_REALLOC_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::CRT_MEMCHR_OFFSET != 0xA60 ||
            Process::WinAPI::CRT_STRNCMP_OFFSET != 0xA98 ||
            Process::WinAPI::CRT_WCSLEN_OFFSET != 0xB10 ||
            Process::WinAPI::CRT_STRNICMP_OFFSET != 0x911 ||
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET != 0xB20 ||
            Process::WinAPI::GET_TICK_COUNT64_OFFSET != 0x4C0 ||
            Process::WinAPI::GET_STARTUP_INFO_A_OFFSET != 0x4D0 ||
            Process::WinAPI::GET_FILE_TYPE_OFFSET != 0x500 ||
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET != 0x621 ||
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET != 0x5B6 ||
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET != 0x65C ||
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET != 0x75A ||
            Process::WinAPI::CRT_MEMCHR_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::CRT_STRNCMP_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::CRT_WCSLEN_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::CRT_STRNICMP_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::IS_DBCS_LEAD_BYTE_EX_OFFSET >=
                Process::WinAPI::STUB_PAGE_SIZE ||
            Process::WinAPI::EXIT_PROCESS_OFFSET != 0x100)
        {
            std::fputs("FAIL: fixed stub offset out of STUB_PAGE_SIZE range\n", stderr);
            return 1;
        }
        Process::PE64::ImportModule k32{};
        std::strcpy(k32.name, "KERNEL32.dll");
        Process::PE64::Import imp{};
        std::strcpy(imp.name, "ExitProcess");
        uint64_t a1 = 0, a2 = 0;
        if (!Process::WinAPI::resolve_import(k32, imp, 0x50000000ULL, &a1) ||
            !Process::WinAPI::resolve_import(k32, imp, 0x50000000ULL, &a2) ||
            a1 != a2 || a1 != 0x50000000ULL + Process::WinAPI::EXIT_PROCESS_OFFSET)
        {
            std::fputs("FAIL: duplicate resolve_import did not yield identical fixed offset\n", stderr);
            return 1;
        }
    }

    // Local atom imports (AddAtomA, FindAtomA, GetAtomNameA): resolve from
    // KERNEL32/KERNELBASE/api-ms-win-core-* only, reject CRT DLLs, and keep
    // stub code + tail error jumps strictly inside 0xB80..0xBFF.
    {
        Process::PE64::ImportModule kbase{};
        Process::PE64::ImportModule apiset{};
        Process::PE64::ImportModule ucrt{};
        std::strcpy(kbase.name, "KERNELBASE.dll");
        std::strcpy(apiset.name, "api-ms-win-core-atom-l1-1-0.dll");
        std::strcpy(ucrt.name, "UCRTBASE.dll");
        struct AtomCase { const char* name; uint32_t offset; };
        const AtomCase cases[] = {
            {"AddAtomA", Process::WinAPI::ADD_ATOM_A_OFFSET},
            {"FindAtomA", Process::WinAPI::FIND_ATOM_A_OFFSET},
            {"GetAtomNameA", Process::WinAPI::GET_ATOM_NAME_A_OFFSET},
        };
        for (const AtomCase& c : cases)
        {
            Process::PE64::Import imp{};
            std::strcpy(imp.name, c.name);
            uint64_t addr = 0;
            Process::WinAPI::Error err{};
            if (!Process::WinAPI::resolve_import(kbase, imp, 0x50000000ULL, &addr, &err) ||
                addr != 0x50000000ULL + c.offset ||
                !Process::WinAPI::resolve_import(apiset, imp, 0x50000000ULL, &addr, &err) ||
                addr != 0x50000000ULL + c.offset ||
                Process::WinAPI::resolve_import(ucrt, imp, 0x50000000ULL, &addr, &err) ||
                err != Process::WinAPI::Error::UnsupportedImport)
            {
                std::fprintf(stderr, "FAIL: atom import resolution for %s\n", c.name);
                return 1;
            }
        }
        if (page[Process::WinAPI::ADD_ATOM_A_OFFSET] != 0x57 ||
            page[Process::WinAPI::ADD_ATOM_A_OFFSET + 5] != 0x33 ||
            !check_rel32_target(page, Process::WinAPI::ADD_ATOM_A_OFFSET + 16,
                                5, 0xE9, tail_err_ret0) ||
            page[Process::WinAPI::FIND_ATOM_A_OFFSET] != 0x57 ||
            page[Process::WinAPI::FIND_ATOM_A_OFFSET + 5] != 0x34 ||
            !check_rel32_target(page, Process::WinAPI::FIND_ATOM_A_OFFSET + 16,
                                5, 0xE9, tail_err_ret0) ||
            page[Process::WinAPI::GET_ATOM_NAME_A_OFFSET] != 0x57 ||
            page[Process::WinAPI::GET_ATOM_NAME_A_OFFSET + 12] != 0x35 ||
            !check_rel32_target(page, Process::WinAPI::GET_ATOM_NAME_A_OFFSET + 24,
                                5, 0xE9, tail_err_ret0))
        {
            std::fputs("FAIL: atom stub bytes or tail-error jump offsets\n", stderr);
            return 1;
        }
        // Verify ENOMEM (-12 -> 0xF4) -> 8 (ERROR_NOT_ENOUGH_MEMORY) entry is
        // present inside set_last_error_from_errno table.
        bool saw_enomem = false;
        for (size_t i = 41; i < 63; i += 3)
        {
            const uint32_t off = Process::WinAPI::SET_LAST_ERROR_FROM_ERRNO_OFFSET + i;
            if (page[off] == 0xF4 && page[off + 1] == 0x08 && page[off + 2] == 0x00)
                saw_enomem = true;
        }
        if (!saw_enomem)
        {
            std::fputs("FAIL: missing ENOMEM mapping in errno table\n", stderr);
            return 1;
        }
    }

    // Local unnamed event subset: resolve only explicit API names and verify
    // stable offsets, syscall numbers, and all tail-error branches.
    {
        Process::PE64::ImportModule kbase{};
        std::strcpy(kbase.name, "KERNELBASE.dll");
        const struct EventCase { const char* name; uint32_t offset; } cases[] = {
            {"CreateEventA", Process::WinAPI::CREATE_EVENT_A_OFFSET},
            {"SetEvent", Process::WinAPI::SET_EVENT_OFFSET},
            {"ResetEvent", Process::WinAPI::RESET_EVENT_OFFSET},
            {"WaitForSingleObject", Process::WinAPI::WAIT_FOR_SINGLE_OBJECT_OFFSET},
            {"WaitForMultipleObjects",
             Process::WinAPI::WAIT_FOR_MULTIPLE_OBJECTS_OFFSET},
            {"CreateMutexA", Process::WinAPI::CREATE_MUTEX_A_OFFSET},
            {"ReleaseMutex", Process::WinAPI::RELEASE_MUTEX_OFFSET},
            {"CreateSemaphoreA", Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET},
            {"ReleaseSemaphore", Process::WinAPI::RELEASE_SEMAPHORE_OFFSET},
        };
        for (const EventCase& c : cases)
        {
            Process::PE64::Import imp{};
            std::strcpy(imp.name, c.name);
            uint64_t addr = 0;
            if (!Process::WinAPI::resolve_import(kbase, imp, 0x50000000ULL,
                                                 &addr) ||
                addr != 0x50000000ULL + c.offset)
            {
                std::fprintf(stderr, "FAIL: resolve event API %s\n", c.name);
                return 1;
            }
        }
        if (page[Process::WinAPI::CREATE_EVENT_A_OFFSET + 5] != 0x75 ||
            page[Process::WinAPI::CREATE_EVENT_A_OFFSET + 6] != 0x18 ||
            page[Process::WinAPI::CREATE_EVENT_A_OFFSET + 10] != 0x75 ||
            page[Process::WinAPI::CREATE_EVENT_A_OFFSET + 11] != 0x13 ||
            page[Process::WinAPI::SET_EVENT_OFFSET + 5] != 0x37 ||
            page[Process::WinAPI::RESET_EVENT_OFFSET + 5] != 0x38 ||
            page[Process::WinAPI::WAIT_FOR_SINGLE_OBJECT_OFFSET + 8] != 0x39 ||
            page[Process::WinAPI::WAIT_FOR_MULTIPLE_OBJECTS_OFFSET + 15] != 0x3E ||
            page[Process::WinAPI::WAIT_FOR_MULTIPLE_OBJECTS_OFFSET + 17] != 0xCD ||
            page[Process::WinAPI::WAIT_FOR_MULTIPLE_OBJECTS_OFFSET + 18] != 0x80 ||
            page[Process::WinAPI::CREATE_MUTEX_A_OFFSET] != 0x57 ||
            page[Process::WinAPI::CREATE_MUTEX_A_OFFSET + 16] != 0x3A ||
            page[Process::WinAPI::RELEASE_MUTEX_OFFSET + 5] != 0x3B ||
            page[Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 19] != 0x3C ||
            page[Process::WinAPI::RELEASE_SEMAPHORE_OFFSET + 12] != 0x3D ||
            !check_rel32_target(page,
                Process::WinAPI::CREATE_EVENT_A_OFFSET + 36, 5, 0xE9,
                tail_err_ret0) ||
            !check_rel32_target(page,
                Process::WinAPI::SET_EVENT_OFFSET + 19, 5, 0xE9,
                tail_err_ret0) ||
            !check_rel32_target(page,
                Process::WinAPI::RESET_EVENT_OFFSET + 19, 5, 0xE9,
                tail_err_ret0) ||
            !check_rel32_target(page,
                Process::WinAPI::WAIT_FOR_SINGLE_OBJECT_OFFSET + 20, 5, 0xE9,
                tail_err_ret_dword_m1) ||
            !check_rel32_target(page,
                Process::WinAPI::WAIT_FOR_MULTIPLE_OBJECTS_OFFSET + 28,
                5, 0xE9, tail_err_ret_dword_m1) ||
            !check_rel8_target(page,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 5, 0x75,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 33) ||
            !check_rel8_target(page,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 10, 0x75,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 33) ||
            !check_rel8_target(page,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 25, 0x78,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 28) ||
            !check_rel32_target(page,
                Process::WinAPI::CREATE_MUTEX_A_OFFSET + 28, 5, 0xE9,
                tail_err_ret0) ||
            !check_rel8_target(page,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 5, 0x75,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 36) ||
            !check_rel8_target(page,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 10, 0x75,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 36) ||
            !check_rel8_target(page,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 28, 0x78,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 31) ||
            !check_rel32_target(page,
                Process::WinAPI::CREATE_SEMAPHORE_A_OFFSET + 31, 5, 0xE9,
                tail_err_ret0) ||
            !check_rel32_target(page,
                Process::WinAPI::RELEASE_MUTEX_OFFSET + 25, 5, 0xE9,
                tail_err_ret0) ||
            !check_rel32_target(page,
                Process::WinAPI::RELEASE_SEMAPHORE_OFFSET + 27, 5, 0xE9,
                tail_err_ret0))
        {
            std::fputs("FAIL: event stub ABI bytes or error branch targets\n", stderr);
            return 1;
        }
    }

    // TLS stubs occupy only previously unused space before the exit trampoline.
    {
        Process::PE64::ImportModule kbase{};
        std::strcpy(kbase.name, "KERNELBASE.dll");
        const struct TlsCase { const char* name; uint32_t offset; } cases[] = {
            {"TlsAlloc", Process::WinAPI::TLS_ALLOC_OFFSET},
            {"TlsGetValue", Process::WinAPI::TLS_GET_VALUE_OFFSET},
            {"TlsSetValue", Process::WinAPI::TLS_SET_VALUE_OFFSET},
        };
        for (const TlsCase& c : cases)
        {
            Process::PE64::Import imp{};
            std::strcpy(imp.name, c.name);
            uint64_t addr = 0;
            if (!Process::WinAPI::resolve_import(kbase, imp, 0x50000000ULL,
                                                 &addr) ||
                addr != 0x50000000ULL + c.offset)
            {
                std::fprintf(stderr, "FAIL: resolve TLS API %s\n", c.name);
                return 1;
            }
        }
        if (Process::WinAPI::GET_STD_HANDLE_OFFSET +
                6 > Process::WinAPI::TLS_ALLOC_OFFSET ||
            Process::WinAPI::TLS_ALLOC_OFFSET + 15 !=
                Process::WinAPI::TLS_GET_VALUE_OFFSET ||
            Process::WinAPI::TLS_GET_VALUE_OFFSET + 10 !=
                Process::WinAPI::TLS_SET_VALUE_OFFSET ||
            Process::WinAPI::TLS_SET_VALUE_OFFSET + 15 !=
                Process::WinAPI::RETURN_TO_EXIT_OFFSET ||
            page[Process::WinAPI::TLS_ALLOC_OFFSET + 1] != 0x3F ||
            page[Process::WinAPI::TLS_ALLOC_OFFSET + 3] != 0xCD ||
            page[Process::WinAPI::TLS_ALLOC_OFFSET + 4] != 0x80 ||
            !check_rel8_target(page, Process::WinAPI::TLS_ALLOC_OFFSET + 7,
                               0x78,
                               Process::WinAPI::TLS_ALLOC_OFFSET + 10) ||
            !check_rel32_target(
                page, Process::WinAPI::TLS_ALLOC_OFFSET + 10, 5, 0xE9,
                tail_err_ret_dword_m1) ||
            page[Process::WinAPI::TLS_GET_VALUE_OFFSET] != 0x57 ||
            page[Process::WinAPI::TLS_GET_VALUE_OFFSET + 3] != 0x6A ||
            page[Process::WinAPI::TLS_GET_VALUE_OFFSET + 4] != 0x40 ||
            page[Process::WinAPI::TLS_GET_VALUE_OFFSET + 6] != 0xCD ||
            page[Process::WinAPI::TLS_GET_VALUE_OFFSET + 7] != 0x80 ||
            page[Process::WinAPI::TLS_GET_VALUE_OFFSET + 8] != 0x5F ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET] != 0x57 ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 1] != 0x56 ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 7] != 0x6A ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 8] != 0x41 ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 10] != 0xCD ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 11] != 0x80 ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 12] != 0x5E ||
            page[Process::WinAPI::TLS_SET_VALUE_OFFSET + 13] != 0x5F)
        {
            std::fputs("FAIL: TLS stub layout, ABI bytes, or branch target\n",
                       stderr);
            return 1;
        }
    }

    std::puts("PASS: bounded KERNEL32 console, process, memory, seek, file, "
              "event, multiple-wait, TLS, critical-section, thread-query, "
              "affinity, DBCS, and codepage API stubs");
    std::puts("PASS: CRT calloc/realloc and string imports; "
              "KERNEL32 GetStartupInfoA resolution, stub layout, and bounds");
    std::puts("PASS: exact GetCommandLineA/W content, quoting, and length limits");
    return 0;
}
