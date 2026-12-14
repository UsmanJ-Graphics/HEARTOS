#include "kernel/process/virtual_query.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <type_traits>

namespace
{
    using Process::WinAPI::MemoryBasicInformation64;

    int failures = 0;

    void check(bool condition, const char* message)
    {
        if (!condition)
        {
            std::printf("FAIL: %s\n", message);
            ++failures;
        }
    }

    void put32(uint8_t* bytes, size_t offset, uint32_t value)
    {
        for (size_t i = 0; i < 4; ++i)
            bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }

    void put64(uint8_t* bytes, size_t offset, uint64_t value)
    {
        for (size_t i = 0; i < 8; ++i)
            bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

int main()
{
    /* The same properties are static_asserted in the header; repeating the
       offsets here keeps the test failing loudly if someone edits both. */
    check(sizeof(MemoryBasicInformation64) == 48, "size is 48");
    check(alignof(MemoryBasicInformation64) == 8, "alignment is 8");
    check(offsetof(MemoryBasicInformation64, base_address) == 0, "BaseAddress");
    check(offsetof(MemoryBasicInformation64, allocation_base) == 8,
          "AllocationBase");
    check(offsetof(MemoryBasicInformation64, allocation_protect) == 16,
          "AllocationProtect");
    check(offsetof(MemoryBasicInformation64, partition_id) == 20, "PartitionId");
    check(offsetof(MemoryBasicInformation64, region_size) == 24, "RegionSize");
    check(offsetof(MemoryBasicInformation64, state) == 32, "State");
    check(offsetof(MemoryBasicInformation64, protect) == 36, "Protect");
    check(offsetof(MemoryBasicInformation64, type) == 40, "Type");
    check(std::is_standard_layout<MemoryBasicInformation64>::value,
          "standard layout");
    check(std::is_trivially_copyable<MemoryBasicInformation64>::value,
          "trivially copyable (safe to copy_to_user byte-for-byte)");

    /* Byte-exact image on a little-endian host: build the expected 48 bytes
       by hand from the Windows offsets and compare with the struct. */
    MemoryBasicInformation64 info;
    std::memset(&info, 0, sizeof(info));
    info.base_address = 0x0000007000001000ULL;
    info.allocation_base = 0x0000007000000000ULL;
    info.allocation_protect = 0x04;
    info.partition_id = 0x1234;
    info.region_size = 0x3000;
    info.state = 0x1000;
    info.protect = 0x04;
    info.type = 0x20000;

    uint8_t expected[48] = {};
    put64(expected, 0, 0x0000007000001000ULL);
    put64(expected, 8, 0x0000007000000000ULL);
    put32(expected, 16, 0x04);
    expected[20] = 0x34;
    expected[21] = 0x12;
    put64(expected, 24, 0x3000);
    put32(expected, 32, 0x1000);
    put32(expected, 36, 0x04);
    put32(expected, 40, 0x20000);
    check(std::memcmp(&info, expected, sizeof(expected)) == 0,
          "byte image matches the Windows x64 layout");

    /* Value-initialisation zeroes the explicit padding fields too. */
    const MemoryBasicInformation64 zero = {};
    uint8_t zero_bytes[48] = {};
    check(std::memcmp(&zero, zero_bytes, sizeof(zero_bytes)) == 0,
          "value-initialised structure is all zero including padding");

    if (failures)
        return 1;
    std::printf("Virtual query layout host test passed.\n");
    return 0;
}
