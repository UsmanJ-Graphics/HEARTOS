// Host regression checks for seek origins and safe past-EOF file operations.
#include "kernel/filesystem/vfs.hpp"

#include <cstdio>
#include <cstdint>

namespace
{
    bool check(bool condition, const char* description)
    {
        if (!condition)
            std::fprintf(stderr, "FAIL: %s\n", description);
        return condition;
    }
}

int main()
{
    if (!check(VFS::self_test(), "VFS self-test seek and boundary cases"))
        return 1;

    if (!VFS::initialize())
        return 1;
    uint8_t contents[624];
    for (size_t index = 0; index < sizeof(contents); ++index)
        contents[index] = static_cast<uint8_t>('A' + index % 26);

    VFS::Handle handle = 0;
    if (!check(VFS::open("/seek.bin", VFS::READ | VFS::WRITE | VFS::CREATE,
                         &handle) == 0, "open seek.bin") ||
        !check(VFS::write(handle, contents, sizeof(contents)) ==
                   static_cast<int64_t>(sizeof(contents)), "write test data"))
        return 1;

    uint8_t byte = 0;
    bool okay = true;
    okay &= VFS::seek_from(handle, -3, VFS::SeekOrigin::End) == 621;
    okay &= VFS::read(handle, &byte, 1) == 1 && byte == contents[621];
    okay &= VFS::seek_from(handle, 0, VFS::SeekOrigin::Current) == 622;
    okay &= VFS::seek_from(handle, 16, VFS::SeekOrigin::End) == 640;
    okay &= VFS::read(handle, &byte, 1) == 0;
    okay &= VFS::seek_from(handle, INT64_MAX, VFS::SeekOrigin::End) == -22;
    okay &= VFS::read(handle, &byte, 1) == 0; // failed seek kept position at 640
    if (!check(okay, "hand-checked seek and past-EOF reads"))
        return 1;

    if (!check(VFS::close(handle) == 0, "close seek.bin"))
        return 1;
    std::puts("PASS: VFS seek origins, limits, and past-EOF safety");
    return 0;
}
