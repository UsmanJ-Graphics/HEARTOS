// Host regression checks for seek origins and safe past-EOF file operations.
#include "kernel/filesystem/vfs.hpp"

#include <cstdio>
#include <cstdint>

namespace
{
    unsigned loader_calls;
    VFS::ReadOnlyLoadResult second_result;
    VFS::ReadOnlyLoadResult flaky_loader(const char*, uint8_t* bytes,
                                         size_t capacity, size_t* size)
    {
        ++loader_calls;
        if (loader_calls == 1)
            return VFS::ReadOnlyLoadResult::Error;
        if (second_result == VFS::ReadOnlyLoadResult::Loaded && capacity)
        {
            bytes[0] = 'R';
            *size = 1;
        }
        return second_result;
    }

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
    VFS::Handle append = 0, other = 0;
    if (!check(VFS::open("/seek.bin", VFS::READ | VFS::WRITE | VFS::APPEND,
                         &append) == 0, "open append update") ||
        !check(VFS::open("/seek.bin", VFS::WRITE | VFS::APPEND, &other) == 0,
               "open second append handle"))
        return 1;
    okay = VFS::seek_from(append, 0, VFS::SeekOrigin::Current) == 0;
    okay &= VFS::seek_from(other, 0, VFS::SeekOrigin::Current) == 624;
    okay &= VFS::write(other, "X", 1) == 1;
    okay &= VFS::seek_from(append, 2, VFS::SeekOrigin::Begin) == 2;
    okay &= VFS::write(append, "YZ", 2) == 2;
    okay &= VFS::seek_from(append, -3, VFS::SeekOrigin::End) == 624;
    uint8_t tail[3] = {};
    okay &= VFS::read(append, tail, 3) == 3;
    okay &= tail[0]=='X' && tail[1]=='Y' && tail[2]=='Z';
    okay &= VFS::file_size(append) == 627;
    okay &= VFS::close(append) == 0 && VFS::close(other) == 0;
    okay &= VFS::open("/seek.bin", VFS::READ | VFS::APPEND, &append) == -22;
    okay &= VFS::open("/seek.bin", VFS::WRITE | VFS::APPEND | VFS::TRUNCATE, &append) == -22;
    if (!check(okay, "append after seek, independent handles and flag validation"))
        return 1;
    VFS::set_read_only_file_loader(flaky_loader);
    const uint32_t create = VFS::READ | VFS::WRITE | VFS::CREATE;
    loader_calls = 0;
    second_result = VFS::ReadOnlyLoadResult::NotFound;
    okay = VFS::open("/.syscall-check", create, &handle) == 0;
    okay &= loader_calls == 2;
    okay &= VFS::close(handle) == 0;
    loader_calls = 0;
    second_result = VFS::ReadOnlyLoadResult::Error;
    okay &= VFS::open("/persistent-error", create, &handle) == -5;
    okay &= loader_calls == 2;
    loader_calls = 0;
    second_result = VFS::ReadOnlyLoadResult::Loaded;
    okay &= VFS::open("/persistent-error", create, &handle) == -13;
    okay &= loader_calls == 2;
    loader_calls = 0;
    okay &= VFS::open("/persistent-error", VFS::READ, &handle) == 0;
    okay &= VFS::read(handle, &byte, 1) == 1 && byte == 'R';
    okay &= VFS::close(handle) == 0;
    VFS::set_read_only_file_loader(nullptr);
    if (!check(okay, "bounded backing lookup retry and fail-closed create"))
        return 1;
    std::puts("PASS: bounded backing lookup retry and fail-closed create");
    std::puts("PASS: VFS seek, append, limits, and past-EOF safety");
    return 0;
}
