#include "kernel/filesystem/fat32.hpp"
#include "kernel/filesystem/vfs.hpp"

#include <climits>
#include <cstdio>
#include <cstring>

namespace
{
    constexpr uint64_t DISK_SECTORS = 64ULL * 1024 * 1024 / 512;
    constexpr uint64_t PARTITION_START = 2048;
    constexpr uint64_t PARTITION_END = DISK_SECTORS - 34;
    constexpr uint64_t PARTITION_SECTORS =
        PARTITION_END - PARTITION_START + 1;

    FILE* disk_image = nullptr;

    bool read_sector(uint64_t lba, uint8_t* destination)
    {
        if (!disk_image || !destination || lba >= DISK_SECTORS ||
            lba > static_cast<uint64_t>(LONG_MAX) / 512)
        {
            return false;
        }
        if (std::fseek(disk_image, static_cast<long>(lba * 512), SEEK_SET) != 0)
            return false;
        return std::fread(destination, 1, 512, disk_image) == 512;
    }

    struct Listing
    {
        char names[64][VFS::MAX_PATH_LENGTH + 1]{};
        bool directories[64]{};
        size_t count = 0;
    };

    bool collect_entry(const char* name, bool is_directory, void* context)
    {
        Listing* listing = static_cast<Listing*>(context);
        if (!name || !listing || listing->count >= 64)
            return false;
        std::strncpy(listing->names[listing->count], name,
                     VFS::MAX_PATH_LENGTH);
        listing->directories[listing->count] = is_directory;
        ++listing->count;
        return true;
    }

    bool expect(bool condition, const char* message)
    {
        if (condition)
            return true;
        std::fprintf(stderr, "FAIL: %s\n", message);
        return false;
    }
}

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: fat32_path_host_test <disk-image>\n");
        return 2;
    }

    disk_image = std::fopen(argv[1], "rb");
    if (!disk_image)
    {
        std::perror("opening disk image");
        return 2;
    }

    FAT32::Volume volume{};
    bool passed = expect(
        FAT32::mount(read_sector, DISK_SECTORS, PARTITION_START,
                     PARTITION_SECTORS, &volume),
        "mount FAT32 test volume");

    static const char nested_expected[] =
        "HeartOS nested FAT32 path read works.\r\n";
    static const char long_name[] = "Long Notes File.txt";
    static const char long_expected[] =
        "HeartOS FAT32 long filename read works.\r\n";
    uint8_t nested_data[sizeof(nested_expected) - 1]{};
    size_t nested_size = 0;
    if (passed)
    {
        const FAT32::FileReadResult result = FAT32::read_file_result(
            read_sector, &volume, "/docs/readme.txt", nested_data,
            sizeof(nested_data), &nested_size);
        passed = expect(result == FAT32::FileReadResult::Loaded &&
                            nested_size == sizeof(nested_data) &&
                            std::memcmp(nested_data, nested_expected,
                                        sizeof(nested_data)) == 0,
                        "case-insensitive nested FAT32 file read");
    }

    Listing fat_listing{};
    if (passed)
    {
        const bool listed = FAT32::list_directory(
            read_sector, &volume, "/DOCS", collect_entry, &fat_listing);
        passed = expect(listed &&
                            fat_listing.count == 3 &&
                            std::strcmp(fat_listing.names[0], "README.TXT") == 0 &&
                            !fat_listing.directories[0] &&
                            std::strcmp(fat_listing.names[1], long_name) == 0 &&
                            !fat_listing.directories[1] &&
                            std::strcmp(fat_listing.names[2],
                                        "BADCHE~1.TXT") == 0 &&
                            !fat_listing.directories[2],
                        "nested FAT32 listing prefers validated long names");
    }

    if (passed)
    {
        VFS::initialize();
        passed = expect(FAT32::attach_read_only_vfs(read_sector, &volume),
                        "attach FAT32 to VFS");
    }

    char entries[VFS::MAX_DIRECTORY_LIST_BYTES]{};
    if (passed)
    {
        const int64_t length = VFS::list_directory(
            "/", entries, sizeof(entries));
        static const char expected_root[] = "HELLO.TXT\0DOCS/\0";
        passed = expect(length == sizeof(expected_root) - 1 &&
                            std::memcmp(entries, expected_root,
                                        sizeof(expected_root) - 1) == 0,
                        "VFS root listing includes file and directory");
    }
    if (passed)
    {
        const int64_t length = VFS::list_directory(
            "/docs", entries, sizeof(entries));
        static const char expected_directory[] =
            "README.TXT\0Long Notes File.txt\0BADCHE~1.TXT\0";
        passed = expect(length == sizeof(expected_directory) - 1 &&
                            std::memcmp(entries, expected_directory,
                                        sizeof(expected_directory) - 1) == 0,
                        "case-insensitive VFS nested listing");
    }

    VFS::Handle handle = 0;
    if (passed)
    {
        passed = expect(VFS::open("/DOCS/README.TXT", VFS::READ,
                                  &handle) == 0,
                        "open nested VFS file");
    }
    if (passed)
    {
        std::memset(nested_data, 0, sizeof(nested_data));
        passed = expect(VFS::read(handle, nested_data, sizeof(nested_data)) ==
                            static_cast<int64_t>(sizeof(nested_data)) &&
                            std::memcmp(nested_data, nested_expected,
                                        sizeof(nested_data)) == 0,
                        "read nested VFS file");
        VFS::close(handle);
    }
    if (passed)
    {
        handle = 0;
        passed = expect(VFS::open("/DOCS/README.TXT",
                                  VFS::READ | VFS::WRITE, &handle) == -13,
                        "reject writes to nested disk file");
    }
    if (passed)
    {
        handle = 0;
        passed = expect(VFS::open("/DOCS/Long Notes File.txt", VFS::READ,
                                  &handle) == 0,
                        "open nested FAT32 long filename");
    }
    if (passed)
    {
        uint8_t received[sizeof(long_expected) - 1]{};
        passed = expect(VFS::read(handle, received, sizeof(received)) ==
                            static_cast<int64_t>(sizeof(received)) &&
                            std::memcmp(received, long_expected,
                                        sizeof(received)) == 0,
                        "read nested FAT32 long filename");
        VFS::close(handle);
    }
    if (passed)
    {
        handle = 0;
        passed = expect(VFS::open("/docs/longno~1.txt", VFS::READ,
                                  &handle) == 0,
                        "open the 8.3 alias when an LFN is present");
        if (passed)
        {
            uint8_t received[sizeof(long_expected) - 1]{};
            passed = expect(VFS::read(handle, received, sizeof(received)) ==
                                static_cast<int64_t>(sizeof(received)) &&
                                std::memcmp(received, long_expected,
                                            sizeof(received)) == 0,
                            "read through the 8.3 alias");
            VFS::close(handle);
        }
    }
    if (passed)
    {
        handle = 0;
        passed = expect(VFS::open("/DOCS/Bad Checksum.txt", VFS::READ,
                                  &handle) == -2,
                        "reject a long name with a bad short-name checksum");
    }
    if (passed)
    {
        handle = 0;
        passed = expect(VFS::open("/DOCS/BADCHE~1.TXT", VFS::READ,
                                  &handle) == 0,
                        "retain the short alias after an invalid LFN");
        if (passed)
            VFS::close(handle);
    }
    if (passed)
    {
        handle = 0;
        passed = expect(VFS::open("/DOCS/Long Notes File.txt",
                                  VFS::READ | VFS::WRITE, &handle) == -13,
                        "reject writes through the long filename");
    }
    if (passed)
    {
        passed = expect(VFS::open("/DOCS/NEW.TXT",
                                  VFS::READ | VFS::WRITE | VFS::CREATE,
                                  &handle) == -2,
                        "do not create files inside disk directories yet");
    }

    std::fclose(disk_image);
    if (!passed)
        return 1;
    std::puts("PASS: FAT32 paths, validated LFNs, alias fallback, and read-only policy");
    return 0;
}
