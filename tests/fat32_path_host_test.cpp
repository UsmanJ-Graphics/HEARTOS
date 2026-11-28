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
    size_t sector_write_count = 0;
    size_t sector_flush_count = 0;
    uint64_t last_written_lba = UINT64_MAX;
    uint64_t written_lbas[64]{};
    bool fail_next_write_partially = false;
    size_t fail_write_at = 0;
    bool fail_next_flush = false;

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

    bool write_sector(uint64_t lba, const uint8_t* source)
    {
        if (!disk_image || !source || lba >= DISK_SECTORS ||
            lba > static_cast<uint64_t>(LONG_MAX) / 512)
        {
            return false;
        }
        if (std::fseek(disk_image, static_cast<long>(lba * 512), SEEK_SET) != 0)
            return false;
        ++sector_write_count;
        last_written_lba = lba;
        if (sector_write_count <= 64)
            written_lbas[sector_write_count - 1] = lba;
        if (fail_next_write_partially || sector_write_count == fail_write_at)
        {
            fail_next_write_partially = false;
            fail_write_at = 0;
            (void)std::fwrite(source, 1, 128, disk_image);
            return false;
        }
        if (std::fwrite(source, 1, 512, disk_image) != 512)
            return false;
        return true;
    }

    bool flush_disk()
    {
        if (!disk_image)
            return false;
        if (fail_next_flush)
        {
            fail_next_flush = false;
            (void)std::fflush(disk_image);
            return false;
        }
        if (std::fflush(disk_image) != 0)
            return false;
        ++sector_flush_count;
        return true;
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

    disk_image = std::fopen(argv[1], "rb+");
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
    if (passed)
    {
        static const char marker[] = "HEARTOS AHCI WRITE TEST V1";
        uint8_t scratch_sector[512]{};
        passed = expect(read_sector(40, scratch_sector),
                        "read guarded AHCI write-test scratch sector");
        for (size_t index = 0; passed && index < sizeof(scratch_sector); ++index)
        {
            const uint8_t expected = index < sizeof(marker) - 1
                ? static_cast<uint8_t>(marker[index]) : 0;
            passed = scratch_sector[index] == expected;
        }
        passed = expect(passed,
                        "disposable image contains the required scratch marker");
    }

    static const uint8_t write_original[] =
        "HeartOS write test fixture: ORIGINAL.\r\n";
    static const uint8_t write_modified[] =
        "HeartOS write test fixture: MODIFIED.\r\n";
    static_assert(sizeof(write_original) == sizeof(write_modified),
                  "the disk write test must preserve file size");
    uint8_t write_file_data[sizeof(write_original)]{};
    size_t write_file_size = 0;
    if (passed)
    {
        passed = expect(
            FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                    write_file_data, sizeof(write_file_data),
                                    &write_file_size) ==
                    FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(write_original) - 1 &&
                std::memcmp(write_file_data, write_original,
                            sizeof(write_original) - 1) == 0,
            "read initial one-sector FAT32 write fixture");
    }
    if (passed)
    {
        uint8_t too_large[FAT32::MAX_WRITE_SIZE + 1]{};
        passed = expect(
                !FAT32::overwrite_single_sector_file(
                    read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                    write_modified, 0) &&
                !FAT32::overwrite_single_sector_file(
                    read_sector, write_sector, flush_disk, &volume,
                    "/MISSING.TXT", write_modified,
                    sizeof(write_modified) - 1) &&
                !FAT32::overwrite_single_sector_file(
                    read_sector, write_sector, flush_disk, &volume,
                    "/RWTEST.TXT", too_large, sizeof(too_large)) &&
                sector_write_count == 0 && sector_flush_count == 0,
            "reject empty, missing-file, and over-limit FAT32 writes");
    }
    if (passed)
    {
        passed = expect(
            FAT32::overwrite_single_sector_file(
                read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                write_modified, sizeof(write_modified) - 1) &&
                sector_write_count == 2 && sector_flush_count == 2 &&
                written_lbas[0] == PARTITION_START + 32 + 1024 * 2 + 6 &&
                written_lbas[1] == PARTITION_START + 32 + 1024 * 2,
            "overwrite data and size metadata in the FAT32 file");
    }
    if (passed)
    {
        write_file_size = 0;
        std::memset(write_file_data, 0, sizeof(write_file_data));
        passed = expect(
            FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                    write_file_data, sizeof(write_file_data),
                                    &write_file_size) ==
                    FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(write_modified) - 1 &&
                std::memcmp(write_file_data, write_modified,
                            sizeof(write_modified) - 1) == 0,
            "read back same-size FAT32 file overwrite");
    }
    if (passed)
    {
        passed = expect(
            FAT32::overwrite_single_sector_file(
                read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                write_original, sizeof(write_original) - 1) &&
                sector_write_count == 4 && sector_flush_count == 4 &&
                written_lbas[2] == PARTITION_START + 32 + 1024 * 2 + 6 &&
                written_lbas[3] == PARTITION_START + 32 + 1024 * 2,
            "restore FAT32 write fixture and directory size");
    }
    if (passed)
    {
        write_file_size = 0;
        std::memset(write_file_data, 0, sizeof(write_file_data));
        passed = expect(
            FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                    write_file_data, sizeof(write_file_data),
                                    &write_file_size) ==
                    FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(write_original) - 1 &&
                std::memcmp(write_file_data, write_original,
                            sizeof(write_original) - 1) == 0,
            "verify original FAT32 fixture was restored");
    }
    if (passed)
    {
        static const uint8_t shorter_contents[] = "shorter file";
        passed = expect(
            FAT32::overwrite_single_sector_file(
                read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                shorter_contents, sizeof(shorter_contents) - 1),
            "shrink an existing FAT32 file within its current sector");
        write_file_size = 0;
        std::memset(write_file_data, 0, sizeof(write_file_data));
        passed = expect(passed &&
                            FAT32::read_file_result(
                                read_sector, &volume, "/RWTEST.TXT",
                                write_file_data, sizeof(write_file_data),
                                &write_file_size) ==
                                FAT32::FileReadResult::Loaded &&
                            write_file_size == sizeof(shorter_contents) - 1 &&
                            std::memcmp(write_file_data, shorter_contents,
                                        sizeof(shorter_contents) - 1) == 0,
                        "read a FAT32 file after its size shrinks");
        passed = expect(
            passed && FAT32::overwrite_single_sector_file(
                          read_sector, write_sector, flush_disk, &volume,
                          "/RWTEST.TXT", write_original,
                          sizeof(write_original) - 1),
            "restore a shortened FAT32 file to its original size");
    }
    if (passed)
    {
        uint8_t multi_cluster_contents[1300]{};
        for (size_t index = 0; index < sizeof(multi_cluster_contents); ++index)
            multi_cluster_contents[index] = static_cast<uint8_t>(
                (index * 37U + 0x5AU) & 0xFFU);
        fail_write_at = sector_write_count + 8; // directory update follows data, FAT, FSInfo
        const bool failed_metadata_update = !FAT32::rewrite_file(
            read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
            multi_cluster_contents, sizeof(multi_cluster_contents));
        size_t rollback_size = 0;
        uint8_t rollback_contents[sizeof(write_original)]{};
        bool allocation_rolled_back = true;
        uint8_t allocation_fat[512]{};
        for (size_t copy = 0; copy < 2; ++copy)
        {
            const uint64_t fat_lba = PARTITION_START + 32 + copy * 1024;
            allocation_rolled_back = allocation_rolled_back &&
                read_sector(fat_lba, allocation_fat) &&
                allocation_fat[9 * 4] == 0 &&
                allocation_fat[9 * 4 + 1] == 0 &&
                allocation_fat[10 * 4] == 0 &&
                allocation_fat[10 * 4 + 1] == 0;
        }
        uint8_t fsinfo_after_rollback[512]{};
        allocation_rolled_back = allocation_rolled_back &&
            read_sector(PARTITION_START + 1, fsinfo_after_rollback) &&
            fsinfo_after_rollback[488] != 0xFF;
        passed = expect(
            failed_metadata_update && allocation_rolled_back &&
                FAT32::read_file_result(
                    read_sector, &volume, "/RWTEST.TXT", rollback_contents,
                    sizeof(rollback_contents), &rollback_size) ==
                    FAT32::FileReadResult::Loaded &&
                rollback_size == sizeof(write_original) - 1 &&
                std::memcmp(rollback_contents, write_original,
                            sizeof(write_original) - 1) == 0,
            "rollback data, FAT links, and directory after metadata write failure");
    }
    if (passed)
    {
        uint8_t multi_cluster_contents[1300]{};
        uint8_t multi_cluster_readback[sizeof(multi_cluster_contents)]{};
        for (size_t index = 0; index < sizeof(multi_cluster_contents); ++index)
            multi_cluster_contents[index] = static_cast<uint8_t>(
                (index * 37U + 0x5AU) & 0xFFU);
        passed = expect(
            FAT32::rewrite_file(read_sector, write_sector, flush_disk, &volume,
                                "/RWTEST.TXT", multi_cluster_contents,
                                sizeof(multi_cluster_contents)),
            "allocate clusters and write a multi-cluster FAT32 file");
        size_t multi_cluster_size = 0;
        passed = expect(
            passed && FAT32::read_file_result(
                          read_sector, &volume, "/RWTEST.TXT",
                          multi_cluster_readback,
                          sizeof(multi_cluster_readback),
                          &multi_cluster_size) == FAT32::FileReadResult::Loaded &&
                multi_cluster_size == sizeof(multi_cluster_contents) &&
                std::memcmp(multi_cluster_readback, multi_cluster_contents,
                            sizeof(multi_cluster_contents)) == 0,
            "read back all bytes from a multi-cluster FAT32 file");

        uint8_t fat_sector[512]{};
        const uint64_t first_fat = PARTITION_START + 32;
        const uint64_t second_fat = first_fat + 1024;
        const uint32_t allocated_chain[] = {8, 9, 10};
        const uint32_t expected_next[] = {9, 10, 0x0FFFFFFF};
        for (size_t index = 0; passed && index < 2; ++index)
        {
            const uint64_t fat_lba = index == 0 ? first_fat : second_fat;
            passed = read_sector(fat_lba, fat_sector);
            for (size_t cluster = 0; passed && cluster < 3; ++cluster)
            {
                const size_t offset = allocated_chain[cluster] * 4;
                const uint32_t next = static_cast<uint32_t>(fat_sector[offset]) |
                    (static_cast<uint32_t>(fat_sector[offset + 1]) << 8) |
                    (static_cast<uint32_t>(fat_sector[offset + 2]) << 16) |
                    (static_cast<uint32_t>(fat_sector[offset + 3]) << 24);
                passed = (next & 0x0FFFFFFFU) == expected_next[cluster];
            }
        }
        passed = expect(passed,
                        "mirror allocated FAT entries to both FAT copies");
        uint8_t fsinfo_sector[512]{};
        const uint64_t fsinfo_lbas[] = {
            PARTITION_START + 1, PARTITION_START + 7
        };
        for (uint64_t fsinfo_lba : fsinfo_lbas)
        {
            passed = expect(
                passed && read_sector(fsinfo_lba, fsinfo_sector) &&
                    fsinfo_sector[0] == 0x52 &&
                    fsinfo_sector[1] == 0x52 &&
                    fsinfo_sector[2] == 0x61 &&
                    fsinfo_sector[3] == 0x41 &&
                    fsinfo_sector[488] == 0xFF &&
                    fsinfo_sector[491] == 0xFF &&
                    fsinfo_sector[492] == 0xFF &&
                    fsinfo_sector[495] == 0xFF,
                "invalidate primary and backup FAT32 FSInfo hints");
        }
        passed = expect(
            passed && FAT32::rewrite_file(
                          read_sector, write_sector, flush_disk, &volume,
                          "/RWTEST.TXT", write_original,
                          sizeof(write_original) - 1) &&
                FAT32::read_file_result(
                    read_sector, &volume, "/RWTEST.TXT", write_file_data,
                    sizeof(write_file_data), &write_file_size) ==
                    FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(write_original) - 1 &&
                std::memcmp(write_file_data, write_original,
                            sizeof(write_original) - 1) == 0,
            "shrink multi-cluster file and restore its original contents");
        bool clusters_reclaimed = true;
        uint8_t reclaimed_fat[512]{};
        for (size_t copy = 0; copy < 2; ++copy)
        {
            const uint64_t fat_lba = PARTITION_START + 32 + copy * 1024;
            clusters_reclaimed = clusters_reclaimed &&
                read_sector(fat_lba, reclaimed_fat) &&
                reclaimed_fat[8 * 4] == 0xFF &&
                reclaimed_fat[8 * 4 + 1] == 0xFF &&
                reclaimed_fat[8 * 4 + 2] == 0xFF &&
                reclaimed_fat[8 * 4 + 3] == 0x0F &&
                reclaimed_fat[9 * 4] == 0 &&
                reclaimed_fat[9 * 4 + 1] == 0 &&
                reclaimed_fat[9 * 4 + 2] == 0 &&
                reclaimed_fat[9 * 4 + 3] == 0 &&
                reclaimed_fat[10 * 4] == 0 &&
                reclaimed_fat[10 * 4 + 1] == 0 &&
                reclaimed_fat[10 * 4 + 2] == 0 &&
                reclaimed_fat[10 * 4 + 3] == 0;
        }
        passed = expect(clusters_reclaimed,
                        "free unused clusters when the FAT32 file shrinks");
    }
    if (passed)
    {
        fail_next_write_partially = true;
        const size_t writes_before_failure = sector_write_count;
        const size_t flushes_before_failure = sector_flush_count;
        const bool failed_write_reported =
            !FAT32::overwrite_single_sector_file(
                read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                write_modified, sizeof(write_modified) - 1);
        write_file_size = 0;
        std::memset(write_file_data, 0, sizeof(write_file_data));
        passed = expect(
            failed_write_reported &&
                sector_write_count == writes_before_failure + 2 &&
                sector_flush_count == flushes_before_failure + 1 &&
                FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                        write_file_data,
                                        sizeof(write_file_data),
                                        &write_file_size) ==
                    FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(write_original) - 1 &&
                std::memcmp(write_file_data, write_original,
                            sizeof(write_original) - 1) == 0,
            "restore the original sector after a partial DMA write failure");
    }
    if (passed)
    {
        fail_next_flush = true;
        const size_t writes_before_failure = sector_write_count;
        const size_t flushes_before_failure = sector_flush_count;
        const bool failed_flush_reported =
            !FAT32::overwrite_single_sector_file(
                read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                write_modified, sizeof(write_modified) - 1);
        write_file_size = 0;
        std::memset(write_file_data, 0, sizeof(write_file_data));
        passed = expect(
            failed_flush_reported &&
                sector_write_count == writes_before_failure + 2 &&
                sector_flush_count == flushes_before_failure + 1 &&
                FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                        write_file_data,
                                        sizeof(write_file_data),
                                        &write_file_size) ==
                    FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(write_original) - 1 &&
                std::memcmp(write_file_data, write_original,
                            sizeof(write_original) - 1) == 0,
            "restore the original sector after a flush failure");
    }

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

    if (passed)
    {
        static const uint8_t cache_short[] = "cached resize";
        VFS::Handle cached_write_file = 0;
        uint8_t cached_contents[sizeof(write_original)]{};
        passed = expect(
            VFS::open("/RWTEST.TXT", VFS::READ, &cached_write_file) == 0 &&
                VFS::read(cached_write_file, cached_contents,
                          sizeof(cached_contents)) ==
                    static_cast<int64_t>(sizeof(write_original) - 1) &&
                std::memcmp(cached_contents, write_original,
                            sizeof(write_original) - 1) == 0,
            "cache the guarded FAT32 file through VFS");
        if (cached_write_file)
            VFS::close(cached_write_file);

        const bool disk_updated = passed &&
            FAT32::overwrite_single_sector_file(
                read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
                cache_short, sizeof(cache_short) - 1);
        passed = expect(disk_updated &&
                            VFS::refresh_read_only_file(
                                "/RWTEST.TXT", cache_short,
                                sizeof(cache_short) - 1),
                        "refresh VFS cache after guarded resize");

        cached_write_file = 0;
        std::memset(cached_contents, 0, sizeof(cached_contents));
        passed = passed &&
            VFS::open("/RWTEST.TXT", VFS::READ, &cached_write_file) == 0 &&
            VFS::read(cached_write_file, cached_contents,
                      sizeof(cached_contents)) ==
                static_cast<int64_t>(sizeof(cache_short) - 1) &&
            std::memcmp(cached_contents, cache_short,
                        sizeof(cache_short) - 1) == 0;
        if (cached_write_file)
            VFS::close(cached_write_file);

        const bool disk_restored = FAT32::overwrite_single_sector_file(
            read_sector, write_sector, flush_disk, &volume, "/RWTEST.TXT",
            write_original, sizeof(write_original) - 1);
        passed = expect(passed && disk_restored &&
                            VFS::refresh_read_only_file(
                                "/RWTEST.TXT", write_original,
                                sizeof(write_original) - 1),
                        "restore disk fixture and its VFS cache");
    }

    char entries[VFS::MAX_DIRECTORY_LIST_BYTES]{};
    if (passed)
    {
        const int64_t length = VFS::list_directory(
            "/", entries, sizeof(entries));
        static const char expected_root[] =
            "HELLO.TXT\0DOCS/\0RWTEST.TXT\0";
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

    if (passed)
    {
        passed = expect(FAT32::enable_guarded_overwrite(
                            read_sector, write_sector, flush_disk, &volume),
                        "enable guarded FAT32 file creation for the test");
        VFS::Handle ram_file = 0;
        const bool ram_file_created = passed &&
            VFS::open("/RAMONLY.TXT",
                      VFS::READ | VFS::WRITE | VFS::CREATE,
                      &ram_file) == 0;
        if (ram_file)
            VFS::close(ram_file);
        passed = expect(ram_file_created &&
                            !FAT32::guarded_create_file(
                                "/RAMONLY.TXT"),
                        "avoid duplicate names already present in RAM VFS");
    }
    if (passed)
    {
        fail_next_write_partially = true;
        size_t absent_size = 0;
        const bool failed_create_rolled_back = passed &&
            !FAT32::guarded_create_file("/FAIL.TMP") &&
            FAT32::read_file_result(read_sector, &volume, "/FAIL.TMP",
                                    nullptr, 0, &absent_size) ==
                FAT32::FileReadResult::NotFound;
        passed = expect(failed_create_rolled_back,
                        "roll back a partial FAT32 directory-entry write");
    }
    if (passed)
    {
        const bool created = FAT32::guarded_create_file("/NEWFILE.TXT");
        size_t empty_size = 1;
        const bool empty_file_readable =
            FAT32::read_file_result(read_sector, &volume, "/newfile.txt",
                                    nullptr, 0, &empty_size) ==
                FAT32::FileReadResult::Loaded && empty_size == 0;
        passed = expect(created && empty_file_readable &&
                            !FAT32::guarded_create_file(
                                "/NEWFILE.TXT"),
                        "create a new root-level FAT 8.3 file and reject duplicates");
        Listing created_listing{};
        passed = expect(
            passed && FAT32::list_root_files(read_sector, &volume,
                                              collect_entry,
                                              &created_listing) &&
                created_listing.count == 4 &&
                std::strcmp(created_listing.names[3], "NEWFILE.TXT") == 0,
            "list a newly created disk-backed FAT32 file");

        uint8_t delete_fixture[1300]{};
        for (size_t index = 0; index < sizeof(delete_fixture); ++index)
            delete_fixture[index] = static_cast<uint8_t>(index ^ 0xA5U);
        passed = expect(
            passed && FAT32::guarded_overwrite_file(
                          "/NEWFILE.TXT", delete_fixture,
                          sizeof(delete_fixture)),
            "write cluster-backed contents to the new disk file");
        VFS::Handle delete_handle = 0;
        uint8_t cached_delete_contents[1300]{};
        passed = expect(
            passed && VFS::open("/NEWFILE.TXT", VFS::READ,
                                &delete_handle) == 0 &&
                VFS::read(delete_handle, cached_delete_contents,
                          sizeof(cached_delete_contents)) ==
                    static_cast<int64_t>(sizeof(delete_fixture)) &&
                std::memcmp(cached_delete_contents, delete_fixture,
                            sizeof(delete_fixture)) == 0,
            "cache the file before testing guarded deletion");
        if (delete_handle)
            VFS::close(delete_handle);

        fail_write_at = sector_write_count + 5;
        const bool failed_delete_rolled_back = passed &&
            !FAT32::guarded_delete_file("/NEWFILE.TXT") &&
            FAT32::read_file_result(read_sector, &volume, "/NEWFILE.TXT",
                                    cached_delete_contents,
                                    sizeof(cached_delete_contents),
                                    &write_file_size) ==
                FAT32::FileReadResult::Loaded &&
            write_file_size == sizeof(delete_fixture) &&
            std::memcmp(cached_delete_contents, delete_fixture,
                        sizeof(delete_fixture)) == 0;
        passed = expect(failed_delete_rolled_back,
                        "roll back FAT, FSInfo, and directory after delete failure");

        delete_handle = 0;
        passed = expect(
            passed && FAT32::guarded_delete_file("/NEWFILE.TXT") &&
                FAT32::read_file_result(
                    read_sector, &volume, "/NEWFILE.TXT",
                    cached_delete_contents, sizeof(cached_delete_contents),
                    &write_file_size) == FAT32::FileReadResult::NotFound &&
                VFS::open("/NEWFILE.TXT", VFS::READ,
                          &delete_handle) == -2,
            "delete a disk-backed file and invalidate the VFS cache");
        if (delete_handle)
            VFS::close(delete_handle);

        uint8_t freed_fat[512]{};
        bool delete_clusters_freed = true;
        for (size_t copy = 0; copy < 2; ++copy)
        {
            const uint64_t fat_lba = PARTITION_START + 32 + copy * 1024;
            delete_clusters_freed = delete_clusters_freed &&
                read_sector(fat_lba, freed_fat);
            for (size_t cluster = 9; delete_clusters_freed && cluster <= 11;
                 ++cluster)
            {
                for (size_t byte = 0; byte < 4; ++byte)
                    delete_clusters_freed = delete_clusters_freed &&
                        freed_fat[cluster * 4 + byte] == 0;
            }
        }
        passed = expect(delete_clusters_freed,
                        "free the deleted file's clusters in both FAT copies");
    }
    if (passed)
    {
        const bool nested_created =
            FAT32::guarded_create_file("/DOCS/NESTED.TXT");
        static const uint8_t nested_disk_content[] =
            "nested FAT32 file write works";
        passed = expect(
            nested_created && FAT32::guarded_overwrite_file(
                                  "/DOCS/NESTED.TXT", nested_disk_content,
                                  sizeof(nested_disk_content) - 1),
            "create and write a file inside an existing FAT32 directory");

        VFS::Handle nested_disk_handle = 0;
        uint8_t nested_disk_readback[sizeof(nested_disk_content)]{};
        passed = expect(
            passed && VFS::open("/DOCS/NESTED.TXT", VFS::READ,
                                &nested_disk_handle) == 0 &&
                VFS::read(nested_disk_handle, nested_disk_readback,
                          sizeof(nested_disk_readback)) ==
                    static_cast<int64_t>(sizeof(nested_disk_content) - 1) &&
                std::memcmp(nested_disk_readback, nested_disk_content,
                            sizeof(nested_disk_content) - 1) == 0,
            "read the nested disk file through the VFS");
        if (nested_disk_handle)
            VFS::close(nested_disk_handle);

        passed = expect(passed && FAT32::guarded_delete_file(
                                      "/DOCS/NESTED.TXT") &&
                            FAT32::read_file_result(
                                read_sector, &volume, "/DOCS/NESTED.TXT",
                                nullptr, 0, &write_file_size) ==
                                FAT32::FileReadResult::NotFound,
                        "delete a nested file through the guarded FAT32 path");
        Listing nested_listing_after_delete{};
        passed = expect(
            passed && FAT32::list_directory(
                          read_sector, &volume, "/DOCS", collect_entry,
                          &nested_listing_after_delete) &&
                nested_listing_after_delete.count == 3,
            "remove the deleted file from the nested directory listing");
    }

    if (passed)
    {
        fail_write_at = sector_write_count + 6;
        const bool mkdir_rolled_back =
            !FAT32::guarded_create_directory("/ROLLBACK") &&
            FAT32::read_file_result(read_sector, &volume, "/ROLLBACK/NO.TXT",
                                    nullptr, 0, &write_file_size) ==
                FAT32::FileReadResult::NotFound;
        passed = expect(mkdir_rolled_back,
                        "roll back the new cluster and FAT32 directory entry after an I/O failure");
    }
    if (passed)
    {
        const bool created_directory =
            FAT32::guarded_create_directory("/WORK");
        Listing root_after_mkdir{};
        bool found_work_directory = false;
        if (created_directory && FAT32::list_root_files(
                                     read_sector, &volume, collect_entry,
                                     &root_after_mkdir))
        {
            for (size_t index = 0; index < root_after_mkdir.count; ++index)
            {
                if (std::strcmp(root_after_mkdir.names[index], "WORK") == 0 &&
                    root_after_mkdir.directories[index])
                    found_work_directory = true;
            }
        }
        passed = expect(created_directory && found_work_directory &&
                            !FAT32::guarded_create_directory("/WORK") &&
                            FAT32::guarded_create_directory("/DOCS/CHILD"),
                        "create unique root and nested FAT32 directories");

        static const uint8_t child_data[] = "file inside new directory";
        uint8_t child_readback[64]{};
        const bool child_file_works = passed &&
            FAT32::guarded_create_file("/WORK/CHILD.TXT") &&
            FAT32::guarded_overwrite_file("/WORK/CHILD.TXT", child_data,
                                          sizeof(child_data) - 1) &&
            FAT32::read_file_result(read_sector, &volume,
                                    "/WORK/CHILD.TXT", child_readback,
                                    sizeof(child_readback), &write_file_size) ==
                FAT32::FileReadResult::Loaded &&
            write_file_size == sizeof(child_data) - 1 &&
            std::memcmp(child_readback, child_data,
                        sizeof(child_data) - 1) == 0;
        Listing child_listing{};
        passed = expect(child_file_works && FAT32::list_directory(
                            read_sector, &volume, "/WORK", collect_entry,
                            &child_listing) && child_listing.count == 1 &&
                            std::strcmp(child_listing.names[0], "CHILD.TXT") == 0,
                        "resolve and list files inside a newly allocated directory");

        uint32_t allocated_cluster = 0;
        const uint64_t root_data_lba = volume.first_data_lba +
            static_cast<uint64_t>(volume.root_cluster - 2) *
                volume.sectors_per_cluster;
        uint8_t root_sector[512]{};
        if (read_sector(root_data_lba, root_sector))
        {
            for (size_t offset = 0; offset < sizeof(root_sector); offset += 32)
            {
                if (std::memcmp(root_sector + offset, "WORK       ", 11) == 0)
                {
                    allocated_cluster =
                        (static_cast<uint32_t>(root_sector[offset + 20]) << 16) |
                        (static_cast<uint32_t>(root_sector[offset + 21]) << 24) |
                        root_sector[offset + 26] |
                        (static_cast<uint32_t>(root_sector[offset + 27]) << 8);
                    break;
                }
            }
        }
        uint8_t fat_copy[512]{};
        bool directory_fat_mirrored = allocated_cluster != 0;
        uint8_t directory_sector[512]{};
        const uint64_t directory_lba = volume.first_data_lba +
            static_cast<uint64_t>(allocated_cluster - 2) *
                volume.sectors_per_cluster;
        const bool dot_entries_valid = allocated_cluster != 0 &&
            read_sector(directory_lba, directory_sector) &&
            std::memcmp(directory_sector, ".          ", 11) == 0 &&
            directory_sector[11] == 0x10 &&
            std::memcmp(directory_sector + 32, "..         ", 11) == 0 &&
            directory_sector[43] == 0x10 &&
            (((static_cast<uint32_t>(directory_sector[20]) << 16) |
              (static_cast<uint32_t>(directory_sector[21]) << 24) |
              directory_sector[26] |
              (static_cast<uint32_t>(directory_sector[27]) << 8)) ==
             allocated_cluster) && directory_sector[52] == 0 &&
            directory_sector[53] == 0 && directory_sector[58] == 0 &&
            directory_sector[59] == 0;
        for (size_t copy = 0; copy < 2 && directory_fat_mirrored; ++copy)
        {
            const uint64_t lba = PARTITION_START + 32 + copy * 1024 +
                                 allocated_cluster / 128;
            const size_t offset = static_cast<size_t>(allocated_cluster % 128) * 4;
            directory_fat_mirrored = read_sector(lba, fat_copy) &&
                ((static_cast<uint32_t>(fat_copy[offset]) |
                  (static_cast<uint32_t>(fat_copy[offset + 1]) << 8) |
                  (static_cast<uint32_t>(fat_copy[offset + 2]) << 16) |
                  (static_cast<uint32_t>(fat_copy[offset + 3]) << 24)) &
                 0x0FFFFFFFU) >= 0x0FFFFFF8U;
        }
        passed = expect(passed && directory_fat_mirrored && dot_entries_valid,
                        "initialize dot entries and mirror the directory cluster in both FATs");

        passed = expect(passed &&
                            !FAT32::guarded_delete_directory("/WORK"),
                        "refuse to remove a directory that contains a file");
        const bool deleted_child_file = passed &&
            FAT32::guarded_delete_file("/WORK/CHILD.TXT");
        passed = expect(deleted_child_file,
                        "delete a file before removing its parent directory");

        const bool work_removed = passed &&
            FAT32::guarded_delete_directory("/WORK");
        Listing root_after_rmdir{};
        bool work_still_listed = false;
        if (work_removed && FAT32::list_root_files(
                                read_sector, &volume, collect_entry,
                                &root_after_rmdir))
        {
            for (size_t index = 0; index < root_after_rmdir.count; ++index)
                work_still_listed = work_still_listed ||
                    std::strcmp(root_after_rmdir.names[index], "WORK") == 0;
        }
        bool work_cluster_freed = work_removed && !work_still_listed;
        for (size_t copy = 0; copy < 2 && work_cluster_freed; ++copy)
        {
            const uint64_t lba = PARTITION_START + 32 + copy * 1024 +
                                 allocated_cluster / 128;
            const size_t offset = static_cast<size_t>(allocated_cluster % 128) * 4;
            work_cluster_freed = read_sector(lba, fat_copy) &&
                fat_copy[offset] == 0 && fat_copy[offset + 1] == 0 &&
                fat_copy[offset + 2] == 0 && fat_copy[offset + 3] == 0;
        }
        passed = expect(passed && work_removed && work_cluster_freed,
                        "remove an empty directory and free its cluster in both FAT copies");

        fail_write_at = sector_write_count + 5;
        const bool rmdir_rolled_back = passed &&
            !FAT32::guarded_delete_directory("/DOCS/CHILD");
        Listing docs_after_failed_rmdir{};
        passed = expect(
            rmdir_rolled_back && FAT32::list_directory(
                                      read_sector, &volume, "/DOCS",
                                      collect_entry,
                                      &docs_after_failed_rmdir) &&
                docs_after_failed_rmdir.count == 4,
            "restore the directory entry and FAT after an rmdir write failure");
        passed = expect(passed &&
                            FAT32::guarded_delete_directory("/DOCS/CHILD"),
                        "remove an empty nested directory");
        Listing docs_after_rmdir{};
        passed = expect(passed && FAT32::list_directory(
                            read_sector, &volume, "/DOCS", collect_entry,
                            &docs_after_rmdir) && docs_after_rmdir.count == 3,
                        "omit a removed nested directory from the listing");
    }

    if (passed)
    {
        bool filled_new_directory =
            FAT32::guarded_create_directory("/FULL");
        char path[32];
        for (unsigned index = 0; index < 14 && filled_new_directory; ++index)
        {
            std::snprintf(path, sizeof(path), "/FULL/F%02u.TMP", index);
            filled_new_directory = FAT32::guarded_create_file(path);
        }
        passed = expect(filled_new_directory,
                        "fill every initial slot in a new FAT32 directory");

        fail_write_at = sector_write_count + 5;
        const bool failed_extension_rolled_back = passed &&
            !FAT32::guarded_create_file("/FULL/EXT.TMP") &&
            FAT32::read_file_result(read_sector, &volume, "/FULL/EXT.TMP",
                                    nullptr, 0, &write_file_size) ==
                FAT32::FileReadResult::NotFound;
        passed = expect(failed_extension_rolled_back,
                        "roll back directory growth after a metadata write failure");

        const bool extension_succeeded = passed &&
            FAT32::guarded_create_file("/FULL/EXT.TMP");
        Listing extended_listing{};
        passed = expect(extension_succeeded && FAT32::list_directory(
                            read_sector, &volume, "/FULL", collect_entry,
                            &extended_listing) && extended_listing.count == 15,
                        "extend a full FAT32 directory by one cluster");
    }

    if (passed)
    {
        bool filled_parent = FAT32::guarded_create_directory("/PARENT");
        char path[36];
        for (unsigned index = 0; index < 14 && filled_parent; ++index)
        {
            std::snprintf(path, sizeof(path), "/PARENT/P%02u.TMP", index);
            filled_parent = FAT32::guarded_create_file(path);
        }
        passed = expect(filled_parent,
                        "fill the parent directory before creating a child directory");

        fail_write_at = sector_write_count + 6;
        const bool failed_mkdir_rolled_back = passed &&
            !FAT32::guarded_create_directory("/PARENT/CHILD");
        Listing parent_after_failed_mkdir{};
        passed = expect(
            failed_mkdir_rolled_back && FAT32::list_directory(
                                            read_sector, &volume, "/PARENT",
                                            collect_entry,
                                            &parent_after_failed_mkdir) &&
                parent_after_failed_mkdir.count == 14,
            "roll back parent-directory growth and child allocation after an I/O failure");

        const bool child_created = passed &&
            FAT32::guarded_create_directory("/PARENT/CHILD");
        Listing parent_after_mkdir{};
        Listing new_child_listing{};
        bool child_is_directory = false;
        if (child_created && FAT32::list_directory(
                                 read_sector, &volume, "/PARENT",
                                 collect_entry, &parent_after_mkdir))
        {
            for (size_t index = 0; index < parent_after_mkdir.count; ++index)
            {
                if (std::strcmp(parent_after_mkdir.names[index], "CHILD") == 0 &&
                    parent_after_mkdir.directories[index])
                    child_is_directory = true;
            }
        }
        passed = expect(child_created && child_is_directory &&
                            parent_after_mkdir.count == 15 &&
                            FAT32::list_directory(
                                read_sector, &volume, "/PARENT/CHILD",
                                collect_entry, &new_child_listing) &&
                            new_child_listing.count == 0,
                        "extend a full parent directory to create and resolve a child directory");

        bool emptied_parent = passed &&
            FAT32::guarded_delete_directory("/PARENT/CHILD");
        for (unsigned index = 0; index < 14 && emptied_parent; ++index)
        {
            std::snprintf(path, sizeof(path), "/PARENT/P%02u.TMP", index);
            emptied_parent = FAT32::guarded_delete_file(path);
        }

        uint32_t parent_clusters[2]{};
        const uint64_t root_lba = volume.first_data_lba +
            static_cast<uint64_t>(volume.root_cluster - 2) *
                volume.sectors_per_cluster;
        uint8_t sector[512]{};
        if (emptied_parent && read_sector(root_lba, sector))
        {
            for (size_t offset = 0; offset < sizeof(sector); offset += 32)
            {
                if (std::memcmp(sector + offset, "PARENT     ", 11) == 0)
                {
                    parent_clusters[0] =
                        (static_cast<uint32_t>(sector[offset + 20]) << 16) |
                        (static_cast<uint32_t>(sector[offset + 21]) << 24) |
                        sector[offset + 26] |
                        (static_cast<uint32_t>(sector[offset + 27]) << 8);
                    break;
                }
            }
        }
        if (parent_clusters[0] >= 2 &&
            parent_clusters[0] <= volume.cluster_count + 1)
        {
            const uint64_t fat_lba = PARTITION_START + 32 +
                                     parent_clusters[0] / 128;
            if (read_sector(fat_lba, sector))
            {
                const size_t offset =
                    static_cast<size_t>(parent_clusters[0] % 128) * 4;
                parent_clusters[1] =
                    static_cast<uint32_t>(sector[offset]) |
                    (static_cast<uint32_t>(sector[offset + 1]) << 8) |
                    (static_cast<uint32_t>(sector[offset + 2]) << 16) |
                    (static_cast<uint32_t>(sector[offset + 3]) << 24);
                parent_clusters[1] &= 0x0FFFFFFFU;
            }
        }
        const bool parent_chain_valid =
            parent_clusters[0] >= 2 && parent_clusters[1] >= 2 &&
            parent_clusters[1] <= volume.cluster_count + 1;
        fail_write_at = sector_write_count + 5;
        const bool failed_multicluster_rmdir_rolled_back =
            parent_chain_valid &&
            !FAT32::guarded_delete_directory("/PARENT");
        Listing parent_after_failed_delete{};
        bool parent_restored = false;
        if (failed_multicluster_rmdir_rolled_back &&
            FAT32::list_root_files(read_sector, &volume, collect_entry,
                                   &parent_after_failed_delete))
        {
            for (size_t index = 0;
                 index < parent_after_failed_delete.count; ++index)
            {
                parent_restored = parent_restored ||
                    std::strcmp(parent_after_failed_delete.names[index],
                                "PARENT") == 0;
            }
        }
        passed = expect(emptied_parent && parent_chain_valid &&
                            failed_multicluster_rmdir_rolled_back &&
                            parent_restored,
                        "roll back a multi-cluster directory removal failure");
        const bool removed_multicluster_parent = parent_chain_valid &&
            passed && FAT32::guarded_delete_directory("/PARENT");
        Listing root_after_parent_delete{};
        bool parent_visible = false;
        if (removed_multicluster_parent && FAT32::list_root_files(
                read_sector, &volume, collect_entry, &root_after_parent_delete))
        {
            for (size_t index = 0; index < root_after_parent_delete.count; ++index)
                parent_visible = parent_visible ||
                    std::strcmp(root_after_parent_delete.names[index], "PARENT") == 0;
        }
        bool parent_clusters_freed = removed_multicluster_parent &&
                                     !parent_visible;
        for (size_t copy = 0; copy < 2 && parent_clusters_freed; ++copy)
        {
            for (size_t cluster_index = 0; cluster_index < 2; ++cluster_index)
            {
                const uint32_t cluster = parent_clusters[cluster_index];
                const uint64_t lba = PARTITION_START + 32 + copy * 1024 +
                                     cluster / 128;
                const size_t offset = static_cast<size_t>(cluster % 128) * 4;
                parent_clusters_freed = read_sector(lba, sector) &&
                    sector[offset] == 0 && sector[offset + 1] == 0 &&
                    sector[offset + 2] == 0 && sector[offset + 3] == 0;
            }
        }
        passed = expect(passed && emptied_parent && parent_chain_valid &&
                            removed_multicluster_parent &&
                            parent_clusters_freed,
                        "remove an empty multi-cluster directory and free its full chain");
    }

    if (passed)
    {
        fail_next_write_partially = true;
        size_t absent_size = 0;
        const bool failed_long_create_rolled_back =
            !FAT32::guarded_create_file("/DOCS/Failed Long Name.txt") &&
            FAT32::read_file_result(read_sector, &volume,
                                    "/DOCS/Failed Long Name.txt", nullptr, 0,
                                    &absent_size) ==
                FAT32::FileReadResult::NotFound;
        passed = expect(failed_long_create_rolled_back,
                        "roll back a partial long-filename directory entry write");

        const bool long_file_created = passed &&
            FAT32::guarded_create_file("/DOCS/Long Created File.txt");
        const bool duplicate_long_name_rejected =
            !FAT32::guarded_create_file("/docs/long created file.TXT");
        size_t alias_size = 1;
        const bool generated_alias_works =
            FAT32::read_file_result(read_sector, &volume,
                                    "/DOCS/LONGCR~1.TXT", nullptr, 0,
                                    &alias_size) ==
                FAT32::FileReadResult::Loaded && alias_size == 0;
        VFS::Handle long_file_handle = 0;
        const bool long_file_readable = long_file_created &&
            VFS::open("/docs/long created file.txt", VFS::READ,
                      &long_file_handle) == 0 &&
            VFS::read(long_file_handle, write_file_data,
                      sizeof(write_file_data)) == 0;
        if (long_file_handle)
            VFS::close(long_file_handle);
        Listing docs_after_long_create{};
        bool long_name_listed = false;
        if (long_file_readable && FAT32::list_directory(
                                      read_sector, &volume, "/DOCS",
                                      collect_entry, &docs_after_long_create))
        {
            for (size_t index = 0; index < docs_after_long_create.count; ++index)
            {
                long_name_listed = long_name_listed ||
                    std::strcmp(docs_after_long_create.names[index],
                                "Long Created File.txt") == 0;
            }
        }
        passed = expect(long_file_readable && duplicate_long_name_rejected &&
                            generated_alias_works &&
                            long_name_listed,
                        "create, list, and read an ASCII FAT32 long filename");

        if (passed)
        {
            fail_next_write_partially = true;
            size_t still_present_size = 1;
            const bool failed_long_delete_rolled_back =
                !FAT32::guarded_delete_file(
                    "/DOCS/Long Created File.txt") &&
                FAT32::read_file_result(
                    read_sector, &volume, "/DOCS/Long Created File.txt",
                    nullptr, 0, &still_present_size) ==
                    FAT32::FileReadResult::Loaded && still_present_size == 0;
            passed = expect(failed_long_delete_rolled_back,
                            "restore LFN and short entries after a partial delete");

            VFS::Handle cached_again = 0;
            const bool cached_after_rollback = passed &&
                VFS::open("/DOCS/Long Created File.txt", VFS::READ,
                          &cached_again) == 0 &&
                VFS::read(cached_again, write_file_data,
                          sizeof(write_file_data)) == 0;
            if (cached_again)
                VFS::close(cached_again);
            const bool deleted_by_alias = passed &&
                cached_after_rollback &&
                FAT32::guarded_delete_file("/DOCS/LONGCR~1.TXT") &&
                FAT32::read_file_result(
                    read_sector, &volume, "/DOCS/Long Created File.txt",
                    nullptr, 0, &still_present_size) ==
                    FAT32::FileReadResult::NotFound &&
                FAT32::read_file_result(
                    read_sector, &volume, "/DOCS/LONGCR~1.TXT", nullptr, 0,
                    &still_present_size) == FAT32::FileReadResult::NotFound &&
                VFS::open("/DOCS/Long Created File.txt", VFS::READ,
                          &cached_again) == -2;
            Listing docs_after_long_delete{};
            bool long_name_remains = false;
            if (deleted_by_alias && FAT32::list_directory(
                                        read_sector, &volume, "/DOCS",
                                        collect_entry,
                                        &docs_after_long_delete))
            {
                for (size_t index = 0;
                     index < docs_after_long_delete.count; ++index)
                {
                    long_name_remains = long_name_remains ||
                        std::strcmp(docs_after_long_delete.names[index],
                                    "Long Created File.txt") == 0;
                }
            }
            passed = expect(deleted_by_alias && !long_name_remains,
                            "delete an LFN file by alias and remove both entries");
        }

        if (passed)
        {
            fail_next_write_partially = true;
            size_t absent_child_size = 0;
            const bool failed_lfn_mkdir_rolled_back =
                !FAT32::guarded_create_directory(
                    "/DOCS/Failed Long Directory") &&
                FAT32::read_file_result(
                    read_sector, &volume,
                    "/DOCS/Failed Long Directory/NO.TXT", nullptr, 0,
                    &absent_child_size) == FAT32::FileReadResult::NotFound;
            passed = expect(failed_lfn_mkdir_rolled_back,
                            "roll back a failed LFN directory creation");

            const bool long_directory_created = passed &&
                FAT32::guarded_create_directory(
                    "/DOCS/Long Directory");
            const bool duplicate_long_directory_rejected =
                !FAT32::guarded_create_directory(
                    "/docs/long directory");
            Listing docs_after_lfn_mkdir{};
            bool long_directory_listed = false;
            if (long_directory_created && FAT32::list_directory(
                                              read_sector, &volume, "/DOCS",
                                              collect_entry,
                                              &docs_after_lfn_mkdir))
            {
                for (size_t index = 0;
                     index < docs_after_lfn_mkdir.count; ++index)
                {
                    long_directory_listed = long_directory_listed ||
                        (docs_after_lfn_mkdir.directories[index] &&
                         std::strcmp(docs_after_lfn_mkdir.names[index],
                                     "Long Directory") == 0);
                }
            }

            static const uint8_t long_directory_child[] =
                "nested in an LFN directory";
            uint8_t long_directory_child_readback[64]{};
            const bool child_file_created = long_directory_created &&
                FAT32::guarded_create_file(
                    "/DOCS/Long Directory/CHILD.TXT");
            const bool child_file_written = child_file_created &&
                FAT32::guarded_overwrite_file(
                    "/DOCS/Long Directory/CHILD.TXT",
                    long_directory_child,
                    sizeof(long_directory_child) - 1);
            const bool child_read_by_alias = child_file_written &&
                FAT32::read_file_result(read_sector, &volume,
                    "/DOCS/LONGDI~1/CHILD.TXT",
                    long_directory_child_readback,
                    sizeof(long_directory_child_readback),
                    &write_file_size) == FAT32::FileReadResult::Loaded &&
                write_file_size == sizeof(long_directory_child) - 1 &&
                std::memcmp(long_directory_child_readback,
                            long_directory_child,
                            sizeof(long_directory_child) - 1) == 0;
            passed = expect(long_directory_created &&
                                duplicate_long_directory_rejected &&
                                long_directory_listed && child_read_by_alias,
                            "create, list, and resolve a printable-ASCII LFN directory");

            const bool nonempty_directory_preserved = passed &&
                !FAT32::guarded_delete_directory(
                    "/DOCS/Long Directory") &&
                FAT32::read_file_result(
                    read_sector, &volume,
                    "/DOCS/LONGDI~1/CHILD.TXT",
                    long_directory_child_readback,
                    sizeof(long_directory_child_readback),
                    &write_file_size) == FAT32::FileReadResult::Loaded;
            passed = expect(nonempty_directory_preserved,
                            "refuse to delete an LFN directory containing a file");

            const bool deleted_lfn_directory_child = passed &&
                FAT32::guarded_delete_file(
                    "/DOCS/Long Directory/CHILD.TXT");
            fail_write_at = sector_write_count + 5;
            const bool failed_lfn_rmdir_rolled_back =
                deleted_lfn_directory_child &&
                !FAT32::guarded_delete_directory(
                    "/DOCS/LONGDI~1");
            Listing docs_after_failed_lfn_rmdir{};
            bool long_directory_survived = false;
            if (failed_lfn_rmdir_rolled_back && FAT32::list_directory(
                    read_sector, &volume, "/DOCS", collect_entry,
                    &docs_after_failed_lfn_rmdir))
            {
                for (size_t index = 0;
                     index < docs_after_failed_lfn_rmdir.count; ++index)
                {
                    long_directory_survived = long_directory_survived ||
                        (docs_after_failed_lfn_rmdir.directories[index] &&
                         std::strcmp(
                             docs_after_failed_lfn_rmdir.names[index],
                             "Long Directory") == 0);
                }
            }
            passed = expect(failed_lfn_rmdir_rolled_back &&
                                long_directory_survived,
                            "roll back a failed LFN directory deletion by alias");

            const bool deleted_lfn_directory = passed &&
                FAT32::guarded_delete_directory(
                    "/DOCS/Long Directory");
            Listing docs_after_lfn_rmdir{};
            bool long_directory_remains = false;
            if (deleted_lfn_directory && FAT32::list_directory(
                    read_sector, &volume, "/DOCS", collect_entry,
                    &docs_after_lfn_rmdir))
            {
                for (size_t index = 0;
                     index < docs_after_lfn_rmdir.count; ++index)
                {
                    long_directory_remains = long_directory_remains ||
                        std::strcmp(docs_after_lfn_rmdir.names[index],
                                    "Long Directory") == 0 ||
                        std::strcmp(docs_after_lfn_rmdir.names[index],
                                    "LONGDI~1") == 0;
                }
            }
            passed = expect(deleted_lfn_directory &&
                                !long_directory_remains &&
                                !FAT32::list_directory(
                                    read_sector, &volume,
                                    "/DOCS/LONGDI~1", collect_entry,
                                    &docs_after_lfn_rmdir),
                            "remove an empty LFN directory by long name and clean its alias");
        }
    }

    if (passed)
    {
        static const uint8_t rename_contents[] =
            "rename keeps file bytes intact";
        uint8_t rename_readback[sizeof(rename_contents)]{};
        size_t rename_read_size = 0;
        const bool rename_source_created =
            FAT32::guarded_create_file("/DOCS/Old Rename Test.txt") &&
            FAT32::guarded_overwrite_file(
                "/DOCS/Old Rename Test.txt", rename_contents,
                sizeof(rename_contents) - 1);
        const bool rename_collision_rejected = rename_source_created &&
            !FAT32::guarded_rename_file(
                "/DOCS/Old Rename Test.txt", "/DOCS/README.TXT");
        passed = expect(rename_collision_rejected,
                        "reject a rename to an existing file name");
        VFS::Handle rename_handle = 0;
        const bool rename_source_cached = passed &&
            VFS::open("/DOCS/Old Rename Test.txt", VFS::READ,
                      &rename_handle) == 0;
        const bool open_file_rename_rejected = rename_source_cached &&
            !FAT32::guarded_rename_file(
                "/DOCS/Old Rename Test.txt", "/Moved Rename Test.txt");
        if (rename_handle)
            VFS::close(rename_handle);
        passed = expect(open_file_rename_rejected,
                        "refuse to rename a file with an open cached handle");

        fail_write_at = sector_write_count + 2;
        const bool rename_rollback_passed = passed &&
            !FAT32::guarded_rename_file(
                "/DOCS/Old Rename Test.txt", "/Moved Rename Test.txt") &&
            FAT32::read_file_result(
                read_sector, &volume, "/DOCS/Old Rename Test.txt",
                rename_readback, sizeof(rename_readback),
                &rename_read_size) == FAT32::FileReadResult::Loaded &&
            rename_read_size == sizeof(rename_contents) - 1 &&
            std::memcmp(rename_readback, rename_contents,
                        sizeof(rename_contents) - 1) == 0 &&
            FAT32::read_file_result(
                read_sector, &volume, "/Moved Rename Test.txt", nullptr, 0,
                &rename_read_size) == FAT32::FileReadResult::NotFound;
        passed = expect(rename_rollback_passed,
                        "roll back a cross-directory LFN file rename failure");

        const bool renamed_to_root = passed &&
            FAT32::guarded_rename_file(
                "/DOCS/Old Rename Test.txt", "/Moved Rename Test.txt");
        passed = expect(renamed_to_root,
                        "commit a cross-directory long-name file rename");
        std::memset(rename_readback, 0, sizeof(rename_readback));
        size_t moved_read_size = 0;
        size_t missing_source_size = 0;
        const FAT32::FileReadResult moved_read_result = renamed_to_root
            ? FAT32::read_file_result(
                read_sector, &volume, "/Moved Rename Test.txt",
                rename_readback, sizeof(rename_readback),
                &moved_read_size)
            : FAT32::FileReadResult::Error;
        const FAT32::FileReadResult old_read_result = renamed_to_root
            ? FAT32::read_file_result(
                read_sector, &volume, "/DOCS/Old Rename Test.txt", nullptr, 0,
                &missing_source_size)
            : FAT32::FileReadResult::Error;
        const bool renamed_contents_valid = passed &&
            moved_read_result == FAT32::FileReadResult::Loaded &&
            moved_read_size == sizeof(rename_contents) - 1 &&
            std::memcmp(rename_readback, rename_contents,
                        sizeof(rename_contents) - 1) == 0 &&
            old_read_result == FAT32::FileReadResult::NotFound;
        passed = expect(renamed_contents_valid,
                        "move a long-name file across directories and preserve its data");

        const bool renamed_by_alias = passed &&
            FAT32::guarded_rename_file(
                "/MOVEDR~1.TXT", "/DOCS/Final Rename.txt");
        passed = expect(renamed_by_alias,
                        "resolve and commit a rename from the generated short alias");
        std::memset(rename_readback, 0, sizeof(rename_readback));
        size_t final_read_size = 0;
        size_t missing_alias_size = 0;
        const bool alias_rename_valid = passed &&
            FAT32::read_file_result(
                read_sector, &volume, "/DOCS/Final Rename.txt",
                rename_readback, sizeof(rename_readback),
                &final_read_size) == FAT32::FileReadResult::Loaded &&
            final_read_size == sizeof(rename_contents) - 1 &&
            std::memcmp(rename_readback, rename_contents,
                        sizeof(rename_contents) - 1) == 0 &&
            FAT32::read_file_result(
                read_sector, &volume, "/MOVEDR~1.TXT", nullptr, 0,
                &missing_alias_size) == FAT32::FileReadResult::NotFound;
        passed = expect(alias_rename_valid,
                        "rename a disk file by its 8.3 alias into a long name");
    }

    if (passed)
    {
        uint8_t source_data[FAT32::MAX_WRITE_SIZE]{};
        uint8_t copied_data[FAT32::MAX_WRITE_SIZE]{};
        size_t source_size = 0;
        size_t copied_size = 0;
        const bool copy_source_readable =
            FAT32::read_file_result(read_sector, &volume,
                                    "/DOCS/README.TXT", source_data,
                                    sizeof(source_data), &source_size) ==
                FAT32::FileReadResult::Loaded;
        passed = expect(copy_source_readable && source_size != 0,
                        "load source data for guarded file copy");

        fail_write_at = sector_write_count + 2;
        const bool copy_rollback_passed = passed &&
            !FAT32::guarded_copy_file(
                "/DOCS/README.TXT", "/DOCS/Failed Copy.txt") &&
            FAT32::read_file_result(read_sector, &volume,
                                    "/DOCS/Failed Copy.txt", nullptr, 0,
                                    &copied_size) ==
                FAT32::FileReadResult::NotFound;
        passed = expect(copy_rollback_passed,
                        "remove a newly-created destination after copy write failure");

        const bool copied = passed && FAT32::guarded_copy_file(
            "/DOCS/README.TXT", "/DOCS/Copied Readme.txt");
        const FAT32::FileReadResult copied_result = copied
            ? FAT32::read_file_result(read_sector, &volume,
                                      "/DOCS/Copied Readme.txt", copied_data,
                                      sizeof(copied_data), &copied_size)
            : FAT32::FileReadResult::Error;
        passed = expect(copied && copied_result == FAT32::FileReadResult::Loaded &&
                            copied_size == source_size &&
                            std::memcmp(source_data, copied_data,
                                        source_size) == 0,
                        "copy a nested FAT32 file with its data intact");
        passed = expect(passed &&
                            !FAT32::guarded_copy_file(
                                "/DOCS/README.TXT", "/DOCS/Copied Readme.txt"),
                        "refuse to overwrite an existing copy destination");
        passed = expect(passed &&
                            !FAT32::guarded_copy_file(
                                "/DOCS/Missing.txt", "/DOCS/No Source.txt"),
                        "reject copying a missing source file");
    }

    std::fclose(disk_image);
    if (!passed)
        return 1;
    std::puts("PASS: FAT32 paths/LFNs, guarded file and directory operations/rollback, and read-only policy");
    return 0;
}
