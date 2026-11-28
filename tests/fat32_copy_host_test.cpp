#include "kernel/filesystem/fat32.hpp"

#include <climits>
#include <cstdio>
#include <cstring>

namespace
{
    constexpr uint64_t DISK_SECTORS = 64ULL * 1024 * 1024 / 512;
    constexpr uint64_t PARTITION_START = 2048;
    constexpr uint64_t PARTITION_SECTORS = DISK_SECTORS - 2048 - 33;
    FILE* image = nullptr;
    size_t write_count = 0;
    size_t fail_write_number = 0;

    bool read_sector(uint64_t lba, uint8_t* destination)
    {
        if (!image || !destination || lba >= DISK_SECTORS ||
            lba > static_cast<uint64_t>(LONG_MAX) / 512 ||
            std::fseek(image, static_cast<long>(lba * 512), SEEK_SET) != 0)
            return false;
        return std::fread(destination, 1, 512, image) == 512;
    }

    bool write_sector(uint64_t lba, const uint8_t* source)
    {
        if (!image || !source || lba >= DISK_SECTORS ||
            lba > static_cast<uint64_t>(LONG_MAX) / 512 ||
            std::fseek(image, static_cast<long>(lba * 512), SEEK_SET) != 0)
            return false;
        ++write_count;
        if (write_count == fail_write_number)
        {
            fail_write_number = 0;
            (void)std::fwrite(source, 1, 128, image);
            return false;
        }
        return std::fwrite(source, 1, 512, image) == 512;
    }

    bool flush_image()
    {
        return image && std::fflush(image) == 0;
    }

    bool expect(bool condition, const char* message)
    {
        if (!condition)
            std::fprintf(stderr, "FAIL: %s\n", message);
        return condition;
    }
}

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: fat32_copy_host_test <disk-image>\n");
        return 2;
    }
    image = std::fopen(argv[1], "rb+");
    if (!image)
    {
        std::perror("opening disk image");
        return 2;
    }

    FAT32::Volume volume{};
    bool passed = expect(FAT32::mount(read_sector, DISK_SECTORS,
                                      PARTITION_START, PARTITION_SECTORS,
                                      &volume), "mount test FAT32 volume");
    uint8_t scratch[512]{};
    static const char marker[] = "HEARTOS AHCI WRITE TEST V1";
    passed = expect(passed && read_sector(40, scratch) &&
                        std::memcmp(scratch, marker, sizeof(marker) - 1) == 0,
                    "verify disposable disk write marker");

    static const uint8_t original[] =
        "HeartOS write test fixture: ORIGINAL.\r\n";
    uint8_t observed[1300]{};
    size_t observed_size = 0;
    bool original_valid = passed &&
        FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                observed, sizeof(observed), &observed_size) ==
            FAT32::FileReadResult::Loaded &&
        observed_size == sizeof(original) - 1 &&
        std::memcmp(observed, original, sizeof(original) - 1) == 0;
    passed = expect(original_valid, "read original FAT32 rewrite fixture");

    uint8_t modified[1300]{};
    for (size_t index = 0; index < sizeof(modified); ++index)
        modified[index] = static_cast<uint8_t>((index * 37U + 0x5AU) & 0xFFU);
    const bool rewrite_passed = passed && FAT32::rewrite_file(
        read_sector, write_sector, flush_image, &volume, "/RWTEST.TXT",
        modified, sizeof(modified));
    observed_size = 0;
    const bool modified_valid = rewrite_passed &&
        FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                observed, sizeof(observed), &observed_size) ==
            FAT32::FileReadResult::Loaded &&
        observed_size == sizeof(modified) &&
        std::memcmp(observed, modified, sizeof(modified)) == 0;
    passed = expect(modified_valid, "rewrite and verify multi-cluster fixture");

    const bool restore_passed = original_valid && FAT32::rewrite_file(
        read_sector, write_sector, flush_image, &volume, "/RWTEST.TXT",
        original, sizeof(original) - 1);
    observed_size = 0;
    const bool restored_valid = restore_passed &&
        FAT32::read_file_result(read_sector, &volume, "/RWTEST.TXT",
                                observed, sizeof(observed), &observed_size) ==
            FAT32::FileReadResult::Loaded &&
        observed_size == sizeof(original) - 1 &&
        std::memcmp(observed, original, sizeof(original) - 1) == 0;
    passed = expect(restored_valid, "restore and verify FAT32 fixture");

    passed = expect(passed && FAT32::enable_guarded_overwrite(
                        read_sector, write_sector, flush_image, &volume),
                    "enable guarded writes after rewrite/restore test");

    uint8_t source[4096]{};
    uint8_t destination[4096]{};
    size_t source_size = 0;
    size_t destination_size = 0;
    const bool source_loaded = passed &&
        FAT32::read_file_result(read_sector, &volume, "/DOCS/README.TXT",
                                source, sizeof(source), &source_size) ==
            FAT32::FileReadResult::Loaded && source_size != 0;
    passed = expect(source_loaded, "read copy source");

    fail_write_number = write_count + 2; // create entry, then first data write
    const bool failed_copy_cleaned = passed &&
        !FAT32::guarded_copy_file("/DOCS/README.TXT",
                                  "/DOCS/Failed Copy.txt") &&
        FAT32::read_file_result(read_sector, &volume,
                                "/DOCS/Failed Copy.txt", nullptr, 0,
                                &destination_size) ==
            FAT32::FileReadResult::NotFound;
    passed = expect(failed_copy_cleaned,
                    "remove destination after an injected data-write failure");

    const bool copied = passed && FAT32::guarded_copy_file(
        "/DOCS/README.TXT", "/DOCS/Copied Readme.txt");
    const FAT32::FileReadResult copy_result = copied
        ? FAT32::read_file_result(read_sector, &volume,
                                  "/DOCS/Copied Readme.txt", destination,
                                  sizeof(destination), &destination_size)
        : FAT32::FileReadResult::Error;
    passed = expect(copied && copy_result == FAT32::FileReadResult::Loaded &&
                        source_size == destination_size &&
                        std::memcmp(source, destination, source_size) == 0,
                    "copy file bytes to nested long-name destination");
    passed = expect(passed && !FAT32::guarded_copy_file(
                        "/DOCS/README.TXT", "/DOCS/Copied Readme.txt"),
                    "do not overwrite an existing destination");
    passed = expect(passed && !FAT32::guarded_copy_file(
                        "/DOCS/Missing.txt", "/DOCS/No Source.txt"),
                    "reject a missing source");

    std::fclose(image);
    if (!passed)
        return 1;
    std::puts("PASS: guarded FAT32 copy, content check, collision and rollback");
    return 0;
}
