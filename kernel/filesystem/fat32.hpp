#pragma once

#include <stddef.h>
#include <stdint.h>

namespace FAT32
{
    using SectorReader = bool (*)(uint64_t lba, uint8_t* destination);
    using RootEntryVisitor = bool (*)(const char* name, void* context);

    enum class FileReadResult : uint8_t
    {
        NotFound,
        Loaded,
        TooLarge,
        Error
    };

    struct Volume
    {
        uint64_t partition_start_lba;
        uint64_t partition_sector_count;
        uint64_t total_sectors;
        uint64_t first_fat_lba;
        uint64_t first_data_lba;
        uint32_t sectors_per_cluster;
        uint32_t fat_size_sectors;
        uint32_t fat_count;
        uint32_t active_fat;
        uint32_t root_cluster;
        uint32_t cluster_count;
        bool mounted;
    };

    /* Mounts a FAT32 volume by validating its BPB and bounded geometry. */
    bool mount(SectorReader read_sector, uint64_t disk_sector_count,
               uint64_t partition_start_lba,
               uint64_t partition_sector_count, Volume* volume);

    /* Finds an uppercase, space-padded 8.3 name in the root directory. */
    bool read_root_file(SectorReader read_sector, const Volume* volume,
                        const char name_83[11], uint8_t* destination,
                        size_t destination_capacity, size_t* bytes_read);
    FileReadResult read_root_file_result(
        SectorReader read_sector, const Volume* volume,
        const char name_83[11], uint8_t* destination,
        size_t destination_capacity, size_t* bytes_read);
    /* Enumerates regular root-directory files using printable 8.3 names. */
    bool list_root_files(SectorReader read_sector, const Volume* volume,
                         RootEntryVisitor visitor, void* context);

    /* Exposes root-level 8.3 files through VFS as cached read-only files. */
    bool attach_read_only_vfs(SectorReader read_sector,
                              const Volume* volume);
}
