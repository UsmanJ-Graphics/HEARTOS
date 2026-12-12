#pragma once

#include <stddef.h>
#include <stdint.h>

namespace FAT32
{
    constexpr size_t MAX_WRITE_SIZE = 4096;
    using FileChunkSink = bool (*)(size_t offset, const uint8_t* data,
                                   size_t length, void* context);
    using SectorReader = bool (*)(uint64_t lba, uint8_t* destination);
    using SectorWriter = bool (*)(uint64_t lba, const uint8_t* source);
    using SectorFlusher = bool (*)();
    using DirectoryEntryVisitor = bool (*)(const char* name,
                                           bool is_directory,
                                           void* context);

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
        uint32_t reserved_sector_count;
        uint32_t fs_info_sector;
        uint32_t backup_boot_sector;
        uint64_t first_fat_lba;
        uint64_t first_data_lba;
        uint32_t sectors_per_cluster;
        uint32_t fat_size_sectors;
        uint32_t fat_count;
        uint32_t active_fat;
        uint32_t root_cluster;
        uint32_t cluster_count;
        bool fat_mirroring_enabled;
        bool mounted;
    };

    /* Mounts a FAT32 volume by validating its BPB and bounded geometry. */
    bool mount(SectorReader read_sector, uint64_t disk_sector_count,
               uint64_t partition_start_lba,
               uint64_t partition_sector_count, Volume* volume);

    /* Finds a root-level uppercase, space-padded 8.3 short name. */
    bool read_root_file(SectorReader read_sector, const Volume* volume,
                        const char name_83[11], uint8_t* destination,
                        size_t destination_capacity, size_t* bytes_read);
    FileReadResult read_root_file_result(
        SectorReader read_sector, const Volume* volume,
        const char name_83[11], uint8_t* destination,
        size_t destination_capacity, size_t* bytes_read);
    /* Reads a case-insensitive absolute FAT32 path (8.3 or ASCII LFN). */
    FileReadResult read_file_result(
        SectorReader read_sector, const Volume* volume, const char* path,
        uint8_t* destination, size_t destination_capacity, size_t* bytes_read);
    /* Streams a case-insensitive FAT32 file sector-by-sector up to max_bytes. */
    FileReadResult stream_file_result(
        SectorReader read_sector, const Volume* volume, const char* path,
        size_t max_bytes, FileChunkSink sink, void* context,
        size_t* bytes_read);

    /* Lists one directory; valid ASCII LFNs are preferred over 8.3 aliases. */
    bool list_directory(SectorReader read_sector, const Volume* volume,
                        const char* path, DirectoryEntryVisitor visitor,
                        void* context);

    /* Enumerates root entries using valid ASCII LFNs or 8.3 aliases. */
    bool list_root_files(SectorReader read_sector, const Volume* volume,
                         DirectoryEntryVisitor visitor, void* context);

    /*
     * Rewrites an existing file up to MAX_WRITE_SIZE, allocating and linking
     * additional clusters as needed. Shrinking frees unused tail clusters and
     * invalidates valid FSInfo free-space hints. Each changed sector is flushed and verified, with a best
     * effort rollback on I/O failure; power loss can still leave partial state.
     */
    bool rewrite_file(
        SectorReader read_sector, SectorWriter write_sector,
        SectorFlusher flush, const Volume* volume, const char* path,
        const uint8_t* contents, size_t size);
    /* Compatibility wrapper; rewrite_file also supports cluster allocation. */
    bool overwrite_single_sector_file(
        SectorReader read_sector, SectorWriter write_sector,
        SectorFlusher flush, const Volume* volume, const char* path,
        const uint8_t* contents, size_t size);

    /* Enables user-requested overwrites after the AHCI scratch guard passes. */
    bool enable_guarded_overwrite(SectorReader read_sector,
                                  SectorWriter write_sector,
                                  SectorFlusher flush,
                                  const Volume* volume);
    bool guarded_overwrite_file(const char* path, const uint8_t* contents,
                                size_t size);
    /* Creates an empty 8.3 or printable-ASCII LFN file after guard passes. */
    bool guarded_create_file(const char* path);
    /* Creates an empty 8.3 or printable-ASCII LFN directory after guard. */
    bool guarded_create_directory(const char* path);
    /* Renames/moves a guarded regular file by its LFN or 8.3 name. */
    bool guarded_rename_file(const char* source_path,
                             const char* destination_path);
    /* Copies a bounded regular file to a new path on the guarded volume. */
    bool guarded_copy_file(const char* source_path,
                           const char* destination_path);
    /* Deletes an 8.3 file or validated same-sector LFN entry group. */
    bool guarded_delete_file(const char* path);
    /* Removes an empty 8.3 or validated LFN directory and its bounded chain. */
    bool guarded_delete_directory(const char* path);

    /* Exposes root-level and nested FAT32 files through VFS, read-only. */
    bool attach_read_only_vfs(SectorReader read_sector,
                              const Volume* volume);
}
