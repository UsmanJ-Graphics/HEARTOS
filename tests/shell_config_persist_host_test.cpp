// Host-only: proves the guarded create -> overwrite -> reload path survives a
// "restart" using the real FAT32/VFS code on ONE disk image. Run in two
// separate processes against the same image:
//   shell_config_persist_host_test save   IMAGE   (creates + saves /HSHELL.CFG)
//   shell_config_persist_host_test reload IMAGE   (fresh process: reads it back)
// This is NOT QEMU evidence; it covers the storage path, not the ring-3 shell.
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "kernel/filesystem/fat32.hpp"
#include "kernel/filesystem/vfs.hpp"
#include "user/shell/shell_config.h"

static FILE* image;
static uint64_t disk_sectors;

static bool read_sector(uint64_t lba, uint8_t* out)
{
    return lba < disk_sectors && fseek(image, (long)(lba * 512), SEEK_SET) == 0 &&
           fread(out, 512, 1, image) == 1;
}
static bool write_sector(uint64_t lba, const uint8_t* in)
{
    return lba < disk_sectors && fseek(image, (long)(lba * 512), SEEK_SET) == 0 &&
           fwrite(in, 512, 1, image) == 1;
}
static bool flush_disk() { return fflush(image) == 0; }

#define REQUIRE(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

static bool mount_first_partition(FAT32::Volume* volume)
{
    uint8_t sector[512];
    if (!read_sector(1, sector) || memcmp(sector, "EFI PART", 8) != 0)
        return false;
    uint64_t entries_lba;
    memcpy(&entries_lba, sector + 72, 8);
    if (!read_sector(entries_lba, sector))
        return false;
    uint64_t first, last;
    memcpy(&first, sector + 32, 8);
    memcpy(&last, sector + 40, 8);
    return FAT32::mount(read_sector, disk_sectors, first, last - first + 1, volume);
}

static VFS::FileLoadResult loader(const char* p, uint8_t* b, size_t c, size_t* n);
static FAT32::Volume volume;
static VFS::FileLoadResult loader(const char* p, uint8_t* b, size_t c, size_t* n)
{
    switch (FAT32::read_file_result(read_sector, &volume, p, b, c, n))
    {
    case FAT32::FileReadResult::Loaded: return VFS::FileLoadResult::Loaded;
    case FAT32::FileReadResult::NotFound: return VFS::FileLoadResult::NotFound;
    case FAT32::FileReadResult::TooLarge: return VFS::FileLoadResult::TooLarge;
    default: return VFS::FileLoadResult::Error;
    }
}

static int load_name(char* name_out)
{
    uint8_t data[HEART_SHELL_CONFIG_MAX_SIZE];
    size_t size = 0;
    if (VFS::load_file(HEART_SHELL_CONFIG_PATH, data, sizeof(data), &size) !=
        VFS::FileLoadResult::Loaded)
        return 0;
    return heart_shell_config_parse((const char*)data, size, name_out);
}

int main(int argc, char** argv)
{
    if (argc != 3) { puts("usage: save|reload IMAGE"); return 2; }
    const bool saving = strcmp(argv[1], "save") == 0;
    image = fopen(argv[2], saving ? "r+b" : "rb");
    REQUIRE(image);
    fseek(image, 0, SEEK_END);
    disk_sectors = (uint64_t)ftell(image) / 512;
    REQUIRE(mount_first_partition(&volume));
    REQUIRE(VFS::initialize());
    VFS::set_read_only_file_loader(loader);

    char name[HEART_SHELL_CONFIG_NAME_CAPACITY];
    if (saving)
    {
        REQUIRE(!load_name(name));                        /* fresh image: no config yet */
        REQUIRE(FAT32::enable_guarded_overwrite(read_sector, write_sector, flush_disk, &volume));
        REQUIRE(FAT32::guarded_create_file(HEART_SHELL_CONFIG_PATH));
        REQUIRE(!load_name(name));                        /* empty file is rejected */
        char record[HEART_SHELL_CONFIG_MAX_SIZE];
        const size_t n = heart_shell_config_serialize("persist-1", record, sizeof(record));
        REQUIRE(n != 0);
        REQUIRE(FAT32::guarded_overwrite_file(HEART_SHELL_CONFIG_PATH, (const uint8_t*)record, n));
        REQUIRE(load_name(name) && strcmp(name, "persist-1") == 0);   /* in-session read-back */
        printf("PASS: save phase (create, overwrite, read-back)\n");
    }
    else
    {
        REQUIRE(load_name(name) && strcmp(name, "persist-1") == 0);   /* new process, same image */
        printf("PASS: reload phase (name survived restart on same image)\n");
    }
    fclose(image);
    return 0;
}
