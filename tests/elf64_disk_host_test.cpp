#include "kernel/filesystem/fat32.hpp"
#include "kernel/filesystem/vfs.hpp"
#include "kernel/process/elf64.hpp"

#include <fstream>
#include <iostream>
#include <stdint.h>
#include <string>

namespace
{
    std::ifstream disk;

    bool read_sector(uint64_t lba, uint8_t* output)
    {
        if (!output)
            return false;
        disk.clear();
        disk.seekg(static_cast<std::streamoff>(lba * 512));
        disk.read(reinterpret_cast<char*>(output), 512);
        return disk.good();
    }
}

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: elf64_disk_host_test DISK.img\n";
        return 2;
    }
    disk.open(argv[1], std::ios::binary);
    if (!disk)
    {
        std::cerr << "could not open FAT32 test image\n";
        return 2;
    }

    FAT32::Volume volume{};
    constexpr uint64_t disk_sectors = 64 * 1024 * 1024 / 512;
    constexpr uint64_t partition_start = 2048;
    constexpr uint64_t partition_sectors = disk_sectors - 34 - partition_start + 1;
    if (!FAT32::mount(read_sector, disk_sectors, partition_start,
                      partition_sectors, &volume) ||
        !VFS::initialize() ||
        !FAT32::attach_read_only_vfs(read_sector, &volume))
    {
        std::cerr << "could not mount launcher fixture volume\n";
        return 1;
    }

    uint8_t image[VFS::MAX_FILE_SIZE]{};
    size_t image_size = 0;
    if (VFS::load_file("/HELLO.ELF", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load HELLO.ELF\n";
        return 1;
    }

    Process::ELF64::ImagePlan plan{};
    if (!Process::ELF64::inspect(image, image_size, &plan) ||
        plan.entry < Process::ELF64::USER_IMAGE_BASE ||
        plan.segment_count != 1)
    {
        std::cerr << "HELLO.ELF failed static ELF64 inspection\n";
        return 1;
    }

    std::cout << "PASS: FAT32 VFS loads the runnable static ELF64 fixture\n";
    return 0;
}
