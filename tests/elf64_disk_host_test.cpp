#include "kernel/filesystem/fat32.hpp"
#include "kernel/filesystem/vfs.hpp"
#include "kernel/process/elf64.hpp"
#include "kernel/process/pe64.hpp"
#include "kernel/process/winapi_compat.hpp"

#include <fstream>
#include <iostream>
#include <stdint.h>
#include <string>
#include <string.h>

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

    char root_names[128]{};
    constexpr char expected_root_names[] =
        "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0";
    const int64_t root_bytes = VFS::list_root(root_names, sizeof(root_names));
    if (root_bytes != static_cast<int64_t>(sizeof(expected_root_names) - 1))
    {
        std::cerr << "VFS root listing omitted a launcher fixture\n";
        return 1;
    }
    for (size_t index = 0; index < sizeof(expected_root_names) - 1; ++index)
    {
        if (root_names[index] != expected_root_names[index])
        {
            std::cerr << "VFS root listing did not match launcher fixtures\n";
            return 1;
        }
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

    image_size = 0;
    if (VFS::load_file("/PROBE.ELF", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load PROBE.ELF\n";
        return 1;
    }
    Process::ELF64::ImagePlan probe_plan{};
    if (!Process::ELF64::inspect(image, image_size, &probe_plan) ||
        probe_plan.entry < Process::ELF64::USER_IMAGE_BASE ||
        probe_plan.segment_count != 1)
    {
        std::cerr << "PROBE.ELF failed static ELF64 inspection\n";
        return 1;
    }

    image_size = 0;
    if (VFS::load_file("/HELLO.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load HELLO.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan pe_plan{};
    if (!Process::PE64::inspect(image, image_size, &pe_plan) ||
        pe_plan.entry != pe_plan.preferred_base + 0x1000 ||
        pe_plan.import_count != 3 || pe_plan.import_module_count != 1)
    {
        std::cerr << "HELLO.EXE failed PE32+ import inspection\n";
        return 1;
    }
    uint8_t mapped_image[Process::PE64::MAX_IMAGE_SIZE > 0x3000 ? 0x3000 : 1]{};
    if (!Process::PE64::materialize(image, image_size, &pe_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                    &pe_plan, 0x140003000ULL))
    {
        std::cerr << "HELLO.EXE could not materialize and bind supported imports\n";
        return 1;
    }
    uint64_t get_std_handle = 0;
    uint64_t write_file = 0;
    uint64_t exit_process = 0;
    memcpy(&get_std_handle, mapped_image + 0x2060, sizeof(get_std_handle));
    memcpy(&write_file, mapped_image + 0x2068, sizeof(write_file));
    memcpy(&exit_process, mapped_image + 0x2070, sizeof(exit_process));
    if (get_std_handle != 0x140003120ULL ||
        write_file != 0x140003180ULL ||
        exit_process != 0x140003100ULL)
    {
        std::cerr << "HELLO.EXE imports did not bind to expected KERNEL32 stubs\n";
        return 1;
    }

    image_size = 0;
    if (VFS::load_file("/MEMTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load MEMTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan memory_plan{};
    if (!Process::PE64::inspect(image, image_size, &memory_plan) ||
        memory_plan.import_count != 9 ||
        !Process::PE64::materialize(image, image_size, &memory_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                    &memory_plan, 0x140003000ULL))
    {
        std::cerr << "MEMTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    const char* memory_imports[] = {
        "GetProcessHeap", "HeapAlloc", "HeapFree", "GetStdHandle",
        "CreateFileA", "ReadFile", "CloseHandle", "WriteFile",
        "ExitProcess"
    };
    const uint32_t memory_stub_offsets[] = {
        Process::WinAPI::GET_PROCESS_HEAP_OFFSET,
        Process::WinAPI::HEAP_ALLOC_OFFSET,
        Process::WinAPI::HEAP_FREE_OFFSET,
        Process::WinAPI::GET_STD_HANDLE_OFFSET,
        Process::WinAPI::CREATE_FILE_A_OFFSET,
        Process::WinAPI::READ_FILE_OFFSET,
        Process::WinAPI::CLOSE_HANDLE_OFFSET,
        Process::WinAPI::WRITE_FILE_OFFSET,
        Process::WinAPI::EXIT_PROCESS_OFFSET
    };
    for (size_t index = 0; index < 9; ++index)
    {
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + 0x20A0 + index * sizeof(uint64_t),
               sizeof(bound_address));
        if (strcmp(memory_plan.imports[index].name, memory_imports[index]) != 0 ||
            bound_address != 0x140003000ULL + memory_stub_offsets[index])
        {
            std::cerr << "MEMTEST.EXE import did not bind to expected KERNEL32 stub\n";
            return 1;
        }
    }

    std::cout << "PASS: FAT32 VFS loads ELF and PE fixtures; console, memory, and read-only file APIs bind to the Win64 shim\n";
    return 0;
}
