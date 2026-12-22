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

    char root_names[1024]{};
    constexpr char expected_root_names[] =
        "HELLO.TXT\0DOCS/\0RWTEST.TXT\0HELLO.ELF\0PROBE.ELF\0CAPTEST.ELF\0HELLO.EXE\0MEMTEST.EXE\0BADWRITE.ELF\0BADPTR.ELF\0LOWBASE.EXE\0REALLOC.EXE\0ATOMTEST.EXE\0TLSTEST.EXE\0CRITSECT.EXE\0STRTEST.EXE\0DBCSTEST.EXE\0WIDETEST.EXE\0MODULETEST.EXE\0VIRTUALQUERY.EXE\0VPROTECT.EXE\0TERMTEST.EXE\0TLSREJ.EXE\0LOCTEST.EXE\0TLSINIT.EXE\0CLOCKTST.EXE\0CRTTEST.EXE\0COUTTEST.EXE\0CINTEST.EXE\0LINETEST.EXE\0FILETEST.EXE\0EXTTEST.EXE\0P18TEST.EXE\0P19TEST.EXE\0P20TEST.EXE\0WINTST.EXE\0MSGTEST.EXE\0INPUTGUI.EXE\0GDITEST.EXE\0TEXTGUI.EXE\0CTRLTEST.EXE\0DLGTEST.EXE\0CLIPTEST.EXE\0MULTIWIN.EXE\0WINPAD.EXE\0";
    const int64_t root_bytes = VFS::list_root(root_names, sizeof(root_names));
    if (root_bytes != static_cast<int64_t>(sizeof(expected_root_names) - 1))
    {
        std::cerr << "VFS root listing omitted a launcher fixture (listed "
                  << root_bytes << " bytes; names: ";
        for (int64_t index = 0; index < root_bytes; ++index)
        {
            const char value = root_names[index];
            if (value == '\0')
                std::cerr << " | ";
            else
                std::cerr << value;
        }
        std::cerr << ")\n";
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
    if (VFS::load_file("/BADWRITE.ELF", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load BADWRITE.ELF\n";
        return 1;
    }
    Process::ELF64::ImagePlan badwrite_plan{};
    if (!Process::ELF64::inspect(image, image_size, &badwrite_plan) ||
        badwrite_plan.entry < Process::ELF64::USER_IMAGE_BASE ||
        badwrite_plan.segment_count != 1)
    {
        std::cerr << "BADWRITE.ELF failed static ELF64 inspection\n";
        return 1;
    }

    image_size = 0;
    if (VFS::load_file("/BADPTR.ELF", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load BADPTR.ELF\n";
        return 1;
    }
    Process::ELF64::ImagePlan badptr_plan{};
    if (!Process::ELF64::inspect(image, image_size, &badptr_plan) ||
        badptr_plan.entry < Process::ELF64::USER_IMAGE_BASE ||
        badptr_plan.segment_count != 1)
    {
        std::cerr << "BADPTR.ELF failed static ELF64 inspection\n";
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
    if (VFS::load_file("/LOWBASE.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load LOWBASE.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan lowbase_plan{};
    if (!Process::PE64::inspect(image, image_size, &lowbase_plan) ||
        lowbase_plan.preferred_base != 0x500000ULL ||
        lowbase_plan.entry != 0x501000ULL ||
        lowbase_plan.relocation_count != 0 ||
        lowbase_plan.import_count != 5 ||
        !Process::PE64::materialize(image, image_size, &lowbase_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                    &lowbase_plan, 0x503000ULL))
    {
        std::cerr << "LOWBASE.EXE failed 0x500000 PE32+ inspection or IAT binding\n";
        return 1;
    }

    const char* lowbase_imports[] = {
        "GetStdHandle", "WriteFile", "ExitProcess", "calloc", "free"
    };
    for (size_t index = 0; index < lowbase_plan.import_count; ++index)
    {
        const Process::PE64::Import& import = lowbase_plan.imports[index];
        const size_t expected_module = index < 3 ? 0 : 1;
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, lowbase_imports[index]) != 0 ||
            import.module_index != expected_module ||
            !Process::WinAPI::resolve_import(
                lowbase_plan.import_modules[import.module_index], import,
                0x503000ULL, &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "LOWBASE.EXE calloc fixture import did not bind\n";
            return 1;
        }
    }
    std::cout << "PASS: LOWBASE.EXE stays under 4 KiB and binds calloc/free stubs\n";

    image_size = 0;
    if (VFS::load_file("/REALLOC.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load REALLOC.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan realloc_plan{};
    const char* realloc_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
        "SetLastError", "calloc", "realloc", "free", "memset", "memcmp"
    };
    constexpr size_t realloc_kernel_count = 5;
    constexpr size_t realloc_total_count =
        sizeof(realloc_imports) / sizeof(realloc_imports[0]);
    if (!Process::PE64::inspect(image, image_size, &realloc_plan) ||
        realloc_plan.import_count != realloc_total_count ||
        realloc_plan.import_module_count != 2 ||
        !Process::PE64::materialize(image, image_size, &realloc_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &realloc_plan, 0x140003000ULL))
    {
        std::cerr << "REALLOC.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < realloc_total_count; ++index)
    {
        const Process::PE64::Import& import = realloc_plan.imports[index];
        const size_t expected_module = index < realloc_kernel_count ? 0 : 1;
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, realloc_imports[index]) != 0 ||
            import.module_index != expected_module ||
            !Process::WinAPI::resolve_import(
                realloc_plan.import_modules[import.module_index], import,
                0x140003000ULL, &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "REALLOC.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/ATOMTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load ATOMTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan atom_plan{};
    const char* atom_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
        "SetLastError", "AddAtomA", "FindAtomA", "GetAtomNameA",
        "CreateEventA", "SetEvent", "ResetEvent", "WaitForSingleObject",
        "WaitForMultipleObjects", "CloseHandle", "CreateMutexA",
        "ReleaseMutex",
        "CreateSemaphoreA", "ReleaseSemaphore"
    };
    constexpr size_t atom_import_count =
        sizeof(atom_imports) / sizeof(atom_imports[0]);
    if (!Process::PE64::inspect(image, image_size, &atom_plan) ||
        atom_plan.import_count != atom_import_count ||
        atom_plan.import_module_count != 1 ||
        !Process::PE64::materialize(image, image_size, &atom_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &atom_plan, 0x140003000ULL))
    {
        std::cerr << "ATOMTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < atom_import_count; ++index)
    {
        const Process::PE64::Import& import = atom_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, atom_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                atom_plan.import_modules[0], import, 0x140003000ULL,
                &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "ATOMTEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/TLSTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded ||
        image_size > 4096)
    {
        std::cerr << "VFS did not load bounded TLSTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan tls_plan{};
    const char* tls_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
        "SetLastError", "TlsAlloc", "TlsGetValue", "TlsSetValue"
    };
    constexpr size_t tls_import_count =
        sizeof(tls_imports) / sizeof(tls_imports[0]);
    if (!Process::PE64::inspect(image, image_size, &tls_plan) ||
        tls_plan.import_count != tls_import_count ||
        tls_plan.import_module_count != 1 ||
        !Process::PE64::materialize(image, image_size, &tls_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &tls_plan, 0x140003000ULL))
    {
        std::cerr << "TLSTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < tls_import_count; ++index)
    {
        const Process::PE64::Import& import = tls_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, tls_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                tls_plan.import_modules[0], import, 0x140003000ULL,
                &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "TLSTEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/CRITSECT.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded ||
        image_size != sizeof(image))
    {
        std::cerr << "VFS did not load bounded CRITSECT.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan critical_section_plan{};
    const char* critical_section_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile",
        "InitializeCriticalSection", "DeleteCriticalSection",
        "EnterCriticalSection", "LeaveCriticalSection",
        "TryEnterCriticalSection", "SetCriticalSectionSpinCount"
    };
    constexpr size_t critical_section_import_count =
        sizeof(critical_section_imports) /
        sizeof(critical_section_imports[0]);
    if (!Process::PE64::inspect(image, image_size, &critical_section_plan) ||
        critical_section_plan.import_count != critical_section_import_count ||
        critical_section_plan.import_module_count != 1 ||
        !Process::PE64::materialize(image, image_size,
                                    &critical_section_plan, mapped_image,
                                    sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(
            mapped_image, sizeof(mapped_image), &critical_section_plan,
            0x140003000ULL))
    {
        std::cerr << "CRITSECT.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < critical_section_import_count; ++index)
    {
        const Process::PE64::Import& import =
            critical_section_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, critical_section_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                critical_section_plan.import_modules[0], import,
                0x140003000ULL, &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "CRITSECT.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/STRTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded ||
        image_size != 4096)
    {
        std::cerr << "VFS did not load bounded STRTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan crt_string_plan{};
    const char* crt_string_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile",
        "GetStartupInfoA", "GetCurrentProcess", "GetCurrentThread",
        "GetThreadPriority",
        "GetProcessAffinityMask", "SetProcessAffinityMask", "GetLastError",
        "SetLastError", "CreateEventA", "SetEvent", "WaitForSingleObject",
        "CloseHandle",
        "GetHandleInformation", "DuplicateHandle",
        "memchr", "strncmp", "_strnicmp", "wcslen", "isspace"
    };
    const char* crt_string_modules[] = {
        "KERNELBASE.dll", "KERNEL32.dll", "MSVCRT.dll"
    };
    constexpr size_t crt_string_import_count =
        sizeof(crt_string_imports) / sizeof(crt_string_imports[0]);
    if (!Process::PE64::inspect(image, image_size, &crt_string_plan) ||
        crt_string_plan.import_count != crt_string_import_count ||
        crt_string_plan.import_module_count != 3 ||
        !Process::PE64::materialize(image, image_size, &crt_string_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &crt_string_plan, 0x140003000ULL))
    {
        std::cerr << "STRTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < crt_string_import_count; ++index)
    {
        const Process::PE64::Import& import =
            crt_string_plan.imports[index];
        const size_t expected_module =
            index < 3 ? 0 : (index < 17 ? 1 : 2);
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, crt_string_imports[index]) != 0 ||
            import.module_index != expected_module ||
            strcmp(crt_string_plan.import_modules[expected_module].name,
                   crt_string_modules[expected_module]) != 0 ||
            !Process::WinAPI::resolve_import(
                crt_string_plan.import_modules[expected_module], import,
                0x140003000ULL, &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "STRTEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/DBCSTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded ||
        image_size != 4096)
    {
        std::cerr << "VFS did not load bounded DBCSTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan dbcs_plan{};
    const char* dbcs_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "IsDBCSLeadByteEx",
        "SetLastError", "GetLastError"
    };
    if (!Process::PE64::inspect(image, image_size, &dbcs_plan) ||
        dbcs_plan.import_count !=
            sizeof(dbcs_imports) / sizeof(dbcs_imports[0]) ||
        dbcs_plan.import_module_count != 1 ||
        strcmp(dbcs_plan.import_modules[0].name, "KERNEL32.dll") != 0 ||
        !Process::PE64::materialize(image, image_size, &dbcs_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &dbcs_plan, 0x140003000ULL))
    {
        std::cerr << "DBCSTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0;
         index < sizeof(dbcs_imports) / sizeof(dbcs_imports[0]); ++index)
    {
        const Process::PE64::Import& import = dbcs_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, dbcs_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                dbcs_plan.import_modules[0], import, 0x140003000ULL,
                &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "DBCSTEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/WIDETEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded ||
        image_size != 4096)
    {
        std::cerr << "VFS did not load bounded WIDETEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan wide_plan{};
    const char* wide_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "MultiByteToWideChar",
        "WideCharToMultiByte", "SetLastError", "GetLastError"
    };
    if (!Process::PE64::inspect(image, image_size, &wide_plan) ||
        wide_plan.import_count !=
            sizeof(wide_imports) / sizeof(wide_imports[0]) ||
        wide_plan.import_module_count != 1 ||
        strcmp(wide_plan.import_modules[0].name, "KERNEL32.dll") != 0 ||
        !Process::PE64::materialize(image, image_size, &wide_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &wide_plan, 0x140003000ULL))
    {
        std::cerr << "WIDETEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0;
         index < sizeof(wide_imports) / sizeof(wide_imports[0]); ++index)
    {
        const Process::PE64::Import& import = wide_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, wide_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                wide_plan.import_modules[0], import, 0x140003000ULL,
                &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "WIDETEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/MODULETEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded || image_size > 4096)
    {
        std::cerr << "VFS did not load bounded MODULETEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan module_plan{};
    const char* module_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
        "SetLastError", "GetModuleHandleW", "GetProcAddress",
    };
    if (!Process::PE64::inspect(image, image_size, &module_plan) ||
        module_plan.import_count != sizeof(module_imports) /
                                        sizeof(module_imports[0]) ||
        module_plan.import_module_count != 1 ||
        strcmp(module_plan.import_modules[0].name, "KERNEL32.dll") != 0 ||
        !Process::PE64::materialize(image, image_size, &module_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &module_plan, 0x140003000ULL))
    {
        std::cerr << "MODULETEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < sizeof(module_imports) /
                                    sizeof(module_imports[0]); ++index)
    {
        const Process::PE64::Import& import = module_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, module_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                module_plan.import_modules[0], import, 0x140003000ULL,
                &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "MODULETEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/VPROTECT.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded || image_size > 4096)
    {
        std::cerr << "VFS did not load bounded VPROTECT.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan vprotect_plan{};
    const char* vprotect_imports[] = {
        "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
        "SetLastError", "VirtualProtect", "VirtualQuery",
    };
    if (!Process::PE64::inspect(image, image_size, &vprotect_plan) ||
        vprotect_plan.import_count != sizeof(vprotect_imports) /
                                          sizeof(vprotect_imports[0]) ||
        vprotect_plan.import_module_count != 1 ||
        strcmp(vprotect_plan.import_modules[0].name, "KERNEL32.dll") != 0 ||
        !Process::PE64::materialize(image, image_size, &vprotect_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &vprotect_plan, 0x140003000ULL))
    {
        std::cerr << "VPROTECT.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < sizeof(vprotect_imports) /
                                    sizeof(vprotect_imports[0]); ++index)
    {
        const Process::PE64::Import& import = vprotect_plan.imports[index];
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, vprotect_imports[index]) != 0 ||
            import.module_index != 0 ||
            !Process::WinAPI::resolve_import(
                vprotect_plan.import_modules[0], import, 0x140003000ULL,
                &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "VPROTECT.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
        if (strcmp(import.name, "VirtualProtect") == 0 &&
            bound_address != 0x140003000ULL +
                                 Process::WinAPI::VIRTUALPROTECT_OFFSET)
        {
            std::cerr << "VPROTECT.EXE VirtualProtect did not bind to the VirtualProtect stub\n";
            return 1;
        }
        if (strcmp(import.name, "VirtualQuery") == 0 &&
            bound_address != 0x140003000ULL +
                                 Process::WinAPI::VIRTUALQUERY_OFFSET)
        {
            std::cerr << "VPROTECT.EXE VirtualQuery did not bind to the VirtualQuery stub\n";
            return 1;
        }
    }

    image_size = 0;
    if (VFS::load_file("/TERMTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded || image_size > 4096)
    {
        std::cerr << "VFS did not load bounded TERMTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan terminate_plan{};
    const char* terminate_imports[] = {
        "TerminateProcess", "GetLastError", "GetCurrentProcess",
        "GetStdHandle", "WriteFile", "ExitProcess"
    };
    if (!Process::PE64::inspect(image, image_size, &terminate_plan) ||
        terminate_plan.import_count != sizeof(terminate_imports) / sizeof(terminate_imports[0]) ||
        terminate_plan.import_module_count != 1 ||
        strcmp(terminate_plan.import_modules[0].name, "KERNEL32.dll") != 0 ||
        !Process::PE64::materialize(image, image_size, &terminate_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                     &terminate_plan, 0x140003000ULL))
    {
        std::cerr << "TERMTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < sizeof(terminate_imports) / sizeof(terminate_imports[0]); ++index)
    {
        const auto& import = terminate_plan.imports[index];
        uint64_t bound = 0, expected = 0;
        memcpy(&bound, mapped_image + import.iat_rva, sizeof(bound));
        if (strcmp(import.name, terminate_imports[index]) != 0 ||
            !Process::WinAPI::resolve_import(terminate_plan.import_modules[0], import,
                                             0x140003000ULL, &expected) ||
            bound != expected)
        {
            std::cerr << "TERMTEST.EXE import did not bind to expected Win64 stub\n";
            return 1;
        }
    }

    image_size = 0;
    Process::PE64::ImagePlan tls_reject_plan{};
    Process::PE64::Error tls_reject_error{};
    if (VFS::load_file("/TLSREJ.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded || image_size != 0x600 ||
        Process::PE64::inspect(image, image_size, &tls_reject_plan,
                               &tls_reject_error, true) ||
        tls_reject_error != Process::PE64::Error::UnsupportedStaticTls)
    {
        std::cerr << "TLSREJ.EXE was not rejected for unsupported static TLS\n";
        return 1;
    }
    std::cout << "PASS: TLSREJ.EXE FAT32/VFS load and static TLS preflight rejection\n";
    image_size = 0;
    Process::PE64::ImagePlan locale_plan{};
    const char* locale_imports[] = {"ExitProcess", "GetStdHandle", "WriteFile",
        "SetLastError", "GetLastError", "strcoll", "wcscoll", "strxfrm",
        "wcsxfrm", "towlower", "towupper", "_initterm", "___lc_codepage_func", "setlocale", "localeconv"};
    if (VFS::load_file("/LOCTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded || image_size != 4096 ||
        !Process::PE64::inspect(image, image_size, &locale_plan) ||
        locale_plan.import_count != sizeof(locale_imports) / sizeof(locale_imports[0]) ||
        locale_plan.import_module_count != 2 ||
        strcmp(locale_plan.import_modules[0].name, "KERNEL32.dll") ||
        strcmp(locale_plan.import_modules[1].name, "MSVCRT.dll") ||
        !Process::PE64::materialize(image, image_size, &locale_plan, mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image), &locale_plan, 0x140003000ULL))
        return std::cerr << "FAIL: LOCTEST.EXE import binding\n", 1;
    for (size_t i = 0; i < locale_plan.import_count; ++i)
    {
        const auto& symbol = locale_plan.imports[i];
        uint64_t expected = 0, bound = 0;
        memcpy(&bound, mapped_image + symbol.iat_rva, sizeof(bound));
        if (strcmp(symbol.name, locale_imports[i]) || symbol.module_index != (i < 5 ? 0u : 1u) ||
            !Process::WinAPI::resolve_import(locale_plan.import_modules[symbol.module_index], symbol,
                0x140003000ULL, &expected) || expected != bound)
            return std::cerr << "FAIL: LOCTEST.EXE ordered import\n", 1;
    }
    std::cout << "PASS: LOCTEST.EXE FAT32/VFS, C-locale and _initterm imports\n";
    image_size = 0;
    Process::PE64::ImagePlan tls_init_plan{};
    if (VFS::load_file("/TLSINIT.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded || image_size != 4096 ||
        !Process::PE64::inspect(image, image_size, &tls_init_plan, nullptr, true) ||
        !tls_init_plan.static_tls.present || tls_init_plan.static_tls.callback_count != 2 ||
        tls_init_plan.static_tls.template_size != 8 || tls_init_plan.static_tls.zero_fill != 8 ||
        tls_init_plan.import_count != 4)
        return std::cerr << "FAIL: TLSINIT.EXE static TLS metadata\n", 1;
    for (size_t i = 0; i < tls_init_plan.import_count; ++i)
    {
        const auto& imp = tls_init_plan.imports[i];
        uint64_t address = 0;
        if (!Process::WinAPI::resolve_import(tls_init_plan.import_modules[imp.module_index],
                                             imp, 0x140003000ULL, &address))
            return std::cerr << "FAIL: TLSINIT.EXE import binding\n", 1;
    }
    std::cout << "PASS: TLSINIT.EXE FAT32/VFS load, fixed-base TLS metadata and imports\n";
    image_size = 0;
    Process::PE64::ImagePlan clock_plan{};
    if (VFS::load_file("/CLOCKTST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size > 4096 || !Process::PE64::inspect(image,image_size,&clock_plan) ||
        clock_plan.import_count != 7 || strcmp(clock_plan.imports[0].name,"GetSystemTimeAsFileTime"))
        return std::cerr << "FAIL: CLOCKTST.EXE metadata\n",1;
    for (size_t i=0;i<clock_plan.import_count;++i)
    {
        uint64_t address=0;
        const auto& imp=clock_plan.imports[i];
        if (!Process::WinAPI::resolve_import(clock_plan.import_modules[imp.module_index],imp,0x140003000ULL,&address))
            return std::cerr << "FAIL: CLOCKTST.EXE import binding\n",1;
    }
    std::cout << "PASS: CLOCKTST.EXE FAT32/VFS and clock imports\n";
    image_size = 0;
    Process::PE64::ImagePlan crt_plan{};
    if (VFS::load_file("/CRTTEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 3072 || !Process::PE64::inspect(image,image_size,&crt_plan) ||
        crt_plan.import_count != 16 || crt_plan.import_module_count != 2)
        return std::cerr << "FAIL: CRTTEST.EXE metadata\n",1;
    size_t data_exports = 0;
    for (size_t i=0;i<crt_plan.import_count;++i)
    {
        uint64_t address=0;
        const auto& imp=crt_plan.imports[i];
        constexpr uint64_t stub=0x140003000ULL;
        if (!Process::WinAPI::resolve_import(crt_plan.import_modules[imp.module_index],imp,stub,&address))
            return std::cerr << "FAIL: CRTTEST.EXE import binding\n",1;
        if (address >= stub + Process::WinAPI::CRT_STATE_OFFSET &&
            address < stub + Process::WinAPI::CRT_CODE_OFFSET) ++data_exports;
    }
    if (data_exports != 4) return std::cerr << "FAIL: CRTTEST.EXE data export bindings\n",1;
    std::cout << "PASS: CRTTEST.EXE FAT32/VFS and CRT code/data imports\n";
    image_size = 0;
    Process::PE64::ImagePlan console_plan{};
    if (VFS::load_file("/COUTTEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 3072 || !Process::PE64::inspect(image,image_size,&console_plan) ||
        console_plan.import_count != 17 || console_plan.import_module_count != 2)
        return std::cerr << "FAIL: COUTTEST.EXE metadata\n",1;
    for (size_t i=0;i<console_plan.import_count;++i)
    {
        uint64_t address=0;
        const auto& imp=console_plan.imports[i];
        if (!Process::WinAPI::resolve_import(console_plan.import_modules[imp.module_index],imp,0x140003000ULL,&address))
            return std::cerr << "FAIL: COUTTEST.EXE import binding\n",1;
    }
    std::cout << "PASS: COUTTEST.EXE FAT32/VFS and CRT output/format imports\n";
    image_size = 0;
    Process::PE64::ImagePlan input_plan{};
    if (VFS::load_file("/CINTEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 3072 || !Process::PE64::inspect(image,image_size,&input_plan) ||
        input_plan.import_count != 10 || input_plan.import_module_count != 2)
        return std::cerr << "FAIL: CINTEST.EXE metadata\n",1;
    for (size_t i=0;i<input_plan.import_count;++i)
    {
        uint64_t address=0;
        const auto& imp=input_plan.imports[i];
        if (!Process::WinAPI::resolve_import(input_plan.import_modules[imp.module_index],imp,0x140003000ULL,&address))
            return std::cerr << "FAIL: CINTEST.EXE import binding\n",1;
    }
    std::cout << "PASS: CINTEST.EXE FAT32/VFS and CRT input imports\n";
    image_size = 0;
    Process::PE64::ImagePlan line_plan{};
    if (VFS::load_file("/LINETEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 3072 || !Process::PE64::inspect(image,image_size,&line_plan) ||
        line_plan.import_count != 10 || line_plan.import_module_count != 2)
        return std::cerr << "FAIL: LINETEST.EXE metadata\n",1;
    for (size_t i=0;i<line_plan.import_count;++i)
    {
        uint64_t address=0;
        const auto& imp=line_plan.imports[i];
        if (!Process::WinAPI::resolve_import(line_plan.import_modules[imp.module_index],imp,0x140003000ULL,&address))
            return std::cerr << "FAIL: LINETEST.EXE import binding\n",1;
    }
    std::cout << "PASS: LINETEST.EXE FAT32/VFS and CRT cooked input imports\n";
    image_size = 0;
    Process::PE64::ImagePlan file_plan{};
    if (VFS::load_file("/FILETEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 4096 || !Process::PE64::inspect(image,image_size,&file_plan) ||
        file_plan.import_count != 32 || file_plan.import_module_count != 2)
        return std::cerr << "FAIL: FILETEST.EXE metadata\n",1;
    for (size_t i=0;i<file_plan.import_count;++i)
    {
        uint64_t address=0;
        const auto& imp=file_plan.imports[i];
        if (!Process::WinAPI::resolve_import(file_plan.import_modules[imp.module_index],imp,0x140003000ULL,&address))
            return std::cerr << "FAIL: FILETEST.EXE import binding\n",1;
    }
    std::cout << "PASS: FILETEST.EXE FAT32/VFS and CRT file imports\n";
    image_size = 0;
    Process::PE64::ImagePlan ext_plan{};
    if (VFS::load_file("/EXTTEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 4096 || !Process::PE64::inspect(image, image_size, &ext_plan) ||
        ext_plan.import_count != 25 || ext_plan.import_module_count != 2)
        return std::cerr << "FAIL: EXTTEST.EXE metadata\n", 1;
    for (size_t i = 0; i < ext_plan.import_count; ++i)
    {
        uint64_t address = 0;
        const auto& imp = ext_plan.imports[i];
        if (!Process::WinAPI::resolve_import(ext_plan.import_modules[imp.module_index], imp, 0x140003000ULL, &address))
            return std::cerr << "FAIL: EXTTEST.EXE import binding\n", 1;
    }
    std::cout << "PASS: EXTTEST.EXE FAT32/VFS and CRT ext imports\n";
    image_size = 0;
    Process::PE64::ImagePlan p18_plan{};
    if (VFS::load_file("/P18TEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 4096 || !Process::PE64::inspect(image, image_size, &p18_plan) ||
        p18_plan.import_count != 15 || p18_plan.import_module_count != 2)
        return std::cerr << "FAIL: P18TEST.EXE metadata\n", 1;
    for (size_t i = 0; i < p18_plan.import_count; ++i)
    {
        uint64_t address = 0;
        const auto& imp = p18_plan.imports[i];
        if (!Process::WinAPI::resolve_import(p18_plan.import_modules[imp.module_index], imp, 0x140003000ULL, &address))
            return std::cerr << "FAIL: P18TEST.EXE import binding\n", 1;
    }
    std::cout << "PASS: P18TEST.EXE FAT32/VFS and Phase 18 runtime imports\n";

    Process::PE64::ImagePlan p19_plan{};
    if (VFS::load_file("/P19TEST.EXE", image, sizeof(image), &image_size) != VFS::FileLoadResult::Loaded ||
        image_size != 4096 || !Process::PE64::inspect(image, image_size, &p19_plan) ||
        p19_plan.import_count != 18 || p19_plan.import_module_count != 3)
        return std::cerr << "FAIL: P19TEST.EXE metadata\n", 1;
    for (size_t i = 0; i < p19_plan.import_count; ++i)
    {
        const auto& imp = p19_plan.imports[i];
        uint64_t address = 0;
        if (!Process::WinAPI::resolve_import(p19_plan.import_modules[imp.module_index], imp, 0x140003000ULL, &address))
            return std::cerr << "FAIL: P19TEST.EXE import binding\n", 1;
    }
    std::cout << "PASS: P19TEST.EXE FAT32/VFS and Phase 19 runtime imports\n";

    // Phase 20 GUI fixtures exceed the small contiguous VFS cache-file limit;
    // verify the FAT32 streaming path used by the PE loader, including every
    // byte of each PE image and every imported API binding.
    const char* phase20_names[] = {
        "P20TEST", "WINTST", "MSGTEST", "INPUTGUI", "GDITEST",
        "TEXTGUI", "CTRLTEST", "DLGTEST", "CLIPTEST", "MULTIWIN", "WINPAD"
    };
    struct Phase20Capture { uint8_t bytes[65536]; size_t size; } phase20_capture{};
    auto phase20_sink = [](size_t offset, const uint8_t* bytes, size_t length,
                           void* context) -> bool {
        auto* out = static_cast<Phase20Capture*>(context);
        if (offset > sizeof(out->bytes) || length > sizeof(out->bytes) - offset)
            return false;
        memcpy(out->bytes + offset, bytes, length);
        if (offset + length > out->size) out->size = offset + length;
        return true;
    };
    for (const char* fixture : phase20_names)
    {
        char path[32] = "/";
        size_t path_length = 1;
        while (*fixture && path_length + 1 < sizeof(path))
            path[path_length++] = *fixture++;
        memcpy(path + path_length, ".EXE", 5);
        phase20_capture.size = 0;
        if (VFS::load_file_stream(path, sizeof(phase20_capture.bytes), phase20_sink,
                                  &phase20_capture, &image_size) != VFS::FileLoadResult::Loaded ||
            image_size == 0 || image_size != phase20_capture.size)
            return std::cerr << "FAIL: Phase 20 fixture FAT32 stream " << path << "\n", 1;
        Process::PE64::ImagePlan gui_plan{};
        if (!Process::PE64::inspect(phase20_capture.bytes, image_size, &gui_plan) ||
            gui_plan.import_count == 0)
            return std::cerr << "FAIL: Phase 20 fixture PE metadata " << path << "\n", 1;
        for (size_t i = 0; i < gui_plan.import_count; ++i)
        {
            const auto& imp = gui_plan.imports[i];
            uint64_t address = 0;
            if (!Process::WinAPI::resolve_import(
                    gui_plan.import_modules[imp.module_index], imp,
                    0x140003000ULL, &address))
                return std::cerr << "FAIL: Phase 20 fixture import " << path
                                 << ":" << imp.name << "\n", 1;
        }
        std::cout << "PASS: " << path << " FAT32 stream and GUI imports ("
                  << gui_plan.import_count << ")\n";
    }





    image_size = 0;
    if (VFS::load_file("/MEMTEST.EXE", image, sizeof(image), &image_size) !=
            VFS::FileLoadResult::Loaded)
    {
        std::cerr << "VFS did not load MEMTEST.EXE\n";
        return 1;
    }
    Process::PE64::ImagePlan memory_plan{};
    const char* memory_imports[] = {
        "GetProcessHeap", "HeapAlloc", "HeapFree", "GetStdHandle",
        "CreateFileA", "ReadFile", "CloseHandle", "SetFilePointer",
        "SetFilePointerEx", "WriteFile", "ExitProcess", "GetFileSizeEx",
        "GetFileAttributesA", "GetTickCount64", "GetFileType",
        "GetCurrentProcessId", "GetCurrentProcess", "GetCurrentThreadId",
        "Sleep", "GetFileSize", "GetLastError", "SetLastError",
        "GetTickCount", "QueryPerformanceCounter",
        "QueryPerformanceFrequency", "GetModuleHandleA",
        "GetModuleHandleW", "GetModuleFileNameA", "GetModuleFileNameW",
        "GetFileAttributesW", "GetCommandLineA", "GetCommandLineW",
        "memcpy", "memmove", "memset", "memcmp", "strlen", "strcmp",
        "strcpy", "malloc", "free"
    };
    constexpr size_t kernel_import_count = 32;
    constexpr size_t total_memory_import_count =
        sizeof(memory_imports) / sizeof(memory_imports[0]);
    if (!Process::PE64::inspect(image, image_size, &memory_plan) ||
        memory_plan.import_count != total_memory_import_count ||
        memory_plan.import_module_count != 2 ||
        !Process::PE64::materialize(image, image_size, &memory_plan,
                                    mapped_image, sizeof(mapped_image)) ||
        !Process::PE64::bind_imports(mapped_image, sizeof(mapped_image),
                                    &memory_plan, 0x140003000ULL))
    {
        std::cerr << "MEMTEST.EXE imports failed PE validation or binding\n";
        return 1;
    }
    for (size_t index = 0; index < total_memory_import_count; ++index)
    {
        const Process::PE64::Import& import = memory_plan.imports[index];
        const size_t expected_module = index < kernel_import_count ? 0 : 1;
        uint64_t expected_address = 0;
        uint64_t bound_address = 0;
        memcpy(&bound_address, mapped_image + import.iat_rva,
               sizeof(bound_address));
        if (strcmp(import.name, memory_imports[index]) != 0 ||
            import.module_index != expected_module ||
            !Process::WinAPI::resolve_import(
                memory_plan.import_modules[import.module_index], import,
                0x140003000ULL, &expected_address) ||
            bound_address != expected_address)
        {
            std::cerr << "MEMTEST.EXE import did not bind to its expected Win64 stub\n";
            return 1;
        }
    }

    // Verify VFS::load_file_stream matches contiguous VFS::load_file and honors
    // TooLarge + sink abort without exceeding max_bytes.
    struct StreamCapture
    {
        uint8_t bytes[VFS::MAX_FILE_SIZE];
        size_t total;
        size_t fail_at_calls;
        size_t calls;
    } capture{};
    auto capture_sink = [](size_t offset, const uint8_t* data, size_t length,
                           void* ctx) -> bool
    {
        StreamCapture* c = static_cast<StreamCapture*>(ctx);
        ++c->calls;
        if (c->fail_at_calls != 0 && c->calls >= c->fail_at_calls)
            return false;
        if (offset > sizeof(c->bytes) || length > sizeof(c->bytes) - offset)
            return false;
        memcpy(c->bytes + offset, data, length);
        if (offset + length > c->total)
            c->total = offset + length;
        return true;
    };
    size_t streamed_size = 0;
    if (VFS::load_file_stream("/MEMTEST.EXE", sizeof(capture.bytes),
                              capture_sink, &capture, &streamed_size) !=
            VFS::FileLoadResult::Loaded ||
        streamed_size != image_size || capture.total != image_size ||
        memcmp(capture.bytes, image, image_size) != 0)
    {
        std::cerr << "VFS::load_file_stream mismatch for MEMTEST.EXE\n";
        return 1;
    }
    size_t ignored_size = 0;
    if (VFS::load_file_stream("/MEMTEST.EXE", image_size - 1,
                              capture_sink, &capture, &ignored_size) !=
        VFS::FileLoadResult::TooLarge)
    {
        std::cerr << "VFS::load_file_stream did not reject oversized file\n";
        return 1;
    }
    capture = {};
    capture.fail_at_calls = 2;
    if (VFS::load_file_stream("/MEMTEST.EXE", sizeof(capture.bytes),
                              capture_sink, &capture, &ignored_size) !=
        VFS::FileLoadResult::Error)
    {
        std::cerr << "VFS::load_file_stream did not abort on sink failure\n";
        return 1;
    }

    std::cout << "PASS: FAT32 VFS loads ELF and PE fixtures; console, CRT, "
                 "startup-info, thread-query, affinity, DBCS/codepage, command-line, "
                 "timing, memory, TLS, critical-section, and read-only file APIs bind "
                 "to the Win64 shim\n";
    return 0;
}
