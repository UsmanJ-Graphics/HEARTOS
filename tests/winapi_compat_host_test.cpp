#include "kernel/process/winapi_compat.hpp"

#include <cstdio>
#include <cstring>
#include <string>

namespace
{
    bool check_command_line(const char* module_path, const char* arguments,
                            const std::string& expected, bool should_build)
    {
        uint8_t page[Process::WinAPI::STUB_PAGE_SIZE];
        const bool built = Process::WinAPI::build_command_line_page(
            page, sizeof(page), module_path, arguments);
        if (built != should_build)
            return false;
        if (!built)
            return true;
        if (std::strcmp(reinterpret_cast<const char*>(page),
                        expected.c_str()) != 0)
            return false;
        const size_t length = expected.size();
        if (page[length] != 0)
            return false;
        for (size_t index = 0; index <= length; ++index)
        {
            const size_t wide =
                Process::WinAPI::COMMAND_LINE_WIDE_OFFSET + index * 2;
            if (page[wide] != static_cast<uint8_t>(expected[index]) ||
                page[wide + 1] != 0)
                return false;
        }
        return true;
    }
}

int main()
{
    Process::PE64::ImportModule module{};
    Process::PE64::Import import{};
    std::memcpy(module.name, "KERNEL32.DLL", 13);
    std::memcpy(import.name, "WriteFile", 10);
    uint64_t address = 0;
    Process::WinAPI::Error error{};
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address, &error) ||
        address != 0x50000000 + Process::WinAPI::WRITE_FILE_OFFSET ||
        error != Process::WinAPI::Error::None)
    {
        std::fputs("FAIL: resolve supported case-insensitive KERNEL32 import\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "WriteConsoleA", 14);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::WRITE_CONSOLE_A_OFFSET)
    {
        std::fputs("FAIL: resolve WriteConsoleA alias\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "VirtualAlloc", 13);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::VIRTUAL_ALLOC_OFFSET)
    {
        std::fputs("FAIL: resolve bounded VirtualAlloc import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "VirtualFree", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::VIRTUAL_FREE_OFFSET)
    {
        std::fputs("FAIL: resolve bounded VirtualFree import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetProcessHeap", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_PROCESS_HEAP_OFFSET)
    {
        std::fputs("FAIL: resolve bounded GetProcessHeap import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "HeapAlloc", 10);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::HEAP_ALLOC_OFFSET)
    {
        std::fputs("FAIL: resolve bounded HeapAlloc import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "HeapFree", 9);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::HEAP_FREE_OFFSET)
    {
        std::fputs("FAIL: resolve bounded HeapFree import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "CreateFileA", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::CREATE_FILE_A_OFFSET)
    {
        std::fputs("FAIL: resolve read-only CreateFileA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "ReadFile", 9);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::READ_FILE_OFFSET)
    {
        std::fputs("FAIL: resolve bounded ReadFile import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "CloseHandle", 12);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::CLOSE_HANDLE_OFFSET)
    {
        std::fputs("FAIL: resolve CloseHandle import\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "GetModuleHandleA", 17);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_HANDLE_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleHandleA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetModuleHandleW", 17);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_HANDLE_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleHandleW import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetModuleFileNameA", 18);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_FILE_NAME_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleFileNameA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetModuleFileNameW", 18);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_MODULE_FILE_NAME_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetModuleFileNameW import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetFileAttributesW", 18);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 +
                       Process::WinAPI::GET_FILE_ATTRIBUTES_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetFileAttributesW import\n", stderr);
        return 1;
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::memcpy(import.name, "SetFilePointerEx", sizeof("SetFilePointerEx"));
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 +
                       Process::WinAPI::SET_FILE_POINTER_EX_OFFSET)
    {
        std::fputs("FAIL: resolve SetFilePointerEx import\n", stderr);
        return 1;
    }
    std::memset(import.name, 0, sizeof(import.name));
    std::memcpy(import.name, "GetCommandLineA", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_COMMAND_LINE_A_OFFSET)
    {
        std::fputs("FAIL: resolve GetCommandLineA import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "GetCommandLineW", 15);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::GET_COMMAND_LINE_W_OFFSET)
    {
        std::fputs("FAIL: resolve GetCommandLineW import\n", stderr);
        return 1;
    }

    std::memcpy(import.name, "CreateFileW", 12);
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject unsupported Win32 import\n", stderr);
        return 1;
    }

    std::memcpy(module.name, "MSVCRT.dll", 11);
    std::memcpy(import.name, "memcpy", 7);
    if (!Process::WinAPI::resolve_import(module, import, 0x50000000,
                                         &address) ||
        address != 0x50000000 + Process::WinAPI::CRT_MEMCPY_OFFSET)
    {
        std::fputs("FAIL: resolve MSVCRT memcpy import\n", stderr);
        return 1;
    }
    std::memcpy(import.name, "ExitProcess", 12);
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedImport)
    {
        std::fputs("FAIL: reject kernel import from CRT module\n", stderr);
        return 1;
    }

    std::memcpy(module.name, "KERNEL32.dll", 13);
    import.by_ordinal = true;
    if (Process::WinAPI::resolve_import(module, import, 0x50000000,
                                        &address, &error) ||
        error != Process::WinAPI::Error::UnsupportedOrdinal)
    {
        std::fputs("FAIL: reject ordinal import\n", stderr);
        return 1;
    }

    uint8_t page[Process::WinAPI::STUB_PAGE_SIZE]{};
    if (!Process::WinAPI::build_stub_page(page, sizeof(page)))
    {
        std::fputs("FAIL: could not build bounded Win64 stub page\n", stderr);
        return 1;
    }
    if (page[Process::WinAPI::EXIT_PROCESS_OFFSET] != 0x48 ||
        page[Process::WinAPI::GET_STD_HANDLE_OFFSET] != 0xB8 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET] != 0x57 ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 15] != 0xCD ||
        page[Process::WinAPI::WRITE_FILE_OFFSET + 16] != 0x80 ||
        page[Process::WinAPI::GET_LAST_ERROR_OFFSET] != 0xB8 ||
        page[Process::WinAPI::GET_FILE_ATTRIBUTES_W_OFFSET] != 0x57 ||
        page[Process::WinAPI::GET_COMMAND_LINE_A_OFFSET] != 0x48 ||
        page[Process::WinAPI::GET_COMMAND_LINE_W_OFFSET] != 0x48 ||
        page[Process::WinAPI::SET_FILE_POINTER_EX_OFFSET] != 0x53 ||
        page[Process::WinAPI::SET_FILE_POINTER_EX_OFFSET + 37] != 0xCD ||
        page[Process::WinAPI::SET_FILE_POINTER_EX_OFFSET + 38] != 0x80 ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET] != 0x48 ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET + 23] != 0x48 ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET + 30] != 0xCD ||
        page[Process::WinAPI::VIRTUAL_ALLOC_OFFSET + 31] != 0x80 ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET] != 0x48 ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET + 4] != 0x1A ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET + 13] != 0x11 ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET + 22] != 0xCD ||
        page[Process::WinAPI::VIRTUAL_FREE_OFFSET + 23] != 0x80 ||
        page[Process::WinAPI::GET_PROCESS_HEAP_OFFSET] != 0xB8 ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET] != 0x83 ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET + 17] != 0xB8 ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET + 22] != 0xCD ||
        page[Process::WinAPI::HEAP_ALLOC_OFFSET + 23] != 0x80 ||
        page[Process::WinAPI::HEAP_FREE_OFFSET] != 0x83 ||
        page[Process::WinAPI::HEAP_FREE_OFFSET + 12] != 0xB8 ||
        page[Process::WinAPI::HEAP_FREE_OFFSET + 17] != 0xCD ||
        page[Process::WinAPI::CREATE_FILE_A_OFFSET] != 0x57 ||
        page[Process::WinAPI::CREATE_FILE_A_OFFSET + 33] != 0xB8 ||
        page[Process::WinAPI::CREATE_FILE_A_OFFSET + 38] != 0xCD ||
        page[Process::WinAPI::READ_FILE_OFFSET] != 0x48 ||
        page[Process::WinAPI::READ_FILE_OFFSET + 2] != 0x7C ||
        page[Process::WinAPI::READ_FILE_OFFSET + 8] != 0x57 ||
        page[Process::WinAPI::READ_FILE_OFFSET + 9] != 0x56 ||
        page[Process::WinAPI::READ_FILE_OFFSET + 19] != 0xB8 ||
        page[Process::WinAPI::READ_FILE_OFFSET + 24] != 0xCD ||
        page[Process::WinAPI::CLOSE_HANDLE_OFFSET] != 0x57 ||
        page[Process::WinAPI::CLOSE_HANDLE_OFFSET + 9] != 0xCD ||
        page[Process::WinAPI::RETURN_TO_EXIT_OFFSET] != 0x89 ||
        page[Process::WinAPI::RETURN_TO_EXIT_OFFSET + 2] != 0xE9 ||
        page[Process::WinAPI::RETURN_TO_EXIT_OFFSET + 3] != 0xA9 ||
        Process::WinAPI::build_stub_page(page, 32))
    {
        std::fputs("FAIL: build bounded Win64 compatibility stub page\n", stderr);
        return 1;
    }

    const std::string short_prefix = "C:\\MEMTEST.EXE ";
    const std::string args255(255, 'a');
    const std::string args256(256, 'a');
    const std::string args257(257, 'a');
    const std::string max_path =
        "/" + std::string(48, 'A') + "/MEMTEST.EXE";
    const std::string max_expected =
        "C:\\" + std::string(48, 'A') + "\\MEMTEST.EXE " + args256;
    const std::string long_path =
        "/" + std::string(305, 'A') + "/MEMTEST.EXE";
    const std::string long_expected =
        "C:\\" + std::string(305, 'A') + "\\MEMTEST.EXE";
    const std::string too_long_path =
        "/" + std::string(306, 'A') + "/MEMTEST.EXE";
    if (!check_command_line("/MEMTEST.EXE", "", "C:\\MEMTEST.EXE", true) ||
        !check_command_line("/MEMTEST.EXE", "marker-123",
                            "C:\\MEMTEST.EXE marker-123", true) ||
        !check_command_line("/TEST DIR/MEMTEST.EXE", "alpha beta",
                            "\"C:\\TEST DIR\\MEMTEST.EXE\" alpha beta", true) ||
        !check_command_line("/MEMTEST.EXE", "one two three",
                            "C:\\MEMTEST.EXE one two three", true) ||
        !check_command_line("/MEMTEST.EXE", args255.c_str(),
                            short_prefix + args255, true) ||
        !check_command_line("/MEMTEST.EXE", args256.c_str(),
                            short_prefix + args256, true) ||
        !check_command_line("/MEMTEST.EXE", args257.c_str(), "", false) ||
        !check_command_line(max_path.c_str(), args256.c_str(),
                            max_expected, true) ||
        !check_command_line(long_path.c_str(), "", long_expected, true) ||
        !check_command_line(too_long_path.c_str(), "", "", false) ||
        !check_command_line("/MEMTEST.EXE", "\x7f", "", false))
    {
        std::fputs("FAIL: build exact GetCommandLineA/W content\n", stderr);
        return 1;
    }

    std::puts("PASS: bounded KERNEL32 console, process, memory, seek, and read-only file API stubs");
    std::puts("PASS: exact GetCommandLineA/W content, quoting, and length limits");
    return 0;
}
