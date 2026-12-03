#include "winapi_compat.hpp"

namespace
{
    bool equal_ascii_case_insensitive(const char* left, const char* right)
    {
        if (!left || !right)
            return false;
        while (*left && *right)
        {
            char a = *left++;
            char b = *right++;
            if (a >= 'A' && a <= 'Z')
                a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = static_cast<char>(b - 'A' + 'a');
            if (a != b)
                return false;
        }
        return *left == '\0' && *right == '\0';
    }

    void copy_code(uint8_t* page, uint32_t offset,
                   const uint8_t* code, size_t length)
    {
        for (size_t i = 0; i < length; ++i)
            page[offset + i] = code[i];
    }
}

namespace Process
{
namespace WinAPI
{
    bool resolve_import(const PE64::ImportModule& module,
                        const PE64::Import& import, uint64_t stub_page,
                        uint64_t* guest_address, Error* error)
    {
        if (error)
            *error = Error::None;
        if (!guest_address || (stub_page & (STUB_PAGE_SIZE - 1)) != 0)
        {
            if (error)
                *error = Error::InvalidArgument;
            return false;
        }
        if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
        {
            if (error)
                *error = Error::UnsupportedModule;
            return false;
        }
        if (import.by_ordinal)
        {
            if (error)
                *error = Error::UnsupportedOrdinal;
            return false;
        }

        uint32_t offset = 0;
        if (equal_ascii_case_insensitive(import.name, "ExitProcess"))
            offset = EXIT_PROCESS_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetStdHandle"))
            offset = GET_STD_HANDLE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "WriteFile"))
            offset = WRITE_FILE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "WriteConsoleA"))
            offset = WRITE_CONSOLE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetLastError"))
            offset = GET_LAST_ERROR_OFFSET;
        else
        {
            if (error)
                *error = Error::UnsupportedImport;
            return false;
        }

        if (stub_page > UINT64_MAX - offset)
        {
            if (error)
                *error = Error::AddressOutOfRange;
            return false;
        }
        *guest_address = stub_page + offset;
        return true;
    }

    bool build_stub_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE)
            return false;
        for (size_t i = 0; i < STUB_PAGE_SIZE; ++i)
            page[i] = 0;

        /* ExitProcess(exitCode): HeartOS EXIT syscall; it never returns. */
        static const uint8_t exit_process[] = {
            0x48, 0x89, 0xCF,                         // mov rdi, rcx
            0x48, 0xC7, 0xC0, 0x02, 0x00, 0x00, 0x00, // mov rax, EXIT
            0xCD, 0x80,                               // int 0x80
            0x0F, 0x0B                                // ud2
        };
        /* This first console bridge maps all standard handles to console output. */
        static const uint8_t get_std_handle[] = {
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
            0xC3                                      // ret
        };
        /* WriteFile/WriteConsoleA -> HeartOS WRITE(buffer, byteCount). */
        static const uint8_t write_console[] = {
            0x57,                                     // push rdi
            0x56,                                     // push rsi
            0x48, 0x89, 0xD7,                         // mov rdi, rdx
            0x4C, 0x89, 0xC6,                         // mov rsi, r8
            0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,// mov rax, WRITE
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x78, 0x10,                               // js .failure
            0x4D, 0x85, 0xC9,                         // test r9, r9
            0x74, 0x03,                               // jz .no_count
            0x41, 0x89, 0x01,                         // mov [r9], eax
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, TRUE
            0x5E, 0x5F, 0xC3,                         // pop rsi; pop rdi; ret
            0x31, 0xC0,                               // .failure: xor eax,eax
            0x5E, 0x5F, 0xC3                          // pop rsi; pop rdi; ret
        };
        static const uint8_t get_last_error[] = {
            0x31, 0xC0, 0xC3                          // xor eax,eax; ret
        };
        /* PE entrypoint return trampoline forwards EAX to ExitProcess. */
        static const uint8_t return_to_exit[] = {
            0x89, 0xC1,                               // mov ecx, eax
            0xE9, 0xA9, 0xFF, 0xFF, 0xFF              // jmp ExitProcess
        };

        copy_code(page, EXIT_PROCESS_OFFSET, exit_process,
                  sizeof(exit_process));
        copy_code(page, GET_STD_HANDLE_OFFSET, get_std_handle,
                  sizeof(get_std_handle));
        copy_code(page, WRITE_FILE_OFFSET, write_console,
                  sizeof(write_console));
        copy_code(page, GET_LAST_ERROR_OFFSET, get_last_error,
                  sizeof(get_last_error));
        copy_code(page, RETURN_TO_EXIT_OFFSET, return_to_exit,
                  sizeof(return_to_exit));
        return true;
    }
}
}
