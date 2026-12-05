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

    bool starts_ascii_case_insensitive(const char* value, const char* prefix)
    {
        if (!value || !prefix)
            return false;
        while (*prefix)
        {
            char a = *value++;
            char b = *prefix++;
            if (a >= 'A' && a <= 'Z')
                a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = static_cast<char>(b - 'A' + 'a');
            if (a != b)
                return false;
        }
        return true;
    }

    void copy_code(uint8_t* page, uint32_t offset,
                   const uint8_t* code, size_t length)
    {
        for (size_t i = 0; i < length; ++i)
            page[offset + i] = code[i];
    }

    bool patch_rip_relative_pointer(uint8_t* page, uint32_t instruction_offset,
                                    uint64_t instruction_address,
                                    uint64_t target_address)
    {
        if (!page || instruction_address > UINT64_MAX - 7)
            return false;
        const uint64_t next_instruction = instruction_address + 7;
        int64_t displacement = 0;
        if (target_address >= next_instruction)
        {
            const uint64_t distance = target_address - next_instruction;
            if (distance > INT32_MAX)
                return false;
            displacement = static_cast<int64_t>(distance);
        }
        else
        {
            const uint64_t distance = next_instruction - target_address;
            if (distance > static_cast<uint64_t>(INT32_MAX) + 1)
                return false;
            displacement = -static_cast<int64_t>(distance);
        }

        const uint32_t encoded = static_cast<uint32_t>(
            static_cast<int32_t>(displacement));
        for (size_t index = 0; index < sizeof(encoded); ++index)
            page[instruction_offset + 3 + index] =
                static_cast<uint8_t>(encoded >> (index * 8));
        return true;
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
        /* Modern Windows import tables may name KernelBase or an API-set
           contract instead of Kernel32. Resolve only the explicit exports
           below for those modules; this does not imply full DLL support. */
        const bool crt_module =
            equal_ascii_case_insensitive(module.name, "MSVCRT.dll") ||
            equal_ascii_case_insensitive(module.name, "UCRTBASE.dll") ||
            starts_ascii_case_insensitive(module.name, "api-ms-win-crt-");
        const bool supported_module =
            equal_ascii_case_insensitive(module.name, "KERNEL32.dll") ||
            equal_ascii_case_insensitive(module.name, "KERNELBASE.dll") ||
            starts_ascii_case_insensitive(module.name, "api-ms-win-core-") ||
            crt_module;
        if (!supported_module)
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
        else if (equal_ascii_case_insensitive(import.name, "VirtualAlloc"))
            offset = VIRTUAL_ALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "VirtualFree"))
            offset = VIRTUAL_FREE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetProcessHeap"))
            offset = GET_PROCESS_HEAP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "HeapAlloc"))
            offset = HEAP_ALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "HeapFree"))
            offset = HEAP_FREE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CreateFileA"))
            offset = CREATE_FILE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "ReadFile"))
            offset = READ_FILE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CloseHandle"))
            offset = CLOSE_HANDLE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetFilePointer"))
            offset = SET_FILE_POINTER_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetFilePointerEx"))
            offset = SET_FILE_POINTER_EX_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileSizeEx"))
            offset = GET_FILE_SIZE_EX_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileAttributesA"))
            offset = GET_FILE_ATTRIBUTES_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileAttributesW"))
            offset = GET_FILE_ATTRIBUTES_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCommandLineA"))
            offset = GET_COMMAND_LINE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCommandLineW"))
            offset = GET_COMMAND_LINE_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetTickCount64"))
            offset = GET_TICK_COUNT64_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetTickCount"))
            offset = GET_TICK_COUNT_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "QueryPerformanceCounter"))
            offset = QUERY_PERFORMANCE_COUNTER_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "QueryPerformanceFrequency"))
            offset = QUERY_PERFORMANCE_FREQUENCY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memcpy"))
            offset = CRT_MEMCPY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memmove"))
            offset = CRT_MEMMOVE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memset"))
            offset = CRT_MEMSET_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memcmp"))
            offset = CRT_MEMCMP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strlen"))
            offset = CRT_STRLEN_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strcmp"))
            offset = CRT_STRCMP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strcpy"))
            offset = CRT_STRCPY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "malloc"))
            offset = CRT_MALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "free"))
            offset = CRT_FREE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleHandleA"))
            offset = GET_MODULE_HANDLE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleHandleW"))
            offset = GET_MODULE_HANDLE_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleFileNameA"))
            offset = GET_MODULE_FILE_NAME_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleFileNameW"))
            offset = GET_MODULE_FILE_NAME_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileType"))
            offset = GET_FILE_TYPE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentProcessId"))
            offset = GET_CURRENT_PROCESS_ID_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentProcess"))
            offset = GET_CURRENT_PROCESS_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentThreadId"))
            offset = GET_CURRENT_THREAD_ID_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "Sleep"))
            offset = SLEEP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileSize"))
            offset = GET_FILE_SIZE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetLastError"))
            offset = SET_LAST_ERROR_OFFSET;
        else
        {
            if (error)
                *error = Error::UnsupportedImport;
            return false;
        }

        const bool crt_export = offset >= CRT_MEMCPY_OFFSET &&
                                offset <= CRT_FREE_OFFSET;
        if (crt_module != crt_export)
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

    bool build_stub_page(uint8_t* page, size_t page_size,
                         uint64_t image_base, const char* module_path,
                         uint64_t stub_page_address,
                         uint64_t command_line_page_address)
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
            0xB8, 0x2F, 0, 0, 0,                     // mov eax,GET_LAST_ERROR (47)
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret (DWORD in eax)
        };
        static const uint8_t set_last_error[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x89, 0xCF,                               // mov edi,ecx (DWORD error)
            0xB8, 0x30, 0, 0, 0,                     // mov eax,SET_LAST_ERROR (48)
            0xCD, 0x80,                               // int 0x80
            0x5F, 0xC3                                // pop rdi; ret
        };
        /* VirtualAlloc(NULL, size, MEM_RESERVE|MEM_COMMIT, PAGE_READWRITE). */
        static const uint8_t virtual_alloc[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x75, 0x1C,                               // jne .failure
            0x41, 0x81, 0xF8, 0x00, 0x30, 0x00, 0x00,// cmp r8d,0x3000
            0x75, 0x13,                               // jne .failure
            0x41, 0x83, 0xF9, 0x04,                   // cmp r9d,4
            0x75, 0x0D,                               // jne .failure
            0x48, 0x89, 0xD7,                         // mov rdi,rdx
            0x48, 0xC7, 0xC0, 0x25, 0x00, 0x00, 0x00,// mov rax,ALLOC
            0xCD, 0x80,                               // int 0x80
            0xC3,                                     // ret
            0x31, 0xC0, 0xC3                         // .failure
        };
        /* VirtualFree(base, 0, MEM_RELEASE). */
        static const uint8_t virtual_free[] = {
            0x48, 0x85, 0xD2,                         // test rdx,rdx
            0x75, 0x1A,                               // jne .failure
            0x41, 0x81, 0xF8, 0x00, 0x80, 0x00, 0x00,// cmp r8d,0x8000
            0x75, 0x11,                               // jne .failure
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0xB8, 0x26, 0x00, 0x00, 0x00,             // mov eax,FREE
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x0F, 0x95, 0xC0,                         // setne al
            0xC3,                                     // ret
            0x31, 0xC0, 0xC3                         // .failure
        };
        /* A single process-private heap handle; all returned pages are zeroed. */
        static const uint8_t get_process_heap[] = {
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax,1
            0xC3                                      // ret
        };
        /* HeapAlloc(handle=1, flags=0|HEAP_ZERO_MEMORY, size). */
        static const uint8_t heap_alloc[] = {
            0x83, 0xF9, 0x01,                         // cmp ecx,1
            0x75, 0x14,                               // jne .failure
            0x85, 0xD2,                               // test edx,edx
            0x74, 0x05,                               // jz .allocate
            0x83, 0xFA, 0x08,                         // cmp edx,8
            0x75, 0x0B,                               // jne .failure
            0x4C, 0x89, 0xC7,                         // .allocate: mov rdi,r8
            0xB8, 0x25, 0x00, 0x00, 0x00,             // mov eax,ALLOC
            0xCD, 0x80,                               // int 0x80
            0xC3,                                     // ret
            0x31, 0xC0, 0xC3                         // .failure
        };
        /* HeapFree(handle=1, flags=0, allocation). */
        static const uint8_t heap_free[] = {
            0x83, 0xF9, 0x01,                         // cmp ecx,1
            0x75, 0x0F,                               // jne .failure
            0x85, 0xD2,                               // test edx,edx
            0x75, 0x0B,                               // jne .failure
            0x4C, 0x89, 0xC7,                         // mov rdi,r8
            0xB8, 0x26, 0x00, 0x00, 0x00,             // mov eax,FREE
            0xCD, 0x80,                               // int 0x80
            0xC3,                                     // ret
            0x31, 0xC0, 0xC3                         // .failure
        };
        /* CreateFileA: existing files with GENERIC_READ only. */
        static const uint8_t create_file_a[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x81, 0xFA, 0x00, 0x00, 0x00, 0x80,     // cmp edx,GENERIC_READ
            0x75, 0x26,                               // jne .failure
            0x4D, 0x85, 0xC9,                         // test r9,r9 (security attrs)
            0x75, 0x21,                               // jne .failure
            0x81, 0x7C, 0x24, 0x38, 0x03, 0, 0, 0, // cmp [rsp+38],OPEN_EXISTING
            0x75, 0x17,                               // jne .failure
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0xBE, 0x01, 0, 0, 0,                     // mov esi,READ
            0xB8, 0x07, 0, 0, 0,                     // mov eax,OPEN_FILE
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x03,                               // js .failure
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0xC3,                                     // ret
            0x5E, 0x5F,                               // .failure: restore rsi/rdi
            0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF,// .failure: -1
            0xC3
        };
        /* ReadFile(handle,buffer,size,bytesRead,NULL) -> READ_FILE syscall. */
        static const uint8_t read_file[] = {
            0x48, 0x83, 0x7C, 0x24, 0x28, 0x00,   // reject OVERLAPPED before pushes
            0x75, 0x2C,                               // jne .overlapped
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (buffer)
            0x4C, 0x89, 0xC2,                         // mov rdx,r8 (length)
            0xB8, 0x08, 0, 0, 0,                     // mov eax,READ_FILE
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x10,                               // js .failure
            0x4D, 0x85, 0xC9,                         // test r9,r9
            0x74, 0x03,                               // jz .no_count
            0x41, 0x89, 0x01,                         // mov [r9],eax
            0xB8, 0x01, 0, 0, 0,                     // .no_count: TRUE
            0x5E, 0x5F, 0xC3,                         // pop rsi; pop rdi; ret
            0x31, 0xC0,                               // .syscall_failure: FALSE
            0x5E, 0x5F, 0xC3,
            0x31, 0xC0,
            0xC3                                        // .overlapped: FALSE
        };
        /* CloseHandle(handle) -> process-private CLOSE_FILE descriptor. */
        static const uint8_t close_handle[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0xB8, 0x0B, 0, 0, 0,                     // mov eax,CLOSE_FILE
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x0F, 0x94, 0xC0,                         // sete al
            0x0F, 0xB6, 0xC0,                         // movzx eax,al
            0x5F,                                     // pop rdi
            0xC3
        };
        /* SetFilePointer(handle, low, NULL, origin): bounded 32-bit seek. */
        static const uint8_t set_file_pointer[] = {
            0x4D, 0x85, 0xC0,                         // test r8,r8 (high pointer)
            0x75, 0x36,                               // jne .invalid
            0x41, 0x83, 0xF9, 0x02,                   // cmp r9d,FILE_END
            0x77, 0x30,                               // ja .invalid
            0x53,                                     // preserve rbx
            0x57,                                     // preserve rdi
            0x56,                                     // preserve rsi
            0x44, 0x89, 0xCB,                         // mov ebx,r9d (origin)
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x63, 0xF2,                         // movsxd rsi,edx (signed displacement)
            0x44, 0x89, 0xCA,                         // mov edx,r9d (origin syscall arg)
            0xB8, 0x28, 0, 0, 0,                     // mov eax,SEEK_FILE_EX (40)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x0C,                               // js .seek_failed
            0x85, 0xDB,                               // test ebx,ebx
            0x75, 0x04,                               // jne .use_kernel_position
            0x89, 0xF0,                               // mov eax,esi (FILE_BEGIN result)
            0xEB, 0x00,                               // jmp .success
            0x5E, 0x5F, 0x5B, 0xC3,                   // .use_kernel_position / .success
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF,           // .seek_failed: INVALID_SET_FILE_POINTER
            0x5E, 0x5F, 0x5B, 0xC3,
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF,           // .invalid: INVALID_SET_FILE_POINTER
            0xC3
        };
        /* SetFilePointerEx(handle, LARGE_INTEGER*, optional result, origin).
           Kernel copy helpers validate both pointers before reading/writing. */
        static const uint8_t set_file_pointer_ex[] = {
            0x53,                                     // preserve rbx
            0x57,                                     // preserve rdi
            0x56,                                     // preserve rsi
            0x48, 0x85, 0xD2,                         // test rdx,rdx
            0x74, 0x31,                               // jz .invalid
            0x41, 0x83, 0xF9, 0x02,                   // cmp r9d,FILE_END
            0x77, 0x2B,                               // ja .invalid
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (offset ptr)
            0x44, 0x89, 0xCA,                         // mov edx,r9d (origin)
            0x4C, 0x89, 0xC3,                         // mov rbx,r8 (optional output)
            0x41, 0xB8, 0x58, 0x50, 0x46, 0x53,     // mov r8d,SEEK mode tag
            0xB8, 0x28, 0, 0, 0,                     // mov eax,SEEK_FILE_EX
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x07,                               // js .failure
            0xB8, 0x01, 0, 0, 0,                     // mov eax,TRUE
            0xEB, 0x02,                               // jmp .return
            0x31, 0xC0,                               // .failure: xor eax,eax
            0x5E, 0x5F, 0x5B, 0xC3,                   // .return
            0x31, 0xC0,                               // .invalid
            0x5E, 0x5F, 0x5B, 0xC3
        };
        /* GetFileSizeEx(handle, lpFileSize) -> GET_FILE_SIZE(fd, lpFileSize).
           The kernel validates lpFileSize and stores the 64-bit size with
           copy_to_user, so a bad pointer yields FALSE instead of a fault and
           nothing is written on failure. The handle's position is unchanged. */
        static const uint8_t get_file_size_ex[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (PLARGE_INTEGER)
            0xB8, 0x27, 0, 0, 0,                     // mov eax,GET_FILE_SIZE (39)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x75, 0x08,                               // jnz .failure
            0xB8, 0x01, 0, 0, 0,                     // mov eax,TRUE
            0x5E, 0x5F, 0xC3,                         // pop rsi; pop rdi; ret
            0xE8, 0x5F, 0x02, 0, 0,                  // .failure: call errno mapper
            0x31, 0xC0,                               // FALSE
            0x5E, 0x5F, 0xC3                          // pop rsi; pop rdi; ret
        };
        static_assert(sizeof(get_file_size_ex) == 38,
                      "GetFileSizeEx failure helper displacement changed");

        /* GetFileAttributesA(path) returns NORMAL, DIRECTORY, or INVALID. */
        static const uint8_t get_file_attributes_a[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (path)
            0xB8, 0x29, 0, 0, 0,                     // mov eax,GET_PATH_KIND (41)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x18,                               // js .invalid
            0x83, 0xF8, 0x01,                         // cmp eax,FILE
            0x74, 0x0C,                               // je .file
            0x83, 0xF8, 0x02,                         // cmp eax,DIRECTORY
            0x75, 0x0E,                               // jne .invalid
            0xB8, 0x10, 0, 0, 0,                     // FILE_ATTRIBUTE_DIRECTORY
            0x5F, 0xC3,                               // pop rdi; ret
            0xB8, 0x80, 0, 0, 0,                     // .file: FILE_ATTRIBUTE_NORMAL
            0x5F, 0xC3,                               // pop rdi; ret
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF,           // .invalid: INVALID_FILE_ATTRIBUTES
            0x5F, 0xC3
        };
        /* GetFileAttributesW converts bounded ASCII UTF-16 paths on the stack. */
        static const uint8_t get_file_attributes_w[] = {
            0x57, 0x56, 0x48, 0x81, 0xEC, 0x20, 0x01, 0, 0,
            0x48, 0x89, 0xCE, 0x48, 0x8D, 0x7C, 0x24, 0x20,
            0x45, 0x31, 0xD2, 0x48, 0x85, 0xC9, 0x0F, 0x84, 0x54, 0, 0, 0,
            0x42, 0x0F, 0xB7, 0x04, 0x56, 0x66, 0x85, 0xC0,
            0x0F, 0x84, 0x1F, 0, 0, 0,
            0x83, 0xF8, 0x7F, 0x0F, 0x87, 0x3D, 0, 0, 0,
            0x41, 0x81, 0xFA, 0xFF, 0, 0, 0, 0x0F, 0x83, 0x30, 0, 0, 0,
            0x42, 0x88, 0x04, 0x17, 0x41, 0xFF, 0xC2, 0xEB, 0xD3,
            0x42, 0xC6, 0x04, 0x17, 0,
            0xB8, 0x29, 0, 0, 0, 0xCD, 0x80, 0x48, 0x85, 0xC0,
            0x0F, 0x88, 0x12, 0, 0, 0,
            0x83, 0xF8, 1, 0x0F, 0x84, 0x1D, 0, 0, 0,
            0x83, 0xF8, 2, 0x0F, 0x84, 0x0A, 0, 0, 0,
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xE9, 0x0F, 0, 0, 0,
            0xB8, 0x10, 0, 0, 0, 0xE9, 0x05, 0, 0, 0,
            0xB8, 0x80, 0, 0, 0,
            0x48, 0x81, 0xC4, 0x20, 0x01, 0, 0, 0x5E, 0x5F, 0xC3
        };
        static const uint8_t get_command_line_a[] = {
            0x48, 0x8D, 0x05, 0x39, 0, 0, 0, 0xC3
        };
        static const uint8_t get_command_line_w[] = {
            0x48, 0x8D, 0x05, 0x59, 0x01, 0, 0, 0xC3
        };

        /* GetTickCount64(): convert the existing 100 Hz PIT count to ms.
           This reports monotonic time since boot with 10 ms source resolution. */
        static const uint8_t get_tick_count64[] = {
            0x31, 0xC0,                               // mov eax,GET_TICKS (0)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x6B, 0xC0, 0x0A,                 // imul rax,rax,10 ms/tick
            0xC3                                      // ret
        };
        /* GetTickCount(): same PIT source, with the Windows DWORD wraparound. */
        static const uint8_t get_tick_count[] = {
            0x31, 0xC0,                               // mov eax,GET_TICKS (0)
            0xCD, 0x80,                               // int 0x80
            0x6B, 0xC0, 0x0A,                         // imul eax,eax,10 ms/tick
            0xC3                                      // ret (DWORD in eax)
        };
        /* QueryPerformanceCounter(out): safely copy the raw PIT tick count. */
        static const uint8_t query_performance_counter[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (output)
            0x31, 0xF6,                               // xor esi,esi (counter)
            0xB8, 0x31, 0, 0, 0,                     // mov eax,QUERY_PERFORMANCE (49)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x0F, 0x94, 0xC0,                         // sete al
            0x0F, 0xB6, 0xC0,                         // movzx eax,al
            0x5E, 0x5F, 0xC3                          // restore; ret BOOL
        };
        /* QueryPerformanceFrequency(out): expose PIT ticks per second. */
        static const uint8_t query_performance_frequency[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (output)
            0xBE, 0x01, 0, 0, 0,                     // mov esi,1 (frequency)
            0xB8, 0x31, 0, 0, 0,                     // mov eax,QUERY_PERFORMANCE (49)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x0F, 0x94, 0xC0,                         // sete al
            0x0F, 0xB6, 0xC0,                         // movzx eax,al
            0x5E, 0x5F, 0xC3                          // restore; ret BOOL
        };
        /* Minimal MSVCRT/UCRT memory and string primitives. */
        static const uint8_t crt_memcpy[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xC8,                         // return destination in rax
            0x48, 0x89, 0xCF,                         // rdi = destination
            0x48, 0x89, 0xD6,                         // rsi = source
            0x4C, 0x89, 0xC1,                         // rcx = length
            0xFC, 0xF3, 0xA4,                         // cld; rep movsb
            0x5E, 0x5F, 0xC3
        };
        static const uint8_t crt_memmove[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xC8,                         // return destination
            0x4D, 0x85, 0xC0,                         // test length
            0x74, 0x2F,                               // jz .done
            0x48, 0x39, 0xD1,                         // cmp destination,source
            0x76, 0x1E,                               // jbe .forward
            0x49, 0x89, 0xC9,                         // r9 = destination
            0x49, 0x29, 0xD1,                         // r9 -= source
            0x4D, 0x39, 0xC1,                         // cmp distance,length
            0x73, 0x13,                               // jae .forward
            0x4A, 0x8D, 0x7C, 0x01, 0xFF,           // rdi = dst+len-1
            0x4A, 0x8D, 0x74, 0x02, 0xFF,           // rsi = src+len-1
            0x4C, 0x89, 0xC1,                         // rcx = length
            0xFD, 0xF3, 0xA4,                         // std; rep movsb
            0xFC,                                     // restore clear direction
            0xEB, 0x0C,                               // jmp .done
            0x48, 0x89, 0xCF,                         // .forward: rdi = destination
            0x48, 0x89, 0xD6,                         // rsi = source
            0x4C, 0x89, 0xC1,                         // rcx = length
            0xFC, 0xF3, 0xA4,                         // cld; rep movsb
            0x5E, 0x5F, 0xC3                          // .done: restore; ret
        };
        static const uint8_t crt_memset[] = {
            0x57,                                     // preserve rdi
            0x49, 0x89, 0xC9,                         // preserve destination in r9
            0x48, 0x89, 0xCF,                         // rdi = destination
            0x4C, 0x89, 0xC1,                         // rcx = length
            0x88, 0xD0,                               // al = byte value
            0xFC, 0xF3, 0xAA,                         // cld; rep stosb
            0x4C, 0x89, 0xC8,                         // return destination
            0x5F, 0xC3
        };
        static const uint8_t crt_memcmp[] = {
            0x31, 0xC0,                               // default equal
            0x4D, 0x85, 0xC0,                         // test length
            0x74, 0x18,                               // jz .return
            0x44, 0x0F, 0xB6, 0x09,                   // r9d = byte [rcx]
            0x44, 0x0F, 0xB6, 0x12,                   // r10d = byte [rdx]
            0x45, 0x39, 0xD1,                         // cmp r9d,r10d
            0x75, 0x0C,                               // jne .different
            0x48, 0xFF, 0xC1,                         // inc rcx
            0x48, 0xFF, 0xC2,                         // inc rdx
            0x49, 0xFF, 0xC8,                         // dec r8
            0x75, 0xE8,                               // jnz .loop
            0xC3,                                     // .return
            0x44, 0x89, 0xC8,                         // .different: eax = r9d
            0x44, 0x29, 0xD0,                         // eax -= r10d
            0xC3
        };
        static const uint8_t crt_strlen[] = {
            0x31, 0xD2,                               // rdx = length
            0x80, 0x3C, 0x11, 0,                     // cmp byte [rcx+rdx],0
            0x74, 0x04,                               // je .done
            0x48, 0xFF, 0xC2,                         // inc rdx
            0xEB, 0xF5,                               // jmp .loop
            0x48, 0x89, 0xD0,                         // .done: rax = length
            0xC3
        };
        static const uint8_t crt_strcmp[] = {
            0x44, 0x0F, 0xB6, 0x01,                   // r8d = byte [rcx]
            0x44, 0x0F, 0xB6, 0x0A,                   // r9d = byte [rdx]
            0x45, 0x39, 0xC8,                         // cmp r8d,r9d
            0x75, 0x0D,                               // jne .different
            0x45, 0x85, 0xC0,                         // test r8d,r8d
            0x74, 0x0F,                               // je .equal
            0x48, 0xFF, 0xC1,                         // inc rcx
            0x48, 0xFF, 0xC2,                         // inc rdx
            0xEB, 0xE6,                               // jmp .loop
            0x44, 0x89, 0xC0,                         // .different: eax = r8d
            0x44, 0x29, 0xC8,                         // eax -= r9d
            0xC3,                                     // ret
            0x31, 0xC0,                               // .equal: xor eax,eax
            0xC3
        };
        static const uint8_t crt_strcpy[] = {
            0x49, 0x89, 0xC8,                         // r8 = destination (return value)
            0x8A, 0x02,                               // .loop: al = [rdx]
            0x88, 0x01,                               // [rcx] = al
            0x48, 0xFF, 0xC1,                         // inc rcx
            0x48, 0xFF, 0xC2,                         // inc rdx
            0x84, 0xC0,                               // test al,al
            0x75, 0xF2,                               // jnz .loop
            0x4C, 0x89, 0xC0,                         // rax = destination
            0xC3
        };
        static const uint8_t crt_malloc[] = {
            0x48, 0x85, 0xC9,                         // size zero -> null
            0x74, 0x0D,
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xCF,                         // rdi = size
            0xB8, 0x25, 0, 0, 0,                     // USER_MEMORY_ALLOCATE (37)
            0xCD, 0x80,
            0x5F, 0xC3,
            0x31, 0xC0, 0xC3                          // .zero: return NULL
        };
        static const uint8_t crt_free[] = {
            0x48, 0x85, 0xC9,                         // free(NULL) is a no-op
            0x74, 0x0C,
            0x57,
            0x48, 0x89, 0xCF,                         // rdi = allocation base
            0xB8, 0x26, 0, 0, 0,                     // USER_MEMORY_FREE (38)
            0xCD, 0x80,
            0x5F,
            0xC3
        };
        /* GetModuleHandleA/W(NULL): only the current executable module is
           represented by this loader. Named DLL lookup returns NULL. */
        static const uint8_t get_module_handle[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x75, 0x0B,                               // nonnull -> NULL
            0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,    // mov rax,image base
            0xC3,
            0x31, 0xC0, 0xC3                          // NULL result
        };
        /* Module filename stubs support the current executable with a
           sufficiently large output buffer. */
        static const uint8_t get_module_file_name_a[] = {
            0x48, 0x85, 0xC9, 0x75, 0x23,
            0x48, 0x85, 0xD2, 0x74, 0x1E,
            0x41, 0x81, 0xF8, 0, 0, 0, 0, 0x72, 0x15,
            0x48, 0x89, 0xD1,
            0x48, 0x8D, 0x15, 0x63, 0x01, 0, 0,
            0xE8, 0x9E, 0xFE, 0xFF, 0xFF,
            0xB8, 0, 0, 0, 0, 0xC3,
            0x31, 0xC0, 0xC3
        };
        static const uint8_t get_module_file_name_w[] = {
            0x48, 0x85, 0xC9, 0x75, 0x38,
            0x48, 0x85, 0xD2, 0x74, 0x33,
            0x45, 0x85, 0xC0, 0x74, 0x2E,
            0x49, 0x89, 0xD1,
            0x4C, 0x8D, 0x15, 0xE7, 0, 0, 0,
            0x45, 0x31, 0xDB,
            0x43, 0x0F, 0xB6, 0x04, 0x1A,
            0x84, 0xC0, 0x74, 0x0F,
            0x45, 0x39, 0xC3, 0x73, 0x13,
            0x66, 0x43, 0x89, 0x04, 0x59,
            0x49, 0xFF, 0xC3, 0xEB, 0xE8,
            0x66, 0x43, 0x89, 0x04, 0x59,
            0x44, 0x89, 0xD8, 0xC3,
            0x31, 0xC0, 0xC3
        };

        /* GetFileType(handle): return FILE_TYPE_DISK, CHAR, or UNKNOWN. */
        static const uint8_t get_file_type[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0xB8, 0x2A, 0, 0, 0,                     // mov eax,GET_FILE_TYPE (42)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x13,                               // js .unknown
            0x83, 0xF8, 0x02,                         // cmp eax,FILE_TYPE_CHAR
            0x74, 0x07,                               // je .char
            0xB8, 0x01, 0, 0, 0,                     // FILE_TYPE_DISK
            0x5F, 0xC3,                               // pop rdi; ret
            0xB8, 0x02, 0, 0, 0,                     // .char: FILE_TYPE_CHAR
            0x5F, 0xC3,
            0x31, 0xC0,                               // .unknown: xor eax,eax
            0x5F, 0xC3
        };

        /* GetCurrentProcessId(): expose the scheduler's current process ID. */
        static const uint8_t get_current_process_id[] = {
            0xB8, 0x2B, 0, 0, 0,                     // mov eax,GET_PROCESS_ID (43)
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret (DWORD in eax)
        };

        /* GetCurrentProcess(): Windows' current-process pseudo-handle. */
        static const uint8_t get_current_process[] = {
            0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, // mov rax,-1
            0xC3                                      // ret
        };

        /* GetCurrentThreadId(): expose the scheduler's current thread ID. */
        static const uint8_t get_current_thread_id[] = {
            0xB8, 0x2C, 0, 0, 0,                     // mov eax,GET_THREAD_ID (44)
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret (DWORD in eax)
        };

        /* Sleep(ms): round up to 100 Hz PIT ticks and wait in the kernel. */
        static const uint8_t sleep[] = {
            0x57,                                     // preserve nonvolatile rdi
            0x89, 0xC8,                               // mov eax,ecx (DWORD milliseconds)
            0x48, 0x83, 0xC0, 0x09,                 // add rax,9
            0x48, 0x31, 0xD2,                         // xor rdx,rdx
            0x48, 0xC7, 0xC1, 0x0A, 0, 0, 0,       // mov rcx,10
            0x48, 0xF7, 0xF1,                         // div rcx
            0x48, 0x89, 0xC7,                         // mov rdi,rax (tick count)
            0xB8, 0x2D, 0, 0, 0,                     // mov eax,SLEEP_TICKS (45)
            0xCD, 0x80,                               // int 0x80
            0x5F, 0xC3                                // pop rdi; ret
        };

        /* GetFileSize(handle, high): kernel returns low DWORD and safely
           writes the optional high DWORD, or an errno becomes INVALID_FILE_SIZE. */
        static const uint8_t get_file_size[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (optional high pointer)
            0xB8, 0x2E, 0, 0, 0,                     // mov eax,GET_FILE_SIZE_LOW (46)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x03,                               // js .failure
            0x5E, 0x5F, 0xC3,                         // pop rsi; pop rdi; ret
            0xE8, 0x64, 0, 0, 0,                     // .failure: call errno mapper
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF,           // .failure: INVALID_FILE_SIZE
            0x5E, 0x5F, 0xC3                          // pop rsi; pop rdi; ret
        };

        /* Convert file-size syscall errno values and store the Win32 error in
           the current thread's last-error slot. */
        static const uint8_t set_last_error_from_errno[] = {
            0x57,                                     // preserve rdi
            0xB9, 0x1F, 0, 0, 0,                     // default ERROR_GEN_FAILURE (31)
            0x48, 0x83, 0xF8, 0xF7,                   // cmp rax,-EBADF (-9)
            0x74, 0x0E,                               // je .invalid_handle
            0x48, 0x83, 0xF8, 0xF2,                   // cmp rax,-EFAULT (-14)
            0x74, 0x0F,                               // je .no_access
            0x48, 0x83, 0xF8, 0xEA,                   // cmp rax,-EINVAL (-22)
            0x74, 0x10,                               // je .invalid_parameter
            0xEB, 0x13,                               // jmp .set_error
            0xB9, 0x06, 0, 0, 0,                     // ERROR_INVALID_HANDLE
            0xEB, 0x0C,                               // jmp .set_error
            0xB9, 0xE6, 0x03, 0, 0,                  // ERROR_NOACCESS (998)
            0xEB, 0x05,                               // jmp .set_error
            0xB9, 0x57, 0, 0, 0,                     // ERROR_INVALID_PARAMETER (87)
            0x89, 0xCF,                               // mov edi,ecx
            0xB8, 0x30, 0, 0, 0,                     // mov eax,SET_LAST_ERROR (48)
            0xCD, 0x80,                               // int 0x80
            0x5F, 0xC3                                // pop rdi; ret
        };

        /* PE entrypoint return trampoline forwards EAX to ExitProcess. */
        static const uint8_t return_to_exit[] = {
            0x89, 0xC1,                               // mov ecx, eax
            0xE9, 0xA9, 0xFF, 0xFF, 0xFF              // jmp ExitProcess
        };

        /* Every stub must end before the next slot begins (ascending order). */
        static_assert(sizeof(exit_process) <=
                      GET_STD_HANDLE_OFFSET - EXIT_PROCESS_OFFSET, "stub overlap");
        static_assert(sizeof(get_std_handle) <=
                      RETURN_TO_EXIT_OFFSET - GET_STD_HANDLE_OFFSET, "stub overlap");
        static_assert(sizeof(return_to_exit) <=
                      GET_LAST_ERROR_OFFSET - RETURN_TO_EXIT_OFFSET, "stub overlap");
        static_assert(sizeof(get_last_error) <=
                      WRITE_FILE_OFFSET - GET_LAST_ERROR_OFFSET, "stub overlap");
        static_assert(sizeof(write_console) <=
                      VIRTUAL_ALLOC_OFFSET - WRITE_FILE_OFFSET, "stub overlap");
        static_assert(sizeof(virtual_alloc) <=
                      VIRTUAL_FREE_OFFSET - VIRTUAL_ALLOC_OFFSET, "stub overlap");
        static_assert(sizeof(virtual_free) <=
                      GET_PROCESS_HEAP_OFFSET - VIRTUAL_FREE_OFFSET, "stub overlap");
        static_assert(sizeof(get_process_heap) <=
                      HEAP_ALLOC_OFFSET - GET_PROCESS_HEAP_OFFSET, "stub overlap");
        static_assert(sizeof(heap_alloc) <=
                      HEAP_FREE_OFFSET - HEAP_ALLOC_OFFSET, "stub overlap");
        static_assert(sizeof(heap_free) <=
                      CREATE_FILE_A_OFFSET - HEAP_FREE_OFFSET, "stub overlap");
        static_assert(sizeof(create_file_a) <=
                      READ_FILE_OFFSET - CREATE_FILE_A_OFFSET, "stub overlap");
        static_assert(sizeof(read_file) <=
                      CLOSE_HANDLE_OFFSET - READ_FILE_OFFSET, "stub overlap");
        static_assert(sizeof(close_handle) <=
                      SET_FILE_POINTER_OFFSET - CLOSE_HANDLE_OFFSET, "stub overlap");
        static_assert(sizeof(set_file_pointer) <=
                      GET_FILE_SIZE_EX_OFFSET - SET_FILE_POINTER_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_file_pointer_ex) <=
                      GET_FILE_SIZE_EX_OFFSET - SET_FILE_POINTER_EX_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_size_ex) <=
                      STUB_PAGE_SIZE - GET_FILE_SIZE_EX_OFFSET, "stub overlap");
        static_assert(sizeof(get_file_size_ex) <=
                      GET_FILE_ATTRIBUTES_A_OFFSET - GET_FILE_SIZE_EX_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_attributes_a) <=
                      STUB_PAGE_SIZE - GET_FILE_ATTRIBUTES_A_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_attributes_w) <=
                      STUB_PAGE_SIZE - GET_FILE_ATTRIBUTES_W_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_attributes_a) <=
                      GET_TICK_COUNT64_OFFSET - GET_FILE_ATTRIBUTES_A_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_tick_count64) <=
                      STUB_PAGE_SIZE - GET_TICK_COUNT64_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_tick_count64) <=
                      GET_FILE_TYPE_OFFSET - GET_TICK_COUNT64_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_type) <=
                      GET_CURRENT_PROCESS_ID_OFFSET - GET_FILE_TYPE_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_current_process_id) <=
                      GET_CURRENT_PROCESS_OFFSET - GET_CURRENT_PROCESS_ID_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_current_process) <=
                      GET_CURRENT_THREAD_ID_OFFSET - GET_CURRENT_PROCESS_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_current_thread_id) <=
                      SLEEP_OFFSET - GET_CURRENT_THREAD_ID_OFFSET,
                      "stub overlap");
        static_assert(sizeof(sleep) <= STUB_PAGE_SIZE - SLEEP_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_size) <=
                      SET_LAST_ERROR_OFFSET - GET_FILE_SIZE_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_last_error) <=
                      SET_LAST_ERROR_FROM_ERRNO_OFFSET - SET_LAST_ERROR_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_last_error_from_errno) <=
                      GET_TICK_COUNT_OFFSET - SET_LAST_ERROR_FROM_ERRNO_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_tick_count) <=
                      QUERY_PERFORMANCE_COUNTER_OFFSET - GET_TICK_COUNT_OFFSET,
                      "stub overlap");
        static_assert(sizeof(query_performance_counter) <=
                      QUERY_PERFORMANCE_FREQUENCY_OFFSET -
                          QUERY_PERFORMANCE_COUNTER_OFFSET,
                      "stub overlap");
        static_assert(sizeof(query_performance_frequency) <=
                      SET_FILE_POINTER_EX_OFFSET -
                          QUERY_PERFORMANCE_FREQUENCY_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_file_pointer_ex) <=
                      CRT_MEMCPY_OFFSET - SET_FILE_POINTER_EX_OFFSET,
                      "stub overlap");
        static_assert(sizeof(crt_memcpy) <= CRT_MEMMOVE_OFFSET - CRT_MEMCPY_OFFSET, "stub overlap");
        static_assert(sizeof(crt_memmove) <= CRT_MEMSET_OFFSET - CRT_MEMMOVE_OFFSET, "stub overlap");
        static_assert(sizeof(crt_memset) <= CRT_MEMCMP_OFFSET - CRT_MEMSET_OFFSET, "stub overlap");
        static_assert(sizeof(crt_memcmp) <= CRT_STRLEN_OFFSET - CRT_MEMCMP_OFFSET, "stub overlap");
        static_assert(sizeof(crt_strlen) <= CRT_STRCMP_OFFSET - CRT_STRLEN_OFFSET, "stub overlap");
        static_assert(sizeof(crt_strcmp) <= CRT_STRCPY_OFFSET - CRT_STRCMP_OFFSET, "stub overlap");
        static_assert(sizeof(crt_strcpy) <= CRT_MALLOC_OFFSET - CRT_STRCPY_OFFSET, "stub overlap");
        static_assert(sizeof(crt_malloc) <= CRT_FREE_OFFSET - CRT_MALLOC_OFFSET, "stub overlap");
        static_assert(sizeof(crt_free) <= STUB_PAGE_SIZE - CRT_FREE_OFFSET, "stub overlap");
        static_assert(sizeof(get_module_handle) <= GET_MODULE_HANDLE_W_OFFSET - GET_MODULE_HANDLE_A_OFFSET, "stub overlap");
        static_assert(sizeof(get_module_handle) <= STUB_PAGE_SIZE - GET_MODULE_HANDLE_W_OFFSET, "stub overlap");
        static_assert(sizeof(get_module_file_name_a) <= GET_MODULE_FILE_NAME_W_OFFSET - GET_MODULE_FILE_NAME_A_OFFSET, "stub overlap");
        static_assert(sizeof(get_module_file_name_w) <= MODULE_PATH_DATA_OFFSET - GET_MODULE_FILE_NAME_W_OFFSET, "stub overlap");
        static_assert(sizeof(get_command_line_a) <= GET_COMMAND_LINE_W_OFFSET - GET_COMMAND_LINE_A_OFFSET, "stub overlap");
        static_assert(sizeof(get_command_line_w) <= MODULE_PATH_DATA_OFFSET - GET_COMMAND_LINE_W_OFFSET, "stub overlap");

        copy_code(page, EXIT_PROCESS_OFFSET, exit_process,
                  sizeof(exit_process));
        copy_code(page, GET_STD_HANDLE_OFFSET, get_std_handle,
                  sizeof(get_std_handle));
        copy_code(page, WRITE_FILE_OFFSET, write_console,
                  sizeof(write_console));
        copy_code(page, GET_LAST_ERROR_OFFSET, get_last_error,
                  sizeof(get_last_error));
        copy_code(page, VIRTUAL_ALLOC_OFFSET, virtual_alloc,
                  sizeof(virtual_alloc));
        copy_code(page, VIRTUAL_FREE_OFFSET, virtual_free,
                  sizeof(virtual_free));
        copy_code(page, GET_PROCESS_HEAP_OFFSET, get_process_heap,
                  sizeof(get_process_heap));
        copy_code(page, HEAP_ALLOC_OFFSET, heap_alloc,
                  sizeof(heap_alloc));
        copy_code(page, HEAP_FREE_OFFSET, heap_free,
                  sizeof(heap_free));
        copy_code(page, CREATE_FILE_A_OFFSET, create_file_a,
                  sizeof(create_file_a));
        copy_code(page, READ_FILE_OFFSET, read_file, sizeof(read_file));
        copy_code(page, CLOSE_HANDLE_OFFSET, close_handle,
                  sizeof(close_handle));
        copy_code(page, SET_FILE_POINTER_OFFSET, set_file_pointer,
                  sizeof(set_file_pointer));
        copy_code(page, SET_FILE_POINTER_EX_OFFSET, set_file_pointer_ex,
                  sizeof(set_file_pointer_ex));
        copy_code(page, GET_FILE_SIZE_EX_OFFSET, get_file_size_ex,
                  sizeof(get_file_size_ex));
        copy_code(page, GET_FILE_ATTRIBUTES_A_OFFSET, get_file_attributes_a,
                  sizeof(get_file_attributes_a));
        copy_code(page, GET_FILE_ATTRIBUTES_W_OFFSET, get_file_attributes_w,
                  sizeof(get_file_attributes_w));
        copy_code(page, GET_COMMAND_LINE_A_OFFSET, get_command_line_a,
                  sizeof(get_command_line_a));
        copy_code(page, GET_COMMAND_LINE_W_OFFSET, get_command_line_w,
                  sizeof(get_command_line_w));
        if (stub_page_address != 0 || command_line_page_address != 0)
        {
            if (stub_page_address == 0 || command_line_page_address == 0 ||
                stub_page_address > UINT64_MAX - GET_COMMAND_LINE_A_OFFSET ||
                stub_page_address > UINT64_MAX - GET_COMMAND_LINE_W_OFFSET ||
                command_line_page_address > UINT64_MAX -
                    COMMAND_LINE_WIDE_OFFSET ||
                !patch_rip_relative_pointer(
                    page, GET_COMMAND_LINE_A_OFFSET,
                    stub_page_address + GET_COMMAND_LINE_A_OFFSET,
                    command_line_page_address) ||
                !patch_rip_relative_pointer(
                    page, GET_COMMAND_LINE_W_OFFSET,
                    stub_page_address + GET_COMMAND_LINE_W_OFFSET,
                    command_line_page_address + COMMAND_LINE_WIDE_OFFSET))
                return false;
        }
        copy_code(page, GET_TICK_COUNT64_OFFSET, get_tick_count64,
                  sizeof(get_tick_count64));
        copy_code(page, GET_FILE_TYPE_OFFSET, get_file_type,
                  sizeof(get_file_type));
        copy_code(page, GET_CURRENT_PROCESS_ID_OFFSET,
                  get_current_process_id, sizeof(get_current_process_id));
        copy_code(page, GET_CURRENT_PROCESS_OFFSET, get_current_process,
                  sizeof(get_current_process));
        copy_code(page, GET_CURRENT_THREAD_ID_OFFSET,
                  get_current_thread_id, sizeof(get_current_thread_id));
        copy_code(page, SLEEP_OFFSET, sleep, sizeof(sleep));
        copy_code(page, GET_FILE_SIZE_OFFSET, get_file_size,
                  sizeof(get_file_size));
        copy_code(page, SET_LAST_ERROR_OFFSET, set_last_error,
                  sizeof(set_last_error));
        copy_code(page, SET_LAST_ERROR_FROM_ERRNO_OFFSET,
                  set_last_error_from_errno, sizeof(set_last_error_from_errno));
        copy_code(page, GET_TICK_COUNT_OFFSET, get_tick_count,
                  sizeof(get_tick_count));
        copy_code(page, QUERY_PERFORMANCE_COUNTER_OFFSET,
                  query_performance_counter, sizeof(query_performance_counter));
        copy_code(page, QUERY_PERFORMANCE_FREQUENCY_OFFSET,
                  query_performance_frequency,
                  sizeof(query_performance_frequency));
        copy_code(page, CRT_MEMCPY_OFFSET, crt_memcpy, sizeof(crt_memcpy));
        copy_code(page, CRT_MEMMOVE_OFFSET, crt_memmove, sizeof(crt_memmove));
        copy_code(page, CRT_MEMSET_OFFSET, crt_memset, sizeof(crt_memset));
        copy_code(page, CRT_MEMCMP_OFFSET, crt_memcmp, sizeof(crt_memcmp));
        copy_code(page, CRT_STRLEN_OFFSET, crt_strlen, sizeof(crt_strlen));
        copy_code(page, CRT_STRCMP_OFFSET, crt_strcmp, sizeof(crt_strcmp));
        copy_code(page, CRT_STRCPY_OFFSET, crt_strcpy, sizeof(crt_strcpy));
        copy_code(page, CRT_MALLOC_OFFSET, crt_malloc, sizeof(crt_malloc));
        copy_code(page, CRT_FREE_OFFSET, crt_free, sizeof(crt_free));
        copy_code(page, GET_MODULE_HANDLE_A_OFFSET, get_module_handle,
                  sizeof(get_module_handle));
        copy_code(page, GET_MODULE_HANDLE_W_OFFSET, get_module_handle,
                  sizeof(get_module_handle));
        copy_code(page, GET_MODULE_FILE_NAME_A_OFFSET,
                  get_module_file_name_a, sizeof(get_module_file_name_a));
        copy_code(page, GET_MODULE_FILE_NAME_W_OFFSET,
                  get_module_file_name_w, sizeof(get_module_file_name_w));
        for (size_t index = 0; index < sizeof(image_base); ++index)
        {
            page[GET_MODULE_HANDLE_A_OFFSET + 7 + index] =
                static_cast<uint8_t>(image_base >> (index * 8));
            page[GET_MODULE_HANDLE_W_OFFSET + 7 + index] =
                static_cast<uint8_t>(image_base >> (index * 8));
        }
        size_t path_length = 0;
        if (module_path && module_path[0] == '/')
        {
            page[MODULE_PATH_DATA_OFFSET + path_length++] = 'C';
            page[MODULE_PATH_DATA_OFFSET + path_length++] = ':';
        }
        const char* const fallback_path = "C:\\HEARTOS.EXE";
        const char* source_path = module_path ? module_path : fallback_path;
        while (*source_path &&
               path_length + 1 < MODULE_PATH_WIDE_OFFSET -
                                     MODULE_PATH_DATA_OFFSET)
        {
            const char value = *source_path++;
            if (static_cast<uint8_t>(value) >= 0x80)
                return false;
            page[MODULE_PATH_DATA_OFFSET + path_length++] =
                value == '/' ? '\\' : static_cast<uint8_t>(value);
        }
        if (*source_path)
            return false;
        page[MODULE_PATH_DATA_OFFSET + path_length] = 0;
        for (size_t index = 0; index <= path_length; ++index)
        {
            page[MODULE_PATH_WIDE_OFFSET + index * 2] =
                page[MODULE_PATH_DATA_OFFSET + index];
            page[MODULE_PATH_WIDE_OFFSET + index * 2 + 1] = 0;
        }
        const uint32_t path_chars = static_cast<uint32_t>(path_length);
        const uint32_t path_capacity = path_chars + 1;
        for (size_t index = 0; index < sizeof(path_chars); ++index)
        {
            page[GET_MODULE_FILE_NAME_A_OFFSET + 13 + index] =
                static_cast<uint8_t>(path_capacity >> (index * 8));
            page[GET_MODULE_FILE_NAME_A_OFFSET + 35 + index] =
                static_cast<uint8_t>(path_chars >> (index * 8));
        }
        copy_code(page, RETURN_TO_EXIT_OFFSET, return_to_exit,
                  sizeof(return_to_exit));
        return true;
    }

    bool build_command_line_page(uint8_t* page, size_t page_size,
                                 const char* module_path,
                                 const char* argument_text)
    {
        if (!page || page_size < STUB_PAGE_SIZE || !module_path ||
            !argument_text)
            return false;
        for (size_t index = 0; index < STUB_PAGE_SIZE; ++index)
            page[index] = 0;

        size_t output_length = 0;
        bool quote_module_path = false;
        for (size_t index = 0; module_path[index] != '\0'; ++index)
        {
            if (module_path[index] == ' ' || module_path[index] == '\t')
                quote_module_path = true;
        }
        if (quote_module_path)
            page[output_length++] = '"';
        if (module_path[0] == '/')
        {
            page[output_length++] = 'C';
            page[output_length++] = ':';
        }
        for (size_t index = 0; module_path[index] != '\0'; ++index)
        {
            const uint8_t value = static_cast<uint8_t>(module_path[index]);
            if (value < 0x20 || value > 0x7E ||
                output_length + 3 >= COMMAND_LINE_WIDE_OFFSET)
                return false;
            page[output_length++] = value == '/' ? '\\' : value;
        }
        if (quote_module_path)
            page[output_length++] = '"';

        size_t argument_length = 0;
        while (argument_text[argument_length] != '\0')
        {
            if (argument_length >= 256)
                return false;
            const uint8_t value =
                static_cast<uint8_t>(argument_text[argument_length]);
            if (value < 0x20 || value > 0x7E)
                return false;
            ++argument_length;
        }
        if (argument_length != 0)
        {
            if (output_length + argument_length + 2 >=
                COMMAND_LINE_WIDE_OFFSET)
                return false;
            page[output_length++] = ' ';
            for (size_t index = 0; index < argument_length; ++index)
                page[output_length++] =
                    static_cast<uint8_t>(argument_text[index]);
        }
        if (output_length > COMMAND_LINE_MAX_CHARS)
            return false;
        page[output_length] = 0;
        if (COMMAND_LINE_WIDE_OFFSET + 2 * (output_length + 1) > page_size)
            return false;
        for (size_t index = 0; index <= output_length; ++index)
        {
            page[COMMAND_LINE_WIDE_OFFSET + index * 2] = page[index];
            page[COMMAND_LINE_WIDE_OFFSET + index * 2 + 1] = 0;
        }
        return true;
    }
}
}
