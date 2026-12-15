// Host tool: builds the real Win64 stub page and dumps it (+ offsets) for tests/test_memtest_fixture.py.
// Build: g++ -std=c++17 -I<dir with winapi_compat.hpp> tests/winapi_stub_dump.cpp kernel/process/winapi_compat.cpp -o stub_dump
#include "winapi_compat.hpp"
#include <cstdio>
#include <cstdlib>
#include <vector>
int main(int argc, char** argv)
{
    using namespace Process::WinAPI;
    if (argc != 9)
    {
        std::fprintf(stderr,
                     "usage: %s stubs.bin offsets.json command_line.bin "
                     "module_path command_line_path arguments "
                     "stub_page_address command_line_page_address\n",
                     argv[0]);
        return 2;
    }
    const uint64_t stub_address = std::strtoull(argv[7], nullptr, 0);
    const uint64_t command_line_address = std::strtoull(argv[8], nullptr, 0);
    std::vector<uint8_t> page(STUB_PAGE_SIZE);
    if (!build_stub_page(page.data(), page.size(), 0x140000000ULL,
                         argv[4], stub_address, command_line_address)) return 1;
    std::vector<uint8_t> command_line_page(STUB_PAGE_SIZE);
    if (!build_command_line_page(command_line_page.data(),
                                 command_line_page.size(),
                                 argv[5], argv[6])) return 1;
    FILE* f = std::fopen(argv[1], "wb"); if (!f) return 1;
    std::fwrite(page.data(), 1, page.size(), f); std::fclose(f);
    f = std::fopen(argv[3], "wb"); if (!f) return 1;
    std::fwrite(command_line_page.data(), 1, command_line_page.size(), f);
    std::fclose(f);
    f = std::fopen(argv[2], "w"); if (!f) return 1;
    std::fprintf(f, "{\"ExitProcess\":%u,\"GetStdHandle\":%u,\"WriteFile\":%u,\"VirtualQuery\":%u,\"GetLastError\":%u,"
        "\"VirtualAlloc\":%u,\"VirtualFree\":%u,\"GetProcessHeap\":%u,\"HeapAlloc\":%u,\"HeapFree\":%u,"
        "\"CreateFileA\":%u,\"ReadFile\":%u,\"CloseHandle\":%u,\"SetFilePointer\":%u,\"SetFilePointerEx\":%u,"
        "\"GetFileSizeEx\":%u,\"GetFileAttributesA\":%u,\"GetFileAttributesW\":%u,\"GetTickCount64\":%u,\"GetStartupInfoA\":%u,\"GetFileType\":%u,"
        "\"GetCurrentProcessId\":%u,\"GetProcessAffinityMask\":%u,\"SetProcessAffinityMask\":%u,\"IsDBCSLeadByteEx\":%u,\"GetCurrentProcess\":%u,\"GetCurrentThreadId\":%u,\"GetCurrentThread\":%u,\"GetThreadPriority\":%u,\"Sleep\":%u,\"GetFileSize\":%u,\"SetLastError\":%u,\"GetTickCount\":%u,"
        "\"QueryPerformanceCounter\":%u,\"QueryPerformanceFrequency\":%u,"
        "\"memcpy\":%u,\"memmove\":%u,\"memset\":%u,\"memcmp\":%u,"
        "\"strlen\":%u,\"strcmp\":%u,\"strcpy\":%u,\"malloc\":%u,\"calloc\":%u,\"realloc\":%u,\"free\":%u,"
        "\"GetModuleHandleA\":%u,\"GetModuleHandleW\":%u,\"GetProcAddress\":%u,"
        "\"GetModuleFileNameA\":%u,\"GetModuleFileNameW\":%u,"
        "\"GetCommandLineA\":%u,\"GetCommandLineW\":%u,"
        "\"memchr\":%u,\"strncmp\":%u,\"_strnicmp\":%u,\"wcslen\":%u,\"isspace\":%u,"
        "\"AddAtomA\":%u,\"FindAtomA\":%u,\"GetAtomNameA\":%u,"
        "\"CreateEventA\":%u,\"SetEvent\":%u,\"ResetEvent\":%u,\"WaitForSingleObject\":%u,"
        "\"WaitForMultipleObjects\":%u,"
        "\"CreateMutexA\":%u,\"ReleaseMutex\":%u,\"CreateSemaphoreA\":%u,\"ReleaseSemaphore\":%u,"
        "\"GetHandleInformation\":%u,\"DuplicateHandle\":%u,"
        "\"TlsAlloc\":%u,\"TlsGetValue\":%u,\"TlsSetValue\":%u,"
        "\"InitializeCriticalSection\":%u,\"DeleteCriticalSection\":%u,"
        "\"EnterCriticalSection\":%u,\"LeaveCriticalSection\":%u,"
        "\"TryEnterCriticalSection\":%u,\"SetCriticalSectionSpinCount\":%u,"
        "\"MultiByteToWideChar\":%u,\"WideCharToMultiByte\":%u,"
        "\"ReturnToExit\":%u,\"StubPageSize\":%u}\n",
        (unsigned)EXIT_PROCESS_OFFSET, (unsigned)GET_STD_HANDLE_OFFSET, (unsigned)WRITE_FILE_OFFSET,
        (unsigned)VIRTUALQUERY_OFFSET,
        (unsigned)GET_LAST_ERROR_OFFSET, (unsigned)VIRTUAL_ALLOC_OFFSET, (unsigned)VIRTUAL_FREE_OFFSET,
        (unsigned)GET_PROCESS_HEAP_OFFSET, (unsigned)HEAP_ALLOC_OFFSET, (unsigned)HEAP_FREE_OFFSET,
        (unsigned)CREATE_FILE_A_OFFSET, (unsigned)READ_FILE_OFFSET, (unsigned)CLOSE_HANDLE_OFFSET,
        (unsigned)SET_FILE_POINTER_OFFSET,
        (unsigned)SET_FILE_POINTER_EX_OFFSET,
        (unsigned)GET_FILE_SIZE_EX_OFFSET,
        (unsigned)GET_FILE_ATTRIBUTES_A_OFFSET,
        (unsigned)GET_FILE_ATTRIBUTES_W_OFFSET,
        (unsigned)GET_TICK_COUNT64_OFFSET,
        (unsigned)GET_STARTUP_INFO_A_OFFSET,
        (unsigned)GET_FILE_TYPE_OFFSET,
        (unsigned)GET_CURRENT_PROCESS_ID_OFFSET,
        (unsigned)GET_PROCESS_AFFINITY_MASK_OFFSET,
        (unsigned)SET_PROCESS_AFFINITY_MASK_OFFSET,
        (unsigned)IS_DBCS_LEAD_BYTE_EX_OFFSET,
        (unsigned)GET_CURRENT_PROCESS_OFFSET,
        (unsigned)GET_CURRENT_THREAD_ID_OFFSET,
        (unsigned)GET_CURRENT_THREAD_OFFSET,
        (unsigned)GET_THREAD_PRIORITY_OFFSET,
        (unsigned)SLEEP_OFFSET,
        (unsigned)GET_FILE_SIZE_OFFSET,
        (unsigned)SET_LAST_ERROR_OFFSET,
        (unsigned)GET_TICK_COUNT_OFFSET,
        (unsigned)QUERY_PERFORMANCE_COUNTER_OFFSET,
        (unsigned)QUERY_PERFORMANCE_FREQUENCY_OFFSET,
        (unsigned)CRT_MEMCPY_OFFSET, (unsigned)CRT_MEMMOVE_OFFSET,
        (unsigned)CRT_MEMSET_OFFSET, (unsigned)CRT_MEMCMP_OFFSET,
        (unsigned)CRT_STRLEN_OFFSET, (unsigned)CRT_STRCMP_OFFSET,
        (unsigned)CRT_STRCPY_OFFSET, (unsigned)CRT_MALLOC_OFFSET,
        (unsigned)CRT_CALLOC_OFFSET, (unsigned)CRT_REALLOC_OFFSET,
        (unsigned)CRT_FREE_OFFSET,
        (unsigned)GET_MODULE_HANDLE_A_OFFSET,
        (unsigned)GET_MODULE_HANDLE_W_OFFSET,
        (unsigned)GET_PROC_ADDRESS_OFFSET,
        (unsigned)GET_MODULE_FILE_NAME_A_OFFSET,
        (unsigned)GET_MODULE_FILE_NAME_W_OFFSET,
        (unsigned)GET_COMMAND_LINE_A_OFFSET,
        (unsigned)GET_COMMAND_LINE_W_OFFSET,
        (unsigned)CRT_MEMCHR_OFFSET,
        (unsigned)CRT_STRNCMP_OFFSET,
        (unsigned)CRT_STRNICMP_OFFSET,
        (unsigned)CRT_WCSLEN_OFFSET,
        (unsigned)CRT_ISSPACE_OFFSET,
        (unsigned)ADD_ATOM_A_OFFSET,
        (unsigned)FIND_ATOM_A_OFFSET,
        (unsigned)GET_ATOM_NAME_A_OFFSET,
        (unsigned)CREATE_EVENT_A_OFFSET,
        (unsigned)SET_EVENT_OFFSET,
        (unsigned)RESET_EVENT_OFFSET,
        (unsigned)WAIT_FOR_SINGLE_OBJECT_OFFSET,
        (unsigned)WAIT_FOR_MULTIPLE_OBJECTS_OFFSET,
        (unsigned)CREATE_MUTEX_A_OFFSET,
        (unsigned)RELEASE_MUTEX_OFFSET,
        (unsigned)CREATE_SEMAPHORE_A_OFFSET,
        (unsigned)RELEASE_SEMAPHORE_OFFSET,
        (unsigned)GET_HANDLE_INFORMATION_OFFSET,
        (unsigned)DUPLICATE_HANDLE_OFFSET,
        (unsigned)TLS_ALLOC_OFFSET,
        (unsigned)TLS_GET_VALUE_OFFSET,
        (unsigned)TLS_SET_VALUE_OFFSET,
        (unsigned)INITIALIZE_CRITICAL_SECTION_OFFSET,
        (unsigned)DELETE_CRITICAL_SECTION_OFFSET,
        (unsigned)ENTER_CRITICAL_SECTION_OFFSET,
        (unsigned)LEAVE_CRITICAL_SECTION_OFFSET,
        (unsigned)TRY_ENTER_CRITICAL_SECTION_OFFSET,
        (unsigned)SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET,
        (unsigned)MULTIBYTE_TO_WIDECHAR_OFFSET,
        (unsigned)WIDECHAR_TO_MULTIBYTE_OFFSET,
        (unsigned)RETURN_TO_EXIT_OFFSET, (unsigned)STUB_PAGE_SIZE);
    std::fclose(f); return 0;
}
