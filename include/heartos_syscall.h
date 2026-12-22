#pragma once

#define HEARTOS_SYSCALL_GET_TICKS 0
#define HEARTOS_SYSCALL_WRITE 1
#define HEARTOS_SYSCALL_EXIT 2
#define HEARTOS_SYSCALL_READ_CHAR 3
#define HEARTOS_SYSCALL_GET_FREE_PAGES 4
#define HEARTOS_SYSCALL_SEND_MESSAGE 5
#define HEARTOS_SYSCALL_RECEIVE_MESSAGE 6
#define HEARTOS_SYSCALL_OPEN_FILE 7
#define HEARTOS_SYSCALL_READ_FILE 8
#define HEARTOS_SYSCALL_WRITE_FILE 9
#define HEARTOS_SYSCALL_SEEK_FILE 10
#define HEARTOS_SYSCALL_CLOSE_FILE 11
#define HEARTOS_SYSCALL_WAIT_CHAR 12
#define HEARTOS_SYSCALL_LIST_FILES 13
#define HEARTOS_SYSCALL_LIST_DIRECTORY 14
#define HEARTOS_SYSCALL_GUARDED_FAT32_OVERWRITE 15
#define HEARTOS_SYSCALL_GUARDED_FAT32_CREATE 16
#define HEARTOS_SYSCALL_GUARDED_FAT32_DELETE 17
#define HEARTOS_SYSCALL_GUARDED_FAT32_MKDIR 18
#define HEARTOS_SYSCALL_GUARDED_FAT32_RMDIR 19
#define HEARTOS_SYSCALL_GUARDED_FAT32_RENAME 20
#define HEARTOS_SYSCALL_GUARDED_FAT32_COPY 21
#define HEARTOS_SYSCALL_RUN_PROGRAM 22
#define HEARTOS_SYSCALL_GET_TELEMETRY 23
#define HEARTOS_SYSCALL_GET_HEART_RECORDS 24
#define HEARTOS_SYSCALL_GET_CAPABILITIES 25
#define HEARTOS_SYSCALL_GUI_GET_DISPLAY_SIZE 26
#define HEARTOS_SYSCALL_GUI_FILL_RECT 27
#define HEARTOS_SYSCALL_GUI_DRAW_TEXT 28
#define HEARTOS_SYSCALL_GUI_DRAW_LINE 29
#define HEARTOS_SYSCALL_GUI_RESTORE_CONSOLE 30
#define HEARTOS_SYSCALL_GUI_SCROLL_CONSOLE 31
#define HEARTOS_SYSCALL_WAIT_KEY_OR_TICK 32
#define HEARTOS_SYSCALL_READ_MOUSE_EVENT 33
#define HEARTOS_SYSCALL_GUI_SET_POINTER 34
#define HEARTOS_SYSCALL_GUI_BLIT_ROW 35
#define HEARTOS_SYSCALL_GUI_SET_VIEWPORT 36
#define HEARTOS_SYSCALL_USER_MEMORY_ALLOCATE 37
#define HEARTOS_SYSCALL_USER_MEMORY_FREE 38
/* GET_FILE_SIZE(descriptor, int64_t* out): 0 on success, negative errno. */
#define HEARTOS_SYSCALL_GET_FILE_SIZE 39
#define HEARTOS_SYSCALL_SEEK_FILE_EX 40
/* GET_PATH_KIND(path): 1=file, 2=directory, negative errno on failure. */
#define HEARTOS_SYSCALL_GET_PATH_KIND 41
/* GET_FILE_TYPE(handle): 1=disk, 2=character, negative errno on failure. */
#define HEARTOS_SYSCALL_GET_FILE_TYPE 42
/* GET_PROCESS_ID(): returns the current process identifier. */
#define HEARTOS_SYSCALL_GET_PROCESS_ID 43
/* GET_THREAD_ID(): returns the current thread identifier. */
#define HEARTOS_SYSCALL_GET_THREAD_ID 44
/* SLEEP_TICKS(count): sleep for PIT ticks; zero yields to another thread. */
#define HEARTOS_SYSCALL_SLEEP_TICKS 45
/* GET_FILE_SIZE_LOW(fd, optional uint32_t* high): low size or negative errno. */
#define HEARTOS_SYSCALL_GET_FILE_SIZE_LOW 46
/* GET_LAST_ERROR(): returns the current thread's Win32 last-error value. */
#define HEARTOS_SYSCALL_GET_LAST_ERROR 47
/* SET_LAST_ERROR(value): set the current thread's Win32 last-error value. */
#define HEARTOS_SYSCALL_SET_LAST_ERROR 48
/* QUERY_PERFORMANCE(ptr, kind): safely write PIT count (kind 0) or Hz (kind 1). */
#define HEARTOS_SYSCALL_QUERY_PERFORMANCE 49
/* USER_MEMORY_REALLOCATE(base, new_size): resize a current-process allocation,
   copying min(old, new) bytes and preserving the old block on failure. */
#define HEARTOS_SYSCALL_USER_MEMORY_REALLOCATE 50
/* Per-process bounded local string atoms (0xC000..0xC01F). */
#define HEARTOS_SYSCALL_ADD_ATOM 51
#define HEARTOS_SYSCALL_FIND_ATOM 52
#define HEARTOS_SYSCALL_GET_ATOM_NAME 53
/* Per-process bounded unnamed local synchronization events (0x100..0x10F). */
#define HEARTOS_SYSCALL_CREATE_EVENT 54
#define HEARTOS_SYSCALL_SET_EVENT 55
#define HEARTOS_SYSCALL_RESET_EVENT 56
#define HEARTOS_SYSCALL_WAIT_SINGLE_OBJECT 57
/* Per-process bounded unnamed mutex and semaphore objects. */
#define HEARTOS_SYSCALL_CREATE_MUTEX 58
#define HEARTOS_SYSCALL_RELEASE_MUTEX 59
#define HEARTOS_SYSCALL_CREATE_SEMAPHORE 60
#define HEARTOS_SYSCALL_RELEASE_SEMAPHORE 61
/* WAIT_MULTIPLE_OBJECTS(count, HANDLE-array, wait-all, timeout-ms). */
#define HEARTOS_SYSCALL_WAIT_MULTIPLE_OBJECTS 62
/* Bounded process-private Win64 TLS index allocation and current-thread values. */
#define HEARTOS_SYSCALL_TLS_ALLOC 63
#define HEARTOS_SYSCALL_TLS_GET_VALUE 64
#define HEARTOS_SYSCALL_TLS_SET_VALUE 65
/* Bounded process-private Win64 critical-section operations. */
#define HEARTOS_SYSCALL_INITIALIZE_CRITICAL_SECTION 66
#define HEARTOS_SYSCALL_DELETE_CRITICAL_SECTION 67
#define HEARTOS_SYSCALL_ENTER_CRITICAL_SECTION 68
#define HEARTOS_SYSCALL_LEAVE_CRITICAL_SECTION 69
#define HEARTOS_SYSCALL_TRY_ENTER_CRITICAL_SECTION 70
#define HEARTOS_SYSCALL_SET_CRITICAL_SECTION_SPIN_COUNT 71
/* WinAPI handle-information APIs use BOOL results and set thread last-error. */
#define HEARTOS_SYSCALL_GET_HANDLE_INFORMATION 72
/* DUPLICATE_LOCAL_SYNC_HANDLE(source process, handle, target process, out,
   packed inherit/options); only current-process sync handles are supported. */
#define HEARTOS_SYSCALL_DUPLICATE_LOCAL_SYNC_HANDLE 73
/* Bounded Win32 codepage conversion. RCX=code page, RDX=flags, R8=source,
   R9=source length, RDI=destination, RSI=destination length, RBX=default char,
   R10=used-default output. Only CP_UTF8 and CP1252 are supported. */
#define HEARTOS_SYSCALL_MULTIBYTE_TO_WIDECHAR 74
#define HEARTOS_SYSCALL_WIDECHAR_TO_MULTIBYTE 75
/* Bounded KERNEL32 VirtualQuery. RCX=address, RDX=flags (must be 0),
   R8=output buffer, R9=output length, RBX=default (unused), R10=used-out. */
#define HEARTOS_SYSCALL_VIRTUALQUERY 78
/* Bounded KERNEL32 VirtualProtect. RCX=address, RDX=size, R8=newProtect,
   R9=oldProtect output. Only the current process's tracked regions may have
   their permissions changed; W+X is always rejected. */
#define HEARTOS_SYSCALL_VIRTUALPROTECT 79
/* GET_SYSTEM_FILETIME: RCX=8-byte writable user FILETIME; 0 or negative errno. */
#define HEARTOS_SYSCALL_GET_SYSTEM_FILETIME 80
/* CRT_CONSOLE_WRITE: RCX=fd, RDX=user buffer, R8=count, R9=mode
   (0=bytes, 1=NUL string with count=0). Text stdout/stderr only; <=256
   source bytes, LF -> CRLF. Returns source count or negative errno. */
#define HEARTOS_SYSCALL_CRT_CONSOLE_WRITE 81
/* CRT_FORMAT: RCX=fd (mode 0) or destination (mode 1), RDX=format, R8=va_list, R9=mode. */
#define HEARTOS_SYSCALL_CRT_FORMAT 82
/* CRT_CONSOLE_READ: RCX=fd (0), RDX=destination, R8=count. */
#define HEARTOS_SYSCALL_CRT_CONSOLE_READ 83
/* RCX=destination, RDX=capacity (1..256), R8=pushback byte+1 or 0. */
#define HEARTOS_SYSCALL_CRT_CONSOLE_FGETS 84
/* Validate descriptor access/append mode for bounded CRT fdopen. */
#define HEARTOS_SYSCALL_CRT_FDOPEN 85
#define HEARTOS_SYSCALL_CRT_OPEN 86
#define HEARTOS_SYSCALL_CRT_CLOSE 87
/* Phase 18 Windows x64 process runtime, threading, context and unwind syscalls. */
#define HEARTOS_SYSCALL_CREATE_USER_THREAD 88
#define HEARTOS_SYSCALL_EXIT_USER_THREAD 89
#define HEARTOS_SYSCALL_GET_EXIT_CODE_THREAD 90
#define HEARTOS_SYSCALL_SUSPEND_THREAD 91
#define HEARTOS_SYSCALL_RESUME_THREAD 92
#define HEARTOS_SYSCALL_SET_THREAD_PRIORITY 93
#define HEARTOS_SYSCALL_GET_THREAD_CONTEXT 94
#define HEARTOS_SYSCALL_SET_THREAD_CONTEXT 95
#define HEARTOS_SYSCALL_CRT_LOCK 96
#define HEARTOS_SYSCALL_CRT_UNLOCK 97
#define HEARTOS_SYSCALL_RTL_LOOKUP_FUNCTION_ENTRY 98
/* Syscall 99 (0x63) is intentionally unassigned: kernel/cpu/user_mode.cpp and
   tests/ring3_selftest_code_test.py use it for the unknown-syscall (-ENOSYS) self-test. */
#define HEARTOS_SYSCALL_RTL_VIRTUAL_UNWIND 100
#define HEARTOS_SYSCALL_RTL_ADD_FUNCTION_TABLE 101
/* Phase 19 dynamic DLL loader, module manager, file mapping, async I/O & registry. */
#define HEARTOS_SYSCALL_LOAD_LIBRARY 102
#define HEARTOS_SYSCALL_FREE_LIBRARY 103
#define HEARTOS_SYSCALL_GET_MODULE_HANDLE_EX 104
#define HEARTOS_SYSCALL_GET_MODULE_FILE_NAME 105
#define HEARTOS_SYSCALL_GET_PROC_ADDRESS_EX 106
#define HEARTOS_SYSCALL_DISABLE_THREAD_LIB_CALLS 107
#define HEARTOS_SYSCALL_CREATE_FILE_MAPPING 108
#define HEARTOS_SYSCALL_MAP_VIEW_OF_FILE 109
#define HEARTOS_SYSCALL_UNMAP_VIEW_OF_FILE 110
#define HEARTOS_SYSCALL_FLUSH_VIEW_OF_FILE 111
#define HEARTOS_SYSCALL_OPEN_FILE_MAPPING 112
#define HEARTOS_SYSCALL_GET_OVERLAPPED_RESULT 113
#define HEARTOS_SYSCALL_REG_OPEN_OR_CREATE 114
#define HEARTOS_SYSCALL_REG_QUERY_VALUE 115
#define HEARTOS_SYSCALL_REG_SET_VALUE 116
#define HEARTOS_SYSCALL_REG_DELETE_VALUE 117
#define HEARTOS_SYSCALL_REG_ENUM 118
/* GET_THREAD_PRIORITY: RDI=thread handle (-2, 0x200..0x207, or duplicated
   local thread handle). Returns Win32 priority or sets LastError=6 and returns
   THREAD_PRIORITY_ERROR_RETURN (0x7FFFFFFF). */
#define HEARTOS_SYSCALL_GET_THREAD_PRIORITY 119
/* Phase 20 Windows GUI subsystem (USER32 / GDI32 / compositor / input). */
#define HEARTOS_SYSCALL_GUI_USER32 120
#define HEARTOS_SYSCALL_GUI_GDI32 121
#define HEARTOS_SYSCALL_GUI_PRESENT 122
#define HEARTOS_SYSCALL_GUI_POLL_INPUT 123
/* Bounded module-name and built-in export lookup for the current process. */
#define HEARTOS_SYSCALL_GET_BUILTIN_MODULE_HANDLE 76
#define HEARTOS_SYSCALL_GET_BUILTIN_PROC_ADDRESS 77
/* SEEK_FILE_EX extended mode marker in R8; safely reads offset at RSI and
   optionally writes the resulting int64_t position at RBX. */
#define HEARTOS_SYSCALL_SEEK_FILE_EX_POINTER_MODE 0x53465058u
#define HEARTOS_GUI_MAX_FILL_PIXELS 32768u
#define HEARTOS_GUI_MAX_LINE_PIXELS 32768u
#define HEARTOS_GUI_MAX_BLIT_ROW_PIXELS 512u
#define HEARTOS_GUI_FONT_SCALE 2u
#define HEARTOS_GUI_CELL_WIDTH (6u * HEARTOS_GUI_FONT_SCALE)
#define HEARTOS_GUI_CELL_HEIGHT (8u * HEARTOS_GUI_FONT_SCALE)

/* Kernel-assigned capability bits returned by GET_CAPABILITIES. */
#define HEARTOS_CAPABILITY_LAUNCH_PROGRAM (1u << 0)
#define HEARTOS_CAPABILITY_MUTATE_TEST_DISK (1u << 1)

/* Program exit status returned when Heart protection stops an app. */
#define HEARTOS_EXIT_PROTECT_TERMINATED (-125)

/* Program exit status returned when a CPU fault in ring 3 stops a process. */
#define HEARTOS_EXIT_USER_FAULT (-126)

#define HEARTOS_FILE_OPEN_READ (1u << 0)
#define HEARTOS_FILE_OPEN_WRITE (1u << 1)
#define HEARTOS_FILE_OPEN_CREATE (1u << 2)
#define HEARTOS_FILE_OPEN_TRUNCATE (1u << 3)
#define HEARTOS_FILE_OPEN_APPEND (1u << 4)
#define HEARTOS_MAX_FILE_PATH_LENGTH 31
#define HEARTOS_MAX_DIRECTORY_LIST_BYTES 2048
#define HEARTOS_MAX_FAT32_WRITE_SIZE 4096
