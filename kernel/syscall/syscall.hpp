#pragma once

#include <stdint.h>
#include "../../include/heartos_syscall.h"

namespace Syscall
{
    constexpr uint64_t GET_TICKS = HEARTOS_SYSCALL_GET_TICKS;
    constexpr uint64_t WRITE = HEARTOS_SYSCALL_WRITE;
    constexpr uint64_t EXIT = HEARTOS_SYSCALL_EXIT;
    constexpr uint64_t READ_CHAR = HEARTOS_SYSCALL_READ_CHAR;
    constexpr uint64_t GET_FREE_PAGES = HEARTOS_SYSCALL_GET_FREE_PAGES;
    constexpr uint64_t SEND_MESSAGE = HEARTOS_SYSCALL_SEND_MESSAGE;
    constexpr uint64_t RECEIVE_MESSAGE = HEARTOS_SYSCALL_RECEIVE_MESSAGE;
    constexpr uint64_t OPEN_FILE = HEARTOS_SYSCALL_OPEN_FILE;
    constexpr uint64_t READ_FILE = HEARTOS_SYSCALL_READ_FILE;
    constexpr uint64_t WRITE_FILE = HEARTOS_SYSCALL_WRITE_FILE;
    constexpr uint64_t SEEK_FILE = HEARTOS_SYSCALL_SEEK_FILE;
    constexpr uint64_t SEEK_FILE_EX = HEARTOS_SYSCALL_SEEK_FILE_EX;
    constexpr uint64_t CLOSE_FILE = HEARTOS_SYSCALL_CLOSE_FILE;
    constexpr uint64_t WAIT_CHAR = HEARTOS_SYSCALL_WAIT_CHAR;
    constexpr uint64_t LIST_FILES = HEARTOS_SYSCALL_LIST_FILES;
    constexpr uint64_t LIST_DIRECTORY = HEARTOS_SYSCALL_LIST_DIRECTORY;
    constexpr uint64_t GUARDED_FAT32_OVERWRITE =
        HEARTOS_SYSCALL_GUARDED_FAT32_OVERWRITE;
    constexpr uint64_t GUARDED_FAT32_CREATE =
        HEARTOS_SYSCALL_GUARDED_FAT32_CREATE;
    constexpr uint64_t GUARDED_FAT32_DELETE =
        HEARTOS_SYSCALL_GUARDED_FAT32_DELETE;
    constexpr uint64_t GUARDED_FAT32_MKDIR =
        HEARTOS_SYSCALL_GUARDED_FAT32_MKDIR;
    constexpr uint64_t GUARDED_FAT32_RMDIR =
        HEARTOS_SYSCALL_GUARDED_FAT32_RMDIR;
    constexpr uint64_t GUARDED_FAT32_RENAME =
        HEARTOS_SYSCALL_GUARDED_FAT32_RENAME;
    constexpr uint64_t GUARDED_FAT32_COPY =
        HEARTOS_SYSCALL_GUARDED_FAT32_COPY;
    constexpr uint64_t RUN_PROGRAM = HEARTOS_SYSCALL_RUN_PROGRAM;
    constexpr uint64_t GET_TELEMETRY = HEARTOS_SYSCALL_GET_TELEMETRY;
    constexpr uint64_t GET_HEART_RECORDS = HEARTOS_SYSCALL_GET_HEART_RECORDS;
    constexpr uint64_t GET_CAPABILITIES = HEARTOS_SYSCALL_GET_CAPABILITIES;
    constexpr uint64_t GUI_GET_DISPLAY_SIZE =
        HEARTOS_SYSCALL_GUI_GET_DISPLAY_SIZE;
    constexpr uint64_t GUI_FILL_RECT = HEARTOS_SYSCALL_GUI_FILL_RECT;
    constexpr uint64_t GUI_DRAW_TEXT = HEARTOS_SYSCALL_GUI_DRAW_TEXT;
    constexpr uint64_t GUI_DRAW_LINE = HEARTOS_SYSCALL_GUI_DRAW_LINE;
    constexpr uint64_t GUI_RESTORE_CONSOLE =
        HEARTOS_SYSCALL_GUI_RESTORE_CONSOLE;
    constexpr uint64_t GUI_SCROLL_CONSOLE = HEARTOS_SYSCALL_GUI_SCROLL_CONSOLE;
    constexpr uint64_t WAIT_KEY_OR_TICK = HEARTOS_SYSCALL_WAIT_KEY_OR_TICK;
    constexpr uint64_t READ_MOUSE_EVENT = HEARTOS_SYSCALL_READ_MOUSE_EVENT;
    constexpr uint64_t GUI_SET_POINTER = HEARTOS_SYSCALL_GUI_SET_POINTER;
    constexpr uint64_t GUI_BLIT_ROW = HEARTOS_SYSCALL_GUI_BLIT_ROW;
    constexpr uint64_t GUI_SET_VIEWPORT = HEARTOS_SYSCALL_GUI_SET_VIEWPORT;
    constexpr uint64_t USER_MEMORY_ALLOCATE =
        HEARTOS_SYSCALL_USER_MEMORY_ALLOCATE;
    constexpr uint64_t USER_MEMORY_FREE = HEARTOS_SYSCALL_USER_MEMORY_FREE;
    constexpr uint64_t GET_FILE_SIZE = HEARTOS_SYSCALL_GET_FILE_SIZE;
    constexpr uint64_t GET_PATH_KIND = HEARTOS_SYSCALL_GET_PATH_KIND;
    constexpr uint64_t GET_FILE_TYPE = HEARTOS_SYSCALL_GET_FILE_TYPE;
    constexpr uint64_t GET_PROCESS_ID = HEARTOS_SYSCALL_GET_PROCESS_ID;
    constexpr uint64_t GET_THREAD_ID = HEARTOS_SYSCALL_GET_THREAD_ID;
    constexpr uint64_t SLEEP_TICKS = HEARTOS_SYSCALL_SLEEP_TICKS;
    constexpr uint64_t GET_FILE_SIZE_LOW = HEARTOS_SYSCALL_GET_FILE_SIZE_LOW;
    constexpr uint64_t GET_LAST_ERROR = HEARTOS_SYSCALL_GET_LAST_ERROR;
    constexpr uint64_t SET_LAST_ERROR = HEARTOS_SYSCALL_SET_LAST_ERROR;
    constexpr uint64_t QUERY_PERFORMANCE = HEARTOS_SYSCALL_QUERY_PERFORMANCE;
    constexpr uint64_t SEEK_FILE_EX_POINTER_MODE =
        HEARTOS_SYSCALL_SEEK_FILE_EX_POINTER_MODE;
    constexpr uint64_t TEST_COMPLETE = 0xFFFFFFFFFFFFFFFEULL;

    /* Failure-mask bits of the boot ring-3 round-trip test that belong to the
       GET_HEART_RECORDS nonempty-history invalid-pointer check. */
    constexpr uint64_t HEART_RECORDS_RESULT_FAILURE = 1ULL << 13;
    constexpr uint64_t HEART_RECORDS_HISTORY_FAILURE = 1ULL << 14;
    constexpr uint64_t HEART_RECORDS_FAILURES =
        HEART_RECORDS_RESULT_FAILURE | HEART_RECORDS_HISTORY_FAILURE;

    void reset_user_round_trip_test();
    bool user_round_trip_test_passed();
    uint64_t user_round_trip_test_failures();
}

/* Returns nonzero when the syscall path must leave ring 3. */
extern "C" uint64_t heartos_syscall_dispatch(uint64_t* interrupt_frame);
