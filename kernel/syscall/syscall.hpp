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
    constexpr uint64_t SHOW_MONITOR = HEARTOS_SYSCALL_SHOW_MONITOR;
    constexpr uint64_t TEST_COMPLETE = 0xFFFFFFFFFFFFFFFEULL;

    void reset_user_round_trip_test();
    bool user_round_trip_test_passed();
    uint64_t user_round_trip_test_failures();
}

/* Returns nonzero when the syscall path must leave ring 3. */
extern "C" uint64_t heartos_syscall_dispatch(uint64_t* interrupt_frame);
