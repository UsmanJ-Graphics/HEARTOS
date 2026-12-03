#pragma once

#include <stdint.h>

#define HEARTOS_TELEMETRY_VERSION 5u

#define HEARTOS_STATE_NORMAL 0u
#define HEARTOS_STATE_ALERT 1u
#define HEARTOS_STATE_PROTECT 2u
#define HEARTOS_STATE_RECOVERY 3u

typedef struct
{
    uint32_t version;
    uint32_t size;
    uint64_t pit_ticks;
    uint64_t idle_ticks;
    uint64_t kernel_ticks;
    uint64_t process_ticks;
    uint64_t current_process_ticks;
    uint64_t free_pages;
    uint64_t total_pages;
    uint64_t active_processes;
    uint32_t system_state;
    uint32_t reserved;
} HeartOSTelemetrySnapshot;
