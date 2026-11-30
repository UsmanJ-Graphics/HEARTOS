#pragma once

#include <stdint.h>

#define HEARTOS_TELEMETRY_VERSION 1u

typedef struct
{
    uint32_t version;
    uint32_t size;
    uint64_t pit_ticks;
    uint64_t free_pages;
    uint64_t active_processes;
} HeartOSTelemetrySnapshot;
