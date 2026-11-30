#pragma once

#include <stdint.h>

#define HEARTOS_HEART_RECORD_VERSION 1u
#define HEARTOS_HEART_RECORD_CAPACITY 32u

#define HEARTOS_HEART_SIGNAL_HIGH_LOAD 0u
#define HEARTOS_HEART_SIGNAL_SEVERE_MEMORY_PRESSURE 1u
#define HEARTOS_HEART_SIGNAL_SECURITY_BREACH 2u
#define HEARTOS_HEART_SIGNAL_CRITICAL_FAILURE 3u
#define HEARTOS_HEART_SIGNAL_ALERT_CLEARED 4u
#define HEARTOS_HEART_SIGNAL_RECOVERY_STARTED 5u
#define HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE 6u

typedef struct
{
    uint32_t version;
    uint32_t size;
    uint64_t sequence;
    uint32_t previous_state;
    uint32_t signal;
    uint32_t next_state;
    uint32_t reserved;
} HeartOSHeartRecord;
