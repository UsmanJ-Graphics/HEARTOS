#pragma once

#include <stdint.h>

#define HEARTOS_IPC_MESSAGE_PAYLOAD_CAPACITY 32

typedef struct HeartOSIPCMessage
{
    uint64_t sender;
    uint32_t type;
    uint32_t size;
    uint8_t payload[HEARTOS_IPC_MESSAGE_PAYLOAD_CAPACITY];
} HeartOSIPCMessage;
