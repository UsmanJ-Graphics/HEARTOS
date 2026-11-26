#pragma once

#include <stddef.h>
#include <stdint.h>
#include "../../include/heartos_ipc.h"

namespace IPC
{
    constexpr size_t MESSAGE_QUEUE_CAPACITY = 8;
    constexpr size_t MESSAGE_PAYLOAD_CAPACITY =
        HEARTOS_IPC_MESSAGE_PAYLOAD_CAPACITY;

    using Message = HeartOSIPCMessage;
    static_assert(sizeof(Message) == 48, "HeartOS IPC message ABI changed");

    class MessageQueue
    {
    public:
        void reset();

        // This queue is intentionally nonblocking and requires serialized access.
        bool try_send(const Message& message);
        bool try_receive(Message* message);
        size_t count() const;
        bool empty() const;
        bool full() const;

    private:
        Message messages_[MESSAGE_QUEUE_CAPACITY];
        size_t head_;
        size_t tail_;
        size_t count_;
    };

    bool message_queue_self_test();
}
