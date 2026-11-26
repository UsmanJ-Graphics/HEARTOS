#pragma once

#include <stddef.h>
#include <stdint.h>

namespace IPC
{
    constexpr size_t MESSAGE_QUEUE_CAPACITY = 8;
    constexpr size_t MESSAGE_PAYLOAD_CAPACITY = 32;

    struct Message
    {
        uint64_t sender;
        uint32_t type;
        uint32_t size;
        uint8_t payload[MESSAGE_PAYLOAD_CAPACITY];
    };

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
