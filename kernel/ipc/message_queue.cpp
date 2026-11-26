#include "message_queue.hpp"

namespace IPC
{
    void MessageQueue::reset()
    {
        head_ = 0;
        tail_ = 0;
        count_ = 0;
    }

    bool MessageQueue::try_send(const Message& message)
    {
        if (message.size > MESSAGE_PAYLOAD_CAPACITY || full())
            return false;

        messages_[tail_] = message;
        tail_ = (tail_ + 1) % MESSAGE_QUEUE_CAPACITY;
        ++count_;
        return true;
    }

    bool MessageQueue::try_receive(Message* message)
    {
        if (!message || empty())
            return false;

        *message = messages_[head_];
        head_ = (head_ + 1) % MESSAGE_QUEUE_CAPACITY;
        --count_;
        return true;
    }

    size_t MessageQueue::count() const
    {
        return count_;
    }

    bool MessageQueue::empty() const
    {
        return count_ == 0;
    }

    bool MessageQueue::full() const
    {
        return count_ == MESSAGE_QUEUE_CAPACITY;
    }

    bool message_queue_self_test()
    {
        MessageQueue queue;
        queue.reset();
        Message received{};
        if (!queue.empty() || queue.full() || queue.count() != 0 ||
            queue.try_receive(&received) || queue.try_receive(nullptr))
            return false;

        for (uint64_t index = 0; index < MESSAGE_QUEUE_CAPACITY; ++index)
        {
            Message message{};
            message.sender = index + 1;
            message.type = static_cast<uint32_t>(0x100 + index);
            message.size = 1;
            message.payload[0] = static_cast<uint8_t>(index ^ 0x5A);
            if (!queue.try_send(message))
                return false;
        }

        Message overflow{};
        if (!queue.full() || queue.count() != MESSAGE_QUEUE_CAPACITY ||
            queue.try_send(overflow))
            return false;

        for (uint64_t index = 0; index < MESSAGE_QUEUE_CAPACITY / 2; ++index)
        {
            if (!queue.try_receive(&received) ||
                received.sender != index + 1 ||
                received.type != 0x100 + index || received.size != 1 ||
                received.payload[0] != static_cast<uint8_t>(index ^ 0x5A))
                return false;
        }

        for (uint64_t index = 0; index < MESSAGE_QUEUE_CAPACITY / 2; ++index)
        {
            Message message{};
            message.sender = MESSAGE_QUEUE_CAPACITY + index + 1;
            message.type = static_cast<uint32_t>(0x200 + index);
            message.size = 2;
            message.payload[0] = static_cast<uint8_t>(0xA0 + index);
            message.payload[1] = static_cast<uint8_t>(0xB0 + index);
            if (!queue.try_send(message))
                return false;
        }

        for (uint64_t index = MESSAGE_QUEUE_CAPACITY / 2;
             index < MESSAGE_QUEUE_CAPACITY; ++index)
        {
            if (!queue.try_receive(&received) ||
                received.sender != index + 1 ||
                received.type != 0x100 + index || received.size != 1 ||
                received.payload[0] != static_cast<uint8_t>(index ^ 0x5A))
                return false;
        }

        for (uint64_t index = 0; index < MESSAGE_QUEUE_CAPACITY / 2; ++index)
        {
            if (!queue.try_receive(&received) ||
                received.sender != MESSAGE_QUEUE_CAPACITY + index + 1 ||
                received.type != 0x200 + index || received.size != 2 ||
                received.payload[0] != static_cast<uint8_t>(0xA0 + index) ||
                received.payload[1] != static_cast<uint8_t>(0xB0 + index))
                return false;
        }

        Message oversized{};
        oversized.size = MESSAGE_PAYLOAD_CAPACITY + 1;
        return queue.empty() && queue.count() == 0 &&
               !queue.try_send(oversized);
    }
}
