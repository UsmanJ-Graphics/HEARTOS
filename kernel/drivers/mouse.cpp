#include "mouse.hpp"

#include "io.hpp"
#include "../../include/heartos_mouse.h"
#include "../interrupts/interrupts.hpp"

#include <stdint.h>

namespace
{
    constexpr uint16_t DATA_PORT = 0x60;
    constexpr uint16_t STATUS_COMMAND_PORT = 0x64;
    constexpr uint16_t EVENT_QUEUE_SIZE = 64;
    constexpr uint16_t EVENT_QUEUE_MASK = EVENT_QUEUE_SIZE - 1;
    constexpr uint32_t WAIT_LIMIT = 1000000;

    uint64_t event_queue[EVENT_QUEUE_SIZE];
    volatile uint16_t queue_head = 0;
    volatile uint16_t queue_tail = 0;
    uint8_t packet[3];
    uint8_t packet_index = 0;
    bool initialized = false;

    bool wait_for_input_empty()
    {
        for (uint32_t count = 0; count < WAIT_LIMIT; ++count)
        {
            if ((inb(STATUS_COMMAND_PORT) & 0x02) == 0)
                return true;
            __asm__ __volatile__("pause");
        }
        return false;
    }

    bool wait_for_output_full()
    {
        for (uint32_t count = 0; count < WAIT_LIMIT; ++count)
        {
            if (inb(STATUS_COMMAND_PORT) & 0x01)
                return true;
            __asm__ __volatile__("pause");
        }
        return false;
    }

    bool send_aux_command(uint8_t command)
    {
        if (!wait_for_input_empty())
            return false;
        outb(STATUS_COMMAND_PORT, 0xD4); /* Next byte goes to the aux device. */
        if (!wait_for_input_empty())
            return false;
        outb(DATA_PORT, command);
        if (!wait_for_output_full())
            return false;
        const uint8_t status = inb(STATUS_COMMAND_PORT);
        const uint8_t response = inb(DATA_PORT);
        return (status & 0x20) != 0 && response == 0xFA;
    }

    int16_t signed_delta(uint8_t low_byte, bool sign_bit)
    {
        const uint16_t raw = (uint16_t)low_byte |
            (sign_bit ? 0x0100u : 0u);
        return (raw & 0x0100u)
            ? (int16_t)((int32_t)raw - 0x0200) : (int16_t)raw;
    }

    void enqueue_event(int16_t dx, int16_t dy, uint8_t buttons)
    {
        const uint16_t head = queue_head;
        const uint16_t next = (head + 1) & EVENT_QUEUE_MASK;
        if (next == queue_tail)
            return;

        event_queue[head] = HEARTOS_MOUSE_EVENT_VALID |
            ((uint64_t)(buttons & 0x07u) << 32) |
            ((uint64_t)(uint16_t)dy << 16) | (uint16_t)dx;
        __asm__ __volatile__("" : : : "memory");
        queue_head = next;
    }
}

namespace Mouse
{
    bool initialize()
    {
        queue_head = 0;
        queue_tail = 0;
        packet_index = 0;
        initialized = false;

        uint64_t saved_flags = 0;
        __asm__ __volatile__("pushfq; pop %0; cli"
                             : "=r"(saved_flags) : : "memory");

        bool ready = wait_for_input_empty();
        if (ready)
        {
            outb(STATUS_COMMAND_PORT, 0xA8); /* Enable the auxiliary port. */
            ready = wait_for_input_empty();
        }
        if (ready)
        {
            outb(STATUS_COMMAND_PORT, 0x20); /* Read controller command byte. */
            ready = wait_for_output_full();
        }

        uint8_t command_byte = 0;
        if (ready)
        {
            command_byte = inb(DATA_PORT);
            command_byte = (uint8_t)((command_byte | 0x02u) & ~0x20u);
            ready = wait_for_input_empty();
        }
        if (ready)
        {
            outb(STATUS_COMMAND_PORT, 0x60); /* Write controller command byte. */
            ready = wait_for_input_empty();
        }
        if (ready)
            outb(DATA_PORT, command_byte);

        if (ready)
            ready = send_aux_command(0xF4); /* Enable mouse data reporting. */
        if (ready)
            ready = Interrupts::enable_irq(12);

        if (saved_flags & (1ULL << 9))
            __asm__ __volatile__("sti" : : : "memory");

        initialized = ready;
        return initialized;
    }

    void handle_interrupt()
    {
        const uint8_t status = inb(STATUS_COMMAND_PORT);
        if ((status & 0x01) == 0)
            return;
        const uint8_t value = inb(DATA_PORT);
        if ((status & 0x20) == 0)
            return; /* Ignore a keyboard byte if the controller routed it here. */

        if (packet_index == 0 && (value & 0x08) == 0)
            return; /* Synchronize on the first byte's always-set bit 3. */
        packet[packet_index++] = value;
        if (packet_index != 3)
            return;

        packet_index = 0;
        if (packet[0] & 0xC0)
            return; /* Drop packets with coordinate overflow. */
        const int16_t dx = signed_delta(packet[1], (packet[0] & 0x10) != 0);
        const int16_t dy = signed_delta(packet[2], (packet[0] & 0x20) != 0);
        enqueue_event(dx, dy, packet[0]);
    }

    bool read_event(uint64_t* event)
    {
        if (!initialized || !event)
            return false;
        const uint16_t tail = queue_tail;
        if (tail == queue_head)
            return false;
        __asm__ __volatile__("" : : : "memory");
        *event = event_queue[tail];
        queue_tail = (tail + 1) & EVENT_QUEUE_MASK;
        return true;
    }
}
