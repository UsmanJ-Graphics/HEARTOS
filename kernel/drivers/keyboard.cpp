#include "keyboard.hpp"

#include "io.hpp"
#include "../interrupts/interrupts.hpp"
#include "../../include/heartos_keyboard.h"

#include <stdint.h>

namespace
{
    constexpr uint16_t DATA_PORT = 0x60;
    constexpr uint16_t STATUS_PORT = 0x64;
    constexpr uint16_t COMMAND_PORT = 0x64;
    constexpr uint16_t QUEUE_SIZE = 128;
    constexpr uint16_t QUEUE_MASK = QUEUE_SIZE - 1;
    constexpr uint32_t WAIT_LIMIT = 1000000;

    uint16_t key_queue[QUEUE_SIZE];
    volatile uint16_t queue_head = 0;
    volatile uint16_t queue_tail = 0;
    bool left_shift_down = false;
    bool right_shift_down = false;
    bool caps_lock = false;
    bool extended_scancode = false;
    uint8_t pause_bytes_remaining = 0;

    static bool wait_for_input_empty()
    {
        for (uint32_t count = 0; count < WAIT_LIMIT; ++count)
        {
            if ((inb(STATUS_PORT) & 0x02) == 0)
                return true;
            __asm__ __volatile__("pause");
        }
        return false;
    }

    static bool wait_for_output_full()
    {
        for (uint32_t count = 0; count < WAIT_LIMIT; ++count)
        {
            if (inb(STATUS_PORT) & 0x01)
                return true;
            __asm__ __volatile__("pause");
        }
        return false;
    }

    static char translate_scancode(uint8_t code, bool shift)
    {
        const bool uppercase = shift != caps_lock;

        if (code >= 0x10 && code <= 0x19)
        {
            static const char row[] = "qwertyuiop";
            const char letter = row[code - 0x10];
            return uppercase ? static_cast<char>(letter - 'a' + 'A') : letter;
        }
        if (code >= 0x1E && code <= 0x26)
        {
            static const char row[] = "asdfghjkl";
            const char letter = row[code - 0x1E];
            return uppercase ? static_cast<char>(letter - 'a' + 'A') : letter;
        }
        if (code >= 0x2C && code <= 0x32)
        {
            static const char row[] = "zxcvbnm";
            const char letter = row[code - 0x2C];
            return uppercase ? static_cast<char>(letter - 'a' + 'A') : letter;
        }
        if (code >= 0x02 && code <= 0x0B)
        {
            static const char normal[] = "1234567890";
            static const char shifted[] = "!@#$%^&*()";
            const uint8_t index = code - 0x02;
            return shift ? shifted[index] : normal[index];
        }

        switch (code)
        {
            case 0x01: return '\x1B';
            case 0x0E: return '\b';
            case 0x0F: return '\t';
            case 0x1C: return '\n';
            case 0x29: return shift ? '~' : '`';
            case 0x1A: return shift ? '{' : '[';
            case 0x1B: return shift ? '}' : ']';
            case 0x27: return shift ? ':' : ';';
            case 0x28: return shift ? '"' : '\'';
            case 0x2B: return shift ? '|' : '\\';
            case 0x33: return shift ? '<' : ',';
            case 0x34: return shift ? '>' : '.';
            case 0x35: return shift ? '?' : '/';
            case 0x39: return ' ';
            case 0x0C: return shift ? '_' : '-';
            case 0x0D: return shift ? '+' : '=';
            default: return '\0';
        }
    }

    static bool send_keyboard_command(uint8_t command)
    {
        if (!wait_for_input_empty())
            return false;
        outb(DATA_PORT, command);
        if (!wait_for_output_full())
            return false;
        return inb(DATA_PORT) == 0xFA; /* Keyboard ACK. */
    }

    static void enqueue_key(uint16_t key)
    {
        const uint16_t head = queue_head;
        const uint16_t next = (head + 1) & QUEUE_MASK;
        if (next == queue_tail)
            return; /* Drop new input rather than overwrite unread characters. */

        key_queue[head] = key;
        __asm__ __volatile__("" : : : "memory");
        queue_head = next;
    }
}

namespace Keyboard
{
    bool initialize()
    {
        queue_head = 0;
        queue_tail = 0;
        left_shift_down = false;
        right_shift_down = false;
        caps_lock = false;
        extended_scancode = false;
        pause_bytes_remaining = 0;

        /* Enable the first PS/2 port, discard stale bytes, and enable scanning. */
        if (!wait_for_input_empty())
            return false;
        outb(COMMAND_PORT, 0xAE);
        if (!wait_for_input_empty())
            return false;

        for (unsigned int count = 0; count < 32 &&
             (inb(STATUS_PORT) & 0x01); ++count)
        {
            inb(DATA_PORT);
        }

        if (!send_keyboard_command(0xF4))
            return false;
        return Interrupts::enable_irq(1);
    }

    void handle_interrupt()
    {
        const uint8_t scancode = inb(DATA_PORT);
        if (pause_bytes_remaining != 0)
        {
            --pause_bytes_remaining;
            return;
        }
        if (scancode == 0xE1)
        {
            extended_scancode = false;
            pause_bytes_remaining = 5;
            return;
        }
        if (scancode == 0xE0)
        {
            extended_scancode = true;
            return;
        }
        if (extended_scancode)
        {
            extended_scancode = false;
            if ((scancode & 0x80) != 0)
                return;
            if (scancode == 0x48)
                enqueue_key(HEARTOS_KEY_UP);
            else if (scancode == 0x50)
                enqueue_key(HEARTOS_KEY_DOWN);
            else if (scancode == 0x4B)
                enqueue_key(HEARTOS_KEY_LEFT);
            else if (scancode == 0x4D)
                enqueue_key(HEARTOS_KEY_RIGHT);
            else if (scancode == 0x49)
                enqueue_key(HEARTOS_KEY_PAGE_UP);
            else if (scancode == 0x51)
                enqueue_key(HEARTOS_KEY_PAGE_DOWN);
            return;
        }

        const bool released = (scancode & 0x80) != 0;
        const uint8_t code = scancode & 0x7F;
        if (code == 0x2A)
        {
            left_shift_down = !released;
            return;
        }
        if (code == 0x36)
        {
            right_shift_down = !released;
            return;
        }
        if (code == 0x3A)
        {
            if (!released)
                caps_lock = !caps_lock;
            return;
        }
        if (released)
            return;

        if (code == 0x01)
        {
            enqueue_key(HEARTOS_KEY_ESCAPE);
            return;
        }

        const char character = translate_scancode(
            code, left_shift_down || right_shift_down);
        if (character != '\0')
            enqueue_key(static_cast<uint8_t>(character));
    }

    bool read_key(uint16_t* key)
    {
        if (!key)
            return false;
        const uint16_t tail = queue_tail;
        if (tail == queue_head)
            return false;

        __asm__ __volatile__("" : : : "memory");
        *key = key_queue[tail];
        queue_tail = (tail + 1) & QUEUE_MASK;
        return true;
    }

    bool read_char(char* character)
    {
        uint16_t key = 0;
        if (!character || !read_key(&key) || key > 0xFF)
            return false;
        *character = static_cast<char>(key);
        return true;
    }

    bool has_key()
    {
        return queue_tail != queue_head;
    }

    bool has_char()
    {
        return has_key();
    }
}
