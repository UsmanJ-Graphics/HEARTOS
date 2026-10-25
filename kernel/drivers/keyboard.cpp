#include "keyboard.hpp"

#include "io.hpp"
#include "../interrupts/interrupts.hpp"

#include <stdint.h>

namespace
{
    constexpr uint16_t DATA_PORT = 0x60;
    constexpr uint16_t STATUS_PORT = 0x64;
    constexpr uint16_t COMMAND_PORT = 0x64;
    constexpr uint16_t QUEUE_SIZE = 128;
    constexpr uint16_t QUEUE_MASK = QUEUE_SIZE - 1;
    constexpr uint32_t WAIT_LIMIT = 1000000;

    char character_queue[QUEUE_SIZE];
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

    static void enqueue_character(char character)
    {
        const uint16_t head = queue_head;
        const uint16_t next = (head + 1) & QUEUE_MASK;
        if (next == queue_tail)
            return; /* Drop new input rather than overwrite unread characters. */

        character_queue[head] = character;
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
            return; /* Ignore extended keys in this initial driver. */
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

        const char character = translate_scancode(
            code, left_shift_down || right_shift_down);
        if (character != '\0')
            enqueue_character(character);
    }

    bool read_char(char* character)
    {
        if (!character)
            return false;
        const uint16_t tail = queue_tail;
        if (tail == queue_head)
            return false;

        __asm__ __volatile__("" : : : "memory");
        *character = character_queue[tail];
        queue_tail = (tail + 1) & QUEUE_MASK;
        return true;
    }

    bool has_char()
    {
        return queue_tail != queue_head;
    }
}
