#include "shell.hpp"

#include "../drivers/keyboard.hpp"
#include "../drivers/serial.hpp"
#include "../interrupts/interrupts.hpp"
#include "../memory/physical.hpp"

#include <stdint.h>

namespace
{
    constexpr uint32_t LINE_CAPACITY = 128;

    static void write_hex(uint64_t value)
    {
        static const char digits[] = "0123456789ABCDEF";
        Serial::write("0x");
        for (int shift = 60; shift >= 0; shift -= 4)
            Serial::putc(digits[(value >> shift) & 0xF]);
    }

    static bool equals(const char* left, const char* right)
    {
        while (*left && *right && *left == *right)
        {
            ++left;
            ++right;
        }
        return *left == '\0' && *right == '\0';
    }

    static bool starts_with(const char* text, const char* prefix)
    {
        while (*prefix)
        {
            if (*text != *prefix)
                return false;
            ++text;
            ++prefix;
        }
        return true;
    }

    static uint32_t text_length(const char* text)
    {
        uint32_t length = 0;
        while (text[length] != '\0')
            ++length;
        return length;
    }

    static void write_n(const char* text, uint32_t length)
    {
        for (uint32_t index = 0; index < length; ++index)
            Serial::putc(text[index]);
    }

    static void execute(const char* command)
    {
        if (command[0] == '\0')
            return;

        if (equals(command, "help"))
        {
            Serial::write("Commands: help, ticks, mem, echo text, echo<text>\n");
        }
        else if (equals(command, "ticks"))
        {
            Serial::write("PIT ticks: ");
            write_hex(Interrupts::timer_ticks());
            Serial::write("\n");
        }
        else if (equals(command, "mem"))
        {
            const uint64_t pages = Memory::Physical::available_pages();
            if (pages == 0)
            {
                Serial::write("Physical memory information is unavailable.\n");
                return;
            }

            Serial::write("Free pages below 4 GiB: ");
            write_hex(pages);
            Serial::write(" (bytes: ");
            write_hex(pages * Memory::Physical::PAGE_SIZE);
            Serial::write(")\n");
        }
        else if (equals(command, "echo"))
        {
            Serial::write("\n");
        }
        else if (starts_with(command, "echo "))
        {
            const char* const text = command + 5;
            const uint32_t length = text_length(text);
            if (length >= 2 && text[0] == '<' && text[length - 1] == '>')
                write_n(text + 1, length - 2);
            else
                Serial::write(text);
            Serial::write("\n");
        }
        else if (starts_with(command, "echo<"))
        {
            const char* const text = command + 5;
            const uint32_t length = text_length(text);
            if (length == 0 || text[length - 1] != '>')
            {
                Serial::write("Syntax: echo text or echo<text>\n");
                return;
            }
            write_n(text, length - 1);
            Serial::write("\n");
        }
        else
        {
            Serial::write("Unknown command. Type 'help' for commands.\n");
        }
    }

    static void prompt()
    {
        Serial::write("HeartOS> ");
    }
}

namespace Shell
{
    [[noreturn]] void run()
    {
        char line[LINE_CAPACITY] = {};
        uint32_t length = 0;
        prompt();

        for (;;)
        {
            char character = 0;
            if (!Keyboard::read_char(&character))
            {
                __asm__ __volatile__("hlt");
                continue;
            }

            if (character == '\n')
            {
                Serial::write("\n");
                line[length] = '\0';
                execute(line);
                length = 0;
                prompt();
            }
            else if (character == '\b')
            {
                if (length != 0)
                {
                    --length;
                    line[length] = '\0';
                    Serial::write("\b \b");
                }
            }
            else if (character >= 0x20 && character <= 0x7E &&
                     length < LINE_CAPACITY - 1)
            {
                line[length++] = character;
                line[length] = '\0';
                Serial::putc(character);
            }
        }
    }
}
