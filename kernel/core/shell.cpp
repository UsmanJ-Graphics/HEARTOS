#include "shell.hpp"

#include "../drivers/keyboard.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/vga.hpp"
#include "../interrupts/interrupts.hpp"
#include "../memory/physical.hpp"
#include "../process/scheduler.hpp"

#include <stdint.h>

namespace
{
    constexpr uint32_t LINE_CAPACITY = 128;

    static void output(const char* text)
    {
        VGA::write(text);
        Serial::write(text);
    }

    static void output_char(char character)
    {
        VGA::putc(character);
        Serial::putc(character);
    }

    static void write_hex(uint64_t value)
    {
        static const char digits[] = "0123456789ABCDEF";
        output("0x");
        for (int shift = 60; shift >= 0; shift -= 4)
            output_char(digits[(value >> shift) & 0xF]);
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
            output_char(text[index]);
    }

    static void execute(const char* command)
    {
        if (command[0] == '\0')
            return;

        if (equals(command, "help"))
        {
            output("Commands: help, ticks, mem, echo text, echo<text>\n");
        }
        else if (equals(command, "ticks"))
        {
            output("PIT ticks: ");
            write_hex(Interrupts::timer_ticks());
            output("\n");
        }
        else if (equals(command, "mem"))
        {
            const uint64_t pages = Memory::Physical::available_pages();
            if (pages == 0)
            {
                output("Physical memory information is unavailable.\n");
                return;
            }

            output("Free pages below 4 GiB: ");
            write_hex(pages);
            output(" (bytes: ");
            write_hex(pages * Memory::Physical::PAGE_SIZE);
            output(")\n");
        }
        else if (equals(command, "echo"))
        {
            output("\n");
        }
        else if (starts_with(command, "echo "))
        {
            const char* const text = command + 5;
            const uint32_t length = text_length(text);
            if (length >= 2 && text[0] == '<' && text[length - 1] == '>')
                write_n(text + 1, length - 2);
            else
                output(text);
            output("\n");
        }
        else if (starts_with(command, "echo<"))
        {
            const char* const text = command + 5;
            const uint32_t length = text_length(text);
            if (length == 0 || text[length - 1] != '>')
            {
                output("Syntax: echo text or echo<text>\n");
                return;
            }
            write_n(text, length - 1);
            output("\n");
        }
        else
        {
            output("Unknown command. Type help for commands.\n");
        }
    }

    static void prompt()
    {
        output("HeartOS> ");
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
                if (Scheduler::block_current_if(Keyboard::has_char))
                    continue;
                if (!Keyboard::read_char(&character))
                {
                    __asm__ __volatile__("hlt");
                    continue;
                }
            }

            if (character == '\n')
            {
                output("\n");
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
                    output("\b \b");
                }
            }
            else if (character >= 0x20 && character <= 0x7E &&
                     length < LINE_CAPACITY - 1)
            {
                line[length++] = character;
                line[length] = '\0';
                output_char(character);
            }
        }
    }
}
