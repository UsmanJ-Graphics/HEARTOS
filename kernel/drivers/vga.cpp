#include "vga.hpp"

namespace
{
    volatile unsigned short* const BUFFER =
        reinterpret_cast<volatile unsigned short*>(0xB8000);

    constexpr int WIDTH = 80;
    constexpr int HEIGHT = 25;
    constexpr unsigned char COLOR = 0x0F; // bright white on black

    int row = 0;
    int column = 0;

    static unsigned short cell(char c)
    {
        return static_cast<unsigned short>(
            (static_cast<unsigned short>(COLOR) << 8) |
            static_cast<unsigned char>(c));
    }

    static void clear_line(int y)
    {
        for (int x = 0; x < WIDTH; ++x)
            BUFFER[y * WIDTH + x] = cell(' ');
    }

    static void scroll()
    {
        for (int y = 1; y < HEIGHT; ++y)
            for (int x = 0; x < WIDTH; ++x)
                BUFFER[(y - 1) * WIDTH + x] = BUFFER[y * WIDTH + x];

        clear_line(HEIGHT - 1);
        row = HEIGHT - 1;
        column = 0;
    }

    static void newline()
    {
        column = 0;
        ++row;
        if (row >= HEIGHT)
            scroll();
    }
}

namespace VGA
{
    void init()
    {
        row = 0;
        column = 0;

        for (int i = 0; i < WIDTH * HEIGHT; ++i)
            BUFFER[i] = cell(' ');
    }

    void putc(char c)
    {
        if (c == '\r')
            return;

        if (c == '\n')
        {
            newline();
            return;
        }

        if (c == '\b')
        {
            if (column > 0)
            {
                --column;
                BUFFER[row * WIDTH + column] = cell(' ');
            }
            return;
        }

        BUFFER[row * WIDTH + column] = cell(c);
        ++column;

        if (column >= WIDTH)
            newline();
    }

    void write(const char* text)
    {
        if (!text)
            return;

        for (int i = 0; text[i] != '\0'; ++i)
            putc(text[i]);
    }

    void write_hex(unsigned long long value)
    {
        static const char digits[] = "0123456789ABCDEF";
        write("0x");

        bool started = false;
        for (int shift = 60; shift >= 0; shift -= 4)
        {
            const unsigned char digit =
                static_cast<unsigned char>((value >> shift) & 0xF);

            if (digit != 0 || started || shift == 0)
            {
                putc(digits[digit]);
                started = true;
            }
        }
    }
}
