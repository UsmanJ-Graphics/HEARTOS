#include "serial.hpp"
#include "io.hpp"

namespace
{
    constexpr unsigned short COM1 = 0x3F8;
    constexpr unsigned short DATA = COM1;
    constexpr unsigned short INTERRUPT_ENABLE = COM1 + 1;
    constexpr unsigned short FIFO_CONTROL = COM1 + 2;
    constexpr unsigned short LINE_CONTROL = COM1 + 3;
    constexpr unsigned short MODEM_CONTROL = COM1 + 4;
    constexpr unsigned short LINE_STATUS = COM1 + 5;
    constexpr unsigned long FIFO_CAPACITY = 16;

    void wait_for_transmit_empty()
    {
        while ((inb(LINE_STATUS) & 0x20) == 0)
            __asm__ __volatile__("pause");
    }
}

namespace Serial
{
    void putc(char character)
    {
        wait_for_transmit_empty();
        outb(DATA, static_cast<unsigned char>(character));
    }

    void init()
    {
        outb(INTERRUPT_ENABLE, 0);
        outb(LINE_CONTROL, 0x80);
        outb(DATA, 3);
        outb(INTERRUPT_ENABLE, 0);
        outb(LINE_CONTROL, 3);
        outb(FIFO_CONTROL, 0xC7);
        outb(MODEM_CONTROL, 0x0B);
        putc('\r');
        putc('\n');
    }

    void write(const char* bytes, unsigned long length)
    {
        while (length != 0)
        {
            wait_for_transmit_empty();
            const unsigned long chunk =
                length < FIFO_CAPACITY ? length : FIFO_CAPACITY;
            for (unsigned long index = 0; index < chunk; ++index)
                outb(DATA, static_cast<unsigned char>(bytes[index]));
            bytes += chunk;
            length -= chunk;
        }
    }

    void write(const char* text)
    {
        if (!text)
            return;
        while (*text != '\0')
        {
            if (*text == '\n')
                putc('\r');
            putc(*text++);
        }
    }
}
