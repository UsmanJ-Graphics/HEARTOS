#include "serial.hpp"
#include "io.hpp"

namespace
{
    constexpr unsigned short COM1 = 0x3F8;

    enum : unsigned short
    {
        DATA = COM1 + 0,
        IER  = COM1 + 1,
        FCR  = COM1 + 2,
        LCR  = COM1 + 3,
        MCR  = COM1 + 4,
        LSR  = COM1 + 5
    };
}

namespace Serial
{
    void init()
    {
        // Disable UART interrupts.
        outb(IER, 0x00);

        // Enable divisor latch access and select 38400 baud (divisor = 3).
        outb(LCR, 0x80);
        outb(DATA, 0x03);
        outb(IER, 0x00);

        // 8 data bits, 1 stop bit, no parity; disable divisor latch.
        outb(LCR, 0x03);

        // Enable FIFO, clear RX/TX FIFOs, 14-byte threshold.
        outb(FCR, 0xC7);

        // IRQs disabled, RTS/DSR asserted.
        outb(MCR, 0x0B);

        // Send a newline so the first HeartOS log starts cleanly.
        putc('\r');
        putc('\n');
    }

    void putc(char c)
    {
        // Wait until the transmitter holding register is empty.
        while ((inb(LSR) & 0x20) == 0)
            asm volatile ("pause");

        outb(DATA, static_cast<unsigned char>(c));
    }

    void write(const char* text)
    {
        if (!text)
            return;

        for (int i = 0; text[i] != '\0'; ++i)
        {
            if (text[i] == '\n')
                putc('\r');
            putc(text[i]);
        }
    }
}
