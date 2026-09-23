#include "logger.hpp"
#include "../drivers/vga.hpp"
#include "../drivers/serial.hpp"

namespace
{
    static void write_both(const char* text)
    {
        VGA::write(text);
        Serial::write(text);
    }
}

namespace Log
{
    void init()
    {
        VGA::init();
        Serial::init();
        write_both("[INFO] HeartKernel logging initialized.\n");
    }

    void info(const char* text)
    {
        write_both("[INFO] ");
        write_both(text);
        write_both("\n");
    }

    void warn(const char* text)
    {
        write_both("[WARN] ");
        write_both(text);
        write_both("\n");
    }

    void error(const char* text)
    {
        write_both("[ERROR] ");
        write_both(text);
        write_both("\n");
    }

    void hex(const char* label, unsigned long long value)
    {
        VGA::write("[INFO] ");
        VGA::write(label);
        VGA::write(" = ");
        VGA::write_hex(value);
        VGA::write("\n");

        Serial::write("[INFO] ");
        Serial::write(label);
        Serial::write(" = 0x");

        static const char digits[] = "0123456789ABCDEF";
        bool started = false;
        for (int shift = 60; shift >= 0; shift -= 4)
        {
            const unsigned char digit =
                static_cast<unsigned char>((value >> shift) & 0xF);
            if (digit != 0 || started || shift == 0)
            {
                Serial::putc(digits[digit]);
                started = true;
            }
        }
        Serial::write("\n");
    }
}
