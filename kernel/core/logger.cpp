#include "logger.hpp"
#include "../drivers/vga.hpp"
#include "../drivers/serial.hpp"

namespace
{
    static void both(const char* s)
    {
        VGA::write(s);
        Serial::write(s);
    }
}

namespace Log
{
    void init(const HeartOSBootInfo* boot)
    {
        Serial::init();
        Serial::write("[BOOT] HeartKernel reached logger init.\n");
        VGA::init(boot);
        both("[INFO] HeartKernel logging initialized.\n");
    }

    void info(const char* s)
    {
        both("[INFO] ");
        both(s);
        both("\n");
    }

    void warn(const char* s)
    {
        both("[WARN] ");
        both(s);
        both("\n");
    }

    void error(const char* s)
    {
        both("[ERROR] ");
        both(s);
        both("\n");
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
        Serial::write(" = ");
        Serial::write("0x");

        static const char digits[] = "0123456789ABCDEF";
        bool started = false;
        for (int shift = 60; shift >= 0; shift -= 4)
        {
            const unsigned x = (unsigned)((value >> shift) & 0xF);
            if (x || started || shift == 0)
            {
                Serial::putc(digits[x]);
                started = true;
            }
        }
        Serial::write("\n");
    }
}
