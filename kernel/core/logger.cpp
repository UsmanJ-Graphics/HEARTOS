#include "logger.hpp"
#include "../drivers/vga.hpp"
#include "../drivers/serial.hpp"

namespace
{
    volatile unsigned long long warning_total = 0;
    volatile unsigned long long error_total = 0;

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
        __atomic_store_n(&warning_total, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&error_total, 0, __ATOMIC_RELAXED);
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
        __atomic_add_fetch(&warning_total, 1, __ATOMIC_RELAXED);
        both("[WARN] ");
        both(s);
        both("\n");
    }

    void error(const char* s)
    {
        __atomic_add_fetch(&error_total, 1, __ATOMIC_RELAXED);
        both("[ERROR] ");
        both(s);
        both("\n");
    }

    unsigned long long warning_count()
    {
        return __atomic_load_n(&warning_total, __ATOMIC_RELAXED);
    }

    unsigned long long error_count()
    {
        return __atomic_load_n(&error_total, __ATOMIC_RELAXED);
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
