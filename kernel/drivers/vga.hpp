#pragma once

namespace VGA
{
    void init();
    void putc(char c);
    void write(const char* text);
    void write_hex(unsigned long long value);
}
