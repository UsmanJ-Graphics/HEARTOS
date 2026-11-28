#pragma once
namespace Serial
{
    void init();
    void putc(char);
    void write(const char*);
    void write(const char*, unsigned long length);
}
