#pragma once

namespace Log
{
    void init();
    void info(const char* text);
    void warn(const char* text);
    void error(const char* text);
    void hex(const char* label, unsigned long long value);
}
