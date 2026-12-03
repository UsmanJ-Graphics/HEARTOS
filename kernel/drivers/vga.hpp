#pragma once
#include "../../include/heartos_boot.h"
#include "../../include/heartos_telemetry.h"
namespace VGA
{
    void init(const HeartOSBootInfo* boot = nullptr);
    void putc(char character);
    void write(const char* text);
    void write_hex(unsigned long long value);
    bool show_monitor(const HeartOSTelemetrySnapshot& snapshot);
    void restore_console();
}
