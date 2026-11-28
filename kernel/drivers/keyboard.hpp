#pragma once

#include <stdint.h>

namespace Keyboard
{
    bool initialize();
    void handle_interrupt();
    bool has_key();
    bool read_key(uint16_t* key);
    bool has_char();
    bool read_char(char* character);
}
