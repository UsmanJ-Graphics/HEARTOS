#pragma once

namespace Keyboard
{
    bool initialize();
    void handle_interrupt();
    bool has_char();
    bool read_char(char* character);
}
