#pragma once

namespace Keyboard
{
    bool initialize();
    void handle_interrupt();
    bool read_char(char* character);
}
