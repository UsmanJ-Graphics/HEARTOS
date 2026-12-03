#pragma once

#include <stddef.h>

/* Execute a command through the interactive shell's real session state. */
size_t heart_shell_gui_execute(const char* command, char* output,
                               size_t output_capacity);
size_t heart_shell_gui_prompt(char* output, size_t output_capacity);
