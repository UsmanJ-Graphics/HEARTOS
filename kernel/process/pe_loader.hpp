#pragma once

#include <stdint.h>

namespace Process
{
namespace PE64
{
    bool has_exe_extension(const char* path);
    /* Runs a bounded PE32+ image with the documented minimal KERNEL32 subset. */
    bool launch(const char* absolute_path, const char* argument_text,
                int32_t* exit_code);
}
}
