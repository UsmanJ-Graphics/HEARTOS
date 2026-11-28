#pragma once

#include <stdint.h>

namespace Process
{
namespace ELF64
{
    /* Loads a bounded static ELF64 file, runs it as a child, and reaps it. */
    bool launch(const char* absolute_path, const char* argument_text,
                int32_t* exit_code);
}
}
