#pragma once
#include <stdint.h>
#include <stddef.h>

namespace Process { namespace WinAPI {
// Raw keyboard stdin: wait for the first byte, then return available bytes
// up to count or LF. Extended keys are not narrow CRT characters.
constexpr size_t CRT_INPUT_MAX = 256;
template<class Writable, class Next, class Copy>
int64_t crt_console_read(uint64_t fd, uint64_t buffer, uint64_t count,
                         Writable writable, Next next, Copy copy)
{
    if (fd != 0) return -9;
    if (count > CRT_INPUT_MAX) return -22;
    if (!count) return 0;
    if (!buffer || buffer > UINT64_MAX-(count-1) ||
        !writable(buffer, static_cast<size_t>(count))) return -14;
    char bytes[CRT_INPUT_MAX];
    size_t used=0;
    while (used < count) {
        uint16_t key=0;
        if (!next(key, used==0)) break;
        if (key > 0xff || !key) continue;
        bytes[used++] = static_cast<char>(key);
        if (key=='\n') break;
    }
    // The production blocking provider never reports false on the first byte.
    if (!used) return -5;
    return copy(buffer, bytes, used) ? static_cast<int64_t>(used) : -14;
}
}}
