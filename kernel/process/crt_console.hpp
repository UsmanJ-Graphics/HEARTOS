#pragma once
#include <stdint.h>
#include <stddef.h>

namespace Process { namespace WinAPI {
    // Only standard output/error, initially unbuffered text streams.
    constexpr size_t CRT_CONSOLE_MAX = 256;
    // Read all input before emitting anything. Copy must validate the entire
    // requested user range; Emit writes one byte to the kernel console.
    template<class Copy, class Emit>
    int64_t crt_console_write(uint64_t fd, uint64_t buffer, uint64_t count,
                              uint64_t mode, Copy copy, Emit emit)
    {
        if (fd != 1 && fd != 2) return -9;
        if (mode > 1 || count > CRT_CONSOLE_MAX || (mode == 1 && count != 0))
            return -22;
        char bytes[CRT_CONSOLE_MAX];
        size_t length = static_cast<size_t>(count);
        if (mode == 0)
        {
            if (length && (!buffer || buffer > UINT64_MAX - (length - 1) ||
                           !copy(bytes, buffer, length))) return -14;
        }
        else
        {
            // fputs: accept up to 256 non-NUL bytes followed by a terminator.
            for (length = 0; ; ++length)
            {
                char c = 0;
                if (!buffer || buffer > UINT64_MAX - length ||
                    !copy(&c, buffer + length, 1)) return -14;
                if (!c) break;
                if (length == CRT_CONSOLE_MAX) return -22;
                bytes[length] = c;
            }
        }
        for (size_t i = 0; i < length; ++i)
        {
            if (bytes[i] == '\n') emit('\r');
            emit(bytes[i]);
        }
        return static_cast<int64_t>(length); // source bytes, not CRLF-expanded bytes
    }
}}
