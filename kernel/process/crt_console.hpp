#pragma once
#include <stdint.h>
#include <stddef.h>

namespace Process { namespace WinAPI {
    // 0: retain console dispatch; 1/2: raw file read/write; -1: reject.
    // Never route typed event handles or string-mode writes into file I/O.
    constexpr int crt_file_io_route(bool write, uint64_t fd, uint64_t mode,
                                    uint32_t first_file, uint32_t first_event)
    {
        if (fd < first_file) return 0;
        if (fd >= first_event || (write && mode != 0)) return -1;
        return write ? 2 : 1;
    }
    // MSVCRT binary-only subset. No exclusive creation, text translation,
    // inheritance or permission emulation. Reject before opening a path.
    constexpr int crt_open_flags(uint32_t flags)
    {
        constexpr uint32_t allowed = 0x8000 | 0x100 | 0x200 | 8 | 3;
        if ((flags & ~allowed) || !(flags & 0x8000) || (flags & 3) == 3)
            return -22;
        const uint32_t access = (flags & 3) + 1;
        if ((flags & (0x100 | 0x200 | 8)) && !(access & 2)) return -22;
        if ((flags & 0x200) && (flags & 8)) return -22;
        return access | ((flags & 0x100) ? 4 : 0) |
            ((flags & 0x200) ? 8 : 0) | ((flags & 8) ? 16 : 0);
    }
    constexpr bool crt_stream_owns_fd(const uint32_t* slots, uint32_t fd)
    {
        for (size_t i = 0; i < 8; ++i)
            if (slots[i * 12 + 7] == fd + 1) return true;
        return false;
    }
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
