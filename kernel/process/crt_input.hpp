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

namespace Process { namespace WinAPI {
// Completed lines belong to the current process, never the global keyboard.
// A read can return a prefix; unread bytes survive until the next read.
struct CookedLine {
    char bytes[CRT_INPUT_MAX];
    size_t begin;
    size_t end;
};

template<class Writable, class Next, class Copy, class Echo>
int64_t crt_console_fgets(CookedLine& line, uint64_t buffer, uint64_t count,
                          uint64_t push, Writable writable, Next next,
                          Copy copy, Echo echo)
{
    if (!count || count > CRT_INPUT_MAX || push > 256) return -22;
    if (!buffer || buffer > UINT64_MAX-(count-1) ||
        !writable(buffer, static_cast<size_t>(count))) return -14;
    char result[CRT_INPUT_MAX];
    size_t used=0;
    if (count > 1 && push) result[used++]=static_cast<char>(push-1);
    if (used < count-1 && (!used || result[used-1]!='\n')) {
        if (line.begin==line.end) {
            // Collect a complete line before exposing any new keyboard bytes.
            // Reserve space for LF and the caller's terminator. Excess keys
            // are ignored, not echoed; backspace can still edit the line.
            size_t length=0;
            for (;;) {
                uint16_t key=0;
                if (!next(key, true)) return -5;
                if (key=='\n' || key=='\r') {
                    line.bytes[length++]='\n';
                    echo('\r'); echo('\n');
                    break;
                }
                if (key=='\b') {
                    if (length) {
                        --length;
                        echo('\b'); echo(' '); echo('\b');
                    }
                } else if (key>=0x20 && key<=0x7e && length<CRT_INPUT_MAX-2) {
                    line.bytes[length++]=static_cast<char>(key);
                    echo(static_cast<char>(key));
                }
            }
            line.begin=0; line.end=length;
        }
    }
    size_t cursor=line.begin;
    while (used<count-1 && cursor<line.end && (!used || result[used-1]!='\n'))
        result[used++]=line.bytes[cursor++];
    result[used]='\0';
    if (!copy(buffer,result,used+1)) return -14;
    line.begin=cursor;
    return static_cast<int64_t>(used);
}

// Mixing fgets and raw descriptor reads cannot strand an already entered line.
// No keyboard access here; the raw path is unchanged when no bytes are pending.
template<class Writable, class Copy>
int64_t crt_console_pending_read(CookedLine& line, uint64_t buffer, uint64_t count,
                                 Writable writable, Copy copy)
{
    if (count > CRT_INPUT_MAX) return -22;
    if (!count) return 0;
    if (!buffer || buffer>UINT64_MAX-(count-1) ||
        !writable(buffer,static_cast<size_t>(count))) return -14;
    size_t n=line.end-line.begin;
    if (n>count) n=static_cast<size_t>(count);
    if (!copy(buffer,line.bytes+line.begin,n)) return -14;
    line.begin+=n;
    return static_cast<int64_t>(n);
}
}}
