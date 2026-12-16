#pragma once
#include <stdint.h>

namespace Clock
{
    // Bounded QEMU MC146818 calendar snapshot. No hardware configuration writes.
    struct RtcSample
    {
        uint8_t second, minute, hour, day, month, year, century, mode;
    };
    constexpr uint64_t FILETIME_SECOND = 10000000ULL;
    constexpr bool leap(unsigned y)
    { return y % 4 == 0 && (y % 100 != 0 || y % 400 == 0); }
    inline bool number(uint8_t raw, bool binary, unsigned& value)
    {
        if (!binary && ((raw & 15) > 9 || (raw >> 4) > 9)) return false;
        value = binary ? raw : (raw >> 4) * 10u + (raw & 15u);
        return true;
    }
    inline bool to_filetime(const RtcSample& s, uint64_t& result)
    {
        // SET stops updates; daylight-saving adjustment is not UTC.
        if (s.mode & 0x81) return false;
        const bool binary = (s.mode & 4) != 0, hour24 = (s.mode & 2) != 0;
        unsigned sec, min, hour, day, month, year, century;
        if (!number(s.second,binary,sec) || !number(s.minute,binary,min) ||
            !number(hour24 ? s.hour : s.hour & 0x7f,binary,hour) ||
            !number(s.day,binary,day) || !number(s.month,binary,month) ||
            !number(s.year,binary,year) || !number(s.century,binary,century)) return false;
        // QEMU scope: explicit valid century, years 2000 through 2099.
        if (century != 20 || year > 99 || sec > 59 || min > 59 ||
            month < 1 || month > 12) return false;
        year += 2000;
        if (hour24) { if (hour > 23) return false; }
        else { if (hour < 1 || hour > 12) return false; hour = hour % 12 + ((s.hour & 0x80) ? 12 : 0); }
        constexpr unsigned lengths[] = {31,28,31,30,31,30,31,31,30,31,30,31};
        if (day < 1 || day > lengths[month-1] + (month == 2 && leap(year))) return false;
        uint64_t days = 0;
        for (unsigned y = 1601; y < year; ++y) days += 365 + leap(y);
        for (unsigned m = 1; m < month; ++m) days += lengths[m-1] + (m == 2 && leap(year));
        days += day - 1;
        result = (days * 86400 + hour * 3600 + min * 60 + sec) * FILETIME_SECOND;
        return true;
    }
    inline bool same(const RtcSample& a, const RtcSample& b)
    {
        return a.second == b.second && a.minute == b.minute && a.hour == b.hour &&
            a.day == b.day && a.month == b.month && a.year == b.year &&
            a.century == b.century && a.mode == b.mode;
    }
    template<class Read> bool snapshot(Read read, RtcSample& s)
    {
        // Require the running 32.768 kHz divider, not reset/stopped mode.
        if ((read(0x0a) & 0xf0) != 0x20 || !(read(0x0d) & 0x80)) return false;
        s.mode = read(0x0b);
        s.second = read(0); s.minute = read(2); s.hour = read(4);
        s.day = read(7); s.month = read(8); s.year = read(9); s.century = read(0x32);
        return (read(0x0a) & 0xf0) == 0x20 && s.mode == read(0x0b) && (read(0x0d) & 0x80);
    }
    template<class Read> bool read_filetime(Read read, uint64_t& result)
    {
        // Two identical complete samples; bounded even when UIP never clears.
        for (unsigned attempt = 0; attempt < 512; ++attempt)
        {
            RtcSample a{}, b{};
            if (snapshot(read,a) && snapshot(read,b) && same(a,b))
                return to_filetime(a,result);
        }
        return false;
    }
    // Internal syscall contract: no partial write on invalid/unsupported time.
    // Copy must validate the complete destination before writing.
    template<class GetTime, class Copy> int filetime_to_user(uint64_t out, GetTime get, Copy copy)
    {
        if (!out || out > UINT64_MAX - 7) return -14;
        uint64_t time = 0;
        if (!get(time)) return -38;
        return copy(out,&time,sizeof(time)) ? 0 : -14;
    }
}
