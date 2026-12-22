/* Shared helpers for HeartOS Phase 20 self-checking GUI fixtures (no CRT). */
#ifndef HEARTOS_P20_FIXTURE_H
#define HEARTOS_P20_FIXTURE_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define P20_AUTO_CLOSE_TICKS 6
#define P20_CHECK(cond) do { if (!(cond)) g_fail = 1; } while (0)

static __inline__ void p20_zero(void* p, unsigned long n)
{
    unsigned char* b = (unsigned char*)p;
    for (unsigned long i = 0; i < n; ++i)
        b[i] = 0;
}

static __inline__ unsigned p20_strlen(const char* s)
{
    unsigned n = 0;
    while (s && s[n])
        ++n;
    return n;
}

static __inline__ void p20_copy(char* dst, unsigned cap, const char* src)
{
    unsigned i = 0;
    while (i + 1u < cap && src && src[i])
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

#endif
