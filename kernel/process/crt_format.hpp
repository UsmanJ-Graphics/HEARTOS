#pragma once
#include <stdint.h>
#include <stddef.h>

namespace Process { namespace WinAPI {
// Bounded narrow C-locale formatter. No output is committed on parse/copy failure.
constexpr size_t CRT_FORMAT_MAX = 256;
template<class Copy, class Commit>
int64_t crt_format(uint64_t destination, uint64_t format, uint64_t args,
                   uint64_t mode, Copy copy, Commit commit)
{
    if (mode > 1) return -22;
    if (mode == 0 && destination != 1 && destination != 2) return -9;
    char result[CRT_FORMAT_MAX+1];
    size_t used=0, pos=0, arg=0;
    auto read = [&](uint64_t base, size_t off, void* out, size_t n) {
        return base && base <= UINT64_MAX-off && base+off <= UINT64_MAX-(n-1) && copy(out,base+off,n);
    };
    auto next = [&](char& c) { return pos <= CRT_FORMAT_MAX && read(format,pos++,&c,1); };
    auto add = [&](char c) { if (used == CRT_FORMAT_MAX) return false; result[used++]=c; return true; };
    auto take = [&](uint64_t& v) { return arg < 32 && read(args,8*arg++,&v,8); };
    for (;;)
    {
        char c;
        if (!next(c)) return -14;
        if (!c) break;
        if (c != '%') { if (!add(c)) return -22; continue; }
        if (!next(c)) return -14;
        if (c == '%') { if (!add('%')) return -22; continue; }
        bool left=false, zero=false;
        while (c=='-' || c=='0') {
            if (c=='-') left=true; else zero=true;
            if (!next(c)) return -14;
        }
        unsigned width=0;
        while (c>='0' && c<='9') {
            width=width*10+static_cast<unsigned>(c-'0');
            if (width>CRT_FORMAT_MAX) return -22;
            if (!next(c)) return -14;
        }
        bool wide=false, length=false;
        if (c=='l') {
            length=true;
            if (!next(c)) return -14;
            if (c=='l') { wide=true; if (!next(c)) return -14; }
        } else if (c=='I') {
            length=true;
            if (!next(c)) return -14;
            if (c!='6') return -22;
            if (!next(c)) return -14;
            if (c!='4') return -22;
            wide=true; if (!next(c)) return -14;
        }
        char field[CRT_FORMAT_MAX]; size_t n=0; bool numeric=false, negative=false;
        uint64_t v=0;
        if (c=='s' || c=='c') {
            if (length || zero) return -22;
            if (!take(v)) return -14;
            if (c=='c') field[n++]=static_cast<char>(v);
            else for (;;) {
                char b;
                if (!read(v,n,&b,1)) return -14;
                if (!b) break;
                if (n==CRT_FORMAT_MAX) return -22;
                field[n++]=b;
            }
        } else if (c=='d'||c=='i'||c=='u'||c=='x'||c=='X'||c=='o'||c=='p') {
            if (c=='p' && (length || width || left || zero)) return -22;
            if (!take(v)) return -14;
            numeric=true;
            if (c!='p' && !wide) v=static_cast<uint32_t>(v);
            if (c=='d'||c=='i') {
                negative=wide ? (v>>63)!=0 : (v>>31)!=0;
                if (negative) v=wide ? uint64_t(0)-v : static_cast<uint32_t>(0u-static_cast<uint32_t>(v));
            }
            const unsigned radix=(c=='x'||c=='X'||c=='p')?16:(c=='o'?8:10);
            const char* digits=(c=='X'||c=='p')?"0123456789ABCDEF":"0123456789abcdef";
            do { field[n++]=digits[v%radix]; v/=radix; } while (v);
            if (c=='p') while (n<16) field[n++]='0';
            for (size_t a=0,b=n-1;a<b;++a,--b) { char t=field[a];field[a]=field[b];field[b]=t; }
        } else return -22; // precision, floating point, %n, unknown conversions
        size_t pad=width>n+negative ? width-n-negative : 0;
        if (!left && !(numeric&&zero)) for(size_t j=0;j<pad;++j) if(!add(' ')) return -22;
        if (negative && !add('-')) return -22;
        if (!left && numeric&&zero) for(size_t j=0;j<pad;++j) if(!add('0')) return -22;
        for(size_t j=0;j<n;++j) if(!add(field[j])) return -22;
        if (left) for(size_t j=0;j<pad;++j) if(!add(' ')) return -22;
    }
    result[used]=0;
    return commit(destination,result,used,mode) ? static_cast<int64_t>(used) : -14;
}
}}
