#include "kernel/time/rtc_utc.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "include/heartos_syscall.h"
#include <cassert>
#include <cstdio>
#include <cstring>

int main(int argc, char**)
{
    using namespace Clock;
    uint64_t t = 99;
    RtcSample s{0,0,0,1,1,0,20,6};
    assert(to_filetime(s,t) && t == 125911584000000000ULL);
    s = {0x59,0x59,0x23,0x29,0x02,0x24,0x20,2};
    assert(to_filetime(s,t) && t == 133537247990000000ULL);
    const auto end = t;
    s = {0,0,0,1,3,0x24,0x20,2};
    assert(to_filetime(s,t) && t == end + FILETIME_SECOND);
    s = {0,0,0x12,1,1,0,0x20,0};
    assert(to_filetime(s,t) && t == 125911584000000000ULL);
    s.hour = 0x92;
    assert(to_filetime(s,t) && t == 125912016000000000ULL);
    s.hour = 0x13; assert(!to_filetime(s,t));
    s = {0,0,0,29,2,1,20,6}; assert(!to_filetime(s,t));
    s = {0,0,0,29,2,0,20,6}; assert(to_filetime(s,t));
    s.month = 13; assert(!to_filetime(s,t));
    s.month = 2; s.day = 0; assert(!to_filetime(s,t));
    s.day = 1; s.century = 0; assert(!to_filetime(s,t));
    s.century = 20; s.second = 60; assert(!to_filetime(s,t));
    s.second = 0; s.mode = 0x86; assert(!to_filetime(s,t));
    s.mode = 7; assert(!to_filetime(s,t));
    s = {0x1a,0,0,1,1,0,0x20,2}; assert(!to_filetime(s,t));
    uint8_t regs[128]{};
    regs[0x0a] = 0x26; regs[0x0d] = 0x80; regs[0x0b] = 6;
    regs[7] = 1; regs[8] = 1; regs[0x32] = 20;
    unsigned reads=0;
    auto read = [&](uint8_t reg){ ++reads; return regs[reg]; };
    assert(read_filetime(read,t) && t==125911584000000000ULL);
    regs[0x0a] |= 0x80; reads=0; t=99;
    assert(!read_filetime(read,t) && reads==512 && t==99);
    regs[0x0a] = 0x66; reads=0;
    assert(!read_filetime(read,t) && reads==512 && t==99);
    regs[0x0a] = 0x26; regs[0x0d] = 0; reads=0;
    assert(!read_filetime(read,t) && reads==1024 && t==99);
    regs[0x0d]=0x80;
    unsigned seconds_reads=0;
    auto rollover = [&](uint8_t reg) -> uint8_t {
        if (reg==0) return seconds_reads++ == 0 ? 0 : 1;
        return regs[reg];
    };
    assert(read_filetime(rollover,t) && t==125911584010000000ULL && seconds_reads==4);
    uint64_t output=123; unsigned gets=0,copies=0;
    auto get=[&](uint64_t& v){++gets;v=t;return true;};
    auto copy=[&](uint64_t p,const void* v,size_t n){++copies;if(p!=0x1000||n!=8)return false;memcpy(&output,v,n);return true;};
    assert(filetime_to_user(0,get,copy)==-14 && gets==0 && copies==0);
    assert(filetime_to_user(UINT64_MAX-6,get,copy)==-14 && gets==0 && copies==0);
    assert(filetime_to_user(0x1000,[](uint64_t&){return false;},copy)==-38 && output==123 && copies==0);
    assert(filetime_to_user(0x1001,get,copy)==-14 && output==123);
    assert(filetime_to_user(0x1000,get,copy)==0 && output==t);
    using namespace Process::WinAPI;
    uint64_t address=0;
    const bool enabled=argc==1;
    assert(resolve_export("KERNEL32.dll","GetSystemTimeAsFileTime",0x50000000,&address)==enabled);
    if(enabled){
        assert(address==0x50000000+GET_SYSTEM_FILETIME_OFFSET);
        assert(!resolve_export("MSVCRT.dll","GetSystemTimeAsFileTime",0x50000000,&address));
        assert(!resolve_export("KERNEL32.dll","GetSystemTimeAsFileTime",UINT64_MAX,&address));
    }
    uint8_t page[STUB_PAGE_SIZE+1]{}; page[STUB_PAGE_SIZE]=0x5a;
    assert(build_stub_page(page,STUB_PAGE_SIZE));
    const uint8_t expected[]={0x6a,HEARTOS_SYSCALL_GET_SYSTEM_FILETIME,0x58,0xcd,0x80,0x85,0xc0,0x75,1,0xc3,0x0f,0x0b};
    assert(!memcmp(page+GET_SYSTEM_FILETIME_OFFSET,expected,sizeof(expected)) && page[STUB_PAGE_SIZE]==0x5a);
    std::puts("PASS: RTC UTC conversion, stable snapshots, invalid time/pointers, FILETIME stub and export gating");
}
