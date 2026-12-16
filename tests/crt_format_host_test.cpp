#include "kernel/process/crt_format.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "include/heartos_syscall.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#ifdef HEARTOS_NATIVE_CRT_TEST
#include <sys/mman.h>
#endif
using namespace Process::WinAPI;
#define CHECK(x) do { if(!(x)){std::fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);std::exit(1);} }while(0)
static std::string result;
static bool copy(void* out,uint64_t in,size_t n) {
    if(in<4096 || in>UINT64_MAX-n) return false;
    std::memcpy(out,reinterpret_cast<const void*>(in),n);return true;
}
static bool commit(uint64_t dest,const char* bytes,size_t n,uint64_t mode) {
    if(mode){if(dest<4096 || dest>UINT64_MAX-n-1)return false;std::memcpy(reinterpret_cast<void*>(dest),bytes,n+1);}
    else result.append(bytes,n);
    return true;
}
static int64_t __attribute__((ms_abi)) mock_format(uint64_t dest,uint64_t fmt,uint64_t args,uint64_t mode) {
    return crt_format(dest,fmt,args,mode,copy,commit);
}
int main(){
    uint64_t a[]={0xabcdef00ffffffffULL,0x8000000000000000ULL,0xabc, reinterpret_cast<uintptr_t>("ok"),65,42};
    auto run=[&](const char* f){return mock_format(1,reinterpret_cast<uintptr_t>(f),reinterpret_cast<uintptr_t>(a),0);};
    const std::string expected="-0001 -9223372036854775808 ABC ok   A 52 %";
    CHECK(run("%05d %lld %X %-4s %c %o %%")==static_cast<int64_t>(expected.size()) && result==expected);
    result.clear(); CHECK(run("prefix %n")==-22 && result.empty());
    CHECK(run("%257d")==-22 && run("%f")==-22 && result.empty());
    a[0]=1; CHECK(run("%s")==-14 && result.empty());
    a[0]=42; CHECK(run("%256d")==256 && result.size()==256);
    result.clear(); CHECK(run("x%256d")==-22 && result.empty());
    CHECK(mock_format(0,0,0,0)==-9 && mock_format(1,1,0,0)==-14);
    CHECK(mock_format(1,reinterpret_cast<uintptr_t>("%d"),1,0)==-14);
    char dst[32]="unchanged";
    CHECK(mock_format(reinterpret_cast<uintptr_t>(dst),reinterpret_cast<uintptr_t>("%d"),reinterpret_cast<uintptr_t>(a),1)==2 && !std::strcmp(dst,"42"));
    CHECK(mock_format(reinterpret_cast<uintptr_t>(dst),reinterpret_cast<uintptr_t>("%n"),reinterpret_cast<uintptr_t>(a),1)==-22 && !std::strcmp(dst,"42"));
    uint8_t code[4097]{};code[4096]=42;CHECK(build_crt_code_page(code,4096)&&code[4096]==42);
    CHECK(code[CRT_FORMAT_THUNK]==0xb8 && code[CRT_FORMAT_THUNK+1]==HEARTOS_SYSCALL_CRT_FORMAT && code[CRT_FORMAT_THUNK+5]==0xcd);
    const char* names[]={"printf","fprintf","vfprintf","sprintf"};
    uint32_t offsets[]={CRT_PRINTF_OFFSET,CRT_FPRINTF_OFFSET,CRT_VFPRINTF_OFFSET,CRT_SPRINTF_OFFSET};
    for(unsigned i=0;i<4;++i){uint64_t addr=0;CHECK(resolve_export("MSVCRT.dll",names[i],0x10000,&addr)&&addr==0x10000+offsets[i]);CHECK(!resolve_export("KERNEL32.dll",names[i],0x10000,&addr));}
    std::puts("PASS: bounded CRT formatter, signed limits, padding, overflow, atomic failure, export and syscall layout");
#ifdef HEARTOS_NATIVE_CRT_TEST
    auto p=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));CHECK(p!=MAP_FAILED);
    CHECK(build_crt_code_page(p+4096,4096));
    auto thunk=p+4096+CRT_FORMAT_THUNK;thunk[0]=0x48;thunk[1]=0xb8;
    uintptr_t target=reinterpret_cast<uintptr_t>(&mock_format);std::memcpy(thunk+2,&target,8);thunk[10]=0xff;thunk[11]=0xe0;
    CHECK(mprotect(p+4096,4096,PROT_READ|PROT_EXEC)==0);
    auto ptr=[&](uint32_t off){return p+4096+off-CRT_CODE_OFFSET;};
    using Print=int (__attribute__((ms_abi)) *)(const char*,...);
    using Fprint=int (__attribute__((ms_abi)) *)(void*,const char*,...);
    using Vprint=int (__attribute__((ms_abi)) *)(void*,const char*,const uint64_t*);
    using Sprint=int (__attribute__((ms_abi)) *)(char*,const char*,...);
    auto print=reinterpret_cast<Print>(ptr(CRT_PRINTF_OFFSET));auto fprint=reinterpret_cast<Fprint>(ptr(CRT_FPRINTF_OFFSET));
    auto vprint=reinterpret_cast<Vprint>(ptr(CRT_VFPRINTF_OFFSET));auto sprint=reinterpret_cast<Sprint>(ptr(CRT_SPRINTF_OFFSET));
    result.clear();CHECK(print("%d%d%d%d%d",1,2,3,4,5)==5&&result=="12345");
    CHECK(fprint(p+CRT_IOB+48,"%s %d %x","ok",-2,15)==7&&result=="12345ok -2 f");
    CHECK(vprint(p+CRT_IOB+96,"%u",a)==2&&result=="12345ok -2 f42");
    CHECK(sprint(dst,"%d %s",7,"yes")==5&&!std::strcmp(dst,"7 yes"));
    CHECK(print("%n")==-1&&p[0]==22&&p[4]==87);
    CHECK(fprint(p+CRT_IOB,"bad")==-1&&p[0]==9);
    munmap(p,8192);std::puts("PASS: native Win64 variadic register/stack home slots, vfprintf and sprintf");
#endif
    return 0;
}
