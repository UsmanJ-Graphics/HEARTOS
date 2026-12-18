#include "kernel/process/winapi_compat.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <cstdint>

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); std::exit(1); } } while (0)
static unsigned char contents[4096];
static size_t length, position;
static bool opened;
extern "C" __attribute__((ms_abi)) int64_t fake_syscall(
    uint64_t a, uint64_t b, uint64_t c, uint64_t n)
{
    if (n==7) {
        if (std::strcmp(reinterpret_cast<const char*>(a),"/TEST.TXT")) return -2;
        if (opened) return -24;
        opened=true; position=0;
        if (b & 8) length=0;
        return 3;
    }
    if (!opened || a!=3) return -9;
    if (n==11) { opened=false; return 0; }
    if (c>256) return -22;
    if (n==8) {
        size_t k=c<length-position?c:length-position;
        std::memcpy(reinterpret_cast<void*>(b),contents+position,k);
        position+=k; return k;
    }
    if (n==9) {
        if (c>sizeof(contents)-position) return -22;
        std::memcpy(contents+position,reinterpret_cast<void*>(b),c);
        position+=c; if (position>length) length=position;
        return c;
    }
    return -22;
}
int main(int argc,char** argv)
{
    CHECK(argc==2);
    auto* mem=static_cast<unsigned char*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE|PROT_EXEC,
        MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    CHECK(mem!=MAP_FAILED);
    auto* code=mem+4096;
    FILE* f=std::fopen(argv[1],"rb"); CHECK(f);
    CHECK(Process::WinAPI::build_crt_code_page(code,4096));
    CHECK(std::fseek(f,0x800,SEEK_SET)==0);
    CHECK(std::fread(code+0x800,1,0x352,f)==0x352); std::fclose(f);
    auto hook=&fake_syscall;
    std::memcpy(mem+0xe00,&hook,sizeof(hook));
    using Open=void* (__attribute__((ms_abi)) *)(const char*,const char*);
    using Close=int (__attribute__((ms_abi)) *)(void*);
    using IO=size_t (__attribute__((ms_abi)) *)(void*,size_t,size_t,void*);
    auto open=reinterpret_cast<Open>(code+0x800);
    auto close=reinterpret_cast<Close>(code+0x920);
    auto read=reinterpret_cast<IO>(code+0x980);
    auto write=reinterpret_cast<IO>(code+0x990);
    CHECK(!open("/TEST.TXT","a"));
    CHECK(!open("/MISSING","r"));
    void* stream=open("/TEST.TXT","wb"); CHECK(stream);
    char data[600]; for (size_t i=0;i<sizeof(data);++i) data[i]=char(i);
    CHECK(write(data,2,300,stream)==300);
    CHECK(write(data,UINT64_MAX,2,stream)==0);
    CHECK(close(stream)==0);
    CHECK(close(stream)==-1);
    stream=open("/TEST.TXT","r"); CHECK(stream);
    char output[602]{};
    CHECK(read(output,7,86,stream)==85);
    CHECK(!std::memcmp(output,data,600));
    CHECK(read(output,1,1,stream)==0);
    CHECK(close(stream)==0);
    CHECK(read(output,1,1,stream)==0);
    CHECK(munmap(mem,8192)==0);
    std::puts("PASS: Win64 file streams, mode validation, chunking, overflow, EOF and stale slots");
}
