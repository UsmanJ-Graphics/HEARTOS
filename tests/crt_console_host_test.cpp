#include "kernel/process/crt_console.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "include/heartos_syscall.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#if defined(HEARTOS_NATIVE_CRT_TEST)
#include <sys/mman.h>
#endif

using namespace Process::WinAPI;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

template<class T> T read(const uint8_t* p, size_t offset)
{
    T result{};
    std::memcpy(&result,p+offset,sizeof(result));
    return result;
}

static void test_copy()
{
    CHECK(crt_file_io_route(false,0,99,3,256)==0);
    CHECK(crt_file_io_route(true,2,1,3,256)==0);
    CHECK(crt_file_io_route(false,3,99,3,256)==1);
    CHECK(crt_file_io_route(true,3,0,3,256)==2);
    CHECK(crt_file_io_route(true,3,1,3,256)==-1);
    CHECK(crt_file_io_route(false,256,0,3,256)==-1);
    CHECK(crt_file_io_route(true,UINT32_MAX,0,3,256)==-1);

    constexpr uint64_t base=0x2000;
    char backing[257]{};
    std::string output;
    size_t limit=sizeof(backing), copies=0;
    auto copy=[&](void* dst,uint64_t src,size_t size) {
        ++copies;
        if (src<base || src-base>limit || size>limit-(src-base)) return false;
        std::memcpy(dst,backing+src-base,size);
        return true;
    };
    auto emit=[&](char c){ output+=c; };
    auto run=[&](uint64_t fd,uint64_t addr,uint64_t n,uint64_t mode) {
        return crt_console_write(fd,addr,n,mode,copy,emit);
    };
    std::memcpy(backing,"a\nb\0c",5);
    CHECK(run(1,base,5,0)==5 && output==std::string("a\r\nb\0c",6));
    output.clear(); CHECK(run(2,base,0,1)==3 && output=="a\r\nb");
    output.clear(); copies=0;
    CHECK(run(1,0,0,0)==0 && !copies && output.empty());
    CHECK(run(0,base,1,0)==-9 && run(3,base,0,0)==-9 && !copies);
    CHECK(run(1,base,257,0)==-22 && run(1,base,1,1)==-22 && run(1,base,0,2)==-22 && !copies);
    CHECK(run(1,UINT64_MAX,2,0)==-14 && run(1,0,1,0)==-14 && !copies);
    CHECK(run(1,base-1,1,0)==-14 && output.empty());
    limit=2;
    CHECK(run(1,base,3,0)==-14 && run(2,base,0,1)==-14 && output.empty());
    limit=sizeof(backing); std::memset(backing,'x',256); backing[256]=0;
    CHECK(run(2,base,0,1)==256 && output==std::string(256,'x'));
    output.clear(); CHECK(run(1,base,256,0)==256 && output.size()==256);
    output.clear(); backing[256]='x'; CHECK(run(1,base,0,1)==-22 && output.empty());
    limit=256; CHECK(run(1,base,0,1)==-14 && output.empty());
}

#if defined(HEARTOS_NATIVE_CRT_TEST)
// Test-only replacement for the 8-byte int 0x80 thunk. This native test
// never executes a HeartOS syscall on the Linux host, or runs a supplied PE.
static std::string native_output;
static size_t native_calls;
static int64_t __attribute__((ms_abi)) mock_write(uint64_t fd,uint64_t buffer,uint64_t count,uint64_t mode)
{
    ++native_calls;
    return crt_console_write(fd,buffer,count,mode,
        [](void* dst,uint64_t src,size_t size) {
            // Only controlled test strings/stack bytes or explicitly invalid
            // sentinels are supplied in this test; never dereference sentinels.
            if (src<4096 || src>UINT64_MAX-size) return false;
            std::memcpy(dst,reinterpret_cast<const void*>(src),size); return true;
        },[](char c){native_output+=c;});
}
#endif

int main()
{
    test_copy();
    uint8_t data[4097]{}, code[4097]{};
    data[4096]=0x42; code[4096]=0x42;
    const uint8_t line[]="C:\\test.exe";
    CHECK(build_crt_state_page(data,4096,line,sizeof(line),0x10000));
    CHECK(build_crt_code_page(code,4096));
    CHECK(data[4096]==0x42 && code[4096]==0x42);
    for (unsigned i=0;i<3;++i)
    {
        CHECK(read<uint32_t>(data,CRT_IOB+i*CRT_FILE_SIZE+28)==i);
        CHECK(read<uint32_t>(data,CRT_IOB+i*CRT_FILE_SIZE+24)==(i?6u:5u));
    }
    struct Export { const char* name; uint32_t offset; } exports[]={
        {"_write",CRT_WRITE_OFFSET},{"__iob_func",CRT_IOB_OFFSET},{"_fileno",CRT_FILENO_OFFSET},
        {"fputc",CRT_FILE_PUTC_OFFSET},{"putc",CRT_FILE_PUTC_OFFSET},{"fputs",CRT_FILE_FPUTS_OFFSET},
        {"fwrite",CRT_FILE_FWRITE_OFFSET},{"fflush",CRT_FILE_FFLUSH_OFFSET}};
    for (auto e:exports)
    {
        uint64_t address=0;
        CHECK(resolve_export("MSVCRT.dll",e.name,0x140003000,&address) && address==0x140003000ULL+e.offset);
        CHECK(!resolve_export("KERNEL32.dll",e.name,0x140003000,&address));
        CHECK(!resolve_export("UCRTBASE.dll",e.name,0x140003000,&address));
        CHECK(!resolve_export("MSVCRT.dll",e.name,UINT64_MAX-4095,&address));
    }
    CHECK(code[CRT_CONSOLE_THUNK]==0xb8 && read<uint32_t>(code,CRT_CONSOLE_THUNK+1)==HEARTOS_SYSCALL_CRT_CONSOLE_WRITE);
    CHECK(code[CRT_CONSOLE_THUNK+5]==0xcd && code[CRT_CONSOLE_THUNK+6]==0x80 && code[CRT_CONSOLE_THUNK+7]==0xc3);
    CHECK(code[0x120]==0x48 && code[0x121]==0x8d && 0x127+read<int32_t>(code,0x123)==-4096+static_cast<int32_t>(CRT_IOB));
    CHECK(0x329+read<int32_t>(code,0x325)==CRT_CONSOLE_THUNK);
    std::puts("PASS: bounded CRT console copy/CRLF, failure atomicity, stream layout, export and syscall stub checks");
#if defined(HEARTOS_NATIVE_CRT_TEST)
    auto p=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    CHECK(p!=MAP_FAILED);
    CHECK(build_crt_state_page(p,4096,line,sizeof(line),reinterpret_cast<uintptr_t>(p)));
    CHECK(build_crt_code_page(p+4096,4096));
    auto thunk=p+4096+CRT_CONSOLE_THUNK;
    thunk[0]=0x48; thunk[1]=0xb8; // movabs rax, mock_write; jmp rax
    uintptr_t target=reinterpret_cast<uintptr_t>(&mock_write); std::memcpy(thunk+2,&target,8);
    thunk[10]=0xff; thunk[11]=0xe0;
    CHECK(mprotect(p+4096,4096,PROT_READ|PROT_EXEC)==0);
    using Write=int (__attribute__((ms_abi)) *)(int,const void*,unsigned);
    using Iob=uint8_t* (__attribute__((ms_abi)) *)();
    using Fileno=int (__attribute__((ms_abi)) *)(void*);
    using Putc=int (__attribute__((ms_abi)) *)(int,void*);
    using Puts=int (__attribute__((ms_abi)) *)(const char*,void*);
    using Fwrite=size_t (__attribute__((ms_abi)) *)(const void*,size_t,size_t,void*);
    auto ptr=[&](uint32_t off){return p+4096+off-CRT_CODE_OFFSET;};
    auto write=reinterpret_cast<Write>(ptr(CRT_WRITE_OFFSET));
    auto iob=reinterpret_cast<Iob>(ptr(CRT_IOB_OFFSET));
    auto fileno=reinterpret_cast<Fileno>(ptr(CRT_FILENO_OFFSET));
    auto putc=reinterpret_cast<Putc>(ptr(CRT_FPUTC_OFFSET));
    auto puts=reinterpret_cast<Puts>(ptr(CRT_FPUTS_OFFSET));
    auto fwrite=reinterpret_cast<Fwrite>(ptr(CRT_FWRITE_OFFSET));
    auto flush=reinterpret_cast<Fileno>(ptr(CRT_FFLUSH_OFFSET));
    auto in=iob(), out=in+48, err=in+96;
    CHECK(in==p+CRT_IOB && fileno(in)==0 && fileno(out)==1 && fileno(err)==2);
    CHECK(fileno(nullptr)==-1 && read<int>(p,0)==9 && read<unsigned>(p,4)==6);
    CHECK(write(1,"ab\n",3)==3 && write(2,nullptr,0)==0 && native_output=="ab\r\n");
    CHECK(putc('!',out)=='!' && puts("hi\n",err)==0 && fwrite("1234",2,2,out)==2);
    CHECK(native_output=="ab\r\n!hi\r\n1234");
    auto calls=native_calls; CHECK(flush(out)==0 && flush(err)==0 && flush(nullptr)==0 && native_calls==calls);
    CHECK(read<int>(p,0)==9 && read<unsigned>(p,4)==6);
    CHECK(write(0,"x",1)==-1 && read<int>(p,0)==9);
    CHECK(write(1,nullptr,1)==-1 && read<int>(p,0)==14 && read<unsigned>(p,4)==998);
    CHECK(puts(reinterpret_cast<const char*>(1),out)==-1 && read<int>(p,0)==14);
    CHECK(write(1,"x",257)==-1 && read<int>(p,0)==22 && read<unsigned>(p,4)==87);
    calls=native_calls; CHECK(fwrite("x",SIZE_MAX,2,out)==0 && read<int>(p,0)==22 && native_calls==calls);
    CHECK(fwrite(nullptr,0,3,nullptr)==0 && native_calls==calls);
    CHECK(flush(in)==-1 && read<int>(p,0)==9);
    CHECK(native_output=="ab\r\n!hi\r\n1234");
    munmap(p,8192);
    std::puts("PASS: native synthetic CRT output stubs with mock syscall, ABI arguments, return values and private errno");
#endif
}
