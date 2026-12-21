#include "kernel/process/winapi_compat.hpp"
#include "kernel/process/crt_console.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#endif
#include <cstdint>

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); std::exit(1); } } while (0)
static unsigned char contents[4096];
static size_t length, position;
static uint32_t open_flags;
static bool opened, fail_io, fail_close, append_mode;
extern "C" __attribute__((ms_abi)) int64_t fake_syscall(
    uint64_t a, uint64_t b, uint64_t c, uint64_t n)
{
    if (n==86) {
        int flags=Process::WinAPI::crt_open_flags(static_cast<uint32_t>(b));
        if (flags<0) return flags;
        return fake_syscall(a,flags,0,7);
    }
    if (n==87) {
        if (static_cast<uint32_t>(a)!=3) return -9;
        const auto* slots=reinterpret_cast<const uint32_t*>(b);
        if (Process::WinAPI::crt_stream_owns_fd(slots, 3)) return -9;
        return fake_syscall(3,0,0,11);
    }
    if (n==7) {
        if (std::strcmp(reinterpret_cast<const char*>(a),"/TEST.TXT")) return -2;
        if (opened) return -24;
        opened=true; open_flags=static_cast<uint32_t>(b); append_mode=(b & 16)!=0;
        position=append_mode && !(b & 1) ? length : 0;
        if (b & 8) length=0;
        return 3;
    }
    if (!opened || a!=3) return -9;
    if (n==85) return (open_flags & 19)==(b & 19) ? 3 : -22;
    if (n==39) { *reinterpret_cast<int64_t*>(b)=static_cast<int64_t>(length); return 0; }
    if (n==40) {
        if (c>2) return -22;
        int64_t base=c==0?0:c==1?static_cast<int64_t>(position):static_cast<int64_t>(length);
        int64_t displacement=static_cast<int64_t>(b);
        if (displacement < -base || displacement > INT64_C(0xfffffffe)-base) return -22;
        int64_t target=base+displacement;
        position=static_cast<size_t>(target); return target;
    }
    if (n==11) { if (fail_close) return -5; opened=false; return 0; }
    if (c>256) return -22;
    if (fail_io && (n==8 || n==9)) return -14;
    if (n==8) {
        size_t available=position<length?length-position:0;
        size_t k=c<available?c:available;
        std::memcpy(reinterpret_cast<void*>(b),contents+position,k);
        position+=k; return k;
    }
    if (n==9) {
        if (append_mode) position=length;
        if (c>sizeof(contents)-position) return -22;
        std::memcpy(contents+position,reinterpret_cast<void*>(b),c);
        position+=c; if (position>length) length=position;
        return c;
    }
    return -22;
}
extern "C" __attribute__((ms_abi)) int64_t fake_seek_pointer(
    uint64_t fd, const int64_t* displacement, uint64_t origin, uint64_t tag)
{
    CHECK(tag==0x53465058 && displacement);
    return fake_syscall(fd,static_cast<uint64_t>(*displacement),origin,40);
}
int main(int argc,char** argv)
{
    CHECK(argc==2);
#ifdef _WIN32
    auto* mem=static_cast<unsigned char*>(VirtualAlloc(nullptr,8192,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE));
    CHECK(mem!=nullptr);
#else
    auto* mem=static_cast<unsigned char*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE|PROT_EXEC,
        MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
    CHECK(mem!=MAP_FAILED);
#endif
    auto* code=mem+4096;
    FILE* f=std::fopen(argv[1],"rb"); CHECK(f);
    CHECK(Process::WinAPI::build_crt_code_page(code,4096));
    CHECK(std::fseek(f,0x800,SEEK_SET)==0);
    CHECK(std::fread(code+0x800,1,0x800,f)>0x500); std::fclose(f);
    auto hook=&fake_syscall;
    std::memcpy(mem+0xe00,&hook,sizeof(hook));
    auto seek_hook=&fake_seek_pointer;
    std::memcpy(mem+0xe08,&seek_hook,sizeof(seek_hook));
    using Open=void* (__attribute__((ms_abi)) *)(const char*,const char*);
    using Close=int (__attribute__((ms_abi)) *)(void*);
    using IO=size_t (__attribute__((ms_abi)) *)(void*,size_t,size_t,void*);
    auto open=reinterpret_cast<Open>(code+0x800);
    auto close=reinterpret_cast<Close>(code+0x920);
    auto read=reinterpret_cast<IO>(code+0x980);
    auto write=reinterpret_cast<IO>(code+0x990);
    using Flush=int (__attribute__((ms_abi)) *)(void*);
    auto flush=reinterpret_cast<Flush>(code+0xfc0);
    using Attach=void* (__attribute__((ms_abi)) *)(int,const char*);
    auto attach=reinterpret_cast<Attach>(code+0xb2c);
    uint64_t attach_addr=0;
    CHECK(Process::WinAPI::resolve_export("MSVCRT.dll","_fdopen",0x50000000,&attach_addr));
    CHECK(attach_addr==0x50000000+Process::WinAPI::CRT_FDOPEN_OFFSET);
    CHECK(!Process::WinAPI::resolve_export("KERNEL32.dll","_fdopen",0x50000000,&attach_addr));
    CHECK(Process::WinAPI::resolve_export("MSVCRT.dll","_open",0x50000000,&attach_addr));
    CHECK(attach_addr==0x50000000+Process::WinAPI::CRT_OPEN_OFFSET);
    CHECK(Process::WinAPI::resolve_export("MSVCRT.dll","_close",0x50000000,&attach_addr));
    CHECK(attach_addr==0x50000000+Process::WinAPI::CRT_CLOSE_OFFSET);
    CHECK(!Process::WinAPI::resolve_export("KERNEL32.dll","_close",0x50000000,&attach_addr));
    using RawOpen=int (__attribute__((ms_abi)) *)(const char*,int,int);
    using RawClose=int (__attribute__((ms_abi)) *)(int);
    auto raw_open=reinterpret_cast<RawOpen>(code+0x9b6);
    auto raw_close=reinterpret_cast<RawClose>(code+0xc91);
    CHECK(Process::WinAPI::crt_open_flags(0x8001)==2);
    CHECK(Process::WinAPI::crt_open_flags(0x8003)==-22);
    CHECK(Process::WinAPI::crt_open_flags(0x8209)==-22);
    CHECK(Process::WinAPI::crt_open_flags(0x8000 | 0x4000)==-22);
    CHECK(raw_open("/TEST.TXT",0,0)==-1 && !opened);
    CHECK(raw_open("/TEST.TXT",0x8200,0)==-1 && !opened);
    CHECK(raw_open("/TEST.TXT",0x8501,0)==-1 && !opened);
    CHECK(raw_open("/TEST.TXT",0x8302,0)==3 && open_flags==15);
    CHECK(raw_close(0x100)==-1 && opened);
    void* owned=attach(3,"r+"); CHECK(owned);
    CHECK(raw_close(3)==-1 && opened);
    CHECK(close(owned)==0 && !opened);
    CHECK(raw_close(3)==-1);
    CHECK(raw_open("/TEST.TXT",0x8000,0)==3 && open_flags==1);
    fail_close=true; CHECK(raw_close(3)==-1 && opened); fail_close=false;
    CHECK(raw_close(3)==0 && !opened);
    CHECK(raw_open("/TEST.TXT",0x8109,0)==3 && open_flags==22);
    CHECK(raw_close(3)==0);
    CHECK(!attach(3,"r") && !attach(-1,"r") && !attach(0,"r"));
    CHECK(fake_syscall(reinterpret_cast<uint64_t>("/TEST.TXT"),3,0,7)==3);
    length=12; position=4;
    CHECK(!attach(3,"w") && !attach(3,"a+") && !attach(3,"r++"));
    CHECK(!attach(3,nullptr) && opened && length==12 && position==4);
    void* attached=attach(3,"w+b"); CHECK(attached);
    CHECK(length==12 && position==4 && opened);
    CHECK(!attach(3,"r+") && opened);
    CHECK(close(attached)==0 && !opened && !attach(3,"r+"));
    CHECK(fake_syscall(reinterpret_cast<uint64_t>("/TEST.TXT"),22,0,7)==3);
    CHECK(!attach(3,"w"));
    attached=attach(3,"ab"); CHECK(attached && close(attached)==0);
    CHECK(fake_syscall(reinterpret_cast<uint64_t>("/TEST.TXT"),1,0,7)==3);
    for (int i=0;i<8;++i) { uint32_t occupied=static_cast<uint32_t>(10+i); std::memcpy(mem+0xc00+48*i+28,&occupied,4); }
    CHECK(!attach(3,"r") && opened);
    for (int i=0;i<8;++i) std::memset(mem+0xc00+48*i+28,0,4);
    attached=attach(3,"rb"); CHECK(attached && close(attached)==0);
    CHECK(flush(nullptr)==0);
    CHECK(flush(mem+0x100)==-1);
    CHECK(!open("/TEST.TXT","x"));
    CHECK(!open("/MISSING","r"));
    void* stream=open("/TEST.TXT","wb"); CHECK(stream);
    CHECK(!attach(3,"wb") && opened);
    using Setvbuf=int (__attribute__((ms_abi)) *)(void*,char*,int,size_t);
    auto setvbuf=reinterpret_cast<Setvbuf>(code+0x3d0);
    uint64_t addr=0;
    CHECK(Process::WinAPI::resolve_export("MSVCRT.dll","setvbuf",0x50000000,&addr));
    CHECK(addr==0x50000000+Process::WinAPI::CRT_SETVBUF_OFFSET);
    CHECK(!Process::WinAPI::resolve_export("UCRTBASE.dll","setvbuf",0x50000000,&addr));
    CHECK(!Process::WinAPI::resolve_export("KERNEL32.dll","setvbuf",0x50000000,&addr));
    CHECK(setvbuf(stream,nullptr,4,0)==0);
    CHECK(setvbuf(mem+0xa00,nullptr,4,0)==0);
    CHECK(setvbuf(mem+0xa30,nullptr,4,0)==0);
    CHECK(setvbuf(mem+0xa60,nullptr,4,0)==0);
    CHECK(setvbuf(stream,nullptr,0,128)==-1);
    CHECK(setvbuf(stream,nullptr,64,128)==-1);
    CHECK(setvbuf(nullptr,nullptr,4,0)==-1);
    CHECK(setvbuf(mem+0xc30,nullptr,4,0)==-1);
    CHECK(setvbuf(static_cast<char*>(stream)+1,nullptr,4,0)==-1);
    using Fileno=int (__attribute__((ms_abi)) *)(void*);
    using Length=int64_t (__attribute__((ms_abi)) *)(int);
    auto fileno=reinterpret_cast<Fileno>(code+0x140);
    auto filelength=reinterpret_cast<Length>(code+0x7d0);
    CHECK(Process::WinAPI::resolve_export("MSVCRT.dll","_filelengthi64",0x50000000,&addr));
    CHECK(addr==0x50000000+Process::WinAPI::CRT_FILELENGTHI64_OFFSET);
    CHECK(!Process::WinAPI::resolve_export("UCRTBASE.dll","_filelengthi64",0x50000000,&addr));
    CHECK(!Process::WinAPI::resolve_export("KERNEL32.dll","_filelengthi64",0x50000000,&addr));
    CHECK(fileno(stream)==3 && fileno(mem+0xa00)==0);
    CHECK(fileno(static_cast<char*>(stream)+1)==-1);
    CHECK(filelength(3)==0 && filelength(-1)==-1 && filelength(0)==-1);
    char data[600]; for (size_t i=0;i<sizeof(data);++i) data[i]=char(i);
    CHECK(write(data,2,300,stream)==300);
    CHECK(filelength(fileno(stream))==600 && position==600);
    position=17; CHECK(filelength(3)==600 && position==17); position=600;
    length=UINT64_C(0x100000005); CHECK(filelength(3)==INT64_C(0x100000005)); length=600;
    CHECK(flush(stream)==0);
    using Get=int (__attribute__((ms_abi)) *)(void*);
    using Push=int (__attribute__((ms_abi)) *)(int,void*);
    using Put=int (__attribute__((ms_abi)) *)(int,void*);
    using Gets=char* (__attribute__((ms_abi)) *)(char*,int,void*);
    using Puts=int (__attribute__((ms_abi)) *)(const char*,void*);
    auto get=reinterpret_cast<Get>(code+0xd40);
    auto push=reinterpret_cast<Push>(code+0xd90);
    auto put=reinterpret_cast<Put>(code+0xe20);
    auto gets=reinterpret_cast<Gets>(code+0xe80);
    auto puts_file=reinterpret_cast<Puts>(code+0xf20);
    CHECK(put('X',stream)=='X');
    CHECK(puts_file("!\n",stream)==0);
    CHECK(write(data,UINT64_MAX,2,stream)==0);
    fail_close=true;
    CHECK(close(stream)==-1 && flush(stream)==0);
    fail_close=false;
    CHECK(close(stream)==0);
    CHECK(fileno(stream)==-1 && filelength(3)==-1);
    CHECK(flush(stream)==-1);
    CHECK(close(stream)==-1);
    stream=open("/TEST.TXT","r"); CHECK(stream);
    char output[602]{};
    CHECK(read(output,1,600,stream)==600);
    CHECK(!std::memcmp(output,data,600));
    using Seek=int (__attribute__((ms_abi)) *)(void*,int32_t,int);
    using Tell=int32_t (__attribute__((ms_abi)) *)(void*);
    using Status=int (__attribute__((ms_abi)) *)(void*);
    using Clear=void (__attribute__((ms_abi)) *)(void*);
    auto seek=reinterpret_cast<Seek>(code+0xb60);
    auto tell=reinterpret_cast<Tell>(code+0xbe0);
    auto rewind_file=reinterpret_cast<Clear>(code+0xc40);
    auto eof=reinterpret_cast<Status>(code+0xc80);
    auto error=reinterpret_cast<Status>(code+0xca0);
    auto clear=reinterpret_cast<Clear>(code+0xcc0);
    CHECK(get(stream)=='X'); CHECK(get(stream)=='!'); CHECK(get(stream)=='\n');
    CHECK(get(stream)==-1 && eof(stream) && !error(stream));
    CHECK(tell(stream)==603);
    using Lseek=int64_t (__attribute__((ms_abi)) *)(int,int64_t,int);
    auto lseek=reinterpret_cast<Lseek>(code+0xfa8);
    CHECK(Process::WinAPI::resolve_export("MSVCRT.dll","_lseeki64",0x50000000,&addr));
    CHECK(addr==0x50000000+Process::WinAPI::CRT_LSEEKI64_OFFSET);
    CHECK(!Process::WinAPI::resolve_export("KERNEL32.dll","_lseeki64",0x50000000,&addr));
    CHECK(!Process::WinAPI::resolve_export("UCRTBASE.dll","_lseeki64",0x50000000,&addr));
    CHECK(lseek(fileno(stream),12,0)==12);
    CHECK(lseek(fileno(stream),3,1)==15);
    CHECK(lseek(fileno(stream),-1,2)==602);
    CHECK(lseek(fileno(stream),INT64_C(0xfffffffe),0)==INT64_C(0xfffffffe));
    CHECK(lseek(fileno(stream),-INT64_C(0x80000000)-1,1)==INT64_C(0x7ffffffd));
    CHECK(lseek(fileno(stream),INT64_C(0xffffffff),0)==-1);
    CHECK(lseek(fileno(stream),0,1)==INT64_C(0x7ffffffd));
    CHECK(lseek(fileno(stream),602,0)==602);
    CHECK(lseek(fileno(stream),INT64_MAX,0)==-1);
    CHECK(lseek(fileno(stream),INT64_MIN,0)==-1);
    CHECK(lseek(fileno(stream),0,99)==-1);
    CHECK(lseek(-1,0,0)==-1);
    CHECK(lseek(fileno(stream),0,1)==602);
    CHECK(lseek(fileno(stream),0,2)==603);

    using GetPos=int (__attribute__((ms_abi)) *)(void*,int64_t*);
    using SetPos=int (__attribute__((ms_abi)) *)(void*,const int64_t*);
    auto getpos=reinterpret_cast<GetPos>(code+0xc50);
    auto setpos=reinterpret_cast<SetPos>(code+0xdf0);
    int64_t saved=-1;
    CHECK(getpos(stream,&saved)==0 && saved==603);
    CHECK(getpos(stream,nullptr)!=0 && setpos(stream,nullptr)!=0);
    int64_t invalid=-1;
    CHECK(setpos(stream,&invalid)!=0 && tell(stream)==603);
    invalid=INT64_C(0x80000000);
    CHECK(setpos(stream,&invalid)!=0 && tell(stream)==603);
    CHECK(push('Z',stream)=='Z' && !eof(stream) && tell(stream)==602);
    CHECK(push('Q',stream)==-1);
    CHECK(getpos(stream,&saved)==0 && saved==602);
    CHECK(get(stream)=='Z');
    CHECK(setpos(stream,&saved)==0 && get(stream)=='\n');
    CHECK(push('Z',stream)=='Z');
    CHECK(get(stream)=='Z');
    CHECK(push('Q',stream)=='Q');
    CHECK(read(output,1,1,stream)==1 && output[0]=='Q');
    CHECK(seek(stream,600,0)==0);
    char tail[4]{};
    CHECK(gets(tail,3,stream)==tail && !std::strcmp(tail,"X!"));
    CHECK(gets(tail,3,stream)==tail && !std::strcmp(tail,"\n"));
    CHECK(push('P',stream)=='P');
    CHECK(seek(stream,0,1)==0 && tell(stream)==602);
    CHECK(get(stream)=='\n');
    rewind_file(stream);
    char line[32]{};
    CHECK(gets(line,sizeof(line),stream)==line);
    CHECK(line[0]==data[0]);
    rewind_file(stream);
    CHECK(seek(stream,-7,2)==0 && !eof(stream) && tell(stream)==596);
    CHECK(read(output,1,4,stream)==4 && !std::memcmp(output,data+596,4));
    CHECK(seek(stream,-1,0)==-1);
    rewind_file(stream); CHECK(tell(stream)==0 && !eof(stream) && !error(stream));
    CHECK(seek(stream,12,0)==0 && tell(stream)==12);
    CHECK(seek(stream,3,1)==0 && tell(stream)==15);
    CHECK(seek(stream,0,99)==-1);
    fail_io=true;
    CHECK(read(output,1,1,stream)==0 && error(stream));
    fail_io=false;
    clear(stream); CHECK(!eof(stream) && !error(stream));
    CHECK(push('P',stream)=='P');
    CHECK(close(stream)==0);
    CHECK(flush(stream)==-1);
    stream=open("/TEST.TXT","r"); CHECK(stream);
    CHECK(get(stream)==static_cast<unsigned char>(data[0]));
    CHECK(close(stream)==0);
    CHECK(read(output,1,1,stream)==0);
    CHECK(!open("/TEST.TXT","r++") && !open("/TEST.TXT","wbb") && !open("/TEST.TXT","at"));
    stream=open("/TEST.TXT","a+b"); CHECK(stream);
    CHECK(tell(stream)==0);
    CHECK(seek(stream,0,0)==0 && put('A',stream)=='A');
    CHECK(tell(stream)==604);
    CHECK(seek(stream,0,0)==0 && put('B',stream)=='B');
    CHECK(tell(stream)==605);
    CHECK(seek(stream,-2,2)==0 && get(stream)=='A' && get(stream)=='B');
    CHECK(close(stream)==0);
    stream=open("/TEST.TXT","ab"); CHECK(stream && tell(stream)==605);
    CHECK(close(stream)==0);
    stream=open("/TEST.TXT","r+b"); CHECK(stream);
    CHECK(seek(stream,0,0)==0 && put('R',stream)=='R');
    rewind_file(stream); CHECK(get(stream)=='R');
    CHECK(close(stream)==0);
    stream=open("/TEST.TXT","wb+"); CHECK(stream && tell(stream)==0);
    CHECK(put('W',stream)=='W'); rewind_file(stream); CHECK(get(stream)=='W');
    CHECK(close(stream)==0);
#ifdef _WIN32
    CHECK(VirtualFree(mem,0,MEM_RELEASE)!=0);
#else
    CHECK(munmap(mem,8192)==0);
#endif
    std::puts("PASS: Win64 file streams, mode validation, chunking, overflow, EOF and stale slots");
}
