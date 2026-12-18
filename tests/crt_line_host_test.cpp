#include "kernel/process/crt_input.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "include/heartos_syscall.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#ifdef HEARTOS_NATIVE_CRT_TEST
#include <sys/mman.h>
#endif
using namespace Process::WinAPI;
#define CHECK(x) do { if(!(x)){std::fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);std::exit(1);} }while(0)
static std::vector<uint16_t> keys;
static size_t pos;
static std::string echoed;
static bool writable(uint64_t ptr,size_t n){return ptr>=4096 && ptr<=UINT64_MAX-(n-1);}
static bool next(uint16_t& key,bool wait){CHECK(wait);if(pos==keys.size())return false;key=keys[pos++];return true;}
static bool copy(uint64_t ptr,const void* from,size_t n){std::memcpy(reinterpret_cast<void*>(ptr),from,n);return true;}
static void echo(char c){echoed+=c;}
static void reset(std::initializer_list<uint16_t> list){keys=list;pos=0;echoed.clear();}
static CookedLine state;
static int64_t __attribute__((ms_abi)) mock(uint64_t ptr,uint64_t n,uint64_t push){return crt_console_fgets(state,ptr,n,push,writable,next,copy,echo);}
int main(){
    char dst[256];std::memset(dst,'Z',sizeof(dst));auto ptr=reinterpret_cast<uintptr_t>(dst);
    reset({'\b','H','e','x','\b','l','l','o',' ','O','S',0x100,'\n','2','0','\n'});
    CHECK(mock(ptr,0,0)==-22 && mock(ptr,257,0)==-22 && mock(ptr,3,257)==-22 && !pos);
    CHECK(mock(0,3,0)==-14 && mock(UINT64_MAX,3,0)==-14 && !pos);
    CHECK(mock(ptr,1,0)==0 && dst[0]==0 && !pos);
    CHECK(mock(ptr,4,0)==3 && !std::strcmp(dst,"Hel") && pos==13);
    CHECK(echoed=="Hex\b \bllo OS\r\n");
    CookedLine other{};
    CHECK(crt_console_fgets(other,ptr,16,0,writable,next,copy,echo)==3 && !std::strcmp(dst,"20\n"));
    CHECK(crt_console_pending_read(state,ptr,2,writable,copy)==2 && !std::memcmp(dst,"lo",2));
    CHECK(mock(ptr,16,0)==4 && !std::strcmp(dst," OS\n"));
    reset({'a','b','\n'});CHECK(mock(ptr,2,'x'+1)==1 && !std::strcmp(dst,"x") && !pos);
    CHECK(mock(ptr,8,'\n'+1)==1 && !std::strcmp(dst,"\n") && !pos);
    CHECK(mock(ptr,8,'x'+1)==4 && !std::strcmp(dst,"xab\n"));
    reset({'a','\n'});CHECK(crt_console_fgets(state,ptr,8,0,writable,next,[](uint64_t,const void*,size_t){return false;},echo)==-14 && pos==2);
    CHECK(mock(ptr,8,0)==2 && !std::strcmp(dst,"a\n") && pos==2);
    keys.assign(400,'q');keys.push_back('\b');keys.push_back('r');keys.push_back('\n');pos=0;echoed.clear();
    CHECK(mock(ptr,256,0)==255 && dst[253]=='r' && dst[254]=='\n' && dst[255]==0 && pos==403);
    reset({'\n'});CHECK(mock(ptr,8,0)==1 && !std::strcmp(dst,"\n"));
    reset({});CHECK(mock(ptr,8,0)==-5);
    uint8_t code[4097]{};code[4096]=42;CHECK(build_crt_code_page(code,4096)&&code[4096]==42);
    CHECK(code[CRT_LINE_THUNK]==0xb8 && code[CRT_LINE_THUNK+1]==HEARTOS_SYSCALL_CRT_CONSOLE_FGETS && code[CRT_LINE_THUNK+5]==0xcd);
    uint64_t addr=0;CHECK(resolve_export("MSVCRT.dll","fgets",0x10000,&addr)&&addr==0x10000+CRT_FILE_FGETS_OFFSET);
    CHECK(!resolve_export("KERNEL32.dll","fgets",0x10000,&addr));CHECK(!resolve_export("UCRTBASE.dll","fgets",0x10000,&addr));
    std::puts("PASS: cooked line editing, echo, partial reads, process isolation, pushback, overflow, errors and export layout");
#ifdef HEARTOS_NATIVE_CRT_TEST
    auto p=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));CHECK(p!=MAP_FAILED);
    const char cmd[]="C:\\linetest.exe";CHECK(build_crt_state_page(p,4096,reinterpret_cast<const uint8_t*>(cmd),sizeof(cmd),reinterpret_cast<uintptr_t>(p)));CHECK(build_crt_code_page(p+4096,4096));
    auto thunk=p+4096+CRT_LINE_THUNK;thunk[0]=0x48;thunk[1]=0xb8;uintptr_t target=reinterpret_cast<uintptr_t>(&mock);std::memcpy(thunk+2,&target,8);thunk[10]=0xff;thunk[11]=0xe0;
    CHECK(mprotect(p+4096,4096,PROT_READ|PROT_EXEC)==0);
    using Fgets=char* (__attribute__((ms_abi)) *)(char*,int,void*);
    using Push=int (__attribute__((ms_abi)) *)(int,void*);
    auto read=reinterpret_cast<Fgets>(p+4096+CRT_FGETS_OFFSET-CRT_CODE_OFFSET);
    auto push=reinterpret_cast<Push>(p+4096+CRT_UNGETC_OFFSET-CRT_CODE_OFFSET);
    auto in=p+CRT_IOB;
    reset({'a','b','\n'});CHECK(read(dst,8,nullptr)==nullptr&&p[0]==9&&!pos);
    CHECK(read(nullptr,8,in)==nullptr&&p[0]==14&&!pos);
    CHECK(read(dst,-1,in)==nullptr&&p[0]==22&&!pos);
    p[0]=17;p[4]=51;CHECK(push('x',in)=='x');CHECK(read(dst,1,in)==dst&&!dst[0]&&!pos);
    CHECK(read(dst,2,in)==dst&&!std::strcmp(dst,"x")&&!pos);
    CHECK(read(dst,8,in)==dst&&!std::strcmp(dst,"ab\n")&&p[0]==17&&p[4]==51);
    CHECK(push('\n',in)=='\n');CHECK(read(dst,8,in)==dst&&!std::strcmp(dst,"\n"));
    munmap(p,8192);std::puts("PASS: native Win64 fgets, return pointer, private pushback and errno");
#endif
}
