#include "kernel/process/crt_input.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "include/heartos_syscall.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#ifdef HEARTOS_NATIVE_CRT_TEST
#include <sys/mman.h>
#endif
using namespace Process::WinAPI;
#define CHECK(x) do { if(!(x)){std::fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);std::exit(1);} }while(0)
static std::vector<uint16_t> keys;
static size_t pos=0, calls=0;
static bool wait_first=false;
static bool writable(uint64_t dest,size_t len){return dest>=4096 && dest<=UINT64_MAX-(len-1);}
static bool next(uint16_t& key,bool wait){++calls;if(wait)wait_first=true;if(pos==keys.size())return false;key=keys[pos++];return true;}
static bool copy(uint64_t dest,const void* src,size_t len){std::memcpy(reinterpret_cast<void*>(dest),src,len);return true;}
static int64_t __attribute__((ms_abi)) mock_read(uint64_t fd,uint64_t dest,uint64_t count){return crt_console_read(fd,dest,count,writable,next,copy);}
static void reset(std::initializer_list<uint16_t> list){keys=list;pos=calls=0;wait_first=false;}
int main(){
    char dst[256];std::memset(dst,'Z',sizeof(dst));const auto ptr=reinterpret_cast<uintptr_t>(dst);
    reset({0x100,0,'a','b','\n','c'});
    CHECK(mock_read(1,ptr,1)==-9 && !calls);
    CHECK(mock_read(0,ptr,257)==-22 && !calls);
    CHECK(mock_read(0,0,1)==-14 && !calls);
    CHECK(mock_read(0,UINT64_MAX,2)==-14 && !calls);
    CHECK(mock_read(0,0,0)==0 && !calls);
    CHECK(mock_read(0,ptr,4)==3 && wait_first && pos==5 && !std::memcmp(dst,"ab\nZ",4));
    CHECK(mock_read(0,ptr,4)==1 && pos==6 && dst[0]=='c' && dst[1]=='b');
    CHECK(mock_read(0,ptr,1)==-5);
    reset({0xff});CHECK(mock_read(0,ptr,1)==1 && static_cast<unsigned char>(dst[0])==255);
    reset({'x'});CHECK(crt_console_read(0,ptr,1,[](uint64_t,size_t){return false;},next,copy)==-14 && pos==0);
    CHECK(crt_console_read(0,ptr,1,writable,next,[](uint64_t,const void*,size_t){return false;})==-14 && pos==1);
    uint8_t code[4097]{};code[4096]=42;CHECK(build_crt_code_page(code,4096)&&code[4096]==42);
    CHECK(code[CRT_INPUT_THUNK]==0xb8 && code[CRT_INPUT_THUNK+1]==HEARTOS_SYSCALL_CRT_CONSOLE_READ && code[CRT_INPUT_THUNK+5]==0xcd);
    const char* names[]={"_read","getc","ungetc"};uint32_t offsets[]={CRT_READ_OFFSET,CRT_FILE_GETC_OFFSET,CRT_FILE_UNGETC_OFFSET};
    for(unsigned i=0;i<3;++i){uint64_t a=0;CHECK(resolve_export("MSVCRT.dll",names[i],0x10000,&a)&&a==0x10000+offsets[i]);CHECK(!resolve_export("KERNEL32.dll",names[i],0x10000,&a));CHECK(!resolve_export("UCRTBASE.dll",names[i],0x10000,&a));}
    std::puts("PASS: raw stdin bounds, preflight, short reads, special keys, newline, copy failures and exports");
#ifdef HEARTOS_NATIVE_CRT_TEST
    auto make=[](){auto p=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));CHECK(p!=MAP_FAILED);
        const char cmd[]="C:\\cintest.exe";CHECK(build_crt_state_page(p,4096,reinterpret_cast<const uint8_t*>(cmd),sizeof(cmd),reinterpret_cast<uintptr_t>(p)));CHECK(build_crt_code_page(p+4096,4096));
        auto thunk=p+4096+CRT_INPUT_THUNK;thunk[0]=0x48;thunk[1]=0xb8;uintptr_t target=reinterpret_cast<uintptr_t>(&mock_read);std::memcpy(thunk+2,&target,8);thunk[10]=0xff;thunk[11]=0xe0;
        CHECK(mprotect(p+4096,4096,PROT_READ|PROT_EXEC)==0);return p;};
    auto p=make(),q=make();auto addr=[](uint8_t* base,uint32_t off){return base+4096+off-CRT_CODE_OFFSET;};
    using Read=int (__attribute__((ms_abi)) *)(int,void*,unsigned);
    using Get=int (__attribute__((ms_abi)) *)(void*);
    using Push=int (__attribute__((ms_abi)) *)(int,void*);
    auto read=reinterpret_cast<Read>(addr(p,CRT_READ_OFFSET));auto get=reinterpret_cast<Get>(addr(p,CRT_GETC_OFFSET));auto push=reinterpret_cast<Push>(addr(p,CRT_UNGETC_OFFSET));
    auto get2=reinterpret_cast<Get>(addr(q,CRT_GETC_OFFSET));auto in=p+CRT_IOB, in2=q+CRT_IOB;
    reset({'a','b','\n'});CHECK(read(0,dst,1)==1&&dst[0]=='a');CHECK(get(nullptr)==-1&&p[0]==9);CHECK(push('x',in+48)==-1&&p[0]==9);
    CHECK(read(0,nullptr,1)==-1&&p[0]==14&&pos==1);
    p[0]=17;p[4]=51;in[24]|=16;
    CHECK(push(-1,in)==-1&&push(0,in)==0&&!(in[24]&16)&&push('x',in)==-1);
    CHECK(get2(in2)=='b'&&get(in)==0&&get(in)=='\n');
    CHECK(push(255,in)==255&&get(in)==255&&p[0]==17&&p[4]==51);
    CHECK(read(0,nullptr,0)==0);CHECK(get(in)==-1&&(in[24]&32)&&p[0]==5&&p[4]==31);
    munmap(p,8192);munmap(q,8192);std::puts("PASS: native Win64 read/getc/ungetc, private pushback and errno");
#endif
}
