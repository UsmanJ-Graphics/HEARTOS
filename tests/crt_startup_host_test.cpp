#include "kernel/process/winapi_compat.hpp"
#include "kernel/process/pe64.hpp"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <initializer_list>
#if defined(HEARTOS_NATIVE_CRT_TEST)
#include <sys/mman.h>
#endif

using namespace Process::WinAPI;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

template<class T> T read(const uint8_t* p, size_t offset)
{
    T out{}; std::memcpy(&out, p + offset, sizeof(out)); return out;
}
static void verify(const char* cmd, const char* const* expected, size_t count)
{
    constexpr uint64_t base = 0x140009000ULL;
    uint8_t data[STUB_PAGE_SIZE+1]{};
    data[STUB_PAGE_SIZE] = 0x7b;
    CHECK(build_crt_state_page(data, STUB_PAGE_SIZE,
          reinterpret_cast<const uint8_t*>(cmd), std::strlen(cmd)+1, base));
    CHECK(data[STUB_PAGE_SIZE] == 0x7b);
    CHECK(read<uint32_t>(data, 0) == 0 && read<uint32_t>(data, 4) == 0);
    CHECK(read<uint32_t>(data, 8) == 0x4000 && read<uint32_t>(data, 12) == 1);
    CHECK(read<uint64_t>(data, 16) == base + CRT_CMD);
    CHECK(read<uint64_t>(data, 24) == base + CRT_ENV);
    CHECK(read<uint64_t>(data, CRT_ENV) == 0);
    CHECK(!std::strcmp(reinterpret_cast<const char*>(data+CRT_CMD),cmd));
    CHECK(read<uint32_t>(data, CRT_ARGC) == count);
    for (size_t i=0;i<count;++i)
    {
        const auto ptr=read<uint64_t>(data, CRT_ARGV + 8*i);
        CHECK(ptr >= base+CRT_ARGS && ptr < base+STUB_PAGE_SIZE);
        CHECK(!std::strcmp(reinterpret_cast<const char*>(data+ptr-base),expected[i]));
    }
    CHECK(read<uint64_t>(data, CRT_ARGV + 8*count) == 0);
}

int main()
{
    const char* const a[]={"C:\\my app.exe","alpha","two words","","a\"b","c\\","x\"y"};
    verify(R"("C:\my app.exe" alpha "two words" "" a\"b "c\\" "x""y")",a,7);
    const char* const b[]={"C:\\test.exe"};
    verify(R"(C:\test.exe)",b,1);
    const char* const c[]={"a","b c","d"};
    verify(R"(a  b" "c    d  )",c,3);
    uint8_t data[STUB_PAGE_SIZE+1]{};
    uint8_t maxline[COMMAND_LINE_MAX_CHARS+1]{};
    for (size_t i=0;i<COMMAND_LINE_MAX_CHARS;i++) maxline[i]=(i%2)?' ':'x';
    CHECK(build_crt_state_page(data,STUB_PAGE_SIZE,maxline,sizeof(maxline),0x10000));
    CHECK(read<uint32_t>(data,CRT_ARGC)==160);
    maxline[COMMAND_LINE_MAX_CHARS]='x';
    CHECK(!build_crt_state_page(data,STUB_PAGE_SIZE,maxline,sizeof(maxline),0x10000));
    CHECK(!build_crt_state_page(data,STUB_PAGE_SIZE,maxline,1,0x10000));
    CHECK(!build_crt_state_page(data,STUB_PAGE_SIZE-1,maxline,sizeof(maxline),0x10000));
    CHECK(!build_crt_state_page(data,STUB_PAGE_SIZE,maxline,sizeof(maxline),UINT64_MAX-4095));
    uint8_t code[STUB_PAGE_SIZE+1]{}; code[STUB_PAGE_SIZE]=0x42;
    CHECK(build_crt_code_page(code,STUB_PAGE_SIZE) && code[STUB_PAGE_SIZE]==0x42);
    CHECK(!build_crt_code_page(code,STUB_PAGE_SIZE-1));
    // The extension's RIP-relative references must stay in its own state page.
    for (size_t i : {size_t(0),size_t(0x10),size_t(0x43),size_t(0x64)})
    {
        const int64_t target = int64_t(i)+7+read<int32_t>(code,i+3);
        CHECK(target == -4096 + (i==0x10 ? 4 : 0));
    }
    struct E { const char* name; uint32_t offset; } exports[] = {
        {"_errno",CRT_ERRNO_OFFSET},{"__doserrno",CRT_DOSERRNO_OFFSET},
        {"__getmainargs",CRT_GETMAINARGS_OFFSET},{"_acmdln",CRT_ACMDLN_OFFSET},
        {"__initenv",CRT_INITENV_OFFSET},{"_fmode",CRT_FMODE_OFFSET},
        {"__mb_cur_max",CRT_MB_CUR_MAX_OFFSET},{"getenv",CRT_GETENV_OFFSET}};
    for (auto e:exports)
    {
        uint64_t address=0;
        Process::PE64::ImportModule module{}; Process::PE64::Import imp{};
        std::strcpy(module.name,"MSVCRT.dll"); std::strcpy(imp.name,e.name);
        CHECK(resolve_import(module,imp,0x140003000,&address));
        CHECK(address==0x140003000ULL+e.offset);
        CHECK(resolve_export("MSVCRT.dll",e.name,0x140003000,&address));
        CHECK(address==0x140003000ULL+e.offset);
        CHECK(!resolve_export("KERNEL32.dll",e.name,0x140003000,&address));
        CHECK(!resolve_export("UCRTBASE.dll",e.name,0x140003000,&address));
        CHECK(!resolve_export("MSVCRT.dll",e.name,UINT64_MAX-4095,&address));
    }
    std::puts("PASS: CRT startup arguments, bounds, data exports and extension layout");
#if defined(HEARTOS_NATIVE_CRT_TEST)
    using GetInt = int* (__attribute__((ms_abi)) *)();
    using GetArgs = int (__attribute__((ms_abi)) *)(int*,char***,char***,int,int*);
    auto make = []() {
        auto p=static_cast<uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));
        CHECK(p!=MAP_FAILED);
        const char cmd[] = R"(C:\test.exe alpha "two words" "")";
        CHECK(build_crt_state_page(p,4096,reinterpret_cast<const uint8_t*>(cmd),sizeof(cmd),reinterpret_cast<uintptr_t>(p)));
        CHECK(build_crt_code_page(p+4096,4096));
        CHECK(mprotect(p+4096,4096,PROT_READ|PROT_EXEC)==0);
        return p;
    };
    auto p=make(); auto q=make();
    auto err=reinterpret_cast<GetInt>(p+4096), dos=reinterpret_cast<GetInt>(p+4096+0x10);
    auto err2=reinterpret_cast<GetInt>(q+4096), dos2=reinterpret_cast<GetInt>(q+4096+0x10);
    CHECK(err()==reinterpret_cast<int*>(p) && dos()==reinterpret_cast<int*>(p+4));
    *err()=17; *dos()=51;
    using GetEnv = char* (__attribute__((ms_abi)) *)(const char*);
    auto getenv_empty = reinterpret_cast<GetEnv>(p+4096+CRT_GETENV_OFFSET-CRT_CODE_OFFSET);
    CHECK(getenv_empty("PATH")==nullptr && getenv_empty("TEMP")==nullptr && getenv_empty("")==nullptr);
    CHECK(*err()==17 && *dos()==51); CHECK(*err2()==0 && *dos2()==0);
    auto args=reinterpret_cast<GetArgs>(p+4096+0x20);
    int argc=-1, mode=0; char** argv=nullptr; char** env=nullptr;
    CHECK(args(&argc,&argv,&env,0,&mode)==0 && argc==4 && argv && env);
    CHECK(!strcmp(argv[0],"C:\\test.exe") && !strcmp(argv[1],"alpha") && !strcmp(argv[2],"two words") && !strcmp(argv[3],"") && !argv[4] && !env[0]);
    CHECK(*err()==17 && *dos()==51);
    argc=99; auto saved=argv; mode=1;
    CHECK(args(&argc,&argv,&env,0,&mode)==-1 && argc==99 && argv==saved && *err()==22);
    mode=0; CHECK(args(&argc,&argv,&env,1,&mode)==-1 && argc==99);
    CHECK(args(nullptr,&argv,&env,0,&mode)==-1 && args(&argc,nullptr,&env,0,&mode)==-1 && args(&argc,&argv,nullptr,0,&mode)==-1 && args(&argc,&argv,&env,0,nullptr)==-1);
    CHECK(*dos()==51 && *err2()==0 && *dos2()==0);
    munmap(p,8192);munmap(q,8192);
    std::puts("PASS: native synthetic CRT startup, errno isolation, unsupported modes and null output checks");
#endif
}
