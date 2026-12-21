#include "kernel/process/pe64.hpp"
#include "kernel/process/win64_phase19.hpp"
#include "kernel/process/winapi_compat.hpp"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

#ifdef _WIN32
extern "C" {
__declspec(dllimport) void* __stdcall VirtualAlloc(void*, size_t, uint32_t, uint32_t);
__declspec(dllimport) int   __stdcall VirtualProtect(void*, size_t, uint32_t, uint32_t*);
__declspec(dllimport) int   __stdcall VirtualFree(void*, size_t, uint32_t);
}
static void* alloc_pages(size_t nbytes) {
    return VirtualAlloc(nullptr, nbytes, 0x3000u, 0x04u);
}
static bool make_rx(void* p, size_t nbytes) {
    uint32_t oldp = 0;
    return VirtualProtect(p, nbytes, 0x20u, &oldp) != 0;
}
static void free_pages(void* p, size_t) { VirtualFree(p, 0, 0x8000u); }
#else
#include <sys/mman.h>
static void* alloc_pages(size_t nbytes) {
    void* p = mmap(nullptr, nbytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? nullptr : p;
}
static bool make_rx(void* p, size_t nbytes) { return mprotect(p, nbytes, PROT_READ | PROT_EXEC) == 0; }
static void free_pages(void* p, size_t nbytes) { munmap(p, nbytes); }
#endif

static uint64_t g_last_sys_num = 0;
static uint64_t g_last_sys_a1 = 0, g_last_sys_a2 = 0, g_last_sys_a3 = 0, g_last_sys_a4 = 0;
static uint64_t g_last_sys_bundle[5]{};
static uint64_t g_mock_filetime = 134424270451230000ULL;
static int64_t g_mock_sys_ret = 0;

static uint64_t __attribute__((ms_abi)) native_syscall_hook(
    uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t num)
{
    g_last_sys_a1 = a1;
    g_last_sys_a2 = a2;
    g_last_sys_a3 = a3;
    g_last_sys_a4 = a4;
    g_last_sys_num = num;
    if (num == 80 && a1 && g_mock_sys_ret == 0) {
        std::memcpy(reinterpret_cast<void*>(a1), &g_mock_filetime, 8);
        return 0;
    }
    if (num == 118 && a3 == 1 && a4) {
        /* Copy the caller's stack argument bundle while the stub frame is live. */
        std::memcpy(g_last_sys_bundle, reinterpret_cast<const void*>(a4), sizeof(g_last_sys_bundle));
    }
    return static_cast<uint64_t>(g_mock_sys_ret);
}

struct Timeb64 {
    int64_t time;
    uint16_t millitm;
    int16_t timezone;
    int16_t dstflag;
    int16_t pad;
};
struct Tm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};

static void write_le_u16(uint8_t* p, uint16_t v) { p[0] = v & 0xFF; p[1] = v >> 8; }
static void write_le_u32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF; p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
static void write_le_u64(uint8_t* p, uint64_t v) {
    write_le_u32(p, uint32_t(v)); write_le_u32(p + 4, uint32_t(v >> 32));
}

static void test_export_parity()
{
    struct Exp { const char* mod; const char* name; uint32_t off; };
    const Exp exps[] = {
        {"MSVCRT.dll", "__dllonexit", Process::WinAPI::P19_DLLONEXIT_OFFSET},
        {"MSVCRT.dll", "__pioinfo", Process::WinAPI::P19_PIOINFO_OFFSET},
        {"MSVCRT.dll", "_ftime", Process::WinAPI::P19_FTIME_OFFSET},
        {"MSVCRT.dll", "strftime", Process::WinAPI::P19_STRFTIME_OFFSET},
        {"MSVCRT.dll", "wcsftime", Process::WinAPI::P19_WCSFTIME_OFFSET},
        {"MSVCRT.dll", "getwc", Process::WinAPI::P19_GETWC_OFFSET},
        {"MSVCRT.dll", "putwc", Process::WinAPI::P19_PUTWC_OFFSET},
        {"MSVCRT.dll", "ungetwc", Process::WinAPI::P19_UNGETWC_OFFSET},
        {"KERNEL32.dll", "LoadLibraryA", Process::WinAPI::P19_LOAD_LIBRARY_A_OFFSET},
        {"KERNEL32.dll", "LoadLibraryW", Process::WinAPI::P19_LOAD_LIBRARY_W_OFFSET},
        {"KERNEL32.dll", "LoadLibraryExA", Process::WinAPI::P19_LOAD_LIBRARY_EX_A_OFFSET},
        {"KERNEL32.dll", "LoadLibraryExW", Process::WinAPI::P19_LOAD_LIBRARY_EX_W_OFFSET},
        {"KERNEL32.dll", "FreeLibrary", Process::WinAPI::P19_FREE_LIBRARY_OFFSET},
        {"KERNEL32.dll", "GetModuleHandleExA", Process::WinAPI::P19_GMHE_A_OFFSET},
        {"KERNEL32.dll", "GetModuleHandleExW", Process::WinAPI::P19_GMHE_W_OFFSET},
        {"KERNEL32.dll", "DisableThreadLibraryCalls", Process::WinAPI::P19_DISABLE_TLC_OFFSET},
        {"KERNEL32.dll", "CreateFileMappingA", Process::WinAPI::P19_CREATE_FM_A_OFFSET},
        {"KERNEL32.dll", "CreateFileMappingW", Process::WinAPI::P19_CREATE_FM_W_OFFSET},
        {"KERNEL32.dll", "OpenFileMappingA", Process::WinAPI::P19_OPEN_FM_A_OFFSET},
        {"KERNEL32.dll", "OpenFileMappingW", Process::WinAPI::P19_OPEN_FM_W_OFFSET},
        {"KERNEL32.dll", "MapViewOfFile", Process::WinAPI::P19_MAP_VIEW_OFFSET},
        {"KERNEL32.dll", "MapViewOfFileEx", Process::WinAPI::P19_MAP_VIEW_EX_OFFSET},
        {"KERNEL32.dll", "UnmapViewOfFile", Process::WinAPI::P19_UNMAP_VIEW_OFFSET},
        {"KERNEL32.dll", "FlushViewOfFile", Process::WinAPI::P19_FLUSH_VIEW_OFFSET},
        {"KERNEL32.dll", "GetOverlappedResult", Process::WinAPI::P19_GET_OVERLAPPED_OFFSET},
        {"KERNEL32.dll", "CancelIo", Process::WinAPI::P19_CANCEL_IO_OFFSET},
        {"KERNEL32.dll", "CancelIoEx", Process::WinAPI::P19_CANCEL_IO_EX_OFFSET},
        {"ADVAPI32.dll", "RegOpenKeyExA", Process::WinAPI::P19_REG_OPEN_A_OFFSET},
        {"ADVAPI32.dll", "RegCreateKeyExA", Process::WinAPI::P19_REG_CREATE_A_OFFSET},
        {"ADVAPI32.dll", "RegQueryValueExA", Process::WinAPI::P19_REG_QUERY_A_OFFSET},
        {"ADVAPI32.dll", "RegSetValueExA", Process::WinAPI::P19_REG_SET_A_OFFSET},
        {"ADVAPI32.dll", "RegDeleteValueA", Process::WinAPI::P19_REG_DELETE_A_OFFSET},
        {"ADVAPI32.dll", "RegCloseKey", Process::WinAPI::P19_REG_CLOSE_OFFSET},
        {"ADVAPI32.dll", "RegEnumKeyExA", Process::WinAPI::P19_REG_ENUM_KEY_A_OFFSET},
        {"ADVAPI32.dll", "RegEnumValueA", Process::WinAPI::P19_REG_ENUM_VAL_A_OFFSET},
    };
    const uint64_t stub_base = 0x140003000ULL;
    for (const auto& e : exps) {
        Process::PE64::ImportModule mod{};
        Process::PE64::Import imp{};
        std::strcpy(mod.name, e.mod);
        std::strcpy(imp.name, e.name);
        uint64_t a1 = 0, a2 = 0;
        assert(Process::WinAPI::resolve_import(mod, imp, stub_base, &a1));
        assert(Process::WinAPI::resolve_export(e.mod, e.name, stub_base, &a2));
        assert(a1 == a2);
        assert(a1 == stub_base + e.off);
    }
    /* Negative checks: wrong DLL rejected. */
    uint64_t bad = 0;
    assert(!Process::WinAPI::resolve_export("KERNEL32.dll", "strftime", stub_base, &bad));
    assert(!Process::WinAPI::resolve_export("KERNEL32.dll", "RegOpenKeyExA", stub_base, &bad));
    assert(!Process::WinAPI::resolve_export("MSVCRT.dll", "LoadLibraryA", stub_base, &bad));
    std::cout << "PASS: Phase 19 export parity (35 exports + wrong-module rejections)\n";
}

static void test_export_dir_and_dll_inspect()
{
    /* Minimal synthetic PE32+ DLL with Export Directory (named + ordinal + forwarded). */
    std::vector<uint8_t> pe(4096, 0);
    pe[0] = 'M'; pe[1] = 'Z';
    write_le_u32(&pe[0x3C], 0x40);
    std::memcpy(&pe[0x40], "PE\0\0", 4);
    write_le_u16(&pe[0x44], 0x8664); /* AMD64 */
    write_le_u16(&pe[0x46], 2);      /* 2 sections */
    write_le_u16(&pe[0x54], 240);    /* opt size */
    write_le_u16(&pe[0x56], 0x2002); /* EXEC | DLL */
    size_t opt = 0x58;
    write_le_u16(&pe[opt + 0], 0x20B);
    write_le_u32(&pe[opt + 16], 0x1000);       /* entry RVA */
    write_le_u64(&pe[opt + 24], 0x180000000ULL);
    write_le_u32(&pe[opt + 32], 0x1000);       /* sect align */
    write_le_u32(&pe[opt + 36], 0x200);        /* file align */
    write_le_u32(&pe[opt + 56], 0x3000);       /* SizeOfImage */
    write_le_u32(&pe[opt + 60], 0x200);        /* headers size */
    write_le_u32(&pe[opt + 108], 16);
    write_le_u32(&pe[opt + 112 + 0], 0x2000);  /* Export Dir RVA */
    write_le_u32(&pe[opt + 112 + 4], 0x100);   /* Export Dir Size */

    size_t sec = opt + 240;
    std::memcpy(&pe[sec], ".text", 5);
    write_le_u32(&pe[sec + 8], 0x100); write_le_u32(&pe[sec + 12], 0x1000);
    write_le_u32(&pe[sec + 16], 0x200); write_le_u32(&pe[sec + 20], 0x200);
    write_le_u32(&pe[sec + 36], 0x60000020);
    std::memcpy(&pe[sec + 40], ".rdata", 6);
    write_le_u32(&pe[sec + 48], 0x200); write_le_u32(&pe[sec + 52], 0x2000);
    write_le_u32(&pe[sec + 56], 0x200); write_le_u32(&pe[sec + 60], 0x400);
    write_le_u32(&pe[sec + 76], 0x40000040);

    /* Export dir in file @ 0x400 -> RVA 0x2000 */
    uint8_t* exp = &pe[0x400];
    write_le_u32(exp + 16, 10);     /* Base = 10 */
    write_le_u32(exp + 20, 2);      /* NumberOfFunctions = 2 */
    write_le_u32(exp + 24, 2);      /* NumberOfNames = 2 */
    write_le_u32(exp + 28, 0x2030); /* AddressOfFunctions */
    write_le_u32(exp + 32, 0x2038); /* AddressOfNames */
    write_le_u32(exp + 36, 0x2040); /* AddressOfNameOrdinals */
    write_le_u32(exp + 0x30, 0x1020); /* func[0] = code RVA 0x1020 (ord 10) */
    write_le_u32(exp + 0x34, 0x2060); /* func[1] = forwarder string (ord 11) */
    write_le_u32(exp + 0x38, 0x2050); /* name[0] = "AddOne" */
    write_le_u32(exp + 0x3C, 0x2058); /* name[1] = "FwdFn" */
    write_le_u16(exp + 0x40, 0);
    write_le_u16(exp + 0x42, 1);
    std::strcpy(reinterpret_cast<char*>(exp + 0x50), "AddOne");
    std::strcpy(reinterpret_cast<char*>(exp + 0x58), "FwdFn");
    std::strcpy(reinterpret_cast<char*>(exp + 0x60), "KERNEL32.GetTickCount");

    Process::PE64::ImagePlan plan{};
    assert(!Process::PE64::inspect(pe.data(), pe.size(), &plan, nullptr, false, false)); /* EXE mode rejects DLL */
    assert(Process::PE64::inspect(pe.data(), pe.size(), &plan, nullptr, false, true));
    assert(plan.is_dll && plan.export_rva == 0x2000 && plan.export_size == 0x100);

    std::vector<uint8_t> mapped(plan.image_size, 0);
    assert(Process::PE64::materialize(pe.data(), pe.size(), &plan, mapped.data(), mapped.size()));

    uint32_t rva = 0;
    bool is_fwd = false;
    char fwd[64]{};
    assert(Process::PE64::find_export(mapped.data(), mapped.size(), plan.export_rva, plan.export_size,
                                      "AddOne", 0, false, &rva, &is_fwd, fwd, sizeof(fwd)));
    assert(!is_fwd && rva == 0x1020);
    assert(Process::PE64::find_export(mapped.data(), mapped.size(), plan.export_rva, plan.export_size,
                                      nullptr, 10, true, &rva, &is_fwd, fwd, sizeof(fwd)));
    assert(!is_fwd && rva == 0x1020);
    assert(Process::PE64::find_export(mapped.data(), mapped.size(), plan.export_rva, plan.export_size,
                                      "FwdFn", 0, false, &rva, &is_fwd, fwd, sizeof(fwd)));
    assert(is_fwd && std::strcmp(fwd, "KERNEL32.GetTickCount") == 0);
    assert(!Process::PE64::find_export(mapped.data(), mapped.size(), plan.export_rva, plan.export_size,
                                       "Missing", 0, false, &rva, &is_fwd, fwd, sizeof(fwd)));
    std::cout << "PASS: DLL inspect + Export Directory (named, ordinal, forwarder)\n";
}

static void test_phase19_helpers()
{
    using namespace Process::Win64;
    uint8_t page[4096]{};
    assert(build_p19_data_page(page, sizeof(page), 0x140010000ULL));
    uint64_t pio0 = 0;
    std::memcpy(&pio0, page + P19_PIOINFO_PTRS_OFFSET, 8);
    assert(pio0 == 0x140010000ULL + P19_IOINFO_ARRAY_OFFSET);
    assert(page[P19_IOINFO_ARRAY_OFFSET + 8] == (IOINFO_FOPEN | IOINFO_FDEV | IOINFO_FTEXT));
    assert(page[P19_IOINFO_ARRAY_OFFSET + 3 * P19_IOINFO_STRIDE + 8] == 0);

    const char* canon = nullptr;
    assert(resolve_api_set_module("api-ms-win-core-heap-l1-1-0.dll", &canon) && std::strcmp(canon, "KERNEL32.dll") == 0);
    assert(resolve_api_set_module("api-ms-win-crt-stdio-l1-1-0.dll", &canon) && std::strcmp(canon, "MSVCRT.dll") == 0);
    assert(!resolve_api_set_module("api-ms-win-unknown-l1-1-0.dll", &canon));

    char fmod[64]{}, fsym[64]{}; uint16_t ford = 0; bool is_ord = false;
    assert(parse_forwarder_string("KERNELBASE.Sleep", fmod, sizeof(fmod), fsym, sizeof(fsym), &ford, &is_ord));
    assert(!is_ord && std::strcmp(fmod, "KERNELBASE.dll") == 0 && std::strcmp(fsym, "Sleep") == 0);
    assert(parse_forwarder_string("USER32.#42", fmod, sizeof(fmod), fsym, sizeof(fsym), &ford, &is_ord));
    assert(is_ord && ford == 42);
    assert(!parse_forwarder_string("BADFORWARDER", fmod, sizeof(fmod), fsym, sizeof(fsym), &ford, &is_ord));

    ModuleTable mt; mt.clear();
    int i0 = mt.add("app.exe", 0x400000, 0x10000, 0x401000, 0, 0, false);
    int i1 = mt.add("TEST.DLL", 0x6000000000ULL, 0x2000, 0x6000001000ULL, 0x1000, 0x80, true);
    assert(i0 == 0 && i1 == 1);
    assert(mt.find_by_name("test.dll") == 1 && mt.find_by_name("TEST") == 1);
    assert(mt.find_by_address(0x6000001500ULL) == 1);
    mt.remove(i1);
    assert(mt.find_by_name("test.dll") == -1);

    RegistryTable reg; reg.clear();
    uint64_t hk = 0;
    assert(reg.open_or_create(WIN_HKEY_CURRENT_USER, "Software\\Heart", false, &hk) == REG_ERR_FILE_NOT_FOUND);
    assert(reg.open_or_create(WIN_HKEY_CURRENT_USER, "Software\\Heart", true, &hk) == REG_OK);
    uint32_t dw = 0xCAFEBABEu;
    assert(reg.set_value(hk, "Key1", WIN_REG_DWORD, reinterpret_cast<const uint8_t*>(&dw), 4) == REG_OK);
    uint32_t ty = 0, sz = 0;
    assert(reg.query_value(hk, "Key1", &ty, nullptr, &sz) == REG_OK && ty == WIN_REG_DWORD && sz == 4);
    uint32_t small = 2;
    assert(reg.query_value(hk, "Key1", &ty, reinterpret_cast<uint8_t*>(&dw), &small) == REG_ERR_MORE_DATA);
    uint32_t outdw = 0; sz = 4;
    assert(reg.query_value(hk, "Key1", &ty, reinterpret_cast<uint8_t*>(&outdw), &sz) == REG_OK && outdw == 0xCAFEBABEu);
    char ename[64]{}; uint32_t ec = 64;
    assert(reg.enum_value(hk, 0, ename, &ec, &ty, reinterpret_cast<uint8_t*>(&outdw), &sz) == REG_OK);
    assert(std::strcmp(ename, "Key1") == 0);
    assert(reg.delete_value(hk, "Key1") == REG_OK);
    assert(reg.query_value(hk, "Key1", &ty, nullptr, &sz) == REG_ERR_FILE_NOT_FOUND);
    assert(reg.close_key(hk) == REG_OK);
    assert(reg.query_value(hk, "Key1", &ty, nullptr, &sz) == REG_ERR_INVALID_HANDLE);
    std::cout << "PASS: Phase 19 data page, API-set table, forwarder parser, ModuleTable, RegistryTable\n";
}

static void test_native_stubs(const char* bin_path)
{
    FILE* f = std::fopen(bin_path, "rb");
    assert(f);
    uint8_t code_bytes[4096]{};
    assert(std::fread(code_bytes, 1, 4096, f) == 4096);
    std::fclose(f);

    /* Allocate contiguous 14-page window: stub_page(0), ..., crt_state(6), code1(7), code2(8), ..., p19_code(0xC), p19_data(0xD) */
    uint8_t* win = static_cast<uint8_t*>(alloc_pages(14 * 4096));
    assert(win);
    std::memset(win, 0, 14 * 4096);
    uint8_t* p19_code = win + 0xC000;
    uint8_t* p19_data = win + 0xD000;
    uint8_t* crt_state = win + 0x6000;

    std::memcpy(p19_code, code_bytes, 4096);
    assert(Process::Win64::build_p19_data_page(p19_data, 4096, reinterpret_cast<uint64_t>(p19_data)));
    const uint64_t hook_addr = reinterpret_cast<uint64_t>(&native_syscall_hook);
    std::memcpy(p19_data + Process::Win64::P19_NATIVE_SYS_HOOK_OFFSET, &hook_addr, 8);
    assert(make_rx(p19_code, 4096)); /* Strict W^X: RX only, never RWX! */

    /* _ftime test: 2026-12-21 00:00:00.500 UTC = epoch 1797811200.500 */
    g_mock_filetime = (1797811200ULL * 10000000ULL) + 5000000ULL + 0x019DB1DED53E8000ULL;
    g_mock_sys_ret = 0;
    using FtimeFn = void (__attribute__((ms_abi)) *)(Timeb64*);
    auto fn_ftime = reinterpret_cast<FtimeFn>(p19_code + 0x130);
    Timeb64 tb{};
    fn_ftime(&tb);
    assert(tb.time == 1797811200 && tb.millitm == 500 && tb.timezone == 0 && tb.dstflag == 0);
    /* Error case sets errno=EIO (5) and zeroes output. */
    g_mock_sys_ret = -5;
    fn_ftime(&tb);
    int32_t err = 0;
    std::memcpy(&err, crt_state, 4);
    assert(tb.time == 0 && tb.millitm == 0 && err == 5);
    g_mock_sys_ret = 0;

    /* strftime & wcsftime tests */
    using StrftimeFn = size_t (__attribute__((ms_abi)) *)(char*, size_t, const char*, const Tm*);
    using WcsftimeFn = size_t (__attribute__((ms_abi)) *)(uint16_t*, size_t, const uint16_t*, const Tm*);
    auto fn_strf = reinterpret_cast<StrftimeFn>(p19_code + 0x960);
    auto fn_wstrf = reinterpret_cast<WcsftimeFn>(p19_code + 0x970);
    Tm tm = {45, 30, 15, 21, 11, 126, 1, 354, 0};
    char abuf[64]{};
    size_t n = fn_strf(abuf, sizeof(abuf), "%F %T %A %b %p %j %w %%", &tm);
    const char* exp = "2026-12-21 15:30:45 Monday Dec PM 355 1 %";
    assert(n == std::strlen(exp) && std::strcmp(abuf, exp) == 0);
    assert(fn_strf(abuf, 5, "%F", &tm) == 0 && abuf[0] == '\0');
    assert(fn_strf(abuf, sizeof(abuf), "%Z", &tm) == 0);
    std::memcpy(&err, crt_state, 4);
    assert(err == 22);

    uint16_t wfmt[] = {'%', 'Y', '-', '%', 'm', '-', '%', 'd', 0};
    uint16_t wbuf[32]{};
    size_t wn = fn_wstrf(wbuf, 32, wfmt, &tm);
    assert(wn == 10 && wbuf[0] == '2' && wbuf[3] == '6' && wbuf[10] == 0);

    /* CancelIo & CancelIoEx negative & positive handle tests */
    using CancelFn = int (__attribute__((ms_abi)) *)(void*);
    using CancelExFn = int (__attribute__((ms_abi)) *)(void*, void*);
    auto fn_cancel_io = reinterpret_cast<CancelFn>(p19_code + 0xd80);
    auto fn_cancel = reinterpret_cast<CancelExFn>(p19_code + 0xd90);
    assert(fn_cancel_io(reinterpret_cast<void*>(1)) == 1);
    assert(fn_cancel_io(nullptr) == 0);
    assert(fn_cancel_io(reinterpret_cast<void*>(UINT64_MAX)) == 0);
    assert(fn_cancel(reinterpret_cast<void*>(1), nullptr) == 1);
    assert(fn_cancel(nullptr, nullptr) == 0);
    assert(fn_cancel(reinterpret_cast<void*>(UINT64_MAX), nullptr) == 0);

    /* RegEnumValueA stack argument packing check (verifies 6/7/8th args!). */
    using RegEnumValFn = int (__attribute__((ms_abi)) *)(uint64_t, uint32_t, char*, uint32_t*, uint32_t*, uint32_t*, uint8_t*, uint32_t*);
    auto fn_rev = reinterpret_cast<RegEnumValFn>(p19_code + 0xef0);
    uint32_t nc = 32, ty = 0, ds = 4; uint8_t db[4]{};
    std::memset(g_last_sys_bundle, 0, sizeof(g_last_sys_bundle));
    int r = fn_rev(0x400, 2, abuf, &nc, nullptr, &ty, db, &ds);
    assert(r == 0 && g_last_sys_num == 118 && g_last_sys_a1 == 0x400 && g_last_sys_a2 == 2 && g_last_sys_a3 == 1);
    assert(g_last_sys_bundle[0] == reinterpret_cast<uint64_t>(abuf));
    assert(g_last_sys_bundle[1] == reinterpret_cast<uint64_t>(&nc));
    assert(g_last_sys_bundle[2] == reinterpret_cast<uint64_t>(&ty));
    assert(g_last_sys_bundle[3] == reinterpret_cast<uint64_t>(db));
    assert(g_last_sys_bundle[4] == reinterpret_cast<uint64_t>(&ds));

    free_pages(win, 14 * 4096);
    std::cout << "PASS: Phase 19 native W^X stub execution (_ftime, strftime, wcsftime, CancelIoEx, RegEnumValueA ABI)\n";
}

static void test_target_baap_if_present()
{
    FILE* f = std::fopen("baap programming.exe", "rb");
    if (!f) {
        std::cout << "SKIP: baap programming.exe not present\n";
        return;
    }
    std::fseek(f, 0, SEEK_END);
    long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    assert(std::fread(buf.data(), 1, buf.size(), f) == buf.size());
    std::fclose(f);

    Process::PE64::ImagePlan plan{};
    assert(Process::PE64::inspect(buf.data(), buf.size(), &plan, nullptr, true, false));
    assert(plan.import_count == 145);
    size_t resolved = 0;
    for (size_t i = 0; i < plan.import_count; ++i) {
        const auto& imp = plan.imports[i];
        const auto& mod = plan.import_modules[imp.module_index];
        uint64_t a1 = 0, a2 = 0;
        if (Process::WinAPI::resolve_import(mod, imp, 0x140003000ULL, &a1) &&
            Process::WinAPI::resolve_export(mod.name, imp.name, 0x140003000ULL, &a2) &&
            a1 == a2) {
            ++resolved;
        } else {
            std::cerr << "FAIL unresolved target import: " << mod.name << "!" << imp.name << "\n";
            std::exit(1);
        }
    }
    assert(resolved == 145);
    std::cout << "PASS: baap programming.exe imports resolved 145/145 (100.0%, static==dynamic)\n";
}

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "Usage: phase19_runtime_host_test <phase19_native.bin>\n";
        return 2;
    }
    test_export_parity();
    test_export_dir_and_dll_inspect();
    test_phase19_helpers();
    test_native_stubs(argv[1]);
    test_target_baap_if_present();
    std::cout << "ALL PHASE 19 HOST TESTS PASSED\n";
    return 0;
}
