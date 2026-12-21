// Linux x86-64 test of synthetic shim bytes only; never executes a PE file.
#include "kernel/process/winapi_compat.hpp"
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#endif

namespace {
    int callback_order = 0;
    using Initializer = void (__attribute__((ms_abi)) *)();
    void __attribute__((ms_abi)) first() { callback_order = callback_order * 10 + 1; }
    void __attribute__((ms_abi)) second() { callback_order = callback_order * 10 + 2; }
}

int main()
{
    using namespace Process::WinAPI;
#ifdef _WIN32
    void* page = VirtualAlloc(nullptr, STUB_PAGE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page) return 1;
    auto* bytes = static_cast<uint8_t*>(page);
    DWORD old_prot = 0;
    if (!build_stub_page(bytes, STUB_PAGE_SIZE) ||
        !VirtualProtect(page, STUB_PAGE_SIZE, PAGE_EXECUTE_READ, &old_prot))
        return VirtualFree(page, 0, MEM_RELEASE), 1;
#else
    void* page = mmap(nullptr, STUB_PAGE_SIZE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 1;
    auto* bytes = static_cast<uint8_t*>(page);
    if (!build_stub_page(bytes, STUB_PAGE_SIZE) ||
        mprotect(page, STUB_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0)
        return munmap(page, STUB_PAGE_SIZE), 1;
#endif
    using Case = uint32_t (__attribute__((ms_abi)) *)(uint64_t);
    using Coll = int (__attribute__((ms_abi)) *)(const void*, const void*);
    using Xfrm = size_t (__attribute__((ms_abi)) *)(void*, const void*, size_t);
    const auto lower = reinterpret_cast<Case>(bytes + CRT_TOWLOWER_OFFSET);
    const auto upper = reinterpret_cast<Case>(bytes + CRT_TOWUPPER_OFFSET);
    const auto coll = reinterpret_cast<Coll>(bytes + CRT_STRCMP_OFFSET);
    const auto wcoll = reinterpret_cast<Coll>(bytes + CRT_WCSCOLL_OFFSET);
    const auto xfrm = reinterpret_cast<Xfrm>(bytes + CRT_STRXFRM_OFFSET);
    const auto wxfrm = reinterpret_cast<Xfrm>(bytes + CRT_WCSXFRM_OFFSET);
    bool ok = true;
    uint64_t address = 0;
    if (!resolve_export("MSVCRT.dll", "___lc_codepage_func", 0x50000000, &address) ||
        address != 0x50000000 + CRT_LC_CODEPAGE_OFFSET ||
        resolve_export("UCRTBASE.dll", "___lc_codepage_func", 0x50000000, &address) ||
        resolve_export("KERNEL32.dll", "___lc_codepage_func", 0x50000000, &address)) ok = false;
#ifdef _WIN32
    void* ext = VirtualAlloc(nullptr, 2 * STUB_PAGE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ext) return 1;
    auto* state = static_cast<uint8_t*>(ext);
    auto* ext_bytes = state + STUB_PAGE_SIZE;
    const uint8_t cmd[] = "LOCTEST.EXE";
    if (!build_crt_state_page(state, STUB_PAGE_SIZE, cmd, sizeof(cmd), reinterpret_cast<uint64_t>(state))) return 1;
    if (!build_crt_code_page(ext_bytes, STUB_PAGE_SIZE) ||
        !VirtualProtect(ext_bytes, STUB_PAGE_SIZE, PAGE_EXECUTE_READ, &old_prot)) return 1;
#else
    void* ext = mmap(nullptr, 2 * STUB_PAGE_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ext == MAP_FAILED) return 1;
    auto* state = static_cast<uint8_t*>(ext);
    auto* ext_bytes = state + STUB_PAGE_SIZE;
    const uint8_t cmd[] = "LOCTEST.EXE";
    if (!build_crt_state_page(state, STUB_PAGE_SIZE, cmd, sizeof(cmd), reinterpret_cast<uint64_t>(state))) return 1;
    if (!build_crt_code_page(ext_bytes, STUB_PAGE_SIZE) ||
        mprotect(ext_bytes, STUB_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0) return 1;
#endif
    using Codepage = unsigned (__attribute__((ms_abi)) *)();
    auto codepage = reinterpret_cast<Codepage>(ext_bytes + CRT_LC_CODEPAGE_OFFSET - CRT_CODE_OFFSET);
    if (codepage() != 0) ok = false;
    using SetLocale = const char* (__attribute__((ms_abi)) *)(int, const char*);
    using LocaleConv = const uint8_t* (__attribute__((ms_abi)) *)();
    auto setlocale = reinterpret_cast<SetLocale>(ext_bytes + CRT_SETLOCALE_OFFSET - CRT_CODE_OFFSET);
    auto localeconv = reinterpret_cast<LocaleConv>(ext_bytes + CRT_LOCALECONV_OFFSET - CRT_CODE_OFFSET);
    for (int category = 0; category <= 5; ++category) {
        auto q = setlocale(category, nullptr);
        auto c = setlocale(category, "C");
        if (!q || !c || std::strcmp(q,"C") || std::strcmp(c,"C")) ok = false;
    }
    if (setlocale(-1,nullptr) || setlocale(6,"C") || setlocale(0,"") ||
        setlocale(0,"C.UTF-8") || setlocale(0,"en-US")) ok = false;
    const auto* lc = localeconv();
    if (lc != state + CRT_LCONV) ok = false;
    else {
        for (size_t i = 0; i < 10; ++i) {
            const char* value; std::memcpy(&value, lc + i*8, 8);
            if (value != reinterpret_cast<char*>(state + CRT_LCONV_STRINGS + (i ? 2 : 0)) ||
                std::strcmp(value, i ? "" : ".")) ok = false;
        }
        for (size_t i = 0; i < 8; ++i) if (lc[80+i] != 127) ok = false;
    }
    using Classify = int (__attribute__((ms_abi)) *)(uint16_t, uint16_t);
    auto classify = reinterpret_cast<Classify>(ext_bytes + CRT_ISWCTYPE_OFFSET - CRT_CODE_OFFSET);
    for (unsigned c = 0; c < 65536; ++c) {
        unsigned flags = 0;
        if (c < 32 || c == 127) flags |= 0x20;
        if (c == 32 || (c >= 9 && c <= 13)) flags |= 8;
        if (c == 32) flags |= 0x40;
        if (c >= '0' && c <= '9') flags |= 0x84;
        if (c >= 'A' && c <= 'Z') flags |= 0x101;
        if (c >= 'a' && c <= 'z') flags |= 0x102;
        if ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) flags |= 0x80;
        if (c > 32 && c < 127 && !(flags & 0x107)) flags |= 0x10;
        for (unsigned mask : {0xffffu, 0x107u, 8u, 0x80u, 0u})
            if (classify(c, mask) != int(flags & mask)) ok = false;
    }
    if (!resolve_export("MSVCRT.dll", "iswctype", 0x50000000, &address) ||
        address != 0x50000000 + CRT_ISWCTYPE_OFFSET ||
        resolve_export("UCRTBASE.dll", "iswctype", 0x50000000, &address) ||
        resolve_export("KERNEL32.dll", "iswctype", 0x50000000, &address)) ok = false;
#ifdef _WIN32
    VirtualFree(ext, 0, MEM_RELEASE);
#else
    munmap(ext, 2 * STUB_PAGE_SIZE);
#endif
    for (uint32_t c = 0; c < 65536; ++c)
    {
        const uint32_t l = c >= 'A' && c <= 'Z' ? c + 32 : c;
        const uint32_t u = c >= 'a' && c <= 'z' ? c - 32 : c;
        if (lower(0xDEADBEEF12340000ULL | c) != l ||
            upper(0xDEADBEEF12340000ULL | c) != u) ok = false;
    }
    const char a[] = {char(0x80), 0}, b[] = {char(0x7f), 0};
    const uint16_t wa[] = {0x8000, 0}, wb[] = {0x7fff, 0};
    const uint16_t wc[] = {0x8000, 1, 0}, empty[] = {0};
    if (coll(a,b) <= 0 || coll(b,a) >= 0 || coll(a,a) != 0 ||
        wcoll(wa,wb) <= 0 || wcoll(wb,wa) >= 0 || wcoll(wa,wa) != 0 ||
        wcoll(wa,wc) >= 0 || wcoll(empty,wa) >= 0) ok = false;
    char dst[5] = {'X','X','X','X','X'};
    uint16_t wdst[5] = {9,9,9,9,9};
    for (size_t n = 0; n <= 2; ++n)
        if (xfrm(n ? dst : nullptr,"ab",n) != 2 || dst[0] != 'X' ||
            wxfrm(n ? wdst : nullptr,wc,n) != 2 || wdst[0] != 9) ok = false;
    if (xfrm(dst,"ab",3) != 2 || std::memcmp(dst,"ab\0X",4) != 0 ||
        wxfrm(wdst,wc,3) != 2 || wdst[0] != wc[0] || wdst[1] != 1 ||
        wdst[2] != 0 || wdst[3] != 9 || xfrm(dst,"",1) != 0 || dst[0] ||
        wxfrm(wdst,empty,1) != 0 || wdst[0]) ok = false;
    using Init = void (__attribute__((ms_abi)) *)(Initializer*, Initializer*);
    const auto init = reinterpret_cast<Init>(bytes + CRT_INITTERM_OFFSET);
    Initializer callbacks[] = {nullptr, first, nullptr, second, nullptr};
    init(callbacks, callbacks);
    if (callback_order != 0) ok = false;
    init(callbacks, callbacks + 5);
    if (callback_order != 12) ok = false;
    init(callbacks + 5, callbacks);
    if (callback_order != 12) ok = false;
#ifdef _WIN32
    VirtualFree(page, 0, MEM_RELEASE);
#else
    munmap(page, STUB_PAGE_SIZE);
#endif
    if (!ok) return std::fputs("FAIL: C-locale synthetic stubs\n",stderr), 1;
    std::puts("PASS: C-locale synthetic Win64 stubs, all 65536 WCHARs, unsigned comparisons, transform bounds; _initterm order/null/empty ranges");
    return 0;
}
