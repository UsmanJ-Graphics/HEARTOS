// Linux x86-64 test of synthetic shim bytes only; never executes a PE file.
#include "kernel/process/winapi_compat.hpp"
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>

namespace {
    int callback_order = 0;
    using Initializer = void (__attribute__((ms_abi)) *)();
    void __attribute__((ms_abi)) first() { callback_order = callback_order * 10 + 1; }
    void __attribute__((ms_abi)) second() { callback_order = callback_order * 10 + 2; }
}

int main()
{
    using namespace Process::WinAPI;
    void* page = mmap(nullptr, STUB_PAGE_SIZE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 1;
    auto* bytes = static_cast<uint8_t*>(page);
    if (!build_stub_page(bytes, STUB_PAGE_SIZE) ||
        mprotect(page, STUB_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0)
        return munmap(page, STUB_PAGE_SIZE), 1;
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
    void* ext = mmap(nullptr, STUB_PAGE_SIZE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ext == MAP_FAILED) return 1;
    auto* ext_bytes = static_cast<uint8_t*>(ext);
    if (!build_crt_code_page(ext_bytes, STUB_PAGE_SIZE) ||
        mprotect(ext, STUB_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0) return 1;
    using Codepage = unsigned (__attribute__((ms_abi)) *)();
    auto codepage = reinterpret_cast<Codepage>(ext_bytes + CRT_LC_CODEPAGE_OFFSET - CRT_CODE_OFFSET);
    if (codepage() != 0) ok = false;
    munmap(ext, STUB_PAGE_SIZE);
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
    munmap(page, STUB_PAGE_SIZE);
    if (!ok) return std::fputs("FAIL: C-locale synthetic stubs\n",stderr), 1;
    std::puts("PASS: C-locale synthetic Win64 stubs, all 65536 WCHARs, unsigned comparisons, transform bounds; _initterm order/null/empty ranges");
    return 0;
}
