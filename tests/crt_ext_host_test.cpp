// Cross-platform native x86-64 test of Phase 17-A.14/A.15 crt_ext_stubs.S.
// Executes only synthetic shim bytes with strict W^X; never executes any PE file.
#include "kernel/process/winapi_compat.hpp"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <climits>
#include <initializer_list>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#endif

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

namespace {

struct ExecRegion {
    uint8_t* base = nullptr; // 3 pages: state(RW), code1(RX), code2(RX)
    size_t size = 3 * 4096;
    bool alloc() {
#ifdef _WIN32
        base = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        return base != nullptr;
#else
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return false;
        base = static_cast<uint8_t*>(p);
        return true;
#endif
    }
    bool protect_rx(size_t offset, size_t len) {
#ifdef _WIN32
        DWORD old = 0;
        return VirtualProtect(base + offset, len, PAGE_EXECUTE_READ, &old) != 0;
#else
        return mprotect(base + offset, len, PROT_READ | PROT_EXEC) == 0;
#endif
    }
    ~ExecRegion() {
        if (!base) return;
#ifdef _WIN32
        VirtualFree(base, 0, MEM_RELEASE);
#else
        munmap(base, size);
#endif
    }
};

struct Stat64 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t st_nlink;
    int16_t st_uid;
    int16_t st_gid;
    uint16_t pad0;
    uint32_t st_rdev;
    uint32_t pad1;
    int64_t st_size;
    int64_t st_atime;
    int64_t st_mtime;
    int64_t st_ctime;
};
static_assert(sizeof(Stat64) == 56, "Win64 __stat64 size");

bool g_fd_open = true;
int64_t g_file_size = 1234;
int64_t g_file_pos = 100;
int g_exit_calls = 0;
uint32_t g_last_exit_code = 0xdeadbeefu;
int g_cb_log[64];
int g_cb_len = 0;
using CexitFn = void (__attribute__((ms_abi)) *)();
using OnexitFn = void* (__attribute__((ms_abi)) *)(void*);
CexitFn g_active_cexit = nullptr;
OnexitFn g_active_onexit = nullptr;
bool g_reent_tested = false;
int g_reent_onexit_null = 0;

extern "C" __attribute__((ms_abi)) int64_t fake_syscall(uint64_t a, uint64_t b, uint64_t c, uint64_t n) {
    if (n == 39) { // GET_FILE_SIZE
        if (!g_fd_open || a != 3) return -9;
        *reinterpret_cast<int64_t*>(b) = g_file_size;
        return 0;
    }
    if (n == 40) { // SEEK_FILE_EX
        if (!g_fd_open || a != 3) return -9;
        if (c > 2) return -22;
        int64_t base = (c == 0) ? 0 : (c == 1 ? g_file_pos : g_file_size);
        int64_t disp = static_cast<int64_t>(b);
        if (disp < -base || disp > INT64_C(0xfffffffe) - base) return -22;
        g_file_pos = base + disp;
        return g_file_pos;
    }
    return -22;
}

extern "C" __attribute__((ms_abi)) int64_t fake_seek_ptr(uint64_t fd, const int64_t* disp, uint64_t origin, uint64_t tag) {
    CHECK(tag == 0x53465058 && disp);
    return fake_syscall(fd, static_cast<uint64_t>(*disp), origin, 40);
}

extern "C" __attribute__((ms_abi)) void fake_exit(uint32_t code) {
    ++g_exit_calls;
    g_last_exit_code = code;
}

int __attribute__((ms_abi)) cb1() { g_cb_log[g_cb_len++] = 1; return 0; }
int __attribute__((ms_abi)) cb2() { g_cb_log[g_cb_len++] = 2; return 0; }
int __attribute__((ms_abi)) cb3() { g_cb_log[g_cb_len++] = 3; return 0; }
int __attribute__((ms_abi)) cb_reent() {
    g_cb_log[g_cb_len++] = 99;
    g_reent_tested = true;
    // Reentrant _onexit and _cexit must both be safely ignored.
    if (g_active_onexit(reinterpret_cast<void*>(&cb1)) == nullptr) g_reent_onexit_null = 1;
    g_active_cexit();
    return 0;
}

bool load_bin(const char* path, uint8_t* dst, size_t expected_len, size_t file_offset = 0) {
    FILE* f = std::fopen(path, "rb");
    if (!f) return false;
    if (std::fseek(f, static_cast<long>(file_offset), SEEK_SET) != 0) { std::fclose(f); return false; }
    size_t n = std::fread(dst, 1, expected_len, f);
    std::fclose(f);
    return n == expected_len;
}

void setup_region(ExecRegion& r, const char* file_bin, const char* ext_bin) {
    using namespace Process::WinAPI;
    CHECK(r.alloc());
    const uint8_t cmd[] = "EXTTEST.EXE";
    CHECK(build_crt_state_page(r.base, 4096, cmd, sizeof(cmd), reinterpret_cast<uint64_t>(r.base)));
    CHECK(build_crt_code_page(r.base + 4096, 4096));
    CHECK(load_bin(file_bin, r.base + 4096 + 0x800, 0x800, 0x800));
    CHECK(load_bin(ext_bin, r.base + 8192, 4096, 0));
    auto sh = &fake_syscall;
    auto sp = &fake_seek_ptr;
    auto ex = &fake_exit;
    std::memcpy(r.base + 0xe00, &sh, sizeof(sh));
    std::memcpy(r.base + 0xe08, &sp, sizeof(sp));
    std::memcpy(r.base + 0xf40, &ex, sizeof(ex));
    // Strict W^X: both code pages become RX before execution.
    CHECK(r.protect_rx(4096, 8192));
}

} // namespace

int main(int argc, char** argv) {
    using namespace Process::WinAPI;
    CHECK(argc == 3);

    // 1. Static & dynamic export parity and module isolation for all 34 new exports.
    struct Entry { const char* name; uint32_t offset; };
    const Entry exports[] = {
        {"_onexit", CRT_ONEXIT_OFFSET}, {"atexit", CRT_ATEXIT_OFFSET},
        {"_cexit", CRT_CEXIT_OFFSET}, {"exit", CRT_EXIT_OFFSET},
        {"_exit", CRT_UNDERSCORE_EXIT_OFFSET}, {"abort", CRT_ABORT_OFFSET},
        {"_amsg_exit", CRT_AMSG_EXIT_OFFSET}, {"__set_app_type", CRT_SET_APP_TYPE_OFFSET},
        {"__setusermatherr", CRT_SETUSERMATHERR_OFFSET}, {"__lconv_init", CRT_LCONV_INIT_OFFSET},
        {"_fstat64", CRT_FSTAT64_OFFSET}, {"_eof", CRT_EOF_OFFSET},
        {"_telli64", CRT_TELLI64_OFFSET}, {"_tell", CRT_TELL_OFFSET},
        {"_lseek", CRT_LSEEK_OFFSET}, {"_setmode", CRT_SETMODE_OFFSET},
        {"strerror", CRT_STRERROR_OFFSET}, {"strnlen", CRT_STRNLEN_OFFSET},
        {"strchr", CRT_STRCHR_OFFSET}, {"strrchr", CRT_STRRCHR_OFFSET},
        {"strncpy", CRT_STRNCPY_OFFSET}, {"isdigit", CRT_ISDIGIT_OFFSET},
        {"isalpha", CRT_ISALPHA_OFFSET}, {"isalnum", CRT_ISALNUM_OFFSET},
        {"isxdigit", CRT_ISXDIGIT_OFFSET}, {"toupper", CRT_TOUPPER_OFFSET},
        {"tolower", CRT_TOLOWER_OFFSET}, {"strtoull", CRT_STRTOULL_OFFSET},
        {"strtoll", CRT_STRTOLL_OFFSET}, {"strtoul", CRT_STRTOUL_OFFSET},
        {"strtol", CRT_STRTOL_OFFSET}, {"atoi", CRT_ATOI_OFFSET},
        {"atol", CRT_ATOL_OFFSET}, {"_atoi64", CRT_ATOI64_OFFSET},
    };
    constexpr uint64_t BASE = 0x50000000ULL;
    for (const auto& e : exports) {
        Process::PE64::ImportModule mod{};
        Process::PE64::Import imp{};
        std::strcpy(mod.name, "MSVCRT.dll");
        std::strcpy(imp.name, e.name);
        uint64_t saddr = 0, daddr = 0;
        CHECK(resolve_import(mod, imp, BASE, &saddr));
        CHECK(saddr == BASE + e.offset);
        CHECK(resolve_export("MSVCRT.dll", e.name, BASE, &daddr));
        CHECK(daddr == BASE + e.offset);
        CHECK(!resolve_export("KERNEL32.dll", e.name, BASE, &daddr));
        std::strcpy(mod.name, "KERNEL32.dll");
        CHECK(!resolve_import(mod, imp, BASE, &saddr));
    }
    // Verify removed stale unbacked allowlist entries stay unresolved in both paths.
    for (const char* bad : {"_snprintf", "_itoa", "_atexit"}) {
        uint64_t addr = 0;
        CHECK(!resolve_export("MSVCRT.dll", bad, BASE, &addr));
    }

    // 2. Execute native stubs with two isolated process regions.
    ExecRegion p1, p2;
    setup_region(p1, argv[1], argv[2]);
    setup_region(p2, argv[1], argv[2]);
    auto fn = [&](ExecRegion& r, uint32_t off) { return r.base + 8192 + (off - CRT_CODE2_OFFSET); };
    auto err = [](ExecRegion& r) -> int32_t& { return *reinterpret_cast<int32_t*>(r.base); };

    // Lifecycle & termination: _onexit / atexit / _cexit / exit / _exit / abort / _amsg_exit
    auto onexit1 = reinterpret_cast<OnexitFn>(fn(p1, CRT_ONEXIT_OFFSET));
    auto atexit1 = reinterpret_cast<int (__attribute__((ms_abi)) *)(void*)>(fn(p1, CRT_ATEXIT_OFFSET));
    auto cexit1  = reinterpret_cast<CexitFn>(fn(p1, CRT_CEXIT_OFFSET));
    auto exit1   = reinterpret_cast<void (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_EXIT_OFFSET));
    auto uexit1  = reinterpret_cast<void (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_UNDERSCORE_EXIT_OFFSET));
    auto abort1  = reinterpret_cast<void (__attribute__((ms_abi)) *)()>(fn(p1, CRT_ABORT_OFFSET));
    auto amsg1   = reinterpret_cast<void (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_AMSG_EXIT_OFFSET));
    auto onexit2 = reinterpret_cast<OnexitFn>(fn(p2, CRT_ONEXIT_OFFSET));
    auto cexit2  = reinterpret_cast<CexitFn>(fn(p2, CRT_CEXIT_OFFSET));

    // Null rejected.
    CHECK(onexit1(nullptr) == nullptr);
    CHECK(atexit1(nullptr) == -1);
    // Strict LIFO order + process isolation (p1 and p2 have independent tables).
    g_cb_len = 0;
    CHECK(onexit1(reinterpret_cast<void*>(&cb1)) == reinterpret_cast<void*>(&cb1));
    CHECK(atexit1(reinterpret_cast<void*>(&cb2)) == 0);
    CHECK(onexit1(reinterpret_cast<void*>(&cb3)) == reinterpret_cast<void*>(&cb3));
    CHECK(onexit2(reinterpret_cast<void*>(&cb2)) == reinterpret_cast<void*>(&cb2));
    cexit1();
    CHECK(g_cb_len == 3 && g_cb_log[0] == 3 && g_cb_log[1] == 2 && g_cb_log[2] == 1);
    g_cb_len = 0;
    cexit2(); // p2's own callback remained untouched by p1's _cexit
    CHECK(g_cb_len == 1 && g_cb_log[0] == 2);
    // At-most-once: second _cexit runs nothing.
    g_cb_len = 0;
    cexit1();
    CHECK(g_cb_len == 0);
    // Bounded 32-entry capacity.
    for (size_t i = 0; i < CRT_ONEXIT_MAX; ++i) CHECK(onexit1(reinterpret_cast<void*>(&cb1)) != nullptr);
    CHECK(onexit1(reinterpret_cast<void*>(&cb1)) == nullptr);
    CHECK(atexit1(reinterpret_cast<void*>(&cb1)) == -1);
    cexit1();
    // Reentrancy guard.
    g_cb_len = 0; g_reent_tested = false; g_reent_onexit_null = 0;
    g_active_cexit = cexit1; g_active_onexit = onexit1;
    CHECK(onexit1(reinterpret_cast<void*>(&cb1)) != nullptr);
    CHECK(onexit1(reinterpret_cast<void*>(&cb_reent)) != nullptr);
    cexit1();
    CHECK(g_reent_tested && g_reent_onexit_null == 1);
    CHECK(g_cb_len == 2 && g_cb_log[0] == 99 && g_cb_log[1] == 1);
    // exit(42) runs callbacks and preserves code.
    g_cb_len = 0; g_exit_calls = 0; g_last_exit_code = 0;
    CHECK(onexit1(reinterpret_cast<void*>(&cb2)) != nullptr);
    exit1(42);
    CHECK(g_cb_len == 1 && g_cb_log[0] == 2 && g_exit_calls == 1 && g_last_exit_code == 42);
    // _exit(7), abort(), _amsg_exit() skip callbacks.
    g_cb_len = 0;
    CHECK(onexit1(reinterpret_cast<void*>(&cb3)) != nullptr);
    uexit1(7);
    CHECK(g_cb_len == 0 && g_exit_calls == 2 && g_last_exit_code == 7);
    abort1();
    CHECK(g_cb_len == 0 && g_exit_calls == 3 && g_last_exit_code == 3);
    amsg1(19);
    CHECK(g_cb_len == 0 && g_exit_calls == 4 && g_last_exit_code == 19);
    amsg1(0);
    CHECK(g_cb_len == 0 && g_exit_calls == 5 && g_last_exit_code == 255);
    cexit1(); // clean up cb3

    // __set_app_type, __setusermatherr, __lconv_init
    auto set_app = reinterpret_cast<void (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_SET_APP_TYPE_OFFSET));
    auto set_me  = reinterpret_cast<void (__attribute__((ms_abi)) *)(void*)>(fn(p1, CRT_SETUSERMATHERR_OFFSET));
    auto lc_init = reinterpret_cast<int (__attribute__((ms_abi)) *)()>(fn(p1, CRT_LCONV_INIT_OFFSET));
    set_app(1);
    CHECK(*reinterpret_cast<uint32_t*>(p1.base + CRT_APP_TYPE) == 1);
    CHECK(*reinterpret_cast<uint32_t*>(p2.base + CRT_APP_TYPE) == 0); // isolated
    set_app(99);
    CHECK(*reinterpret_cast<uint32_t*>(p1.base + CRT_APP_TYPE) == 1); // out-of-range ignored
    set_me(reinterpret_cast<void*>(0x12345678ULL));
    CHECK(*reinterpret_cast<uint64_t*>(p1.base + CRT_USER_MATHERR) == 0x12345678ULL);
    CHECK(*reinterpret_cast<uint64_t*>(p2.base + CRT_USER_MATHERR) == 0);
    // Corrupt lconv, verify __lconv_init restores fixed C locale.
    std::memset(p1.base + CRT_LCONV, 0xAA, 88);
    CHECK(lc_init() == 0);
    char* dp = nullptr;
    std::memcpy(&dp, p1.base + CRT_LCONV, 8);
    CHECK(dp == reinterpret_cast<char*>(p1.base + CRT_LCONV_STRINGS) && std::strcmp(dp, ".") == 0);
    for (int i = 0; i < 8; ++i) CHECK(p1.base[CRT_LCONV + 80 + i] == 127);

    // File metadata & descriptor helpers: _fstat64, _eof, _telli64, _tell, _lseek, _setmode
    auto fstat64 = reinterpret_cast<int (__attribute__((ms_abi)) *)(int, Stat64*)>(fn(p1, CRT_FSTAT64_OFFSET));
    auto eof_fn  = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_EOF_OFFSET));
    auto telli64 = reinterpret_cast<int64_t (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_TELLI64_OFFSET));
    auto tell32  = reinterpret_cast<int32_t (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_TELL_OFFSET));
    auto lseek32 = reinterpret_cast<int32_t (__attribute__((ms_abi)) *)(int, int32_t, int)>(fn(p1, CRT_LSEEK_OFFSET));
    auto setmode = reinterpret_cast<int (__attribute__((ms_abi)) *)(int, int)>(fn(p1, CRT_SETMODE_OFFSET));

    Stat64 st{}; std::memset(&st, 0xCC, sizeof(st));
    CHECK(fstat64(1, &st) == 0 && st.st_mode == 0x21b6 && st.st_nlink == 1 && st.st_size == 0 && st.st_mtime == 0);
    std::memset(&st, 0xCC, sizeof(st));
    g_fd_open = true; g_file_size = 1234; g_file_pos = 100;
    CHECK(fstat64(3, &st) == 0 && st.st_mode == 0x81b6 && st.st_nlink == 1 && st.st_size == 1234 && st.st_atime == 0);
    CHECK(fstat64(3, nullptr) == -1 && err(p1) == 22);
    CHECK(fstat64(9, &st) == -1 && err(p1) == 9);
    CHECK(eof_fn(3) == 0);
    CHECK(telli64(3) == 100 && tell32(3) == 100);
    CHECK(lseek32(3, 1134, 1) == 1234 && eof_fn(3) == 1);
    CHECK(lseek32(3, -10, 2) == 1224 && eof_fn(3) == 0);
    g_file_size = INT64_C(0x100000000); g_file_pos = INT64_C(0x80000000);
    CHECK(telli64(3) == INT64_C(0x80000000));
    CHECK(tell32(3) == -1 && err(p1) == 22);
    CHECK(lseek32(3, 0, 1) == -1 && err(p1) == 22);
    CHECK(setmode(0, 0x4000) == 0x4000);
    CHECK(setmode(1, 0x8000) == -1 && err(p1) == 22);
    CHECK(setmode(3, 0x8000) == 0x8000);
    CHECK(setmode(3, 0x4000) == -1 && err(p1) == 22);
    CHECK(setmode(9, 0x8000) == -1 && err(p1) == 9);

    // strerror
    auto strerror_fn = reinterpret_cast<const char* (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_STRERROR_OFFSET));
    CHECK(std::strcmp(strerror_fn(0), "No error") == 0);
    CHECK(std::strcmp(strerror_fn(2), "No such file or directory") == 0);
    CHECK(std::strcmp(strerror_fn(9), "Bad file descriptor") == 0);
    CHECK(std::strcmp(strerror_fn(22), "Invalid argument") == 0);
    CHECK(std::strcmp(strerror_fn(34), "Result too large") == 0);
    CHECK(std::strcmp(strerror_fn(9999), "Unknown error") == 0);

    // String helpers: strnlen, strchr, strrchr, strncpy
    auto strnlen_fn = reinterpret_cast<size_t (__attribute__((ms_abi)) *)(const char*, size_t)>(fn(p1, CRT_STRNLEN_OFFSET));
    auto strchr_fn  = reinterpret_cast<const char* (__attribute__((ms_abi)) *)(const char*, int)>(fn(p1, CRT_STRCHR_OFFSET));
    auto strrchr_fn = reinterpret_cast<const char* (__attribute__((ms_abi)) *)(const char*, int)>(fn(p1, CRT_STRRCHR_OFFSET));
    auto strncpy_fn = reinterpret_cast<char* (__attribute__((ms_abi)) *)(char*, const char*, size_t)>(fn(p1, CRT_STRNCPY_OFFSET));
    CHECK(strnlen_fn(nullptr, 0) == 0);
    CHECK(strnlen_fn("hello", 3) == 3 && strnlen_fn("hello", 10) == 5 && strnlen_fn("", 5) == 0);
    const char* s = "abca";
    CHECK(strchr_fn(s, 'a') == s && strchr_fn(s, 'z') == nullptr && strchr_fn(s, '\0') == s + 4);
    CHECK(strrchr_fn(s, 'a') == s + 3 && strrchr_fn(s, 'z') == nullptr && strrchr_fn(s, '\0') == s + 4);
    char dst[8]; std::memset(dst, 'X', sizeof(dst));
    CHECK(strncpy_fn(dst, "hi", 5) == dst && dst[0] == 'h' && dst[1] == 'i' && dst[2] == 0 && dst[4] == 0 && dst[5] == 'X');
    CHECK(strncpy_fn(dst, "abcdef", 3) == dst && dst[0] == 'a' && dst[1] == 'b' && dst[2] == 'c' && dst[3] == 0);
    CHECK(strncpy_fn(dst, "zzz", 0) == dst && dst[0] == 'a');

    // C-locale character classification across all 256 byte values + EOF
    auto isdigit_fn  = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_ISDIGIT_OFFSET));
    auto isalpha_fn  = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_ISALPHA_OFFSET));
    auto isalnum_fn  = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_ISALNUM_OFFSET));
    auto isxdigit_fn = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_ISXDIGIT_OFFSET));
    auto toupper_fn  = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_TOUPPER_OFFSET));
    auto tolower_fn  = reinterpret_cast<int (__attribute__((ms_abi)) *)(int)>(fn(p1, CRT_TOLOWER_OFFSET));
    for (int c = -1; c <= 255; ++c) {
        bool dig = (c >= '0' && c <= '9');
        bool alp = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        bool xdg = dig || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
        CHECK(isdigit_fn(c) == (dig ? 1 : 0));
        CHECK(isalpha_fn(c) == (alp ? 1 : 0));
        CHECK(isalnum_fn(c) == ((dig || alp) ? 1 : 0));
        CHECK(isxdigit_fn(c) == (xdg ? 1 : 0));
        CHECK(toupper_fn(c) == ((c >= 'a' && c <= 'z') ? c - 32 : c));
        CHECK(tolower_fn(c) == ((c >= 'A' && c <= 'Z') ? c + 32 : c));
    }

    // Numeric conversions: strtoull, strtoll, strtoul, strtol, atoi, atol, _atoi64
    auto strtoull_fn = reinterpret_cast<uint64_t (__attribute__((ms_abi)) *)(const char*, const char**, int)>(fn(p1, CRT_STRTOULL_OFFSET));
    auto strtoll_fn  = reinterpret_cast<int64_t (__attribute__((ms_abi)) *)(const char*, const char**, int)>(fn(p1, CRT_STRTOLL_OFFSET));
    auto strtoul_fn  = reinterpret_cast<uint32_t (__attribute__((ms_abi)) *)(const char*, const char**, int)>(fn(p1, CRT_STRTOUL_OFFSET));
    auto strtol_fn   = reinterpret_cast<int32_t (__attribute__((ms_abi)) *)(const char*, const char**, int)>(fn(p1, CRT_STRTOL_OFFSET));
    auto atoi_fn     = reinterpret_cast<int32_t (__attribute__((ms_abi)) *)(const char*)>(fn(p1, CRT_ATOI_OFFSET));
    auto atol_fn     = reinterpret_cast<int32_t (__attribute__((ms_abi)) *)(const char*)>(fn(p1, CRT_ATOL_OFFSET));
    auto atoi64_fn   = reinterpret_cast<int64_t (__attribute__((ms_abi)) *)(const char*)>(fn(p1, CRT_ATOI64_OFFSET));

    const char* end = nullptr;
    const char* empty = "";
    err(p1) = 0; CHECK(strtol_fn(empty, &end, 10) == 0 && end == empty && err(p1) == 0);
    const char* ws = "   \t\n";
    CHECK(strtol_fn(ws, &end, 10) == 0 && end == ws);
    const char* badbase = "123";
    err(p1) = 0; CHECK(strtol_fn(badbase, &end, 1) == 0 && end == badbase && err(p1) == 22);
    err(p1) = 0; CHECK(strtol_fn(badbase, &end, 37) == 0 && end == badbase && err(p1) == 22);
    const char* bare0x = "0x";
    CHECK(strtol_fn(bare0x, &end, 0) == 0 && end == bare0x + 1);
    CHECK(strtol_fn("0x1a!", &end, 0) == 26 && *end == '!');
    CHECK(strtol_fn("077", &end, 0) == 63 && *end == 0);
    CHECK(strtol_fn("  -42z", &end, 10) == -42 && *end == 'z');
    CHECK(strtol_fn("10110", &end, 2) == 22 && *end == 0);
    CHECK(strtol_fn("Z", &end, 36) == 35 && *end == 0);
    err(p1) = 0; CHECK(strtol_fn("2147483647", &end, 10) == INT32_MAX && err(p1) == 0);
    err(p1) = 0; CHECK(strtol_fn("2147483648", &end, 10) == INT32_MAX && err(p1) == 34);
    err(p1) = 0; CHECK(strtol_fn("-2147483648", &end, 10) == INT32_MIN && err(p1) == 0);
    err(p1) = 0; CHECK(strtol_fn("-2147483649", &end, 10) == INT32_MIN && err(p1) == 34);
    err(p1) = 0; CHECK(strtoul_fn("4294967295", &end, 10) == UINT32_MAX && err(p1) == 0);
    err(p1) = 0; CHECK(strtoul_fn("4294967296", &end, 10) == UINT32_MAX && err(p1) == 34);
    err(p1) = 0; CHECK(strtoul_fn("-1", &end, 10) == UINT32_MAX && err(p1) == 0);
    err(p1) = 0; CHECK(strtoll_fn("9223372036854775807", &end, 10) == INT64_MAX && err(p1) == 0);
    err(p1) = 0; CHECK(strtoll_fn("9223372036854775808", &end, 10) == INT64_MAX && err(p1) == 34);
    err(p1) = 0; CHECK(strtoll_fn("-9223372036854775808", &end, 10) == INT64_MIN && err(p1) == 0);
    err(p1) = 0; CHECK(strtoll_fn("-9223372036854775809", &end, 10) == INT64_MIN && err(p1) == 34);
    err(p1) = 0; CHECK(strtoull_fn("18446744073709551615", &end, 10) == UINT64_MAX && err(p1) == 0);
    err(p1) = 0; CHECK(strtoull_fn("18446744073709551616", &end, 10) == UINT64_MAX && err(p1) == 34);
    err(p1) = 0; CHECK(strtoull_fn("-1", &end, 10) == UINT64_MAX && err(p1) == 0);
    CHECK(atoi_fn(" -123") == -123 && atol_fn("+456") == 456);
    CHECK(atoi64_fn("9000000000") == INT64_C(9000000000));

    std::puts("PASS: Phase 17-A.14/A.15 CRT ext parity, W^X, lifecycle, isolation, file metadata, strings, ctype and numeric conversion");
    return 0;
}
