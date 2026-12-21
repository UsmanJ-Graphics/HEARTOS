// Cross-platform host test for Phase 18: Win64 runtime ABI, PEB/TEB,
// AMD64 unwind (.pdata/.xdata), import parity (all 24 exports), and native
// W^X execution of phase18_stubs.S (RtlCaptureContext, _setjmp/longjmp,
// signal, SetUnhandledExceptionFilter/UnhandledExceptionFilter, syscall ABI).
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#ifdef _WIN32
extern "C" {
__declspec(dllimport) void* __stdcall VirtualAlloc(void*, size_t, uint32_t, uint32_t);
__declspec(dllimport) int __stdcall VirtualProtect(void*, size_t, uint32_t, uint32_t*);
__declspec(dllimport) int __stdcall VirtualFree(void*, size_t, uint32_t);
}
static constexpr uint32_t W32_MEM_COMMIT = 0x1000u;
static constexpr uint32_t W32_MEM_RESERVE = 0x2000u;
static constexpr uint32_t W32_MEM_RELEASE = 0x8000u;
static constexpr uint32_t W32_PAGE_READWRITE = 0x04u;
static constexpr uint32_t W32_PAGE_EXECUTE_READ = 0x20u;
#else
#include <sys/mman.h>
#endif
#include "kernel/process/win64_runtime.hpp"
#include "kernel/process/win64_peb_teb.hpp"
#include "kernel/process/win64_unwind.hpp"
#include "kernel/process/winapi_compat.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

namespace {

struct P18Region {
    uint8_t* base = nullptr; // 3 pages: state(RW) @+0x0000, p18_code(RX) @+0x3000, peb(RW) @+0x4000
    // Actual offsets matching phase18_stubs.S:
    //   state    = base - 0x3000
    //   peb_page = base + 0x1000
    // So allocate 5 contiguous 4 KiB pages:
    //   +0x0000: state (RW)
    //   +0x1000: unused pad
    //   +0x2000: unused pad
    //   +0x3000: phase18_code (RX)
    //   +0x4000: peb_page (RW)
    size_t size = 5 * 4096;
    bool alloc() {
#ifdef _WIN32
        base = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, W32_MEM_COMMIT | W32_MEM_RESERVE, W32_PAGE_READWRITE));
        return base != nullptr;
#else
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return false;
        base = static_cast<uint8_t*>(p);
        return true;
#endif
    }
    bool protect_rx(size_t off, size_t len) {
#ifdef _WIN32
        uint32_t old = 0;
        return VirtualProtect(base + off, len, W32_PAGE_EXECUTE_READ, &old) != 0;
#else
        return mprotect(base + off, len, PROT_READ | PROT_EXEC) == 0;
#endif
    }
    ~P18Region() {
        if (!base) return;
#ifdef _WIN32
        VirtualFree(base, 0, W32_MEM_RELEASE);
#else
        munmap(base, size);
#endif
    }
};

struct FakeMem {
    uint64_t base;
    uint8_t* data;
    size_t size;
};

bool fake_read_mem(void* ud, uint64_t addr, void* out, size_t len) {
    const auto* m = static_cast<const FakeMem*>(ud);
    if (!m || addr < m->base || addr - m->base > m->size || len > m->size - (addr - m->base))
        return false;
    std::memcpy(out, m->data + (addr - m->base), len);
    return true;
}

uint64_t g_last_syscall_num = 0;
uint64_t g_last_a1 = 0, g_last_a2 = 0;
int g_lock_depth = 0;
int g_exit_calls = 0;
uint32_t g_exit_code = 0;
uint32_t g_mock_prev_suspend = 2;
int64_t g_mock_rc = 0;

extern "C" __attribute__((ms_abi)) int64_t fake_p18_syscall(
    uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
    (void)a3; (void)a4;
    // Note: phase18_stubs.S stores syscall num in [rsp+0x20] before calling hook;
    // for unit verification, inspect side-effects through specific args.
    g_last_a1 = a1;
    g_last_a2 = a2;
    if (g_last_syscall_num == 91 || g_last_syscall_num == 92) {
        if (g_mock_rc == 0 && a2)
            *reinterpret_cast<uint32_t*>(a2) = g_mock_prev_suspend;
        return g_mock_rc;
    }
    if (g_last_syscall_num == 96) { ++g_lock_depth; return 0; }
    if (g_last_syscall_num == 97) { --g_lock_depth; return 0; }
    return g_mock_rc;
}

extern "C" __attribute__((ms_abi)) void fake_p18_exit(uint32_t code) {
    ++g_exit_calls;
    g_exit_code = code;
}

static int32_t __attribute__((ms_abi)) custom_uef(void* /*info*/) { return 42; }
static void __attribute__((ms_abi)) dummy_sig(int /*sig*/) {}

static uint64_t read_u64(const uint8_t* p, size_t off) {
    uint64_t v = 0;
    std::memcpy(&v, p + off, 8);
    return v;
}
static uint32_t read_u32(const uint8_t* p, size_t off) {
    uint32_t v = 0;
    std::memcpy(&v, p + off, 4);
    return v;
}

static void test_peb_teb() {
    using namespace Process::Win64;
    uint8_t peb[4096]{};
    uint8_t teb1[4096]{};
    uint8_t teb2[4096]{};
    constexpr uint64_t PEB_VA = 0x14000A000ULL;
    constexpr uint64_t IMG_BASE = 0x140000000ULL;
    constexpr uint64_t CMD_W = 0x140001200ULL;
    constexpr uint64_t ENV_VA = 0x140006600ULL;
    constexpr uint64_t TEB1_VA = 0x14000B000ULL;
    constexpr uint64_t TEB2_VA = 0x5001050000ULL;

    CHECK(!build_peb_page(nullptr, 4096, PEB_VA, IMG_BASE, CMD_W, 20, ENV_VA));
    CHECK(build_peb_page(peb, sizeof(peb), PEB_VA, IMG_BASE, CMD_W, 20, ENV_VA));
    CHECK(read_u64(peb, PEB_IMAGE_BASE_OFFSET) == IMG_BASE);
    CHECK(read_u64(peb, PEB_PROCESS_PARAMETERS_OFFSET) == PEB_VA + PEB_PARAMETERS_OFFSET);
    CHECK(read_u32(peb, PEB_NUMBER_OF_PROCESSORS_OFFSET) == 1);
    CHECK(read_u32(peb, PEB_OS_MAJOR_VERSION_OFFSET) == 10);
    CHECK(read_u64(peb, PEB_PARAMETERS_OFFSET + PARAMS_ENVIRONMENT_OFFSET) == ENV_VA);
    CHECK(read_u64(peb, PEB_PARAMETERS_OFFSET + PARAMS_COMMAND_LINE_OFFSET + 8) == CMD_W);

    CHECK(!build_teb_page(teb1, 4096, TEB1_VA, PEB_VA, 0x1000, 0x1000, 7, 11));
    CHECK(build_teb_page(teb1, sizeof(teb1), TEB1_VA, PEB_VA, 0x6000, 0x2000, 7, 11, 0x14000C000ULL));
    CHECK(build_teb_page(teb2, sizeof(teb2), TEB2_VA, PEB_VA, 0x500104000ULL, 0x500100000ULL, 7, 12, 0));
    CHECK(read_u64(teb1, TEB_SELF_OFFSET) == TEB1_VA);
    CHECK(read_u64(teb2, TEB_SELF_OFFSET) == TEB2_VA);
    CHECK(read_u64(teb1, TEB_CLIENT_PID_OFFSET) == 7 && read_u64(teb1, TEB_CLIENT_TID_OFFSET) == 11);
    CHECK(read_u64(teb2, TEB_CLIENT_PID_OFFSET) == 7 && read_u64(teb2, TEB_CLIENT_TID_OFFSET) == 12);
    CHECK(read_u64(teb1, TEB_PEB_OFFSET) == PEB_VA && read_u64(teb2, TEB_PEB_OFFSET) == PEB_VA);
    CHECK(read_u64(teb1, TEB_TLS_POINTER_OFFSET) == TEB1_VA + TEB_STATIC_TLS_VECTOR_OFFSET);
    CHECK(read_u64(teb2, TEB_TLS_POINTER_OFFSET) == 0);
}

static void test_unwind() {
    using namespace Process::Win64;
    using namespace Process::Win64::Unwind;

    // Synthetic PE image + stack buffer inside 8 KiB.
    uint8_t mem[8192]{};
    constexpr uint64_t IMG = 0x400000ULL;
    // .pdata at RVA 0x100: 2 sorted RuntimeFunction64 entries.
    RuntimeFunction64 rfs[2] = {
        {0x0400, 0x0500, 0x0200},
        {0x0600, 0x0700, 0x0240},
    };
    std::memcpy(mem + 0x100, rfs, sizeof(rfs));

    // UNWIND_INFO at RVA 0x200:
    //   Version=1, Flags=UNW_FLAG_EHANDLER(1), PrologSize=0x10, CountOfCodes=3, FrameReg=0
    //   Code[0]: offset=0x10, UWOP_ALLOC_SMALL (2), info=3  -> +32 bytes
    //   Code[1]: offset=0x08, UWOP_PUSH_NONVOL (0), info=3 (RBX) -> pop RBX
    //   Code[2]: offset=0x04, UWOP_PUSH_NONVOL (0), info=5 (RBP) -> pop RBP
    //   Padded to 4 bytes (3*2=6 -> 8 bytes). Handler RVA = 0x0800. HandlerData at RVA 0x210.
    mem[0x200] = 1 | (UNW_FLAG_EHANDLER << 3);
    mem[0x201] = 0x10;
    mem[0x202] = 3;
    mem[0x203] = 0;
    mem[0x204] = 0x10; mem[0x205] = (3 << 4) | UWOP_ALLOC_SMALL;
    mem[0x206] = 0x08; mem[0x207] = (3 << 4) | UWOP_PUSH_NONVOL;
    mem[0x208] = 0x04; mem[0x209] = (5 << 4) | UWOP_PUSH_NONVOL;
    const uint32_t handler_rva = 0x0800;
    std::memcpy(mem + 0x20C, &handler_rva, 4);

    // Malformed UNWIND_INFO (version 2) at RVA 0x240.
    mem[0x240] = 2;

    // Synthetic stack at offset 0x1000..0x1100:
    //   +0x00..0x1F: local 32-byte alloc
    //   +0x20: saved RBX = 0x1122334455667788
    //   +0x28: saved RBP = 0xAABBCCDDEEFF0011
    //   +0x30: return RIP = 0x400650
    const uint64_t saved_rbx = 0x1122334455667788ULL;
    const uint64_t saved_rbp = 0xAABBCCDDEEFF0011ULL;
    const uint64_t ret_rip = 0x400650ULL;
    std::memcpy(mem + 0x1020, &saved_rbx, 8);
    std::memcpy(mem + 0x1028, &saved_rbp, 8);
    std::memcpy(mem + 0x1030, &ret_rip, 8);

    FakeMem fm{IMG, mem, sizeof(mem)};
    RuntimeFunction64 found{};
    CHECK(lookup_function_in_table(IMG + 0x450, IMG, IMG + 0x100, 2, sizeof(mem),
                                   fake_read_mem, &fm, &found));
    CHECK(found.begin_address == 0x400 && found.end_address == 0x500);
    CHECK(!lookup_function_in_table(IMG + 0x550, IMG, IMG + 0x100, 2, sizeof(mem),
                                    fake_read_mem, &fm, &found));
    CHECK(!lookup_function_in_table(IMG + 0x100, IMG, IMG + 0x100, 0, sizeof(mem),
                                    fake_read_mem, &fm, &found));

    Context64 ctx{};
    ctx.rsp = IMG + 0x1000;
    ctx.rip = IMG + 0x450;
    uint64_t handler = 0, hdata = 0, est_frame = 0;
    CHECK(virtual_unwind(UNW_HANDLER_EXCEPTION, IMG, sizeof(mem), IMG + 0x450,
                         found, &ctx, fake_read_mem, &fm, &handler, &hdata, &est_frame));
    CHECK(ctx.rbx == saved_rbx && ctx.rbp == saved_rbp);
    CHECK(ctx.rip == ret_rip && ctx.rsp == IMG + 0x1038);
    CHECK(handler == IMG + handler_rva && hdata == IMG + 0x210);
    CHECK(est_frame == IMG + 0x1000);

    // Reject malformed unwind version 2.
    CHECK(!virtual_unwind(UNW_HANDLER_EXCEPTION, IMG, sizeof(mem), IMG + 0x610,
                          rfs[1], &ctx, fake_read_mem, &fm, &handler, &hdata, &est_frame));

    // Reject truncated stack.
    ctx.rsp = IMG + 0x1FF0;
    CHECK(!virtual_unwind(UNW_HANDLER_EXCEPTION, IMG, sizeof(mem), IMG + 0x450,
                          found, &ctx, fake_read_mem, &fm, &handler, &hdata, &est_frame));
}

static void test_exports_and_native(const char* p18_bin) {
    using namespace Process::WinAPI;
    struct Exp { const char* dll; const char* name; uint32_t off; };
    const Exp exps[] = {
        {"KERNEL32.dll", "CreateThread", P18_CREATE_THREAD_OFFSET},
        {"KERNEL32.dll", "ExitThread", P18_EXIT_THREAD_OFFSET},
        {"KERNEL32.dll", "GetExitCodeThread", P18_GET_EXIT_CODE_THREAD_OFFSET},
        {"KERNEL32.dll", "SuspendThread", P18_SUSPEND_THREAD_OFFSET},
        {"KERNEL32.dll", "ResumeThread", P18_RESUME_THREAD_OFFSET},
        {"KERNEL32.dll", "SetThreadPriority", P18_SET_THREAD_PRIORITY_OFFSET},
        {"KERNEL32.dll", "GetThreadContext", P18_GET_THREAD_CONTEXT_OFFSET},
        {"KERNEL32.dll", "SetThreadContext", P18_SET_THREAD_CONTEXT_OFFSET},
        {"KERNEL32.dll", "RtlCaptureContext", P18_RTL_CAPTURE_CONTEXT_OFFSET},
        {"KERNEL32.dll", "RtlLookupFunctionEntry", P18_RTL_LOOKUP_FE_OFFSET},
        {"KERNEL32.dll", "RtlAddFunctionTable", P18_RTL_ADD_FT_OFFSET},
        {"KERNEL32.dll", "RtlVirtualUnwind", P18_RTL_VIRTUAL_UNWIND_OFFSET},
        {"KERNEL32.dll", "RtlUnwindEx", P18_RTL_UNWIND_EX_OFFSET},
        {"KERNEL32.dll", "RaiseException", P18_RAISE_EXCEPTION_OFFSET},
        {"KERNEL32.dll", "SetUnhandledExceptionFilter", P18_SET_UEF_OFFSET},
        {"KERNEL32.dll", "UnhandledExceptionFilter", P18_UEF_OFFSET},
        {"MSVCRT.dll", "_beginthreadex", P18_BEGINTHREADEX_OFFSET},
        {"MSVCRT.dll", "_endthreadex", P18_ENDTHREADEX_OFFSET},
        {"MSVCRT.dll", "_lock", P18_LOCK_OFFSET},
        {"MSVCRT.dll", "_unlock", P18_UNLOCK_OFFSET},
        {"MSVCRT.dll", "__C_specific_handler", P18_C_SPECIFIC_HANDLER_OFFSET},
        {"MSVCRT.dll", "_setjmp", P18_SETJMP_OFFSET},
        {"MSVCRT.dll", "longjmp", P18_LONGJMP_OFFSET},
        {"MSVCRT.dll", "signal", P18_SIGNAL_OFFSET},
    };
    constexpr uint64_t BASE = 0x50000000ULL;
    for (const auto& e : exps) {
        Process::PE64::ImportModule m{};
        Process::PE64::Import i{};
        std::strcpy(m.name, e.dll);
        std::strcpy(i.name, e.name);
        uint64_t sa = 0, da = 0;
        CHECK(resolve_import(m, i, BASE, &sa) && sa == BASE + e.off);
        CHECK(resolve_export(e.dll, e.name, BASE, &da) && da == BASE + e.off);
        const char* wrong = std::strcmp(e.dll, "KERNEL32.dll") == 0 ? "MSVCRT.dll" : "KERNEL32.dll";
        std::strcpy(m.name, wrong);
        CHECK(!resolve_import(m, i, BASE, &sa));
        CHECK(!resolve_export(wrong, e.name, BASE, &da));
    }

    P18Region r;
    CHECK(r.alloc());
    FILE* f = std::fopen(p18_bin, "rb"); CHECK(f);
    CHECK(std::fread(r.base + 0x3000, 1, 4096, f) == 4096);
    std::fclose(f);
    auto sh = &fake_p18_syscall;
    auto ex = &fake_p18_exit;
    std::memcpy(r.base + 0x48c0, &sh, sizeof(sh));
    std::memcpy(r.base + 0x48c8, &ex, sizeof(ex));
    CHECK(r.protect_rx(0x3000, 4096));

    auto fn = [&](uint32_t off) { return r.base + 0x3000 + (off - PHASE18_CODE_OFFSET); };
    auto err = [&]() -> int32_t& { return *reinterpret_cast<int32_t*>(r.base); };

    // 1. RtlCaptureContext
    auto cap = reinterpret_cast<void (__attribute__((ms_abi)) *)(Process::Win64::Context64*)>(fn(P18_RTL_CAPTURE_CONTEXT_OFFSET));
    Process::Win64::Context64 ctx{};
    cap(&ctx);
    CHECK(ctx.context_flags == (Process::Win64::CONTEXT_AMD64 | Process::Win64::CONTEXT_CONTROL | Process::Win64::CONTEXT_INTEGER));
    CHECK(ctx.rip != 0 && ctx.rsp != 0 && ctx.rax == 0 && ctx.seg_cs == 0x33 && ctx.seg_ss == 0x2b);

    // 2. _setjmp / longjmp (both nonzero and zero->1 value)
    auto sj = reinterpret_cast<int (__attribute__((ms_abi)) *)(Process::Win64::JmpBuf64*, void*)>(fn(P18_SETJMP_OFFSET));
    auto lj = reinterpret_cast<void (__attribute__((ms_abi)) *)(Process::Win64::JmpBuf64*, int)>(fn(P18_LONGJMP_OFFSET));
    Process::Win64::JmpBuf64 jb{};
    int v = sj(&jb, reinterpret_cast<void*>(0x1234));
    if (v == 0) {
        lj(&jb, 77);
        CHECK(false);
    }
    CHECK(v == 77 && jb.frame == 0x1234 && jb.rip != 0);

    Process::Win64::JmpBuf64 jb2{};
    int v2 = sj(&jb2, nullptr);
    if (v2 == 0) {
        lj(&jb2, 0);
        CHECK(false);
    }
    CHECK(v2 == 1);

    // 3. signal()
    auto sig = reinterpret_cast<uint64_t (__attribute__((ms_abi)) *)(int, uint64_t)>(fn(P18_SIGNAL_OFFSET));
    CHECK(sig(Process::Win64::WIN_SIGINT, reinterpret_cast<uint64_t>(&dummy_sig)) == 0);
    CHECK(sig(Process::Win64::WIN_SIGINT, Process::Win64::WIN_SIG_IGN) == reinterpret_cast<uint64_t>(&dummy_sig));
    CHECK(sig(Process::Win64::WIN_SIGABRT, Process::Win64::WIN_SIG_DFL) == 0);
    err() = 0;
    CHECK(sig(999, 0) == Process::Win64::WIN_SIG_ERR && err() == 22);

    // 4. SetUnhandledExceptionFilter / UnhandledExceptionFilter
    auto set_uef = reinterpret_cast<uint64_t (__attribute__((ms_abi)) *)(uint64_t)>(fn(P18_SET_UEF_OFFSET));
    auto uef = reinterpret_cast<int32_t (__attribute__((ms_abi)) *)(void*)>(fn(P18_UEF_OFFSET));
    CHECK(uef(nullptr) == 1); // default EXCEPTION_EXECUTE_HANDLER
    CHECK(set_uef(reinterpret_cast<uint64_t>(&custom_uef)) == 0);
    CHECK(uef(nullptr) == 42);
    CHECK(set_uef(0) == reinterpret_cast<uint64_t>(&custom_uef));
    CHECK(uef(nullptr) == 1);

    // 5. _lock / _unlock / SuspendThread / ResumeThread / _beginthreadex validation
    auto susp = reinterpret_cast<uint32_t (__attribute__((ms_abi)) *)(uint32_t)>(fn(P18_SUSPEND_THREAD_OFFSET));
    auto resm = reinterpret_cast<uint32_t (__attribute__((ms_abi)) *)(uint32_t)>(fn(P18_RESUME_THREAD_OFFSET));
    auto lck  = reinterpret_cast<void (__attribute__((ms_abi)) *)(int)>(fn(P18_LOCK_OFFSET));
    auto ulck = reinterpret_cast<void (__attribute__((ms_abi)) *)(int)>(fn(P18_UNLOCK_OFFSET));
    auto btx  = reinterpret_cast<uint64_t (__attribute__((ms_abi)) *)(void*, uint32_t, void*, void*, uint32_t, uint32_t*)>(fn(P18_BEGINTHREADEX_OFFSET));

    g_last_syscall_num = 91; g_mock_rc = 0; g_mock_prev_suspend = 3;
    CHECK(susp(0x201) == 3 && g_last_a1 == 0x201);
    g_last_syscall_num = 92; g_mock_prev_suspend = 1;
    CHECK(resm(0x201) == 1);
    g_mock_rc = -9;
    CHECK(susp(0x999) == 0xFFFFFFFFu && *reinterpret_cast<uint32_t*>(r.base + 4) == 6);
    g_last_syscall_num = 96; g_mock_rc = 0; lck(1); CHECK(g_lock_depth == 1);
    g_last_syscall_num = 97; ulck(1); CHECK(g_lock_depth == 0);
    err() = 0; CHECK(btx(nullptr, 0, nullptr, nullptr, 0, nullptr) == 0 && err() == 22);
    err() = 0; CHECK(btx(nullptr, 0, reinterpret_cast<void*>(0x1000), nullptr, 4, nullptr) == 0 && err() == 22);
}

} // namespace

int main(int argc, char** argv) {
    CHECK(argc == 2);
    test_peb_teb();
    test_unwind();
    test_exports_and_native(argv[1]);
    std::puts("PASS: Phase 18 PEB/TEB, AMD64 unwind, 24 exports parity, W^X native stubs (RtlCaptureContext, _setjmp/longjmp, signal, UEF, suspend/resume, lock/unlock, _beginthreadex)");
    return 0;
}
