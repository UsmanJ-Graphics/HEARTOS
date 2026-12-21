#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace Win64
{
    /* Verified Windows x64 ABI structures for the bounded Phase 18 runtime.
       Offsets are checked at compile time against the real Win64 layout. */

    /* ---- CONTEXT (1232 bytes, 16-byte aligned) ---- */
    constexpr uint32_t CONTEXT_AMD64 = 0x00100000u;
    constexpr uint32_t CONTEXT_CONTROL = CONTEXT_AMD64 | 0x00000001u;
    constexpr uint32_t CONTEXT_INTEGER = CONTEXT_AMD64 | 0x00000002u;
    constexpr uint32_t CONTEXT_SEGMENTS = CONTEXT_AMD64 | 0x00000004u;
    constexpr uint32_t CONTEXT_FLOATING_POINT = CONTEXT_AMD64 | 0x00000008u;
    constexpr uint32_t CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
    /* Context groups that HeartOS can truthfully represent and restore for
       ring-3 threads. Unsupported groups (e.g., debug/XSTATE) are rejected. */
    constexpr uint32_t CONTEXT_SUPPORTED_GET = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
    constexpr uint32_t CONTEXT_SUPPORTED_SET = CONTEXT_CONTROL | CONTEXT_INTEGER;

    /* RFLAGS bits a user thread is allowed to change via SetThreadContext.
       Privilege-sensitive bits (IOPL, IF, VM, VIF, VIP, RF, NT) are preserved. */
    constexpr uint64_t USER_MODIFIABLE_RFLAGS_MASK = 0x00000CD5ULL; /* CF,PF,AF,ZF,SF,DF,OF */

    struct alignas(16) M128A
    {
        uint64_t low;
        int64_t high;
    };
    static_assert(sizeof(M128A) == 16, "M128A size");

    struct alignas(16) Context64
    {
        uint64_t p1_home;            /* 0x000 */
        uint64_t p2_home;            /* 0x008 */
        uint64_t p3_home;            /* 0x010 */
        uint64_t p4_home;            /* 0x018 */
        uint64_t p5_home;            /* 0x020 */
        uint64_t p6_home;            /* 0x028 */
        uint32_t context_flags;      /* 0x030 */
        uint32_t mx_csr;             /* 0x034 */
        uint16_t seg_cs;             /* 0x038 */
        uint16_t seg_ds;             /* 0x03A */
        uint16_t seg_es;             /* 0x03C */
        uint16_t seg_fs;             /* 0x03E */
        uint16_t seg_gs;             /* 0x040 */
        uint16_t seg_ss;             /* 0x042 */
        uint32_t eflags;             /* 0x044 */
        uint64_t dr0;                /* 0x048 */
        uint64_t dr1;                /* 0x050 */
        uint64_t dr2;                /* 0x058 */
        uint64_t dr3;                /* 0x060 */
        uint64_t dr6;                /* 0x068 */
        uint64_t dr7;                /* 0x070 */
        uint64_t rax;                /* 0x078 */
        uint64_t rcx;                /* 0x080 */
        uint64_t rdx;                /* 0x088 */
        uint64_t rbx;                /* 0x090 */
        uint64_t rsp;                /* 0x098 */
        uint64_t rbp;                /* 0x0A0 */
        uint64_t rsi;                /* 0x0A8 */
        uint64_t rdi;                /* 0x0B0 */
        uint64_t r8;                 /* 0x0B8 */
        uint64_t r9;                 /* 0x0C0 */
        uint64_t r10;                /* 0x0C8 */
        uint64_t r11;                /* 0x0D0 */
        uint64_t r12;                /* 0x0D8 */
        uint64_t r13;                /* 0x0E0 */
        uint64_t r14;                /* 0x0E8 */
        uint64_t r15;                /* 0x0F0 */
        uint64_t rip;                /* 0x0F8 */
        uint8_t flt_save[512];       /* 0x100..0x2FF */
        M128A vector_register[26];   /* 0x300..0x49F */
        uint64_t vector_control;     /* 0x4A0 */
        uint64_t debug_control;      /* 0x4A8 */
        uint64_t last_branch_to_rip; /* 0x4B0 */
        uint64_t last_branch_from_rip;/* 0x4B8 */
        uint64_t last_exception_to_rip;/* 0x4C0 */
        uint64_t last_exception_from_rip;/* 0x4C8 */
    };
    static_assert(sizeof(Context64) == 1232, "CONTEXT x64 size");
    static_assert(alignof(Context64) == 16, "CONTEXT x64 alignment");
    static_assert(offsetof(Context64, context_flags) == 0x30, "ContextFlags");
    static_assert(offsetof(Context64, mx_csr) == 0x34, "MxCsr");
    static_assert(offsetof(Context64, seg_cs) == 0x38, "SegCs");
    static_assert(offsetof(Context64, seg_ss) == 0x42, "SegSs");
    static_assert(offsetof(Context64, eflags) == 0x44, "EFlags");
    static_assert(offsetof(Context64, rax) == 0x78, "Rax");
    static_assert(offsetof(Context64, rsp) == 0x98, "Rsp");
    static_assert(offsetof(Context64, rbp) == 0xA0, "Rbp");
    static_assert(offsetof(Context64, r8) == 0xB8, "R8");
    static_assert(offsetof(Context64, r15) == 0xF0, "R15");
    static_assert(offsetof(Context64, rip) == 0xF8, "Rip");
    static_assert(offsetof(Context64, flt_save) == 0x100, "FltSave");
    static_assert(offsetof(Context64, vector_register) == 0x300, "VectorRegister");

    /* Helper accessor matching AMD64 unwind register numbering (0..15). */
    inline uint64_t* context_gp_register(Context64& ctx, uint8_t reg)
    {
        switch (reg)
        {
        case 0: return &ctx.rax;
        case 1: return &ctx.rcx;
        case 2: return &ctx.rdx;
        case 3: return &ctx.rbx;
        case 4: return &ctx.rsp;
        case 5: return &ctx.rbp;
        case 6: return &ctx.rsi;
        case 7: return &ctx.rdi;
        case 8: return &ctx.r8;
        case 9: return &ctx.r9;
        case 10: return &ctx.r10;
        case 11: return &ctx.r11;
        case 12: return &ctx.r12;
        case 13: return &ctx.r13;
        case 14: return &ctx.r14;
        case 15: return &ctx.r15;
        default: return nullptr;
        }
    }

    /* ---- EXCEPTION_RECORD (152 bytes) ---- */
    constexpr size_t EXCEPTION_MAXIMUM_PARAMETERS = 15;
    constexpr uint32_t EXCEPTION_NONCONTINUABLE = 0x1u;
    constexpr uint32_t EXCEPTION_UNWINDING = 0x2u;
    constexpr uint32_t EXCEPTION_EXIT_UNWIND = 0x4u;
    constexpr uint32_t EXCEPTION_TARGET_UNWIND = 0x20u;
    constexpr int32_t EXCEPTION_CONTINUE_EXECUTION = -1;
    constexpr int32_t EXCEPTION_CONTINUE_SEARCH = 0;
    constexpr int32_t EXCEPTION_EXECUTE_HANDLER = 1;
    /* EXCEPTION_DISPOSITION values returned by __C_specific_handler. */
    constexpr uint32_t ExceptionContinueExecution = 0;
    constexpr uint32_t ExceptionContinueSearch = 1;
    constexpr uint32_t ExceptionNestedException = 2;
    constexpr uint32_t ExceptionCollidedUnwind = 3;

    struct ExceptionRecord64
    {
        uint32_t exception_code;                                  /* 0x00 */
        uint32_t exception_flags;                                 /* 0x04 */
        uint64_t exception_record;                                /* 0x08 */
        uint64_t exception_address;                               /* 0x10 */
        uint32_t number_parameters;                               /* 0x18 */
        uint32_t unused_alignment;                                /* 0x1C */
        uint64_t exception_information[EXCEPTION_MAXIMUM_PARAMETERS]; /* 0x20 */
    };
    static_assert(sizeof(ExceptionRecord64) == 152, "EXCEPTION_RECORD x64 size");
    static_assert(offsetof(ExceptionRecord64, exception_code) == 0x00, "ExceptionCode");
    static_assert(offsetof(ExceptionRecord64, exception_flags) == 0x04, "ExceptionFlags");
    static_assert(offsetof(ExceptionRecord64, exception_record) == 0x08, "ExceptionRecord");
    static_assert(offsetof(ExceptionRecord64, exception_address) == 0x10, "ExceptionAddress");
    static_assert(offsetof(ExceptionRecord64, number_parameters) == 0x18, "NumberParameters");
    static_assert(offsetof(ExceptionRecord64, exception_information) == 0x20, "ExceptionInformation");

    /* ---- DISPATCHER_CONTEXT (80 bytes) ---- */
    struct DispatcherContext64
    {
        uint64_t control_pc;         /* 0x00 */
        uint64_t image_base;         /* 0x08 */
        uint64_t function_entry;     /* 0x10 */
        uint64_t establisher_frame;  /* 0x18 */
        uint64_t target_ip;          /* 0x20 */
        uint64_t context_record;     /* 0x28 */
        uint64_t language_handler;   /* 0x30 */
        uint64_t handler_data;       /* 0x38 */
        uint64_t history_table;      /* 0x40 */
        uint32_t scope_index;        /* 0x48 */
        uint32_t fill0;              /* 0x4C */
    };
    static_assert(sizeof(DispatcherContext64) == 80, "DISPATCHER_CONTEXT x64 size");
    static_assert(offsetof(DispatcherContext64, control_pc) == 0x00, "ControlPc");
    static_assert(offsetof(DispatcherContext64, image_base) == 0x08, "ImageBase");
    static_assert(offsetof(DispatcherContext64, function_entry) == 0x10, "FunctionEntry");
    static_assert(offsetof(DispatcherContext64, establisher_frame) == 0x18, "EstablisherFrame");
    static_assert(offsetof(DispatcherContext64, target_ip) == 0x20, "TargetIp");
    static_assert(offsetof(DispatcherContext64, context_record) == 0x28, "ContextRecord");
    static_assert(offsetof(DispatcherContext64, language_handler) == 0x30, "LanguageHandler");
    static_assert(offsetof(DispatcherContext64, handler_data) == 0x38, "HandlerData");
    static_assert(offsetof(DispatcherContext64, history_table) == 0x40, "HistoryTable");
    static_assert(offsetof(DispatcherContext64, scope_index) == 0x48, "ScopeIndex");

    /* ---- _JUMP_BUFFER (256 bytes, 16-byte aligned) ---- */
    struct alignas(16) JmpBuf64
    {
        uint64_t frame;          /* 0x00 */
        uint64_t rbx;            /* 0x08 */
        uint64_t rsp;            /* 0x10 */
        uint64_t rbp;            /* 0x18 */
        uint64_t rsi;            /* 0x20 */
        uint64_t rdi;            /* 0x28 */
        uint64_t r12;            /* 0x30 */
        uint64_t r13;            /* 0x38 */
        uint64_t r14;            /* 0x40 */
        uint64_t r15;            /* 0x48 */
        uint64_t rip;            /* 0x50 */
        uint32_t mx_csr;         /* 0x58 */
        uint16_t fp_csr;         /* 0x5C */
        uint16_t spare;          /* 0x5E */
        M128A xmm6_to_15[10];    /* 0x60..0xFF */
    };
    static_assert(sizeof(JmpBuf64) == 256, "_JUMP_BUFFER x64 size");
    static_assert(offsetof(JmpBuf64, rbx) == 0x08, "JmpBuf Rbx");
    static_assert(offsetof(JmpBuf64, rsp) == 0x10, "JmpBuf Rsp");
    static_assert(offsetof(JmpBuf64, r12) == 0x30, "JmpBuf R12");
    static_assert(offsetof(JmpBuf64, rip) == 0x50, "JmpBuf Rip");
    static_assert(offsetof(JmpBuf64, mx_csr) == 0x58, "JmpBuf MxCsr");
    static_assert(offsetof(JmpBuf64, xmm6_to_15) == 0x60, "JmpBuf Xmm6");

    /* ---- AMD64 .pdata / .xdata unwind structures ---- */
    struct RuntimeFunction64
    {
        uint32_t begin_address;
        uint32_t end_address;
        uint32_t unwind_info_address;
    };
    static_assert(sizeof(RuntimeFunction64) == 12, "RUNTIME_FUNCTION size");

    struct ScopeRecord64
    {
        uint32_t begin_address;
        uint32_t end_address;
        uint32_t handler_address;
        uint32_t jump_target;
    };
    static_assert(sizeof(ScopeRecord64) == 16, "SCOPE_RECORD size");

    constexpr uint8_t UNW_FLAG_NHANDLER = 0x0;
    constexpr uint8_t UNW_FLAG_EHANDLER = 0x1;
    constexpr uint8_t UNW_FLAG_UHANDLER = 0x2;
    constexpr uint8_t UNW_FLAG_CHAININFO = 0x4;

    constexpr uint8_t UNW_HANDLER_EXCEPTION = 1;
    constexpr uint8_t UNW_HANDLER_UNWIND = 2;

    constexpr uint8_t UWOP_PUSH_NONVOL = 0;
    constexpr uint8_t UWOP_ALLOC_LARGE = 1;
    constexpr uint8_t UWOP_ALLOC_SMALL = 2;
    constexpr uint8_t UWOP_SET_FPREG = 3;
    constexpr uint8_t UWOP_SAVE_NONVOL = 4;
    constexpr uint8_t UWOP_SAVE_NONVOL_FAR = 5;
    constexpr uint8_t UWOP_EPILOG = 6;
    constexpr uint8_t UWOP_SAVE_XMM128 = 8;
    constexpr uint8_t UWOP_SAVE_XMM128_FAR = 9;
    constexpr uint8_t UWOP_PUSH_MACHFRAME = 10;

    /* ---- Bounded PEB64 & RTL_USER_PROCESS_PARAMETERS64 offsets ---- */
    constexpr uint32_t PEB_BEING_DEBUGGED_OFFSET = 0x002;
    constexpr uint32_t PEB_MUTANT_OFFSET = 0x008;
    constexpr uint32_t PEB_IMAGE_BASE_OFFSET = 0x010;
    constexpr uint32_t PEB_LDR_OFFSET = 0x018;
    constexpr uint32_t PEB_PROCESS_PARAMETERS_OFFSET = 0x020;
    constexpr uint32_t PEB_PROCESS_HEAP_OFFSET = 0x030;
    constexpr uint32_t PEB_NUMBER_OF_PROCESSORS_OFFSET = 0x0B8;
    constexpr uint32_t PEB_OS_MAJOR_VERSION_OFFSET = 0x118;
    constexpr uint32_t PEB_OS_MINOR_VERSION_OFFSET = 0x11C;
    constexpr uint32_t PEB_SIZE = 0x300;
    constexpr uint32_t PEB_PARAMETERS_OFFSET = 0x400;

    /* Bounded UNICODE_STRING (16 bytes). */
    struct UnicodeString64
    {
        uint16_t length;
        uint16_t maximum_length;
        uint32_t reserved;
        uint64_t buffer;
    };
    static_assert(sizeof(UnicodeString64) == 16, "UNICODE_STRING x64 size");

    /* Bounded RTL_USER_PROCESS_PARAMETERS subset placed at PEB page + 0x400. */
    constexpr uint32_t PARAMS_MAX_LENGTH_OFFSET = 0x000;
    constexpr uint32_t PARAMS_LENGTH_OFFSET = 0x004;
    constexpr uint32_t PARAMS_FLAGS_OFFSET = 0x008;
    constexpr uint32_t PARAMS_STD_INPUT_OFFSET = 0x020;
    constexpr uint32_t PARAMS_STD_OUTPUT_OFFSET = 0x028;
    constexpr uint32_t PARAMS_STD_ERROR_OFFSET = 0x030;
    constexpr uint32_t PARAMS_CURRENT_DIR_OFFSET = 0x038;
    constexpr uint32_t PARAMS_IMAGE_PATH_OFFSET = 0x060;
    constexpr uint32_t PARAMS_COMMAND_LINE_OFFSET = 0x070;
    constexpr uint32_t PARAMS_ENVIRONMENT_OFFSET = 0x080;
    constexpr uint32_t PARAMS_SIZE = 0x100;

    /* ---- Bounded TEB64 offsets (standard AMD64 Windows layout) ---- */
    constexpr uint32_t TEB_EXCEPTION_LIST_OFFSET = 0x000;
    constexpr uint32_t TEB_STACK_BASE_OFFSET = 0x008;
    constexpr uint32_t TEB_STACK_LIMIT_OFFSET = 0x010;
    constexpr uint32_t TEB_ARBITRARY_USER_PTR_OFFSET = 0x028;
    constexpr uint32_t TEB_SELF_OFFSET = 0x030;
    constexpr uint32_t TEB_CLIENT_PID_OFFSET = 0x040;
    constexpr uint32_t TEB_CLIENT_TID_OFFSET = 0x048;
    constexpr uint32_t TEB_TLS_POINTER_OFFSET = 0x058;
    constexpr uint32_t TEB_PEB_OFFSET = 0x060;
    constexpr uint32_t TEB_LAST_ERROR_OFFSET = 0x068;
    /* Static TLS vector kept at TEB + 0x100 to match existing static TLS layout. */
    constexpr uint32_t TEB_STATIC_TLS_VECTOR_OFFSET = 0x100;
    /* Standard Windows x64 TlsSlots[64] is at TEB + 0x1480; our TEB is a single
       4 KiB page for Phase 18 (dynamic TlsAlloc/Get/Set remain syscall-backed). */
    constexpr uint32_t TEB_TLS_STORAGE_OFFSET = 0x200;
    constexpr uint32_t TEB_TLS_STORAGE_SLOTS = 64;

    /* ---- Thread priorities (Win32) ---- */
    constexpr int32_t THREAD_PRIORITY_LOWEST = -2;
    constexpr int32_t THREAD_PRIORITY_BELOW_NORMAL = -1;
    constexpr int32_t THREAD_PRIORITY_NORMAL = 0;
    constexpr int32_t THREAD_PRIORITY_ABOVE_NORMAL = 1;
    constexpr int32_t THREAD_PRIORITY_HIGHEST = 2;
    constexpr int32_t THREAD_PRIORITY_IDLE = -15;
    constexpr int32_t THREAD_PRIORITY_TIME_CRITICAL = 15;
    constexpr int32_t THREAD_PRIORITY_ERROR_RETURN = 0x7FFFFFFF;

    /* ---- Signals (MSVCRT values verified via x86_64-w64-mingw32-gcc) ---- */
    constexpr int32_t WIN_SIGINT = 2;
    constexpr int32_t WIN_SIGILL = 4;
    constexpr int32_t WIN_SIGFPE = 8;
    constexpr int32_t WIN_SIGSEGV = 11;
    constexpr int32_t WIN_SIGTERM = 15;
    constexpr int32_t WIN_SIGABRT = 22;
    constexpr uint64_t WIN_SIG_DFL = 0ULL;
    constexpr uint64_t WIN_SIG_IGN = 1ULL;
    constexpr uint64_t WIN_SIG_ERR = UINT64_MAX;
}
}
