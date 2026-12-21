#pragma once

#include "win64_runtime.hpp"

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace Win64
{
    /* ---- Phase 19 RW Data Page Layout (stub_base + 0xD000) ---- */
    constexpr uint32_t P19_PIOINFO_PTRS_OFFSET = 0x000;   /* uint64_t[64] */
    constexpr uint32_t P19_PIOINFO_PTR_COUNT = 64;
    constexpr uint32_t P19_IOINFO_ARRAY_OFFSET = 0x200;   /* ioinfo[16] */
    constexpr uint32_t P19_IOINFO_COUNT = 16;
    constexpr uint32_t P19_IOINFO_STRIDE = 56;            /* MinGW/MSVC x64 ioinfo size */
    constexpr uint32_t P19_WIDE_PB_OFFSET = 0x580;        /* uint16_t[16] */
    constexpr uint32_t P19_WIDE_PB_VALID_OFFSET = 0x5A0;  /* uint8_t[16] */
    constexpr uint32_t P19_LDR_DATA_OFFSET = 0x600;       /* PEB_LDR_DATA64 subset */
    constexpr uint32_t P19_NATIVE_SYS_HOOK_OFFSET = 0xF00;

    static_assert(P19_IOINFO_ARRAY_OFFSET + P19_IOINFO_COUNT * P19_IOINFO_STRIDE <= P19_WIDE_PB_OFFSET,
                  "__pioinfo array bounds");
    static_assert(P19_WIDE_PB_VALID_OFFSET + P19_IOINFO_COUNT <= P19_LDR_DATA_OFFSET,
                  "wide pushback bounds");

    /* ioinfo osfile flags (MSVCRT). */
    constexpr uint8_t IOINFO_FOPEN = 0x01;
    constexpr uint8_t IOINFO_FEOF  = 0x02;
    constexpr uint8_t IOINFO_FDEV  = 0x40;
    constexpr uint8_t IOINFO_FTEXT = 0x80;

    /* ---- Module / DLL loader limits & handles ---- */
    constexpr size_t MAX_PROCESS_MODULES = 16;
    constexpr size_t MAX_MODULE_NAME_LEN = 64;
    constexpr size_t MAX_MODULE_TLS_CBS = 4;
    constexpr size_t MAX_FORWARD_DEPTH = 8;

    constexpr uint32_t DLL_PROCESS_DETACH = 0;
    constexpr uint32_t DLL_PROCESS_ATTACH = 1;
    constexpr uint32_t DLL_THREAD_ATTACH  = 2;
    constexpr uint32_t DLL_THREAD_DETACH  = 3;

    /* Supported GetModuleHandleEx flags. */
    constexpr uint32_t GET_MODULE_HANDLE_EX_FLAG_PIN = 0x1;
    constexpr uint32_t GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 0x2;
    constexpr uint32_t GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x4;

    /* Supported LoadLibraryEx flags. */
    constexpr uint32_t LOAD_LIBRARY_SUPPORTED_FLAGS = 0; /* Reject unsupported flags predictably. */

    /* ---- File Mapping limits & constants ---- */
    constexpr size_t MAX_FILE_MAPPINGS = 8;
    constexpr size_t MAX_MAP_VIEWS = 8;
    constexpr size_t MAX_MAPPING_PAGES = 64; /* 256 KiB per mapping */
    constexpr uint32_t FIRST_MAPPING_HANDLE = 0x300;
    constexpr uint64_t MAX_MAPPING_BYTES = MAX_MAPPING_PAGES * 4096ULL;
    constexpr uint32_t MAP_PAGE_READONLY  = 0x02;
    constexpr uint32_t MAP_PAGE_READWRITE = 0x04;
    constexpr uint32_t FILE_MAP_WRITE = 0x02;
    constexpr uint32_t FILE_MAP_READ  = 0x04;
    constexpr uint32_t FILE_MAP_ALL_ACCESS = 0xF001F;
    constexpr size_t MAX_MAP_NAME_LEN = 64;

    /* ---- OVERLAPPED (32 bytes on AMD64) ---- */
    struct Overlapped64
    {
        uint64_t internal;      /* 0x00 */
        uint64_t internal_high; /* 0x08 */
        uint32_t offset;        /* 0x10 */
        uint32_t offset_high;   /* 0x14 */
        uint64_t h_event;       /* 0x18 */
    };
    static_assert(sizeof(Overlapped64) == 32, "OVERLAPPED x64 size");
    static_assert(offsetof(Overlapped64, offset) == 0x10, "OVERLAPPED Offset");
    static_assert(offsetof(Overlapped64, h_event) == 0x18, "OVERLAPPED hEvent");

    /* LoadLibraryEx out_init_info layout shared with phase19_stubs.S */
    struct DllInitInfo64
    {
        uint64_t hmodule;
        uint64_t entry_va;
        uint64_t tls_cb_count;
        uint64_t tls_cbs[MAX_MODULE_TLS_CBS];
    };
    static_assert(sizeof(DllInitInfo64) == 56, "DllInitInfo64 size");

    /* ---- Registry limits & constants ---- */
    constexpr uint64_t WIN_HKEY_CURRENT_USER  = 0x80000001ULL;
    constexpr uint64_t WIN_HKEY_LOCAL_MACHINE = 0x80000002ULL;
    constexpr uint32_t FIRST_REG_HANDLE = 0x400;
    constexpr size_t MAX_REG_KEYS = 16;
    constexpr size_t MAX_REG_VALUES = 32;
    constexpr size_t MAX_REG_NAME_LEN = 64;
    constexpr size_t MAX_REG_DATA_BYTES = 256;
    constexpr uint32_t WIN_REG_SZ        = 1;
    constexpr uint32_t WIN_REG_EXPAND_SZ = 2;
    constexpr uint32_t WIN_REG_BINARY    = 3;
    constexpr uint32_t WIN_REG_DWORD     = 4;
    constexpr uint32_t WIN_REG_QWORD     = 11;

    /* Win32 LSTATUS error codes (negated when returned from syscall). */
    constexpr int32_t REG_OK = 0;
    constexpr int32_t REG_ERR_FILE_NOT_FOUND = -2;
    constexpr int32_t REG_ERR_ACCESS_DENIED  = -5;
    constexpr int32_t REG_ERR_INVALID_HANDLE = -6;
    constexpr int32_t REG_ERR_OUTOFMEMORY    = -14;
    constexpr int32_t REG_ERR_INVALID_PARAM  = -87;
    constexpr int32_t REG_ERR_MORE_DATA      = -234;
    constexpr int32_t REG_ERR_NO_MORE_ITEMS  = -259;

    /* ---- Helper structures ---- */
    struct ModuleEntry
    {
        bool used;
        bool is_dll;
        bool disable_thread_calls;
        bool pinned;
        char name[MAX_MODULE_NAME_LEN];
        uint64_t base;
        uint32_t size;
        uint64_t entry_va;
        uint32_t export_rva;
        uint32_t export_size;
        uint32_t ref_count;
        uint32_t tls_cb_count;
        uint64_t tls_cbs[MAX_MODULE_TLS_CBS];
    };

    struct ModuleTable
    {
        ModuleEntry entries[MAX_PROCESS_MODULES];
        void clear();
        int find_by_name(const char* name) const;
        int find_by_base(uint64_t base) const;
        int find_by_address(uint64_t addr) const;
        int add(const char* name, uint64_t base, uint32_t size,
                uint64_t entry_va, uint32_t export_rva, uint32_t export_size,
                bool is_dll);
        void remove(int index);
    };

    struct RegKey
    {
        bool used;
        uint64_t root;
        uint32_t open_refs;
        char path[MAX_REG_NAME_LEN];
    };

    struct RegValue
    {
        bool used;
        uint16_t key_index;
        uint32_t type;
        uint32_t data_size;
        char name[MAX_REG_NAME_LEN];
        uint8_t data[MAX_REG_DATA_BYTES];
    };

    struct RegistryTable
    {
        RegKey keys[MAX_REG_KEYS];
        RegValue values[MAX_REG_VALUES];
        void clear();
        int32_t open_or_create(uint64_t hkey, const char* subkey, bool create, uint64_t* out_hkey);
        int32_t close_key(uint64_t hkey);
        int32_t query_value(uint64_t hkey, const char* name, uint32_t* out_type,
                            uint8_t* out_data, uint32_t* inout_size) const;
        int32_t set_value(uint64_t hkey, const char* name, uint32_t type,
                          const uint8_t* data, uint32_t size);
        int32_t delete_value(uint64_t hkey, const char* name);
        int32_t enum_key(uint64_t hkey, uint32_t index, char* out_name, uint32_t* inout_chars) const;
        int32_t enum_value(uint64_t hkey, uint32_t index, char* out_name, uint32_t* inout_chars,
                           uint32_t* out_type, uint8_t* out_data, uint32_t* inout_data_size) const;
    };

    bool build_p19_data_page(uint8_t* page, size_t page_size, uint64_t data_va);
    bool str_eq_ci(const char* a, const char* b);
    bool resolve_api_set_module(const char* name, const char** out_canonical);
    bool parse_forwarder_string(const char* fwd, char* mod_out, size_t mod_cap,
                                char* sym_out, size_t sym_cap,
                                uint16_t* ord_out, bool* is_ord);
}
}
