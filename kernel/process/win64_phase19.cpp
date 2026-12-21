#include "win64_phase19.hpp"
#include "win64_peb_teb.hpp"

namespace
{
    char lower_ascii(char c)
    {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    size_t bounded_len(const char* s, size_t max_len)
    {
        if (!s) return 0;
        size_t n = 0;
        while (n < max_len && s[n] != '\0') ++n;
        return n;
    }

    void copy_cstr(char* dst, size_t cap, const char* src)
    {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src)
        {
            while (i + 1 < cap && src[i] != '\0')
            {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    bool starts_ci(const char* s, const char* prefix)
    {
        if (!s || !prefix) return false;
        while (*prefix)
        {
            if (lower_ascii(*s++) != lower_ascii(*prefix++))
                return false;
        }
        return true;
    }

    /* Strip trailing ".dll" or ".exe" for normalized comparison if needed. */
    bool mod_name_eq_ci(const char* a, const char* b)
    {
        if (!a || !b) return false;
        size_t i = 0;
        while (a[i] && b[i])
        {
            if (lower_ascii(a[i]) != lower_ascii(b[i]))
                return false;
            ++i;
        }
        if (a[i] == '\0' && b[i] == '\0') return true;
        auto is_dll_ext = [](const char* s) {
            return s[0] == '.' && lower_ascii(s[1]) == 'd' &&
                   lower_ascii(s[2]) == 'l' && lower_ascii(s[3]) == 'l' &&
                   s[4] == '\0';
        };
        if (a[i] == '\0' && is_dll_ext(b + i)) return true;
        if (b[i] == '\0' && is_dll_ext(a + i)) return true;
        return false;
    }
}

namespace Process
{
namespace Win64
{
    bool str_eq_ci(const char* a, const char* b)
    {
        if (!a || !b) return false;
        while (*a && *b)
        {
            if (lower_ascii(*a++) != lower_ascii(*b++))
                return false;
        }
        return *a == '\0' && *b == '\0';
    }

    bool resolve_api_set_module(const char* name, const char** out_canonical)
    {
        if (out_canonical) *out_canonical = nullptr;
        if (!name || !out_canonical) return false;
        if (starts_ci(name, "api-ms-win-core-"))
        {
            *out_canonical = "KERNEL32.dll";
            return true;
        }
        if (starts_ci(name, "api-ms-win-crt-"))
        {
            *out_canonical = "MSVCRT.dll";
            return true;
        }
        return false;
    }

    bool parse_forwarder_string(const char* fwd, char* mod_out, size_t mod_cap,
                                char* sym_out, size_t sym_cap,
                                uint16_t* ord_out, bool* is_ord)
    {
        if (ord_out) *ord_out = 0;
        if (is_ord) *is_ord = false;
        if (mod_out && mod_cap) mod_out[0] = '\0';
        if (sym_out && sym_cap) sym_out[0] = '\0';
        if (!fwd || !mod_out || mod_cap < 6 || !sym_out || sym_cap < 2 || !ord_out || !is_ord)
            return false;

        size_t dot = 0;
        while (fwd[dot] != '\0' && fwd[dot] != '.')
        {
            if (dot + 5 >= mod_cap) return false;
            mod_out[dot] = fwd[dot];
            ++dot;
        }
        if (dot == 0 || fwd[dot] != '.' || fwd[dot + 1] == '\0')
            return false;
        mod_out[dot] = '\0';
        if (!mod_name_eq_ci(mod_out, "x") ) /* append .dll if no extension */
        {
            mod_out[dot + 0] = '.';
            mod_out[dot + 1] = 'd';
            mod_out[dot + 2] = 'l';
            mod_out[dot + 3] = 'l';
            mod_out[dot + 4] = '\0';
        }
        const char* rest = fwd + dot + 1;
        if (rest[0] == '#')
        {
            uint32_t val = 0;
            size_t i = 1;
            if (rest[i] == '\0') return false;
            while (rest[i])
            {
                if (rest[i] < '0' || rest[i] > '9') return false;
                val = val * 10u + static_cast<uint32_t>(rest[i] - '0');
                if (val > 0xFFFFu) return false;
                ++i;
            }
            *is_ord = true;
            *ord_out = static_cast<uint16_t>(val);
            return true;
        }
        size_t k = 0;
        while (rest[k])
        {
            if (k + 1 >= sym_cap) return false;
            sym_out[k] = rest[k];
            ++k;
        }
        sym_out[k] = '\0';
        return k > 0;
    }

    bool build_p19_data_page(uint8_t* page, size_t page_size, uint64_t data_va)
    {
        if (!page || page_size < 4096 || !data_va)
            return false;
        for (size_t i = 0; i < 4096; ++i)
            page[i] = 0;

        /* __pioinfo[0] points to ioinfo[16] array at data_va + P19_IOINFO_ARRAY_OFFSET. */
        write_u64(page, P19_PIOINFO_PTRS_OFFSET, data_va + P19_IOINFO_ARRAY_OFFSET);

        /* Initialize stdin/stdout/stderr ioinfo entries (fds 0, 1, 2). */
        for (uint32_t fd = 0; fd < 3; ++fd)
        {
            const size_t off = P19_IOINFO_ARRAY_OFFSET + fd * P19_IOINFO_STRIDE;
            write_u64(page, off + 0, 1); /* osfhnd = 1 (matches GetStdHandle) */
            page[off + 8] = static_cast<uint8_t>(IOINFO_FOPEN | IOINFO_FDEV | IOINFO_FTEXT);
            page[off + 9] = 10;          /* pipech = '\n' */
        }
        /* Mark remaining slots (3..15) closed with osfhnd = INVALID_HANDLE_VALUE (-1). */
        for (uint32_t fd = 3; fd < P19_IOINFO_COUNT; ++fd)
        {
            const size_t off = P19_IOINFO_ARRAY_OFFSET + fd * P19_IOINFO_STRIDE;
            write_u64(page, off + 0, UINT64_MAX);
            page[off + 8] = 0;
            page[off + 9] = 10;
        }

        /* Minimal PEB_LDR_DATA64 header (empty initialized lists). */
        const uint64_t ldr = data_va + P19_LDR_DATA_OFFSET;
        write_u32(page, P19_LDR_DATA_OFFSET + 0x00, 0x58); /* Length */
        page[P19_LDR_DATA_OFFSET + 0x04] = 1;              /* Initialized = TRUE */
        /* InLoadOrderModuleList (0x10), InMemoryOrder (0x20), InInitOrder (0x30). */
        const uint32_t list_offs[3] = {0x10u, 0x20u, 0x30u};
        for (size_t i = 0; i < 3; ++i)
        {
            const uint32_t list_off = list_offs[i];
            write_u64(page, P19_LDR_DATA_OFFSET + list_off + 0, ldr + list_off);
            write_u64(page, P19_LDR_DATA_OFFSET + list_off + 8, ldr + list_off);
        }
        return true;
    }

    /* ---- ModuleTable ---- */
    void ModuleTable::clear()
    {
        for (size_t i = 0; i < MAX_PROCESS_MODULES; ++i)
            entries[i] = {};
    }

    int ModuleTable::find_by_name(const char* name) const
    {
        if (!name || !name[0]) return -1;
        for (size_t i = 0; i < MAX_PROCESS_MODULES; ++i)
        {
            if (entries[i].used && mod_name_eq_ci(entries[i].name, name))
                return static_cast<int>(i);
        }
        return -1;
    }

    int ModuleTable::find_by_base(uint64_t base) const
    {
        if (!base) return -1;
        for (size_t i = 0; i < MAX_PROCESS_MODULES; ++i)
        {
            if (entries[i].used && entries[i].base == base)
                return static_cast<int>(i);
        }
        return -1;
    }

    int ModuleTable::find_by_address(uint64_t addr) const
    {
        if (!addr) return -1;
        for (size_t i = 0; i < MAX_PROCESS_MODULES; ++i)
        {
            if (entries[i].used && addr >= entries[i].base &&
                addr - entries[i].base < entries[i].size)
                return static_cast<int>(i);
        }
        return -1;
    }

    int ModuleTable::add(const char* name, uint64_t base, uint32_t size,
                         uint64_t entry_va, uint32_t export_rva, uint32_t export_size,
                         bool is_dll)
    {
        if (!name || !name[0] || !base || !size) return -1;
        for (size_t i = 0; i < MAX_PROCESS_MODULES; ++i)
        {
            if (!entries[i].used)
            {
                entries[i] = {};
                entries[i].used = true;
                entries[i].is_dll = is_dll;
                copy_cstr(entries[i].name, sizeof(entries[i].name), name);
                entries[i].base = base;
                entries[i].size = size;
                entries[i].entry_va = entry_va;
                entries[i].export_rva = export_rva;
                entries[i].export_size = export_size;
                entries[i].ref_count = 1;
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    void ModuleTable::remove(int index)
    {
        if (index >= 0 && static_cast<size_t>(index) < MAX_PROCESS_MODULES)
            entries[index] = {};
    }

    /* ---- RegistryTable ---- */
    void RegistryTable::clear()
    {
        for (size_t i = 0; i < MAX_REG_KEYS; ++i) keys[i] = {};
        for (size_t i = 0; i < MAX_REG_VALUES; ++i) values[i] = {};
    }

    static bool is_supported_reg_root(uint64_t h)
    {
        return h == WIN_HKEY_CURRENT_USER || h == WIN_HKEY_LOCAL_MACHINE;
    }

    static int reg_key_index_from_handle(const RegistryTable& t, uint64_t hkey)
    {
        if (hkey < FIRST_REG_HANDLE || hkey >= FIRST_REG_HANDLE + MAX_REG_KEYS)
            return -1;
        const int idx = static_cast<int>(hkey - FIRST_REG_HANDLE);
        if (!t.keys[idx].used || t.keys[idx].open_refs == 0)
            return -1;
        return idx;
    }

    int32_t RegistryTable::open_or_create(uint64_t hkey, const char* subkey,
                                          bool create, uint64_t* out_hkey)
    {
        if (!out_hkey || !subkey) return REG_ERR_INVALID_PARAM;
        *out_hkey = 0;
        const size_t slen = bounded_len(subkey, MAX_REG_NAME_LEN);
        if (slen == 0 || slen >= MAX_REG_NAME_LEN) return REG_ERR_INVALID_PARAM;

        uint64_t root = 0;
        char full[MAX_REG_NAME_LEN]{};
        if (is_supported_reg_root(hkey))
        {
            root = hkey;
            copy_cstr(full, sizeof(full), subkey);
        }
        else
        {
            const int pidx = reg_key_index_from_handle(*this, hkey);
            if (pidx < 0) return REG_ERR_INVALID_HANDLE;
            root = keys[pidx].root;
            const size_t plen = bounded_len(keys[pidx].path, MAX_REG_NAME_LEN);
            if (plen + 1 + slen >= MAX_REG_NAME_LEN) return REG_ERR_INVALID_PARAM;
            copy_cstr(full, sizeof(full), keys[pidx].path);
            full[plen] = '\\';
            copy_cstr(full + plen + 1, sizeof(full) - plen - 1, subkey);
        }

        for (size_t i = 0; i < MAX_REG_KEYS; ++i)
        {
            if (keys[i].used && keys[i].root == root && str_eq_ci(keys[i].path, full))
            {
                keys[i].open_refs++;
                *out_hkey = FIRST_REG_HANDLE + i;
                return REG_OK;
            }
        }
        if (!create) return REG_ERR_FILE_NOT_FOUND;
        for (size_t i = 0; i < MAX_REG_KEYS; ++i)
        {
            if (!keys[i].used)
            {
                keys[i].used = true;
                keys[i].root = root;
                keys[i].open_refs = 1;
                copy_cstr(keys[i].path, sizeof(keys[i].path), full);
                *out_hkey = FIRST_REG_HANDLE + i;
                return REG_OK;
            }
        }
        return REG_ERR_OUTOFMEMORY;
    }

    int32_t RegistryTable::close_key(uint64_t hkey)
    {
        if (is_supported_reg_root(hkey)) return REG_OK;
        const int idx = reg_key_index_from_handle(*this, hkey);
        if (idx < 0) return REG_ERR_INVALID_HANDLE;
        if (keys[idx].open_refs > 0) keys[idx].open_refs--;
        return REG_OK;
    }

    int32_t RegistryTable::query_value(uint64_t hkey, const char* name,
                                       uint32_t* out_type, uint8_t* out_data,
                                       uint32_t* inout_size) const
    {
        const int idx = reg_key_index_from_handle(*this, hkey);
        if (idx < 0) return REG_ERR_INVALID_HANDLE;
        if (!name || bounded_len(name, MAX_REG_NAME_LEN) >= MAX_REG_NAME_LEN)
            return REG_ERR_INVALID_PARAM;
        for (size_t i = 0; i < MAX_REG_VALUES; ++i)
        {
            if (values[i].used && values[i].key_index == static_cast<uint16_t>(idx) &&
                str_eq_ci(values[i].name, name))
            {
                if (out_type) *out_type = values[i].type;
                if (!inout_size) return REG_OK;
                const uint32_t cap = *inout_size;
                *inout_size = values[i].data_size;
                if (!out_data) return REG_OK;
                if (cap < values[i].data_size) return REG_ERR_MORE_DATA;
                for (uint32_t b = 0; b < values[i].data_size; ++b)
                    out_data[b] = values[i].data[b];
                return REG_OK;
            }
        }
        return REG_ERR_FILE_NOT_FOUND;
    }

    int32_t RegistryTable::set_value(uint64_t hkey, const char* name,
                                     uint32_t type, const uint8_t* data,
                                     uint32_t size)
    {
        const int idx = reg_key_index_from_handle(*this, hkey);
        if (idx < 0) return REG_ERR_INVALID_HANDLE;
        if (!name || bounded_len(name, MAX_REG_NAME_LEN) >= MAX_REG_NAME_LEN ||
            size > MAX_REG_DATA_BYTES || (size > 0 && !data))
            return REG_ERR_INVALID_PARAM;
        if (type != WIN_REG_SZ && type != WIN_REG_EXPAND_SZ &&
            type != WIN_REG_BINARY && type != WIN_REG_DWORD && type != WIN_REG_QWORD)
            return REG_ERR_INVALID_PARAM;

        int slot = -1;
        for (size_t i = 0; i < MAX_REG_VALUES; ++i)
        {
            if (values[i].used && values[i].key_index == static_cast<uint16_t>(idx) &&
                str_eq_ci(values[i].name, name))
            {
                slot = static_cast<int>(i);
                break;
            }
            if (slot < 0 && !values[i].used) slot = static_cast<int>(i);
        }
        if (slot < 0) return REG_ERR_OUTOFMEMORY;
        RegValue& v = values[slot];
        v.used = true;
        v.key_index = static_cast<uint16_t>(idx);
        v.type = type;
        v.data_size = size;
        copy_cstr(v.name, sizeof(v.name), name);
        for (uint32_t b = 0; b < size; ++b) v.data[b] = data[b];
        return REG_OK;
    }

    int32_t RegistryTable::delete_value(uint64_t hkey, const char* name)
    {
        const int idx = reg_key_index_from_handle(*this, hkey);
        if (idx < 0) return REG_ERR_INVALID_HANDLE;
        if (!name || bounded_len(name, MAX_REG_NAME_LEN) >= MAX_REG_NAME_LEN)
            return REG_ERR_INVALID_PARAM;
        for (size_t i = 0; i < MAX_REG_VALUES; ++i)
        {
            if (values[i].used && values[i].key_index == static_cast<uint16_t>(idx) &&
                str_eq_ci(values[i].name, name))
            {
                values[i] = {};
                return REG_OK;
            }
        }
        return REG_ERR_FILE_NOT_FOUND;
    }

    int32_t RegistryTable::enum_key(uint64_t hkey, uint32_t index,
                                    char* out_name, uint32_t* inout_chars) const
    {
        if (!out_name || !inout_chars) return REG_ERR_INVALID_PARAM;
        uint64_t root = 0;
        const char* prefix = nullptr;
        size_t plen = 0;
        if (is_supported_reg_root(hkey))
        {
            root = hkey;
        }
        else
        {
            const int pidx = reg_key_index_from_handle(*this, hkey);
            if (pidx < 0) return REG_ERR_INVALID_HANDLE;
            root = keys[pidx].root;
            prefix = keys[pidx].path;
            plen = bounded_len(prefix, MAX_REG_NAME_LEN);
        }

        uint32_t seen = 0;
        for (size_t i = 0; i < MAX_REG_KEYS; ++i)
        {
            if (!keys[i].used || keys[i].root != root) continue;
            const char* child = keys[i].path;
            if (prefix)
            {
                if (!starts_ci(child, prefix) || child[plen] != '\\') continue;
                child += plen + 1;
            }
            /* Direct children only (no nested backslash). */
            bool has_slash = false;
            size_t clen = 0;
            while (child[clen])
            {
                if (child[clen] == '\\') { has_slash = true; break; }
                ++clen;
            }
            if (has_slash || clen == 0) continue;
            if (seen == index)
            {
                if (*inout_chars <= clen)
                {
                    *inout_chars = static_cast<uint32_t>(clen + 1);
                    return REG_ERR_MORE_DATA;
                }
                copy_cstr(out_name, *inout_chars, child);
                *inout_chars = static_cast<uint32_t>(clen);
                return REG_OK;
            }
            ++seen;
        }
        return REG_ERR_NO_MORE_ITEMS;
    }

    int32_t RegistryTable::enum_value(uint64_t hkey, uint32_t index,
                                      char* out_name, uint32_t* inout_chars,
                                      uint32_t* out_type, uint8_t* out_data,
                                      uint32_t* inout_data_size) const
    {
        const int idx = reg_key_index_from_handle(*this, hkey);
        if (idx < 0) return REG_ERR_INVALID_HANDLE;
        if (!out_name || !inout_chars) return REG_ERR_INVALID_PARAM;
        uint32_t seen = 0;
        for (size_t i = 0; i < MAX_REG_VALUES; ++i)
        {
            if (!values[i].used || values[i].key_index != static_cast<uint16_t>(idx))
                continue;
            if (seen == index)
            {
                const size_t nlen = bounded_len(values[i].name, MAX_REG_NAME_LEN);
                if (*inout_chars <= nlen)
                {
                    *inout_chars = static_cast<uint32_t>(nlen + 1);
                    return REG_ERR_MORE_DATA;
                }
                copy_cstr(out_name, *inout_chars, values[i].name);
                *inout_chars = static_cast<uint32_t>(nlen);
                if (out_type) *out_type = values[i].type;
                if (inout_data_size)
                {
                    const uint32_t cap = *inout_data_size;
                    *inout_data_size = values[i].data_size;
                    if (out_data)
                    {
                        if (cap < values[i].data_size) return REG_ERR_MORE_DATA;
                        for (uint32_t b = 0; b < values[i].data_size; ++b)
                            out_data[b] = values[i].data[b];
                    }
                }
                return REG_OK;
            }
            ++seen;
        }
        return REG_ERR_NO_MORE_ITEMS;
    }
}
}
