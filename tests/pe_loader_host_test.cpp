// Host test for the real PE32+ loader in kernel/process/pe_loader.cpp.
//
// Links the unmodified pe_loader.cpp, pe64.cpp, winapi_compat.cpp, vfs.cpp,
// virtual.cpp, and physical.cpp against a simulated 16 MiB RAM buffer via
// Memory::phys_to_ptr and Memory::Virtual::HostTest (CR3/INVLPG/CPUID/EFER).
// Process creation/wait, WinAPI memory-region registration, Log::error, and
// the VFS read-only stream source are host test doubles. This verifies transient-page
// file loading, <4 GiB non-relocatable 0x400000 mapping, kernel/firmware collision
// checks, large-page splitting, and error rollback paths, without claiming
// QEMU/OVMF/AHCI hardware execution.

#include "kernel/core/logger.hpp"
#include "kernel/filesystem/vfs.hpp"
#include "kernel/memory/nx.hpp"
#include "kernel/memory/phys_access.hpp"
#include "kernel/memory/physical.hpp"
#include "kernel/memory/user_permissions.hpp"
#include "kernel/memory/virtual.hpp"
#include "kernel/process/pe64.hpp"
#include "kernel/process/pe_loader.hpp"
#include "kernel/process/process.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "kernel/process/virtual_query.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{
    namespace V = Memory::Virtual;
    namespace HT = Memory::Virtual::HostTest;

    constexpr uint64_t PAGE = 0x1000;
    constexpr uint64_t RAM_BYTES = 16ULL * 1024 * 1024;
    constexpr uint64_t FIRST_MANAGED = 0x100000;
    constexpr uint64_t MAP_ADDRESS = 0x2000;
    constexpr uint64_t TOTAL_PAGES = (RAM_BYTES - FIRST_MANAGED) / PAGE;
    constexpr uint64_t MIB2 = 0x200000ULL;
    constexpr uint64_t P = 1ULL;
    constexpr uint64_t W = 1ULL << 1;
    constexpr uint64_t PS = 1ULL << 7;
    constexpr uint64_t MASK = 0x000FFFFFFFFFF000ULL;

    int failures = 0;

    void check(bool condition, const char* message, int line)
    {
        if (!condition)
        {
            std::fprintf(stderr, "FAIL (line %d): %s\n", line, message);
            ++failures;
        }
    }
#define CHECK(condition) check((condition), #condition, __LINE__)

    uint64_t* table(uint64_t physical)
    {
        return reinterpret_cast<uint64_t*>(Memory::phys_to_ptr(physical & MASK));
    }

    uint64_t avail() { return Memory::Physical::available_pages(); }

    HeartOSBootInfo boot{};

    struct KernelTables
    {
        uint64_t root = 0;
        uint64_t pdpt = 0;
        uint64_t pd0 = 0;
    };

    struct BootOptions
    {
        uint64_t kernel_base = 0x100000ULL;
        uint64_t kernel_size = 0x2F0000ULL; // ends at 0x3F0000 (< 0x400000)
        uint64_t framebuffer_base = 0;
        uint64_t framebuffer_size = 0;
        bool block_4mb_non_conventional = false;
    };

    KernelTables init_kernel_vm(const BootOptions& opts = BootOptions{})
    {
        std::memset(Memory::host_phys_base, 0xA5, RAM_BYTES);
        std::memset(&boot, 0, sizeof(boot));
        boot.magic = HEARTOS_BOOT_MAGIC;
        boot.version = HEARTOS_BOOT_VERSION;
        boot.size = sizeof(boot);
        boot.boot_protocol = HEARTOS_BOOT_PROTOCOL_UEFI;
        boot.kernel_base = opts.kernel_base;
        boot.kernel_size = opts.kernel_size;
        boot.framebuffer.base = opts.framebuffer_base;
        boot.framebuffer.size = opts.framebuffer_size;
        boot.memory_map = MAP_ADDRESS;
        boot.memory_map_descriptor_size = sizeof(HeartOSMemoryMap);
        boot.memory_map_descriptor_version = 1;
        HeartOSMemoryMap* map = reinterpret_cast<HeartOSMemoryMap*>(
            Memory::phys_to_ptr(MAP_ADDRESS));
        if (opts.block_4mb_non_conventional)
        {
            boot.memory_map_size = 3 * sizeof(HeartOSMemoryMap);
            // Leave [0x400000, 0x420000) as EfiReservedMemoryType (type 0).
            const uint64_t before_pages = (0x400000ULL - FIRST_MANAGED) / PAGE;
            const uint64_t reserved_pages = 0x20000ULL / PAGE;
            const uint64_t after_base = 0x420000ULL;
            const uint64_t after_pages = (RAM_BYTES - after_base) / PAGE;
            map[0] = {7, 0, FIRST_MANAGED, 0, before_pages, 0};
            map[1] = {0, 0, 0x400000ULL, 0, reserved_pages, 0};
            map[2] = {7, 0, after_base, 0, after_pages, 0};
        }
        else
        {
            boot.memory_map_size = sizeof(HeartOSMemoryMap);
            map[0] = {7, 0, FIRST_MANAGED, 0, TOTAL_PAGES, 0};
        }
        CHECK(Memory::Physical::initialize(&boot));
        HT::reset_state();

        KernelTables k;
        k.root = Memory::Physical::allocate_page();
        k.pdpt = Memory::Physical::allocate_page();
        k.pd0 = Memory::Physical::allocate_page();
        CHECK(k.root != 0 && k.pdpt != 0 && k.pd0 != 0);
        table(k.root)[0] = k.pdpt | P | W;
        table(k.pdpt)[0] = k.pd0 | P | W;
        for (uint64_t i = 0; i < 8; ++i)
            table(k.pd0)[i] = (i * MIB2) | P | W | PS;

        HT::hardware.cpuid_max_extended_leaf = V::CPUID_EXTENDED_FEATURES_LEAF;
        HT::hardware.cpuid_extended_edx = V::CPUID_NX_EDX_BIT;
        HT::hardware.efer = 0x500;
        HT::hardware.cr3 = k.root;
        CHECK(V::initialize());
        CHECK(V::nx_enabled());
        CHECK(VFS::initialize());
        return k;
    }

    std::vector<uint64_t> squeeze(uint64_t keep)
    {
        std::vector<uint64_t> taken;
        while (avail() > keep)
        {
            const uint64_t page = Memory::Physical::allocate_page();
            if (!page)
            {
                CHECK(false);
                break;
            }
            taken.push_back(page);
        }
        return taken;
    }

    void give_back(std::vector<uint64_t>& pages)
    {
        for (uint64_t page : pages)
            CHECK(Memory::Physical::free_page(page));
        pages.clear();
    }

    struct CaptureChild
    {
        V::AddressSpace space{};
        uint64_t entry = 0;
        uint64_t gs_base = 0;
        bool tls_verified = false;
        uint64_t stack_top = 0;
        uint64_t avail_at_launch = 0;
        bool active = false;
        bool fail_create = false;
        uint64_t pre_launch_free = 0;
        uint64_t image_pages = 97;
        uint64_t min_used_pages = 103;
        uint64_t max_used_pages = 128;
        bool check_low_guard = false;
        uint32_t primary_iat_rva = 0x2050;
        uint32_t extra_iat_rva = 0;
        uint32_t extra_stub_offset = 0;
        bool verified_child = false;
        uint64_t tracked_end = 0;
        size_t tracked_count = 0;
    } g_child;

    std::vector<uint8_t> g_large_pe;
    std::vector<uint8_t> g_bad_pe;
    std::vector<uint8_t> g_lowbase_pe;
    std::vector<uint8_t> g_lowbase_noreloc_pe;
    std::vector<uint8_t> g_lowbase_reloc_small_pe;
    std::vector<uint8_t> g_below_guard_pe;
    std::vector<uint8_t> g_crt_realloc_pe;
    std::vector<uint8_t> g_imports_145_pe;
    std::vector<uint8_t> g_imports_256_pe;
    std::vector<uint8_t> g_imports_257_pe;
    std::vector<uint8_t> g_diag_pe;
    size_t g_ioerr_chunks = 0;
    std::string g_last_launch_error;
    size_t g_launch_error_count = 0;

    std::vector<uint8_t> build_many_imports_pe(size_t total_imports,
                                               uint64_t preferred_base)
    {
        constexpr uint32_t TEXT_RAW = 0x400;
        constexpr uint32_t IDATA_RAW = 0x600;
        constexpr uint32_t IDATA_RVA = 0x2000;
        constexpr uint32_t IDATA_SIZE = 0x5000;
        std::vector<uint8_t> img(IDATA_RAW + IDATA_SIZE, 0);
        auto w16 = [&](size_t off, uint16_t v) {
            img[off] = static_cast<uint8_t>(v);
            img[off + 1] = static_cast<uint8_t>(v >> 8);
        };
        auto w32 = [&](size_t off, uint32_t v) {
            for (size_t b = 0; b < 4; ++b)
                img[off + b] = static_cast<uint8_t>(v >> (b * 8));
        };
        auto w64 = [&](size_t off, uint64_t v) {
            w32(off, static_cast<uint32_t>(v));
            w32(off + 4, static_cast<uint32_t>(v >> 32));
        };
        auto r2o = [&](uint32_t rva) -> size_t {
            return IDATA_RAW + (rva - IDATA_RVA);
        };
        const size_t pe_off = 0x80;
        const size_t opt = pe_off + 24;
        const size_t sec = opt + 0xF0;
        img[0] = 'M'; img[1] = 'Z';
        w32(0x3C, pe_off);
        w32(pe_off, 0x00004550);
        w16(pe_off + 4, 0x8664);
        w16(pe_off + 6, 2);
        w16(pe_off + 20, 0xF0);
        w16(pe_off + 22, 0x0002);
        w16(opt, 0x20B);
        w32(opt + 16, 0x1000);
        w64(opt + 24, preferred_base);
        w32(opt + 32, 0x1000);
        w32(opt + 36, 0x200);
        w32(opt + 56, IDATA_RVA + IDATA_SIZE);
        w32(opt + 60, 0x400);
        w32(opt + 108, 16);
        // Descriptor table at 0x2000 (KERNEL32 + UCRTBASE + terminator = 60 bytes).
        w32(opt + 112 + 8, IDATA_RVA);
        w32(opt + 112 + 12, 60);
        w32(sec + 8, 0x1000);
        w32(sec + 12, 0x1000);
        w32(sec + 16, 0x200);
        w32(sec + 20, TEXT_RAW);
        w32(sec + 36, 0x60000020);
        img[TEXT_RAW] = 0xC3;
        w32(sec + 40 + 8, IDATA_SIZE);
        w32(sec + 40 + 12, IDATA_RVA);
        w32(sec + 40 + 16, IDATA_SIZE);
        w32(sec + 40 + 20, IDATA_RAW);
        w32(sec + 40 + 36, 0xC0000040);

        const size_t k32_count = (total_imports + 1) / 2;
        const size_t ucrt_count = total_imports - k32_count;
        std::memcpy(&img[r2o(0x2040)], "KERNEL32.dll", 13);
        std::memcpy(&img[r2o(0x2060)], "UCRTBASE.dll", 13);

        // Place first IAT slot at 0x2050 so default child verification checks it
        // directly when ExitProcess is first, and keep contiguous IAT slots after.
        uint32_t ilt_k32 = 0x2200;
        uint32_t iat_k32 = 0x2050;
        // Note: place UCRTBASE IAT/ILT cleanly past MAX_IMPORTS slots of KERNEL32.
        // Wait: 0x2050..0x2050+8*130 = 0x2460 (overlapping 0x2200 ILT if we aren't
        // careful). Instead place IAT at 0x2C00 and check first slot via extra_iat_rva!
        (void)iat_k32;
        uint32_t ilt_cursor = ilt_k32;
        uint32_t iat_cursor = 0x2C00;
        uint32_t name_cursor = 0x3600;
        static const char* const k32_names[] = {
            "ExitProcess", "GetLastError", "VirtualAlloc", "VirtualFree"
        };
        static const char* const ucrt_names[] = {
            "malloc", "calloc", "realloc", "free"
        };
        // Also populate 0x2050 (unused) cleanly or put ExitProcess at 0x2C00.
        w32(r2o(0x2000), ilt_cursor);
        w32(r2o(0x2000) + 12, 0x2040);
        w32(r2o(0x2000) + 16, iat_cursor);
        for (size_t i = 0; i < k32_count; ++i)
        {
            const char* fn = k32_names[i % 4];
            w16(r2o(name_cursor), 0);
            std::memcpy(&img[r2o(name_cursor + 2)], fn, std::strlen(fn) + 1);
            w64(r2o(ilt_cursor), name_cursor);
            w64(r2o(iat_cursor), name_cursor);
            ilt_cursor += 8;
            iat_cursor += 8;
            name_cursor += 32;
        }
        ilt_cursor += 8;
        iat_cursor += 8;

        w32(r2o(0x2014), ilt_cursor);
        w32(r2o(0x2014) + 12, 0x2060);
        w32(r2o(0x2014) + 16, iat_cursor);
        for (size_t i = 0; i < ucrt_count; ++i)
        {
            const char* fn = ucrt_names[i % 4];
            w16(r2o(name_cursor), 0);
            std::memcpy(&img[r2o(name_cursor + 2)], fn, std::strlen(fn) + 1);
            w64(r2o(ilt_cursor), name_cursor);
            w64(r2o(iat_cursor), name_cursor);
            ilt_cursor += 8;
            iat_cursor += 8;
            name_cursor += 32;
        }
        return img;
    }

    std::vector<uint8_t> build_large_17_section_pe(uint64_t preferred_base)
    {
        constexpr size_t SECTIONS = 17;
        constexpr size_t LAST_VIRTUAL_PAGES = 80;
        constexpr size_t FILE_BYTES = 300 * 1024;
        std::vector<uint8_t> img(FILE_BYTES, 0);
        auto w16 = [&](size_t off, uint16_t v) {
            img[off] = static_cast<uint8_t>(v);
            img[off + 1] = static_cast<uint8_t>(v >> 8);
        };
        auto w32 = [&](size_t off, uint32_t v) {
            for (size_t b = 0; b < 4; ++b)
                img[off + b] = static_cast<uint8_t>(v >> (b * 8));
        };
        auto w64 = [&](size_t off, uint64_t v) {
            w32(off, static_cast<uint32_t>(v));
            w32(off + 4, static_cast<uint32_t>(v >> 32));
        };
        const size_t pe_off = 0x80;
        const size_t opt = pe_off + 24;
        const size_t sec_tbl = opt + 0xF0;
        const size_t hdr_size = 0x600;
        img[0] = 'M'; img[1] = 'Z';
        w32(0x3C, pe_off);
        w32(pe_off, 0x00004550);
        w16(pe_off + 4, 0x8664);
        w16(pe_off + 6, SECTIONS);
        w16(pe_off + 20, 0xF0);
        w16(pe_off + 22, 0x0002);
        w16(opt, 0x20B);
        w32(opt + 16, 0x1000);
        w64(opt + 24, preferred_base);
        w32(opt + 32, 0x1000);
        w32(opt + 36, 0x200);
        w32(opt + 56, static_cast<uint32_t>((SECTIONS + LAST_VIRTUAL_PAGES) * 0x1000));
        w32(opt + 60, hdr_size);
        w32(opt + 108, 16);
        w32(opt + 112 + 8, 0x2100);
        w32(opt + 112 + 12, 40);
        const uint32_t reloc_rva = static_cast<uint32_t>(SECTIONS * 0x1000);
        const size_t reloc_raw = 0x45000; // > 256 KiB
        w32(opt + 112 + 5 * 8, reloc_rva);
        w32(opt + 112 + 5 * 8 + 4, 10);

        for (size_t s = 0; s < SECTIONS; ++s)
        {
            const size_t sh = sec_tbl + s * 40;
            const uint32_t va = static_cast<uint32_t>((s + 1) * 0x1000);
            const uint32_t vsize = (s + 1 == SECTIONS)
                ? static_cast<uint32_t>(LAST_VIRTUAL_PAGES * 0x1000)
                : 0x1000U;
            const uint32_t roff = (s + 1 == SECTIONS)
                ? static_cast<uint32_t>(reloc_raw)
                : static_cast<uint32_t>(0x600 + s * 0x1000);
            const uint32_t ch = (s == 0) ? 0x60000020U : 0xC0000040U;
            w32(sh + 8, vsize);
            w32(sh + 12, va);
            w32(sh + 16, 0x200);
            w32(sh + 20, roff);
            w32(sh + 36, ch);
        }
        img[0x600] = 0xC3; // ret in .text
        const size_t s1_raw = 0x1600;
        w32(s1_raw + 0x100, 0x2040);
        w32(s1_raw + 0x100 + 12, 0x2020);
        w32(s1_raw + 0x100 + 16, 0x2050);
        std::memcpy(&img[s1_raw + 0x20], "KERNEL32.dll", 13);
        w64(s1_raw + 0x40, 0x2060);
        w64(s1_raw + 0x50, 0x2060);
        w16(s1_raw + 0x60, 0);
        std::memcpy(&img[s1_raw + 0x62], "ExitProcess", 12);
        w64(s1_raw + 0x80, preferred_base + 0x1000ULL);
        w32(reloc_raw, 0x2000);
        w32(reloc_raw + 4, 10);
        w16(reloc_raw + 8, 0xA080);
        return img;
    }

    std::vector<uint8_t> build_small_pe(uint64_t preferred_base, bool with_relocs)
    {
        constexpr size_t FILE_BYTES = 0x800;
        std::vector<uint8_t> img(FILE_BYTES, 0);
        auto w16 = [&](size_t off, uint16_t v) {
            img[off] = static_cast<uint8_t>(v);
            img[off + 1] = static_cast<uint8_t>(v >> 8);
        };
        auto w32 = [&](size_t off, uint32_t v) {
            for (size_t b = 0; b < 4; ++b)
                img[off + b] = static_cast<uint8_t>(v >> (b * 8));
        };
        auto w64 = [&](size_t off, uint64_t v) {
            w32(off, static_cast<uint32_t>(v));
            w32(off + 4, static_cast<uint32_t>(v >> 32));
        };
        const size_t pe_off = 0x80;
        const size_t opt = pe_off + 24;
        const size_t sec_tbl = opt + 0xF0;
        img[0] = 'M'; img[1] = 'Z';
        w32(0x3C, pe_off);
        w32(pe_off, 0x00004550);
        w16(pe_off + 4, 0x8664);
        w16(pe_off + 6, 2);
        w16(pe_off + 20, 0xF0);
        w16(pe_off + 22, 0x0002);
        w16(opt, 0x20B);
        w32(opt + 16, 0x1000);
        w64(opt + 24, preferred_base);
        w32(opt + 32, 0x1000);
        w32(opt + 36, 0x200);
        w32(opt + 56, 0x3000);
        w32(opt + 60, 0x200);
        w32(opt + 108, 16);
        w32(opt + 112 + 8, 0x2100);
        w32(opt + 112 + 12, 40);
        if (with_relocs)
        {
            w32(opt + 112 + 5 * 8, 0x2080);
            w32(opt + 112 + 5 * 8 + 4, 10);
        }

        // .text (RX) at RVA 0x1000, raw 0x200
        w32(sec_tbl + 8, 0x1000);
        w32(sec_tbl + 12, 0x1000);
        w32(sec_tbl + 16, 0x200);
        w32(sec_tbl + 20, 0x200);
        w32(sec_tbl + 36, 0x60000020);
        // .data (RW) at RVA 0x2000, raw 0x400
        w32(sec_tbl + 40 + 8, 0x1000);
        w32(sec_tbl + 40 + 12, 0x2000);
        w32(sec_tbl + 40 + 16, 0x200);
        w32(sec_tbl + 40 + 20, 0x400);
        w32(sec_tbl + 40 + 36, 0xC0000040);

        img[0x200] = 0xC3;
        w32(0x500, 0x2040);
        w32(0x500 + 12, 0x2020);
        w32(0x500 + 16, 0x2050);
        std::memcpy(&img[0x420], "KERNEL32.dll", 13);
        w64(0x440, 0x2060);
        w64(0x450, 0x2060);
        w16(0x460, 0);
        std::memcpy(&img[0x462], "ExitProcess", 12);
        if (with_relocs)
        {
            w64(0x470, preferred_base + 0x1000ULL);
            w32(0x480, 0x2000);
            w32(0x484, 10);
            w16(0x488, 0xA070); // DIR64 at RVA 0x2070
        }
        return img;
    }

    VFS::ReadOnlyLoadResult test_file_streamer(const char* path, size_t max_bytes,
                                             VFS::FileChunkSink sink,
                                             void* context, size_t* file_size)
    {
        if (!path || !sink || !file_size)
            return VFS::ReadOnlyLoadResult::Error;
        *file_size = 0;

        const std::vector<uint8_t>* src = nullptr;
        if (std::strcmp(path, "/LARGE17.EXE") == 0)
            src = &g_large_pe;
        else if (std::strcmp(path, "/BADPE.EXE") == 0)
            src = &g_bad_pe;
        else if (std::strcmp(path, "/LOWBASE.EXE") == 0)
            src = &g_lowbase_pe;
        else if (std::strcmp(path, "/LOWBASE_NORELOC.EXE") == 0)
            src = &g_lowbase_noreloc_pe;
        else if (std::strcmp(path, "/LOWBASE_RELOC.EXE") == 0)
            src = &g_lowbase_reloc_small_pe;
        else if (std::strcmp(path, "/BELOW_GUARD.EXE") == 0)
            src = &g_below_guard_pe;
        else if (std::strcmp(path, "/CRT_REALLOC.EXE") == 0)
            src = &g_crt_realloc_pe;
        else if (std::strcmp(path, "/IMPORTS145.EXE") == 0)
            src = &g_imports_145_pe;
        else if (std::strcmp(path, "/IMPORTS256.EXE") == 0)
            src = &g_imports_256_pe;
        else if (std::strcmp(path, "/IMPORTS257.EXE") == 0)
            src = &g_imports_257_pe;
        else if (std::strcmp(path, "/DIAG.EXE") == 0)
            src = &g_diag_pe;
        else if (std::strcmp(path, "/TOOBIG.EXE") == 0)
        {
            if (max_bytes < 4 * 1024 * 1024 + 512)
                return VFS::ReadOnlyLoadResult::TooLarge;
            return VFS::ReadOnlyLoadResult::Error;
        }
        else if (std::strcmp(path, "/IOERR.EXE") == 0)
        {
            const size_t total = g_large_pe.size();
            if (total > max_bytes)
                return VFS::ReadOnlyLoadResult::TooLarge;
            size_t offset = 0;
            size_t chunks = 0;
            while (offset < total)
            {
                const size_t count = (total - offset < 512) ? (total - offset) : 512;
                if (++chunks >= 20)
                    return VFS::ReadOnlyLoadResult::Error;
                g_ioerr_chunks = chunks;
                if (!sink(offset, g_large_pe.data() + offset, count, context))
                    return VFS::ReadOnlyLoadResult::Error;
                offset += count;
            }
            return VFS::ReadOnlyLoadResult::Error;
        }
        else
            return VFS::ReadOnlyLoadResult::NotFound;

        if (src->size() > max_bytes)
            return VFS::ReadOnlyLoadResult::TooLarge;
        size_t offset = 0;
        while (offset < src->size())
        {
            const size_t count = (src->size() - offset < 512)
                ? (src->size() - offset) : 512;
            if (!sink(offset, src->data() + offset, count, context))
                return VFS::ReadOnlyLoadResult::Error;
            offset += count;
        }
        *file_size = src->size();
        return VFS::ReadOnlyLoadResult::Loaded;
    }
}

namespace Log
{
    void error(const char* message)
    {
        CHECK(message != nullptr);
        if (message)
            g_last_launch_error = message;
        ++g_launch_error_count;
    }
    void hex(const char*, unsigned long long) {}
}

namespace Process
{
    bool create_user_process(Memory::Virtual::AddressSpace* address_space,
                             uint64_t user_entry, uint64_t user_stack_top,
                             uint64_t* process_id, UserProcessKind kind,
                             uint64_t user_gs_base,
                             const WinAPI::TrackedRegion* initial_regions,
                             size_t initial_region_count,
                             uint64_t /*initial_pe_image_base*/)
    {
        if (g_child.fail_create || !address_space || !process_id ||
            kind != UserProcessKind::Application)
            return false;

        g_child.space = *address_space;
        g_child.entry = user_entry;
        g_child.gs_base = user_gs_base;
        g_child.stack_top = user_stack_top;
        g_child.avail_at_launch = avail();
        g_child.active = true;
        *process_id = 42;
        const uint64_t image_base = user_gs_base ?
            user_stack_top + 40 - (g_child.image_pages + 6) * PAGE : user_entry - PAGE;
        g_child.tracked_end = image_base;
        g_child.tracked_count = 0;

        // Verify transient file buffer pages are freed BEFORE ring-3 spawn.
        const uint64_t used_by_child = g_child.pre_launch_free - g_child.avail_at_launch;
        CHECK(used_by_child >= g_child.min_used_pages &&
              used_by_child <= g_child.max_used_pages);

        // Verify bound IAT ExitProcess stub address in the mapped child image.
        const uint64_t stub_base = image_base + g_child.image_pages * 0x1000ULL;
        uint64_t phys_iat = 0;
        bool guards_ok = true;
        if (g_child.check_low_guard)
        {
            uint64_t dummy = 0;
            guards_ok =
                !V::translate_user_in_address_space(&g_child.space, 0, &dummy) &&
                !V::translate_user_in_address_space(&g_child.space, 0x10000ULL, &dummy) &&
                !V::translate_user_in_address_space(&g_child.space, 0x3FF000ULL, &dummy) &&
                !V::translate_user_in_address_space(&g_child.space, 0x80000000ULL, &dummy);
        }
        if (V::translate_user_in_address_space(&g_child.space,
                                               image_base + g_child.primary_iat_rva,
                                               &phys_iat, true))
        {
            uint64_t bound = 0;
            std::memcpy(&bound, Memory::phys_to_ptr(phys_iat), sizeof(bound));
            bool extra_ok = true;
            if (g_child.extra_iat_rva != 0)
            {
                uint64_t extra_pa = 0;
                uint64_t extra_bound = 0;
                extra_ok = V::translate_user_in_address_space(
                    &g_child.space, image_base + g_child.extra_iat_rva,
                    &extra_pa, true);
                if (extra_ok)
                {
                    std::memcpy(&extra_bound, Memory::phys_to_ptr(extra_pa),
                                sizeof(extra_bound));
                    extra_ok = extra_bound ==
                        stub_base + g_child.extra_stub_offset;
                }
            }
            g_child.verified_child = guards_ok && extra_ok &&
                (bound == stub_base + Process::WinAPI::EXIT_PROCESS_OFFSET);
        }
        // Verify fresh private CRT state and distinct executable extension.
        {
            using namespace Process::WinAPI;
            const uint64_t crt = stub_base + CRT_STATE_OFFSET;
            const uint64_t ext = stub_base + CRT_CODE_OFFSET;
            const uint64_t ext2 = stub_base + CRT_CODE2_OFFSET;
            uint64_t data_pa = 0, code_pa = 0, code2_pa = 0, cmd_pa = 0;
            V::UserPagePermissions data_perms = 0, code_perms = 0, code2_perms = 0;
            const bool mapped = V::translate_user_in_address_space(&g_child.space,crt,&data_pa,true) &&
                V::translate_user_in_address_space(&g_child.space,ext,&code_pa,false) &&
                V::translate_user_in_address_space(&g_child.space,ext2,&code2_pa,false) &&
                V::translate_user_in_address_space(&g_child.space,stub_base+PAGE,&cmd_pa,false) &&
                V::user_page_permissions_in_address_space(&g_child.space,crt,&data_perms) &&
                V::user_page_permissions_in_address_space(&g_child.space,ext,&code_perms) &&
                V::user_page_permissions_in_address_space(&g_child.space,ext2,&code2_perms);
            CHECK(mapped && data_perms == V::USER_PAGE_READ_WRITE &&
                  code_perms == V::USER_PAGE_READ_EXECUTE &&
                  code2_perms == V::USER_PAGE_READ_EXECUTE);
            if (mapped)
            {
                const auto* state = Memory::phys_to_ptr(data_pa);
                uint64_t raw_cmd=0, env=0, initial_errors=1, env_end=1;
                uint32_t argc=0, fmode=0, mb=0;
                std::memcpy(&raw_cmd,state+16,8); std::memcpy(&env,state+24,8);
                std::memcpy(&argc,state+CRT_ARGC,4); std::memcpy(&fmode,state+8,4);
                std::memcpy(&mb,state+12,4);
                std::memcpy(&initial_errors,state,8); std::memcpy(&env_end,state+CRT_ENV,8);
                CHECK(raw_cmd==crt+CRT_CMD && env==crt+CRT_ENV && env_end==0 && initial_errors==0);
                CHECK(argc>=1 && argc<=CRT_MAX_ARGS && fmode==0x4000 && mb==1);
                CHECK(std::strcmp(reinterpret_cast<const char*>(state+CRT_CMD),
                                  reinterpret_cast<const char*>(Memory::phys_to_ptr(cmd_pa)))==0);
                CHECK(Memory::phys_to_ptr(code_pa)[0]==0x48 && Memory::phys_to_ptr(code_pa)[7]==0xc3);
            }
        }
        // Verify Phase 18/19 runtime pages: p18 (RX), PEB (RW), TEB (RW), p19 (RX), p19_data (RW), GS_BASE = TEB.
        {
            using namespace Process::WinAPI;
            const uint64_t p18 = stub_base + PHASE18_CODE_OFFSET;
            const uint64_t peb = stub_base + PEB_OFFSET;
            const uint64_t teb = stub_base + TEB_OFFSET;
            const uint64_t p19 = stub_base + PHASE19_CODE_OFFSET;
            const uint64_t p19d = stub_base + PHASE19_DATA_OFFSET;
            const uint64_t p20u = stub_base + PHASE20_USER32_OFFSET;
            const uint64_t p20g = stub_base + PHASE20_GDI32_OFFSET;
            uint64_t p18_pa = 0, peb_pa = 0, teb_pa = 0, p19_pa = 0, p19d_pa = 0, p20u_pa = 0, p20g_pa = 0;
            V::UserPagePermissions p18_perms = 0, peb_perms = 0, teb_perms = 0, p19_perms = 0, p19d_perms = 0, p20u_perms = 0, p20g_perms = 0;
            CHECK(V::translate_user_in_address_space(&g_child.space, p18, &p18_pa, false) &&
                  V::translate_user_in_address_space(&g_child.space, peb, &peb_pa, true) &&
                  V::translate_user_in_address_space(&g_child.space, teb, &teb_pa, true) &&
                  V::translate_user_in_address_space(&g_child.space, p19, &p19_pa, false) &&
                  V::translate_user_in_address_space(&g_child.space, p19d, &p19d_pa, true) &&
                  V::translate_user_in_address_space(&g_child.space, p20u, &p20u_pa, false) &&
                  V::translate_user_in_address_space(&g_child.space, p20g, &p20g_pa, false) &&
                  V::user_page_permissions_in_address_space(&g_child.space, p18, &p18_perms) &&
                  V::user_page_permissions_in_address_space(&g_child.space, peb, &peb_perms) &&
                  V::user_page_permissions_in_address_space(&g_child.space, teb, &teb_perms) &&
                  V::user_page_permissions_in_address_space(&g_child.space, p19, &p19_perms) &&
                  V::user_page_permissions_in_address_space(&g_child.space, p19d, &p19d_perms) &&
                  V::user_page_permissions_in_address_space(&g_child.space, p20u, &p20u_perms) &&
                  V::user_page_permissions_in_address_space(&g_child.space, p20g, &p20g_perms));
            CHECK(p18_perms == V::USER_PAGE_READ_EXECUTE &&
                  peb_perms == V::USER_PAGE_READ_WRITE &&
                  teb_perms == V::USER_PAGE_READ_WRITE &&
                  p19_perms == V::USER_PAGE_READ_EXECUTE &&
                  p19d_perms == V::USER_PAGE_READ_WRITE &&
                  p20u_perms == V::USER_PAGE_READ_EXECUTE &&
                  p20g_perms == V::USER_PAGE_READ_EXECUTE);
            CHECK(user_gs_base == teb);
        }
        // Check static-TLS trampoline when present (user_entry points at startup page).
        if (user_gs_base && user_entry == user_gs_base + 6 * PAGE)
        {
            auto read = [&](uint64_t va, void* dst, size_t len) {
                uint64_t pa = 0;
                if (!V::translate_user_in_address_space(&g_child.space, va, &pa, false) ||
                    (va & (PAGE - 1)) + len > PAGE) return false;
                std::memcpy(dst, Memory::phys_to_ptr(pa), len);
                return true;
            };
            uint32_t index = 99;
            uint64_t self = 0, vector = 0, data = 0, top = 0, bottom = 0;
            uint8_t tls_bytes[16]{};
            uint8_t startup[80]{};
            const uint8_t expected[16] = {1,2,3,4,5,6,7,8,0,0,0,0,0,0,0,0};
            uint64_t callback1 = 0, callback2 = 0, entry = 0;
            bool ok = user_gs_base == user_stack_top + 40 + 5 * PAGE &&
                user_entry == user_gs_base + 6 * PAGE &&
                read(image_base + 0x20f0, &index, 4) && index == 0 &&
                read(user_gs_base + 0x30, &self, 8) && self == user_gs_base &&
                read(user_gs_base + 0x08, &top, 8) && top == user_stack_top + 40 &&
                read(user_gs_base + 0x10, &bottom, 8) && bottom == top - 4 * PAGE &&
                read(user_gs_base + 0x58, &vector, 8) && vector == user_gs_base + 0x100 &&
                read(vector, &data, 8) && data == user_gs_base + 5 * PAGE &&
                read(data, tls_bytes, sizeof(tls_bytes)) &&
                std::memcmp(tls_bytes, expected, sizeof(expected)) == 0 &&
                read(user_entry, startup, sizeof(startup));
            std::memcpy(&callback1, startup + 24, 8);
            std::memcpy(&callback2, startup + 54, 8);
            std::memcpy(&entry, startup + 70, 8);
            g_child.tls_verified = ok && startup[0] == 0x48 && startup[3] == 0x28 &&
                startup[32] == 0xff && startup[33] == 0xd0 &&
                startup[62] == 0xff && startup[63] == 0xd0 &&
                startup[64] == 0x48 && startup[67] == 0x28 &&
                startup[78] == 0xff && startup[79] == 0xe0 &&
                callback1 == image_base + 0x1010 && callback2 == image_base + 0x1020 &&
                entry == image_base + 0x1000;
            CHECK(g_child.tls_verified);
        }
        CHECK(initial_regions && initial_region_count > 0);
        for (size_t i = 0; i < initial_region_count; ++i)
        {
            const auto& r = initial_regions[i];
            CHECK(WinAPI::track_memory_region(*process_id, r.base, r.allocation_base,
                                             r.size, r.protect, r.type));
        }
        return true;
    }

    namespace WinAPI
    {
        // Host-only process boundary: validate registrations against the real
        // simulated page tables before the child can be reaped.
        bool track_memory_region(uint64_t process_id, uint64_t base,
                                 uint64_t allocation_base, uint64_t size,
                                 uint32_t protect, uint32_t type)
        {
            const bool is_tls = g_child.gs_base && g_child.entry == g_child.gs_base + 6 * PAGE;
            const uint64_t image_base = is_tls ?
                g_child.stack_top + 40 - (g_child.image_pages + 6) * PAGE : g_child.entry - PAGE;
            const uint64_t image_end = image_base + g_child.image_pages * PAGE;
            const uint64_t end = g_child.stack_top + 40 + (is_tls ? 12 * PAGE : 10 * PAGE);
            const bool range_ok = g_child.active && process_id == 42 &&
                allocation_base == image_base && base == g_child.tracked_end &&
                size != 0 && (base % PAGE) == 0 && (size % PAGE) == 0 &&
                base <= end && size <= end - base &&
                g_child.tracked_count < MAX_TRACKED_REGIONS;
            CHECK(range_ok);
            if (!range_ok)
                return false;
            V::UserPagePermissions expected = 0;
            switch (protect)
            {
                case PAGE_READONLY: expected = V::USER_PAGE_READ; break;
                case PAGE_READWRITE: expected = V::USER_PAGE_READ_WRITE; break;
                case PAGE_EXECUTE_READ: expected = V::USER_PAGE_READ_EXECUTE; break;
                default: CHECK(false); return false;
            }
            for (uint64_t offset = 0; offset < size; offset += PAGE)
            {
                const uint64_t address = base + offset;
                V::UserPagePermissions actual = 0;
                const bool mapped = V::user_page_permissions_in_address_space(
                    &g_child.space, address, &actual);
                const bool type_ok = address < image_end ? type == MEM_IMAGE :
                    type == MEM_PRIVATE;
                CHECK(mapped && actual == expected && type_ok);
                if (!mapped || actual != expected || !type_ok)
                    return false;
            }
            g_child.tracked_end = base + size;
            ++g_child.tracked_count;
            return true;
        }
    }

    bool wait_for_process(uint64_t process_id, int32_t* exit_code)
    {
        if (!g_child.active || process_id != 42)
            return false;
        CHECK(g_child.tracked_count > 0);
        const bool is_tls = g_child.gs_base && g_child.entry == g_child.gs_base + 6 * PAGE;
        CHECK(g_child.tracked_end == g_child.stack_top + 40 + (is_tls ? 12 * PAGE : 10 * PAGE));
        if (exit_code)
            *exit_code = 77;
        const bool destroyed = V::destroy_address_space(&g_child.space);
        g_child.active = false;
        return destroyed;
    }
}

int main()
{
    std::vector<uint8_t> backing(RAM_BYTES + PAGE);
    const uintptr_t raw = reinterpret_cast<uintptr_t>(backing.data());
    uint8_t* const ram = reinterpret_cast<uint8_t*>((raw + PAGE - 1) &
                                                    ~uintptr_t(PAGE - 1));
    Memory::host_phys_base = ram;

    const KernelTables kt = init_kernel_vm();
    VFS::set_read_only_file_streamer(test_file_streamer);

    g_large_pe = build_large_17_section_pe(0x140000000ULL);
    g_bad_pe = g_large_pe;
    g_bad_pe[0] = 'X';
    g_lowbase_pe = build_large_17_section_pe(0x400000ULL);
    g_lowbase_noreloc_pe = build_small_pe(0x400000ULL, false);
    g_lowbase_reloc_small_pe = build_small_pe(0x400000ULL, true);
    g_below_guard_pe = build_small_pe(0x100000ULL, true);
    g_crt_realloc_pe = build_small_pe(0x140000000ULL, false);
    g_imports_145_pe = build_many_imports_pe(145, 0x140000000ULL);
    g_imports_256_pe = build_many_imports_pe(256, 0x140000000ULL);
    g_imports_257_pe = build_many_imports_pe(257, 0x140000000ULL);
    // Append a second import descriptor (UCRTBASE.dll -> realloc) in g_crt_realloc_pe.
    {
        auto w16 = [&](size_t off, uint16_t v) {
            g_crt_realloc_pe[off] = static_cast<uint8_t>(v);
            g_crt_realloc_pe[off + 1] = static_cast<uint8_t>(v >> 8);
        };
        auto w32 = [&](size_t off, uint32_t v) {
            for (size_t b = 0; b < 4; ++b)
                g_crt_realloc_pe[off + b] = static_cast<uint8_t>(v >> (b * 8));
        };
        auto w64 = [&](size_t off, uint64_t v) {
            w32(off, static_cast<uint32_t>(v));
            w32(off + 4, static_cast<uint32_t>(v >> 32));
        };
        const size_t opt = 0x80 + 24;
        w32(opt + 112 + 12, 60); // 2 descriptors + terminator
        w32(0x500 + 20, 0x2080); // UCRTBASE ILT
        w32(0x500 + 20 + 12, 0x2070); // UCRTBASE name
        w32(0x500 + 20 + 16, 0x2090); // UCRTBASE IAT
        std::memcpy(&g_crt_realloc_pe[0x470], "UCRTBASE.dll", 13);
        w64(0x480, 0x20A0);
        w64(0x490, 0x20A0);
        w16(0x4A0, 0);
        std::memcpy(&g_crt_realloc_pe[0x4A2], "realloc", 8);
    }

    const uint64_t baseline_free = avail();
    int32_t exit_code = 0;

    // 1. Load and "run" a >256 KiB (300 KiB), 17-section relocatable PE32+.
    g_child = {};
    g_child.pre_launch_free = baseline_free;
    CHECK(Process::PE64::launch("/LARGE17.EXE", "", &exit_code));
    CHECK(exit_code == 77);
    CHECK(g_child.verified_child);
    CHECK(avail() == baseline_free);

    // 2. Partial allocation OOM during file stream -> 0 leaked pages.
    {
        auto held = squeeze(69);
        const uint64_t before = avail();
        CHECK(!Process::PE64::launch("/LARGE17.EXE", "", &exit_code));
        CHECK(avail() == before);
        give_back(held);
        CHECK(avail() == baseline_free);
    }

    // 3. Mid-stream disk I/O read failure after 19 sectors -> 0 leaked pages.
    g_ioerr_chunks = 0;
    CHECK(!Process::PE64::launch("/IOERR.EXE", "", &exit_code));
    CHECK(g_ioerr_chunks >= 10);
    CHECK(avail() == baseline_free);

    // 4. Malformed >256 KiB PE rejected by PE64::inspect -> 0 leaked pages.
    CHECK(!Process::PE64::launch("/BADPE.EXE", "", &exit_code));
    CHECK(avail() == baseline_free);

    // 5. >4 MiB file rejected as TooLarge -> 0 leaked pages.
    CHECK(!Process::PE64::launch("/TOOBIG.EXE", "", &exit_code));
    CHECK(avail() == baseline_free);

    // 6a. Non-relocatable PE32+ at 0x400000 loads at exact preferred base,
    // preserves guard/kernel supervisor protection, and frees all tables on exit.
    g_child = {};
    g_child.pre_launch_free = baseline_free;
    g_child.image_pages = 3;
    g_child.min_used_pages = 9;
    g_child.max_used_pages = 28;
    g_child.check_low_guard = true;
    CHECK(Process::PE64::launch("/LOWBASE_NORELOC.EXE", "", &exit_code));
    CHECK(exit_code == 77);
    CHECK(g_child.entry == 0x401000ULL);
    CHECK(g_child.stack_top == 0x409000ULL - 40);
    CHECK(g_child.verified_child);
    CHECK(avail() == baseline_free);

    // 6b. 17-section 300 KiB PE32+ preferring 0x400000 also loads at 0x400000
    // when the low window is free and rolls back cleanly on teardown.
    g_child = {};
    g_child.pre_launch_free = baseline_free;
    g_child.image_pages = 97;
    g_child.min_used_pages = 103;
    g_child.max_used_pages = 128;
    g_child.check_low_guard = true;
    CHECK(Process::PE64::launch("/LOWBASE.EXE", "", &exit_code));
    CHECK(g_child.entry == 0x401000ULL);
    CHECK(g_child.verified_child);
    CHECK(avail() == baseline_free);

    // 6c. Preferred base < 0x400000 (0x100000) is always rejected.
    CHECK(!Process::PE64::launch("/BELOW_GUARD.EXE", "", &exit_code));
    CHECK(avail() == baseline_free);

    // 7. OOM after file load succeeds (mid child map_owned_page) -> rollback.
    {
        auto held = squeeze(145);
        const uint64_t before = avail();
        g_child = {};
        g_child.pre_launch_free = before;
        CHECK(!Process::PE64::launch("/LARGE17.EXE", "", &exit_code));
        CHECK(avail() == before);
        give_back(held);
        CHECK(avail() == baseline_free);
    }

    // 8. create_user_process failure also rolls back all owned pages and AS.
    g_child = {};
    g_child.fail_create = true;
    CHECK(!Process::PE64::launch("/LARGE17.EXE", "", &exit_code));
    CHECK(avail() == baseline_free);

    // 9. Kernel overlap at 0x400000 rejects non-relocatable 0x400000 PE while
    // relocatable 0x400000 PE cleanly rebases to >= 4 GiB.
    {
        BootOptions kernel_overlaps{};
        kernel_overlaps.kernel_base = 0x100000ULL;
        kernel_overlaps.kernel_size = 0x304000ULL; // reaches 0x404000
        init_kernel_vm(kernel_overlaps);
        VFS::set_read_only_file_streamer(test_file_streamer);
        const uint64_t free_now = avail();

        CHECK(!Process::PE64::launch("/LOWBASE_NORELOC.EXE", "", &exit_code));
        CHECK(avail() == free_now);

        g_child = {};
        g_child.pre_launch_free = free_now;
        g_child.image_pages = 3;
        g_child.min_used_pages = 9;
        g_child.max_used_pages = 28;
        CHECK(Process::PE64::launch("/LOWBASE_RELOC.EXE", "", &exit_code));
        CHECK(g_child.entry == 0x421000ULL);
        CHECK(g_child.verified_child);
        CHECK(avail() == free_now);

        // Relocatable image near 1 GiB limit (0x3FFE0000) jumps to 4 GiB when blocked.
        g_lowbase_reloc_small_pe = build_small_pe(0x3FFE0000ULL, true);
        BootOptions near_1g_blocked{};
        near_1g_blocked.framebuffer_base = 0x3FFE0000ULL;
        near_1g_blocked.framebuffer_size = 0x20000ULL;
        init_kernel_vm(near_1g_blocked);
        VFS::set_read_only_file_streamer(test_file_streamer);
        const uint64_t free_1g = avail();
        g_child = {};
        g_child.pre_launch_free = free_1g;
        g_child.image_pages = 3;
        g_child.min_used_pages = 9;
        g_child.max_used_pages = 28;
        CHECK(Process::PE64::launch("/LOWBASE_RELOC.EXE", "", &exit_code));
        CHECK(g_child.entry == 0x100001000ULL);
        CHECK(g_child.verified_child);
        CHECK(avail() == free_1g);
        g_lowbase_reloc_small_pe = build_small_pe(0x400000ULL, true);
    }

    // 10. Framebuffer overlap and non-conventional EFI memory block 0x400000
    // non-relocatable launches with zero leaks.
    {
        BootOptions fb_overlaps{};
        fb_overlaps.framebuffer_base = 0x405000ULL; // overlaps child stack
        fb_overlaps.framebuffer_size = 0x1000ULL;
        init_kernel_vm(fb_overlaps);
        VFS::set_read_only_file_streamer(test_file_streamer);
        const uint64_t free_now = avail();
        CHECK(!Process::PE64::launch("/LOWBASE_NORELOC.EXE", "", &exit_code));
        CHECK(avail() == free_now);

        BootOptions reserved_4mb{};
        reserved_4mb.block_4mb_non_conventional = true;
        init_kernel_vm(reserved_4mb);
        VFS::set_read_only_file_streamer(test_file_streamer);
        const uint64_t free_res = avail();
        CHECK(!Process::PE64::launch("/LOWBASE_NORELOC.EXE", "", &exit_code));
        CHECK(avail() == free_res);
    }

    // 11. A >8 MiB reserved hole at 0x400000 rejects non-relocatable 0x400000
    // PE cleanly and rebases relocatable 0x400000 PE to >= 4 GiB instead of
    // exhausting all candidates inside the low window.
    {
        BootOptions large_low_hole{};
        large_low_hole.kernel_base = 0x100000ULL;
        large_low_hole.kernel_size = 0xB00000ULL; // [0x100000, 0xC00000) covers 8 MiB at 0x400000
        init_kernel_vm(large_low_hole);
        VFS::set_read_only_file_streamer(test_file_streamer);
        const uint64_t free_now = avail();

        CHECK(!Process::PE64::launch("/LOWBASE_NORELOC.EXE", "", &exit_code));
        CHECK(avail() == free_now);

        g_child = {};
        g_child.pre_launch_free = free_now;
        g_child.image_pages = 3;
        g_child.min_used_pages = 9;
        g_child.max_used_pages = 28;
        g_child.check_low_guard = true;
        CHECK(Process::PE64::launch("/LOWBASE_RELOC.EXE", "", &exit_code));
        CHECK(g_child.entry == 0x100001000ULL);
        CHECK(g_child.verified_child);
        CHECK(avail() == free_now);
    }

    // 12. PE importing UCRTBASE!realloc binds to CRT_REALLOC_OFFSET cleanly.
    {
        const uint64_t free_crt = avail();
        g_child = {};
        g_child.pre_launch_free = free_crt;
        g_child.image_pages = 3;
        g_child.min_used_pages = 9;
        g_child.max_used_pages = 28;
        g_child.extra_iat_rva = 0x2090;
        g_child.extra_stub_offset = Process::WinAPI::CRT_REALLOC_OFFSET;
        CHECK(Process::PE64::launch("/CRT_REALLOC.EXE", "", &exit_code));
        CHECK(exit_code == 77);
        CHECK(g_child.verified_child);
        CHECK(avail() == free_crt);
    }

    // 13. 145- and 256-import PE32+ binaries load, bind duplicate/multi-module
    // IAT slots to the single shared stub page, and tear down with zero leaks;
    // 257 imports fail cleanly with zero leaked pages.
    {
        const uint64_t free_imp = avail();
        g_child = {};
        g_child.pre_launch_free = free_imp;
        g_child.image_pages = 7; // headers + .text + 5 pages of .idata
        g_child.min_used_pages = 12;
        g_child.max_used_pages = 32;
        g_child.primary_iat_rva = 0x2C00; // KERNEL32!ExitProcess (slot 0)
        // 145 imports: k32=73 + 1 null QWORD terminator + ucrt index 71 ("free")
        // -> last IAT slot is at 0x2C00 + (73 + 1 + 71) * 8 = 0x2C00 + 145 * 8.
        g_child.extra_iat_rva = 0x2C00 + 145 * 8;
        g_child.extra_stub_offset = Process::WinAPI::CRT_FREE_OFFSET;
        CHECK(Process::PE64::launch("/IMPORTS145.EXE", "", &exit_code));
        CHECK(exit_code == 77);
        CHECK(g_child.verified_child);
        CHECK(avail() == free_imp);

        g_child = {};
        g_child.pre_launch_free = free_imp;
        g_child.image_pages = 7;
        g_child.min_used_pages = 12;
        g_child.max_used_pages = 32;
        g_child.primary_iat_rva = 0x2C00;
        // 256 imports: k32=128 + 1 null QWORD + ucrt index 127 ("free") -> 256*8.
        g_child.extra_iat_rva = 0x2C00 + 256 * 8;
        g_child.extra_stub_offset = Process::WinAPI::CRT_FREE_OFFSET;
        CHECK(Process::PE64::launch("/IMPORTS256.EXE", "", &exit_code));
        CHECK(exit_code == 77);
        CHECK(g_child.verified_child);
        CHECK(avail() == free_imp);

        g_child = {};
        g_last_launch_error.clear();
        g_launch_error_count = 0;
        CHECK(!Process::PE64::launch("/IMPORTS257.EXE", "", &exit_code));
        CHECK(g_last_launch_error ==
              "PE image exceeds the 256-import or 8-DLL loader limit.");
        CHECK(avail() == free_imp);
    }

    // 14. Import diagnostic reporting and fail-closed checks:
    // missing named import, missing ordinal import, max-length & overlong
    // names, malformed control/non-ASCII/empty names, non-writable IAT, and
    // zero error logs on supported imports.
    {
        auto build_diag_pe = [](const char* dll_name, const char* func_name,
                                uint16_t ordinal, bool by_ordinal,
                                bool writable_iat, bool prepend_exit_process) {
            std::vector<uint8_t> img(0x800, 0);
            auto w16 = [&](size_t off, uint16_t v) {
                img[off] = static_cast<uint8_t>(v);
                img[off + 1] = static_cast<uint8_t>(v >> 8);
            };
            auto w32 = [&](size_t off, uint32_t v) {
                for (size_t b = 0; b < 4; ++b)
                    img[off + b] = static_cast<uint8_t>(v >> (b * 8));
            };
            auto w64 = [&](size_t off, uint64_t v) {
                w32(off, static_cast<uint32_t>(v));
                w32(off + 4, static_cast<uint32_t>(v >> 32));
            };
            const size_t pe_off = 0x80;
            const size_t opt = pe_off + 24;
            const size_t sec = opt + 0xF0;
            img[0] = 'M'; img[1] = 'Z';
            w32(0x3C, pe_off);
            w32(pe_off, 0x00004550);
            w16(pe_off + 4, 0x8664);
            w16(pe_off + 6, 2);
            w16(pe_off + 20, 0xF0);
            w16(pe_off + 22, 0x0002);
            w16(opt, 0x20B);
            w32(opt + 16, 0x1000);
            w64(opt + 24, 0x140000000ULL);
            w32(opt + 32, 0x1000);
            w32(opt + 36, 0x200);
            w32(opt + 56, 0x3000);
            w32(opt + 60, 0x200);
            w32(opt + 108, 16);
            w32(opt + 112 + 8, 0x2100);
            w32(opt + 112 + 12, prepend_exit_process ? 60 : 40);
            // .text (RX)
            w32(sec + 8, 0x1000);
            w32(sec + 12, 0x1000);
            w32(sec + 16, 0x200);
            w32(sec + 20, 0x200);
            w32(sec + 36, 0x60000020);
            img[0x200] = 0xC3;
            // .data (RW or RO)
            w32(sec + 40 + 8, 0x1000);
            w32(sec + 40 + 12, 0x2000);
            w32(sec + 40 + 16, 0x400);
            w32(sec + 40 + 20, 0x400);
            w32(sec + 40 + 36, writable_iat ? 0xC0000040U : 0x40000040U);

            size_t desc_off = 0x500;
            size_t name_cursor = 0x580; // RVA = 0x2180
            auto put_cstr = [&](const char* s, size_t len) -> uint32_t {
                const uint32_t rva = static_cast<uint32_t>(0x2000 + (name_cursor - 0x400));
                std::memcpy(&img[name_cursor], s, len);
                img[name_cursor + len] = '\0';
                name_cursor += len + 1;
                return rva;
            };

            if (prepend_exit_process)
            {
                const uint32_t k32_rva = put_cstr("KERNEL32.dll", 12);
                w16(name_cursor, 0);
                const uint32_t hn_rva = static_cast<uint32_t>(0x2000 + (name_cursor - 0x400));
                name_cursor += 2;
                std::memcpy(&img[name_cursor], "ExitProcess", 12);
                name_cursor += 12;
                w64(0x420, hn_rva);
                w64(0x450, hn_rva);
                w32(desc_off, 0x2020);
                w32(desc_off + 12, k32_rva);
                w32(desc_off + 16, 0x2050);
                desc_off += 20;
            }

            const size_t dll_len = std::strlen(dll_name);
            const uint32_t dll_rva = put_cstr(dll_name, dll_len);
            uint64_t thunk_val = 0;
            if (by_ordinal)
            {
                thunk_val = (1ULL << 63) | ordinal;
            }
            else
            {
                const uint32_t hn_rva =
                    static_cast<uint32_t>(0x2000 + (name_cursor - 0x400));
                w16(name_cursor, 0);
                name_cursor += 2;
                const size_t fn_len = std::strlen(func_name);
                std::memcpy(&img[name_cursor], func_name, fn_len + 1);
                thunk_val = hn_rva;
            }
            w64(0x430, thunk_val);
            w64(0x460, thunk_val);
            w32(desc_off, 0x2030);
            w32(desc_off + 12, dll_rva);
            w32(desc_off + 16, 0x2060);
            return img;
        };

        const uint64_t free_diag = avail();

        // Declared static TLS must reject even a PE with otherwise supported
        // imports, before any user process is created or region registered.
        constexpr size_t tls_entry = 0x80 + 24 + 112 + 9 * 8;
        for (const bool malformed : {false, true})
        {
            g_child = {};
            g_diag_pe = build_small_pe(0x140000000ULL, false);
            g_diag_pe[tls_entry + 1] = 0x20; // directory RVA 0x2000
            g_diag_pe[tls_entry + 4] = malformed ? 39 : 40;
            // Valid but unsupported oversized zero-fill, no callbacks.
            const uint64_t index_va = 0x140002050ULL;
            std::memset(g_diag_pe.data() + 0x400, 0, 40);
            for (size_t i = 0; i < 8; ++i)
                g_diag_pe[0x410 + i] = static_cast<uint8_t>(index_va >> (i * 8));
            g_diag_pe[0x421] = 0x20; // 8192 bytes, beyond one-page subset
            g_last_launch_error.clear();
            g_launch_error_count = 0;
            exit_code = 99;
            CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
            CHECK(exit_code == 0); // no guest exit occurred
            CHECK(!g_child.active && g_child.entry == 0 &&
                  g_child.tracked_count == 0);
            CHECK(g_launch_error_count == 1);
            CHECK(g_last_launch_error == (malformed
                ? "PE image has an invalid static TLS directory."
                : "PE static TLS initialization is unsupported."));
            CHECK(avail() == free_diag);
        }
        std::puts("PASS: static TLS launch rejected before process creation; transient pages released");

        // A fixed-base image with two attach callbacks, a real TLS template,
        // and a writable index. Inspect the actual mapped pages at spawn.
        g_diag_pe = build_small_pe(0x140000000ULL, false);
        g_diag_pe[tls_entry] = 0x80;
        g_diag_pe[tls_entry + 1] = 0x21;
        g_diag_pe[tls_entry + 4] = 40;
        const uint64_t base = 0x140000000ULL;
        const uint64_t directory[] = {base + 0x20d0, base + 0x20d8,
                                       base + 0x20f0, base + 0x2140};
        const uint64_t callbacks[] = {base + 0x1010, base + 0x1020, 0};
        const uint8_t bytes[] = {1,2,3,4,5,6,7,8};
        // Keep the vector away from the index and template.
        std::memcpy(g_diag_pe.data() + 0x580, directory, sizeof(directory));
        g_diag_pe[0x5a0] = 8;
        std::memcpy(g_diag_pe.data() + 0x4d0, bytes, sizeof(bytes));
        std::memcpy(g_diag_pe.data() + 0x540, callbacks, sizeof(callbacks));
        std::memset(g_diag_pe.data() + 0x4f0, 0xff, 4);
        g_diag_pe[0x210] = 0xc3; g_diag_pe[0x220] = 0xc3;
        // The original 512-byte raw section covers the directory at 0x2180.
        for (bool fail_create : {false, true})
        {
            g_child = {};
            g_child.pre_launch_free = free_diag;
            g_child.image_pages = 3;
            g_child.min_used_pages = 12;
            g_child.max_used_pages = 32;
            g_child.fail_create = fail_create;
            const bool launched = Process::PE64::launch("/DIAG.EXE", "", &exit_code);
            CHECK(launched == !fail_create);
            if (!fail_create) CHECK(g_child.tls_verified && g_child.verified_child && exit_code == 77);
            CHECK(avail() == free_diag && !g_child.active);
        }
        std::puts("PASS: fixed-base static TLS mapped template, TEB/vector, RX callbacks and cleanup");

        // Real PE IAT binding for a data export and an extension-page
        // function; launch twice with fresh state and no leaked pages.
        for (const auto& name : {"_acmdln", "__getmainargs"})
        {
            g_child = {};
            g_child.pre_launch_free = free_diag;
            g_child.image_pages = 3;
            g_child.min_used_pages = 9;
            g_child.max_used_pages = 24;
            g_child.extra_iat_rva = 0x2060;
            g_child.extra_stub_offset = std::strcmp(name,"_acmdln")==0 ?
                Process::WinAPI::CRT_ACMDLN_OFFSET : Process::WinAPI::CRT_GETMAINARGS_OFFSET;
            g_diag_pe = build_diag_pe("MSVCRT.dll",name,0,false,true,true);
            CHECK(Process::PE64::launch("/DIAG.EXE", "alpha \"two words\"", &exit_code));
            CHECK(exit_code == 77 && g_child.verified_child && avail()==free_diag);
        }
        std::puts("PASS: CRT startup private RW/RX pages, code/data IAT bindings and cleanup");

        // Missing named import in supported DLL (after a valid ExitProcess).
        g_child = {};
        g_diag_pe = build_diag_pe("KERNEL32.dll", "CreateFileW", 0, false, true, true);
        g_last_launch_error.clear();
        g_launch_error_count = 0;
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(!g_child.active);
        CHECK(g_launch_error_count == 1);
        CHECK(g_last_launch_error == "PE unsupported import: KERNEL32.dll!CreateFileW");
        CHECK(avail() == free_diag);

        // Missing named import in unsupported DLL.
        g_diag_pe = build_diag_pe("WS2_32.dll", "WSAStartup", 0, false, true, false);
        g_last_launch_error.clear();
        g_launch_error_count = 0;
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_launch_error_count == 1);
        CHECK(g_last_launch_error == "PE unsupported import: WS2_32.dll!WSAStartup");
        CHECK(avail() == free_diag);

        // Missing ordinal import (both supported DLL and unknown DLL).
        g_diag_pe = build_diag_pe("KERNEL32.dll", "", 42, true, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error == "PE unsupported import: KERNEL32.dll#42");
        CHECK(avail() == free_diag);

        g_diag_pe = build_diag_pe("WS2_32.dll", "", 65535, true, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error == "PE unsupported import: WS2_32.dll#65535");
        CHECK(avail() == free_diag);

        // Max-length valid PE import names (31-char DLL + 63-char function) stay
        // strictly bounded and report exact full identifiers without overflow.
        const std::string max_dll(31, 'D');
        const std::string max_fn(63, 'F');
        g_diag_pe = build_diag_pe(max_dll.c_str(), max_fn.c_str(), 0, false, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error ==
              ("PE unsupported import: " + max_dll + "!" + max_fn));
        CHECK(g_last_launch_error.size() < 160);
        CHECK(avail() == free_diag);

        // Overlong DLL (>= 32) and overlong function (>= 64) names fail closed cleanly.
        const std::string overlong_dll = "api-ms-win-crt-environment-l1-1-0.dll";
        g_diag_pe = build_diag_pe(overlong_dll.c_str(), "malloc", 0, false, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error == "PE launcher rejected the PE32+ image.");
        CHECK(avail() == free_diag);

        const std::string overlong_fn(70, 'X');
        g_diag_pe = build_diag_pe("KERNEL32.dll", overlong_fn.c_str(), 0, false, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error == "PE launcher rejected the PE32+ image.");
        CHECK(avail() == free_diag);

        // Malformed control/non-ASCII bytes in DLL or function name are sanitized
        // to '?' with zero log injection, and empty names fail closed.
        const char bad_dll[] = {'B', 'A', 'D', '\n', '\x1B', char(0x80), '.', 'd', 'l', 'l', '\0'};
        const char bad_fn[] = {'B', 'a', 'd', '\r', 'F', 'u', 'n', 'c', char(0x7F), '\0'};
        g_diag_pe = build_diag_pe(bad_dll, bad_fn, 0, false, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error == "PE unsupported import: BAD???.dll!Bad?Func?");
        CHECK(avail() == free_diag);

        g_diag_pe = build_diag_pe("KERNEL32.dll", "", 0, false, true, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(!g_last_launch_error.empty());
        CHECK(avail() == free_diag);

        // Non-writable IAT on an otherwise supported import fails cleanly.
        g_diag_pe = build_diag_pe("KERNEL32.dll", "ExitProcess", 0, false, false, false);
        g_last_launch_error.clear();
        CHECK(!Process::PE64::launch("/DIAG.EXE", "", &exit_code));
        CHECK(g_last_launch_error ==
              "PE non-writable import IAT: KERNEL32.dll!ExitProcess");
        CHECK(avail() == free_diag);

        // Supported imports keep successful launch behavior and zero error logs.
        g_child = {};
        g_child.pre_launch_free = free_diag;
        g_child.image_pages = 3;
        g_child.min_used_pages = 9;
        g_child.max_used_pages = 28;
        g_child.extra_iat_rva = 0x2090;
        g_child.extra_stub_offset = Process::WinAPI::CRT_REALLOC_OFFSET;
        g_last_launch_error.clear();
        g_launch_error_count = 0;
        CHECK(Process::PE64::launch("/CRT_REALLOC.EXE", "", &exit_code));
        CHECK(exit_code == 77);
        CHECK(g_child.verified_child);
        CHECK(g_launch_error_count == 0);
        CHECK(g_last_launch_error.empty());
        CHECK(avail() == free_diag);
    }

    (void)kt;
    Memory::host_phys_base = nullptr;

    if (failures != 0)
        return 1;
    std::puts("PASS: PE32+ transient-page loader handles >256 KiB 17-section PE, non-relocatable 0x400000 images, and collision/OOM cleanup");
    return 0;
}
