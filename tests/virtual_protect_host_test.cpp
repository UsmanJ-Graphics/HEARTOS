// Host test for the bounded VirtualProtect handler in
// kernel/process/process.cpp, linked against unmodified virtual.cpp and
// physical.cpp on simulated RAM.
//
// Only scheduler thread-slot bookkeeping, Cpu::enter_user_mode, IDT gate setup,
// and logger output are host test doubles. Not covered here (QEMU only):
// hardware ring-3 fault entry and the int 0x80 dispatch itself.
//
// Focused on: page-aligned range handling, W^X and unsupported-protection
// rejection, oldProtect validation, rollback on output failure, whole-page
// tracked-region split/merge, capacity checks, and last-error behavior.
#include "kernel/process/process.hpp"
#include "kernel/process/scheduler.hpp"
#include "kernel/process/virtual_query.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "kernel/core/logger.hpp"
#include "kernel/filesystem/vfs.hpp"
#include "kernel/interrupts/interrupts.hpp"
#include "kernel/memory/nx.hpp"
#include "kernel/memory/phys_access.hpp"
#include "kernel/memory/physical.hpp"
#include "kernel/memory/virtual.hpp"

namespace
{
    namespace V = Memory::Virtual;
    namespace HT = Memory::Virtual::HostTest;
    namespace WA = Process::WinAPI;

    constexpr uint64_t PAGE = 0x1000ULL;
    constexpr uint64_t RAM_BYTES = 16ULL * 1024 * 1024;
    constexpr uint64_t FIRST_MANAGED = 0x100000ULL;
    constexpr uint64_t MAP_ADDRESS = 0x100000ULL;
    constexpr uint64_t TOTAL_PAGES = (RAM_BYTES - FIRST_MANAGED) / PAGE;
    constexpr uint64_t MIB2 = 0x200000ULL;
    constexpr uint64_t P = 1ULL;
    constexpr uint64_t W = 1ULL << 1;
    constexpr uint64_t PS = 1ULL << 7;
    constexpr uint64_t MASK = 0x000FFFFFFFFFF000ULL;

    /* All mapped virtual addresses are >= 0x400000 (LOW_USER_MIN). */
    constexpr uint64_t P0 = 0x400000ULL;
    constexpr uint64_t P1 = 0x401000ULL;
    constexpr uint64_t P2 = 0x402000ULL;
    constexpr uint64_t P3 = 0x403000ULL;
    constexpr uint64_t OBUF = 0x410000ULL;   /* oldProtect scratch page */
    constexpr uint64_t UNMAPPED = 0x700000ULL;

    /* Page-table permission bit values. */
    constexpr int RO = V::USER_PAGE_READ;
    constexpr int RW = V::USER_PAGE_READ_WRITE;
    constexpr int RX = V::USER_PAGE_READ_EXECUTE;
    constexpr int NONE = 0;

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

    uint64_t g_current_pid = 0;
    uint32_t g_last_error = 0;
    HeartOSBootInfo boot{};

    struct KernelTables
    {
        uint64_t root = 0;
        uint64_t pdpt = 0;
        uint64_t pd0 = 0;
    };

    KernelTables init_kernel_vm()
    {
        std::memset(Memory::host_phys_base, 0xA5, RAM_BYTES);
        std::memset(&boot, 0, sizeof(boot));
        boot.magic = HEARTOS_BOOT_MAGIC;
        boot.version = HEARTOS_BOOT_VERSION;
        boot.size = sizeof(boot);
        boot.boot_protocol = HEARTOS_BOOT_PROTOCOL_UEFI;
        boot.kernel_base = 0x100000ULL;
        boot.kernel_size = 0x200000ULL;
        boot.memory_map = MAP_ADDRESS;
        boot.memory_map_descriptor_size = sizeof(HeartOSMemoryMap);
        boot.memory_map_descriptor_version = 1;
        boot.memory_map_size = sizeof(HeartOSMemoryMap);
        HeartOSMemoryMap* map = reinterpret_cast<HeartOSMemoryMap*>(
            Memory::phys_to_ptr(MAP_ADDRESS));
        map[0] = {7, 0, FIRST_MANAGED, 0, TOTAL_PAGES, 0};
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
        CHECK(VFS::initialize());
        CHECK(Process::initialize());
        g_current_pid = 0;
        return k;
    }

    struct UserProc
    {
        uint64_t pid = 0;
        V::AddressSpace space{};
        std::vector<uint64_t> frames;   /* physical frames we must free */
    };

    /* Create a process with a private address space and map P0 writable. */
    UserProc spawn_user_proc()
    {
        UserProc p{};
        CHECK(V::create_address_space(&p.space));
        const uint64_t buffer_pa = Memory::Physical::allocate_page();
        CHECK(buffer_pa != 0);
        p.frames.push_back(buffer_pa);
        CHECK(V::map_user_page(&p.space, P0, buffer_pa, V::USER_PAGE_READ_WRITE));
        V::AddressSpace copy = p.space;
        CHECK(Process::create_user_process(
            &copy, P0, P0 + PAGE - 8, &p.pid,
            Process::UserProcessKind::Application));
        return p;
    }

    /* Map one more writable page into an existing process. */
    void map_page(UserProc& p, uint64_t address)
    {
        const uint64_t pa = Memory::Physical::allocate_page();
        CHECK(pa != 0);
        p.frames.push_back(pa);
        CHECK(V::map_user_page(&p.space, address, pa, V::USER_PAGE_READ_WRITE));
    }

    void switch_to(const UserProc& p)
    {
        g_current_pid = p.pid;
        CHECK(V::activate_address_space(&p.space));
    }

    void switch_to_kernel(const KernelTables& kt)
    {
        g_current_pid = 0;
        V::AddressSpace k{kt.root};
        CHECK(V::activate_address_space(&k));
    }

    int page_perms(const V::AddressSpace& space, uint64_t address)
    {
        V::UserPagePermissions perms = 0;
        if (!V::user_page_permissions_in_address_space(&space, address, &perms))
            return -1;
        return static_cast<int>(perms);
    }

    bool read_user_bytes(const V::AddressSpace* space, uint64_t address,
                         void* out, size_t len)
    {
        uint8_t* dst = static_cast<uint8_t*>(out);
        for (size_t i = 0; i < len; ++i)
        {
            uint64_t pa = 0;
            if (!V::translate_user_in_address_space(space, address + i, &pa,
                                                    false))
                return false;
            dst[i] = Memory::phys_to_ptr(pa)[0];
        }
        return true;
    }

    uint32_t read_u32_le(const V::AddressSpace* space, uint64_t address)
    {
        uint8_t bytes[4] = {};
        CHECK(read_user_bytes(space, address, bytes, sizeof(bytes)));
        return static_cast<uint32_t>(bytes[0]) |
               (static_cast<uint32_t>(bytes[1]) << 8) |
               (static_cast<uint32_t>(bytes[2]) << 16) |
               (static_cast<uint32_t>(bytes[3]) << 24);
    }

    bool region_at(uint64_t pid, uint64_t address, WA::TrackedRegion* region)
    {
        return WA::query_memory_region(pid, address, region);
    }
}

namespace Log
{
    void info(const char*) {}
    void warn(const char*) {}
    void error(const char*) {}
    void hex(const char*, unsigned long long) {}
}

namespace Interrupts
{
    bool install_user_syscall_gate() { return true; }
}

namespace Cpu
{
    void enter_user_mode(uint64_t, uint64_t) {}
}

namespace Scheduler
{
    uint64_t current_process_id() { return g_current_pid; }
    uint64_t current_thread_id() { return 1; }
    uint32_t current_last_error() { return g_last_error; }
    void set_current_last_error(uint32_t error) { g_last_error = error; }
    bool current_tls_value(uint32_t, uint64_t* value)
    {
        if (value) *value = 0;
        return value != nullptr;
    }
    bool set_current_tls_value(uint32_t, uint64_t) { return true; }
    void clear_current_tls_values() {}
    bool create_kernel_thread(ThreadEntry, void*, uint64_t* tid, bool)
    {
        if (tid) *tid = 1;
        return true;
    }
    bool create_kernel_thread_in_address_space(ThreadEntry, void*,
                                               uint64_t, uint64_t,
                                               uint64_t* tid, bool, uint64_t)
    {
        if (tid) *tid = 1;
        return true;
    }
    bool get_thread_state(uint64_t, ThreadState* state, uint64_t* process_id)
    {
        if (state) *state = ThreadState::Exited;
        if (process_id) *process_id = 0;
        return true;
    }
    bool current_user_exit_code(int32_t* code)
    {
        if (code) *code = 0;
        return true;
    }
    bool join_kernel_thread(uint64_t, int32_t* exit_code)
    {
        if (exit_code) *exit_code = 0;
        return true;
    }
    [[noreturn]] void exit_current_thread(int32_t) { std::abort(); }
    bool run_until_idle() { return true; }
}

int main()
{
    std::vector<uint8_t> backing(RAM_BYTES + PAGE);
    const uintptr_t raw = reinterpret_cast<uintptr_t>(backing.data());
    Memory::host_phys_base = reinterpret_cast<uint8_t*>(
        (raw + PAGE - 1) & ~uintptr_t(PAGE - 1));

    const KernelTables kt = init_kernel_vm();
    const uint64_t baseline_free = avail();

    /* Process A owns P0..P3 and a scratch page. P0..P3 are mapped writable; the
       tracked table describes P0..P2 but not P3, so P3 exercises the
       mapped-but-untracked rejection. */
    switch_to_kernel(kt);
    UserProc a = spawn_user_proc();
    CHECK(a.pid != 0);
    map_page(a, P1);
    map_page(a, P2);
    map_page(a, P3);
    map_page(a, OBUF);

    switch_to(a);
    CHECK(WA::track_memory_region(a.pid, P0, P0, 2 * PAGE,
                                  WA::PAGE_READWRITE, WA::MEM_PRIVATE));
    CHECK(WA::track_memory_region(a.pid, P2, P2, PAGE,
                                  WA::PAGE_READWRITE, WA::MEM_PRIVATE));

    /* Sentinel the scratch page so a failed write can be detected. */
    uint8_t sentinel[sizeof(uint32_t)] = {0xAA, 0xAA, 0xAA, 0xAA};
    CHECK(V::copy_to_user(OBUF, sentinel, sizeof(sentinel)));

    /* --- 1. Unaligned start + 1-byte size must protect the whole page and
       leave whole-page metadata (PROTECT_PARTIAL). --------------------------- */
    CHECK(page_perms(a.space, P0) == RW);
    Scheduler::set_current_last_error(0xDEADBEEFu);
    CHECK(WA::virtual_protect(a.pid, P0 + 0x10, 1, WA::PAGE_READONLY,
                              OBUF) == 1);
    CHECK(Scheduler::current_last_error() == 0xDEADBEEFu);  /* success keeps err */
    CHECK(read_u32_le(&a.space, OBUF) == WA::PAGE_READWRITE); /* old = first page */
    CHECK(page_perms(a.space, P0) == RO);
    CHECK(page_perms(a.space, P1) == RW);   /* neighbour untouched */
    {
        WA::TrackedRegion r{};
        CHECK(region_at(a.pid, P0, &r));
        CHECK(r.base == P0 && r.size == PAGE && r.protect == WA::PAGE_READONLY);
        CHECK(region_at(a.pid, P1, &r));
        CHECK(r.base == P1 && r.size == PAGE && r.protect == WA::PAGE_READWRITE);
    }

    /* --- 2. Multi-page aligned range spanning two tracked regions. ---------- */
    CHECK(WA::virtual_protect(a.pid, P0, 2 * PAGE, WA::PAGE_READWRITE,
                              OBUF) == 1);
    CHECK(read_u32_le(&a.space, OBUF) == WA::PAGE_READONLY);  /* old = P0 */
    CHECK(page_perms(a.space, P0) == RW);
    CHECK(page_perms(a.space, P1) == RW);
    {
        WA::TrackedRegion r{};
        CHECK(region_at(a.pid, P0, &r));
        CHECK(r.base == P0 && r.size == 2 * PAGE &&
              r.protect == WA::PAGE_READWRITE);   /* merged back to one */
    }

    /* --- 3. Split a region by protecting only its second page. ------------- */
    CHECK(WA::virtual_protect(a.pid, P1, PAGE, WA::PAGE_EXECUTE_READ,
                              OBUF) == 1);
    CHECK(read_u32_le(&a.space, OBUF) == WA::PAGE_READWRITE);
    CHECK(page_perms(a.space, P0) == RW);
    CHECK(page_perms(a.space, P1) == RX);
    {
        WA::TrackedRegion r{};
        CHECK(region_at(a.pid, P0, &r));
        CHECK(r.base == P0 && r.size == PAGE && r.protect == WA::PAGE_READWRITE);
        CHECK(region_at(a.pid, P1, &r));
        CHECK(r.base == P1 && r.size == PAGE &&
              r.protect == WA::PAGE_EXECUTE_READ);
    }

    /* --- 4. Protecting the middle page back re-merges the split. ----------- */
    CHECK(WA::virtual_protect(a.pid, P1, PAGE, WA::PAGE_READWRITE, OBUF) == 1);
    {
        WA::TrackedRegion r{};
        CHECK(region_at(a.pid, P0, &r));
        CHECK(r.base == P0 && r.size == 2 * PAGE &&
              r.protect == WA::PAGE_READWRITE);
    }

    /* --- 5. Unsupported protections are rejected without any change. ------- */
    const int before_ro = page_perms(a.space, P0);
    CHECK(WA::virtual_protect(a.pid, P0, PAGE, WA::PAGE_NOACCESS, OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(WA::virtual_protect(a.pid, P0, PAGE, WA::PAGE_EXECUTE_READWRITE,
                              OBUF) == 0);   /* W^X */
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(WA::virtual_protect(a.pid, P0, PAGE, WA::PAGE_WRITECOPY, OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(WA::virtual_protect(a.pid, P0, PAGE, 0, OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(page_perms(a.space, P0) == before_ro);

    /* --- 6. Argument overflow and zero size. ------------------------------- */
    CHECK(WA::virtual_protect(a.pid, UINT64_MAX - 4, 8, WA::PAGE_READONLY,
                              OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(WA::virtual_protect(a.pid, P0, 0, WA::PAGE_READONLY, OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    /* Last page of the address space: rounding to the next page wraps. */
    CHECK(WA::virtual_protect(a.pid, 0xFFFFFFFFFFFFF000ULL, 1, WA::PAGE_READONLY,
                              OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);

    /* --- 7. Unmapped and mapped-but-untracked pages fail closed. ----------- */
    CHECK(WA::virtual_protect(a.pid, UNMAPPED, PAGE, WA::PAGE_READWRITE,
                              OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(page_perms(a.space, P3) == RW);   /* P3 is mapped but not tracked */
    CHECK(WA::virtual_protect(a.pid, P3, PAGE, WA::PAGE_READONLY, OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(page_perms(a.space, P3) == RW);

    /* --- 8. Invalid oldProtect pointers are rejected before any change. ---- */
    CHECK(WA::virtual_protect(a.pid, P0, PAGE, WA::PAGE_READONLY, 0) == 0);
    CHECK(Scheduler::current_last_error() == 998u);
    CHECK(WA::virtual_protect(a.pid, P0, PAGE, WA::PAGE_READONLY,
                              UNMAPPED) == 0);
    CHECK(Scheduler::current_last_error() == 998u);

    /* --- 9. Rollback: oldProtect buffer lives in the range and becomes
       read-only, so the write faults after permission changes. ------------- */
    const int p2_before = page_perms(a.space, P2);
    CHECK(p2_before == RW);
    /* Point the oldProtect output at P2 itself and protect [P2, P2+PAGE). */
    CHECK(V::copy_to_user(P2, sentinel, sizeof(sentinel)));
    CHECK(WA::virtual_protect(a.pid, P2, PAGE, WA::PAGE_READONLY, P2) == 0);
    CHECK(Scheduler::current_last_error() == 998u);
    CHECK(page_perms(a.space, P2) == RW);   /* permissions fully restored */
    {
        WA::TrackedRegion r{};
        CHECK(region_at(a.pid, P2, &r));
        CHECK(r.base == P2 && r.size == PAGE && r.protect == WA::PAGE_READWRITE);
    }
    uint8_t still[sizeof(sentinel)] = {};
    CHECK(read_user_bytes(&a.space, P2, still, sizeof(still)));
    CHECK(still[0] == 0xAA && still[1] == 0xAA && still[2] == 0xAA &&
          still[3] == 0xAA);   /* output untouched on failure */

    /* --- 10. Capacity: rebuild would exceed MAX_TRACKED_REGIONS. ----------- */
    switch_to_kernel(kt);
    UserProc c = spawn_user_proc();
    CHECK(c.pid != 0 && c.pid != a.pid);
    map_page(c, P1);
    map_page(c, P2);
    map_page(c, OBUF);
    switch_to(c);
    CHECK(WA::track_memory_region(c.pid, P0, P0, 3 * PAGE,
                                  WA::PAGE_READWRITE, WA::MEM_PRIVATE));
    /* Fill the rest of the table with far-away, non-contiguous regions so the
       split of the 3-page region has nowhere to go. */
    for (uint64_t i = 0; i < WA::MAX_TRACKED_REGIONS - 1; ++i)
    {
        const uint64_t base = 0x1000000000ULL + i * 0x20000ULL;
        CHECK(WA::track_memory_region(c.pid, base, base, PAGE,
                                      WA::PAGE_READONLY, WA::MEM_PRIVATE));
    }
    const int c_mid_before = page_perms(c.space, P1);
    CHECK(c_mid_before == RW);
    CHECK(WA::virtual_protect(c.pid, P1, PAGE, WA::PAGE_EXECUTE_READ,
                              OBUF) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(page_perms(c.space, P1) == RW);   /* nothing changed */
    {
        WA::TrackedRegion r{};
        CHECK(region_at(c.pid, P0, &r));
        CHECK(r.base == P0 && r.size == 3 * PAGE &&
              r.protect == WA::PAGE_READWRITE);   /* metadata intact */
    }

    /* --- Teardown: reap both processes and free every frame we allocated. -- */
    switch_to_kernel(kt);
    int32_t exit_code = 0;
    CHECK(Process::wait_for_process(a.pid, &exit_code));
    CHECK(Process::wait_for_process(c.pid, &exit_code));
    for (size_t i = 0; i < a.frames.size(); ++i)
        CHECK(Memory::Physical::free_page(a.frames[i]));
    for (size_t i = 0; i < c.frames.size(); ++i)
        CHECK(Memory::Physical::free_page(c.frames[i]));
    CHECK(avail() == baseline_free);

    (void)kt;
    Memory::host_phys_base = nullptr;
    if (failures != 0)
        return 1;
    std::puts("PASS: bounded VirtualProtect page-aligned range, W^X and "
              "unsupported rejection, rollback, whole-page region split/merge, "
              "capacity and old-protection output");
    return 0;
}
