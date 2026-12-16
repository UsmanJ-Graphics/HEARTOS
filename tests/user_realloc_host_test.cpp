// Host test for the real per-process allocator and reallocator in
// kernel/process/process.cpp, linked against unmodified virtual.cpp and
// physical.cpp on simulated 16 MiB RAM.
//
// Only scheduler thread-slot bookkeeping, Cpu::enter_user_mode, IDT gate
// setup, and logger output are host test doubles. Not covered here (QEMU only):
// hardware ring-3 #PF entry and int 0x80 dispatch.
#include "kernel/core/logger.hpp"
#include "kernel/cpu/user_mode.hpp"
#include "kernel/filesystem/vfs.hpp"
#include "kernel/interrupts/interrupts.hpp"
#include "kernel/memory/nx.hpp"
#include "kernel/memory/phys_access.hpp"
#include "kernel/memory/physical.hpp"
#include "kernel/memory/virtual.hpp"
#include "kernel/process/process.hpp"
#include "kernel/process/scheduler.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

namespace
{
    namespace V = Memory::Virtual;
    namespace HT = Memory::Virtual::HostTest;

    constexpr uint64_t PAGE = 0x1000ULL;
    constexpr uint64_t RAM_BYTES = 16ULL * 1024 * 1024;
    constexpr uint64_t FIRST_MANAGED = 0x100000ULL;
    constexpr uint64_t MAP_ADDRESS = 0x2000ULL;
    constexpr uint64_t TOTAL_PAGES = (RAM_BYTES - FIRST_MANAGED) / PAGE;
    constexpr uint64_t MIB2 = 0x200000ULL;
    constexpr uint64_t P = 1ULL;
    constexpr uint64_t W = 1ULL << 1;
    constexpr uint64_t PS = 1ULL << 7;
    constexpr uint64_t MASK = 0x000FFFFFFFFFF000ULL;

    constexpr uint64_t PF_USER = 1ULL << 2;
    constexpr uint64_t USER_HEAP_BASE = 0x7000000000ULL;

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
    uint64_t g_next_tid = 1;
    std::map<uint64_t, uint64_t> g_thread_to_pid;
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
        g_thread_to_pid.clear();
        return k;
    }

    struct UserProc
    {
        uint64_t pid = 0;
        V::AddressSpace space{};
        uint64_t code_pa = 0;
        uint64_t stack_pa = 0;
    };

    UserProc spawn_user_proc(Process::UserProcessKind kind)
    {
        UserProc p{};
        CHECK(V::create_address_space(&p.space));
        p.code_pa = Memory::Physical::allocate_page();
        p.stack_pa = Memory::Physical::allocate_page();
        CHECK(p.code_pa != 0 && p.stack_pa != 0);
        const uint64_t entry = 0x140001000ULL;
        const uint64_t stack_page = 0x140002000ULL;
        CHECK(V::map_user_page(&p.space, entry, p.code_pa,
                               V::USER_PAGE_READ_EXECUTE));
        CHECK(V::map_user_page(&p.space, stack_page, p.stack_pa,
                               V::USER_PAGE_READ_WRITE));
        V::AddressSpace copy = p.space;
        CHECK(Process::create_user_process(
            &copy, entry, stack_page + PAGE - 8, &p.pid, kind));
        return p;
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

    bool write_user_bytes(const V::AddressSpace* space, uint64_t base,
                          size_t offset, const void* data, size_t len)
    {
        const uint8_t* src = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i)
        {
            uint64_t pa = 0;
            if (!V::translate_user_in_address_space(
                    space, base + offset + i, &pa, true))
                return false;
            Memory::phys_to_ptr(pa)[0] = src[i];
        }
        return true;
    }

    bool read_user_bytes(const V::AddressSpace* space, uint64_t base,
                         size_t offset, void* out, size_t len)
    {
        uint8_t* dst = static_cast<uint8_t*>(out);
        for (size_t i = 0; i < len; ++i)
        {
            uint64_t pa = 0;
            if (!V::translate_user_in_address_space(
                    space, base + offset + i, &pa, false))
                return false;
            dst[i] = Memory::phys_to_ptr(pa)[0];
        }
        return true;
    }

    std::vector<uint64_t> squeeze(uint64_t keep)
    {
        std::vector<uint64_t> taken;
        while (avail() > keep)
        {
            const uint64_t page = Memory::Physical::allocate_page();
            if (!page) { CHECK(false); break; }
            taken.push_back(page);
        }
        return taken;
    }

    void give_back(std::vector<uint64_t>& pages)
    {
        for (uint64_t p : pages)
            CHECK(Memory::Physical::free_page(p));
        pages.clear();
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
    static uint32_t last_error = 0;
    uint32_t current_last_error() { return last_error; }
    void set_current_last_error(uint32_t error) { last_error = error; }
    uint64_t current_process_id() { return g_current_pid; }
    uint64_t current_thread_id() { return 1; }
    bool current_tls_value(uint32_t, uint64_t* value)
    {
        if (value) *value = 0;
        return value != nullptr;
    }
    bool set_current_tls_value(uint32_t, uint64_t) { return true; }
    void clear_current_tls_values() {}
    bool create_kernel_thread(ThreadEntry, void*, uint64_t* tid, bool)
    {
        if (tid) *tid = ++g_next_tid;
        return true;
    }
    bool create_kernel_thread_in_address_space(ThreadEntry, void*,
                                               uint64_t process_id, uint64_t,
                                               uint64_t* tid, bool, uint64_t)
    {
        const uint64_t id = ++g_next_tid;
        g_thread_to_pid[id] = process_id;
        if (tid) *tid = id;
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

    UserProc a = spawn_user_proc(Process::UserProcessKind::Application);
    UserProc b = spawn_user_proc(Process::UserProcessKind::Application);
    CHECK(a.pid != 0 && b.pid != 0 && a.pid != b.pid);

    switch_to(a);

    // 1. Exact requested-size tracking: allocate 10 bytes, fault page, write
    // 10-byte payload PLUS non-zero sentinel bytes in [10..20) on the same page.
    const uint64_t p1 = Process::allocate_user_memory(10);
    CHECK(p1 == USER_HEAP_BASE);
    CHECK(Process::resolve_user_memory_fault(p1, PF_USER));
    const uint8_t payload10[10] = {10, 11, 12, 13, 14, 15, 16, 17, 18, 19};
    const uint8_t poison10[10] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
                                  0x55, 0x66, 0x77, 0x88, 0x99};
    CHECK(write_user_bytes(&a.space, p1, 0, payload10, 10));
    CHECK(write_user_bytes(&a.space, p1, 10, poison10, 10));

    // Grow 10 -> 5000 (crosses 1->2 pages): only exact old 10 bytes copy;
    // [10..20) must be zero (never inferred from old 4096-byte page count).
    const uint64_t p2 = Process::reallocate_user_memory(p1, 5000);
    CHECK(p2 != 0 && p2 != p1);
    uint64_t ignored_pa = 0;
    CHECK(!V::translate_user_in_address_space(&a.space, p1, &ignored_pa, false));
    uint8_t check20[20]{};
    CHECK(read_user_bytes(&a.space, p2, 0, check20, 20));
    CHECK(std::memcmp(check20, payload10, 10) == 0);
    for (size_t i = 10; i < 20; ++i)
        CHECK(check20[i] == 0);

    // Second page of p2 is demand-zero: fault and write cross-page pattern.
    CHECK(!V::translate_user_in_address_space(&a.space, p2 + PAGE, &ignored_pa, false));
    CHECK(Process::resolve_user_memory_fault(p2 + PAGE + 100, PF_USER));
    std::vector<uint8_t> block5000(5000);
    for (size_t i = 0; i < 5000; ++i)
        block5000[i] = static_cast<uint8_t>((i * 131 + 7) & 0xFF);
    CHECK(write_user_bytes(&a.space, p2, 0, block5000.data(), 5000));
    CHECK(write_user_bytes(&a.space, p2, 5000, poison10, 10));

    // Same-size realloc is a no-op preserving pointer and contents.
    CHECK(Process::reallocate_user_memory(p2, 5000) == p2);

    // 2. Shrink 5000 -> 2000 (2->1 pages): preserves [0..1999], drops page 1,
    // and zeroes bytes past 2000 so growing back to 5000 keeps [2000..4999] zero.
    const uint64_t p3 = Process::reallocate_user_memory(p2, 2000);
    CHECK(p3 != 0 && p3 != p2);
    CHECK(!V::translate_user_in_address_space(&a.space, p2, &ignored_pa, false));
    CHECK(!V::translate_user_in_address_space(&a.space, p2 + PAGE, &ignored_pa, false));
    std::vector<uint8_t> read2000(2000);
    CHECK(read_user_bytes(&a.space, p3, 0, read2000.data(), 2000));
    CHECK(std::memcmp(read2000.data(), block5000.data(), 2000) == 0);
    const uint64_t p4 = Process::reallocate_user_memory(p3, 5000);
    CHECK(p4 != 0);
    uint8_t zero_tail[16]{};
    CHECK(read_user_bytes(&a.space, p4, 2000, zero_tail, 16));
    for (uint8_t byte : zero_tail)
        CHECK(byte == 0);

    // 3. Sparse multi-page allocation: only pages 0 and 2 faulted (page 1 absent).
    const uint64_t sp = Process::allocate_user_memory(3 * PAGE);
    CHECK(sp != 0);
    CHECK(Process::resolve_user_memory_fault(sp, PF_USER));
    CHECK(Process::resolve_user_memory_fault(sp + 2 * PAGE, PF_USER));
    const uint8_t tag0[4] = {0x11, 0x22, 0x33, 0x44};
    const uint8_t tag2[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    CHECK(write_user_bytes(&a.space, sp, 0, tag0, 4));
    CHECK(write_user_bytes(&a.space, sp, 2 * PAGE + 12, tag2, 4));
    const uint64_t sp2 = Process::reallocate_user_memory(sp, 4 * PAGE);
    CHECK(sp2 != 0);
    CHECK(!V::translate_user_in_address_space(&a.space, sp2 + PAGE, &ignored_pa, false));
    uint8_t out4[4]{};
    CHECK(read_user_bytes(&a.space, sp2, 0, out4, 4) && std::memcmp(out4, tag0, 4) == 0);
    CHECK(read_user_bytes(&a.space, sp2, 2 * PAGE + 12, out4, 4) &&
          std::memcmp(out4, tag2, 4) == 0);
    CHECK(Process::free_user_memory(sp2));

    // 4. Reject null, zero new_size, interior, invalid/kernel, foreign-process,
    // and stale pointers without disturbing p4 or kernel memory.
    CHECK(Process::reallocate_user_memory(0, 64) == 0);
    CHECK(Process::reallocate_user_memory(p4, 0) == 0);
    CHECK(Process::reallocate_user_memory(p4 + 1, 64) == 0);
    CHECK(Process::reallocate_user_memory(p4 + PAGE, 64) == 0);
    CHECK(Process::reallocate_user_memory(0x100000ULL, 64) == 0);
    CHECK(Process::reallocate_user_memory(p4, 4096 * PAGE + 1) == 0);

    // Cross-process isolation: process b cannot realloc or free a's pointer.
    switch_to(b);
    CHECK(Process::reallocate_user_memory(p4, 64) == 0);
    CHECK(!Process::free_user_memory(p4));
    const uint64_t pb = Process::allocate_user_memory(32);
    CHECK(pb == USER_HEAP_BASE);
    CHECK(Process::resolve_user_memory_fault(pb, PF_USER));
    CHECK(write_user_bytes(&b.space, pb, 0, "PROC_B", 7));
    CHECK(Process::free_user_memory(pb));

    // Process a's data at p4 survived untouched.
    switch_to(a);
    read2000.assign(2000, 0);
    CHECK(read_user_bytes(&a.space, p4, 0, read2000.data(), 2000));
    CHECK(std::memcmp(read2000.data(), block5000.data(), 2000) == 0);
    CHECK(Process::free_user_memory(p4));
    CHECK(Process::reallocate_user_memory(p4, 64) == 0); // stale

    // 5. Physical OOM mid-copy preserves old multi-page allocation, data, and
    // leaks zero pages/page-tables.
    const uint64_t oom = Process::allocate_user_memory(3 * PAGE);
    CHECK(oom != 0);
    CHECK(Process::resolve_user_memory_fault(oom, PF_USER));
    CHECK(Process::resolve_user_memory_fault(oom + PAGE, PF_USER));
    CHECK(Process::resolve_user_memory_fault(oom + 2 * PAGE, PF_USER));
    CHECK(write_user_bytes(&a.space, oom, 5, "PAGE0", 5));
    CHECK(write_user_bytes(&a.space, oom, PAGE + 5, "PAGE1", 5));
    CHECK(write_user_bytes(&a.space, oom, 2 * PAGE + 5, "PAGE2", 5));
    {
        auto held = squeeze(2); // fails partway through copying 3 pages
        const uint64_t free_before = avail();
        CHECK(Process::reallocate_user_memory(oom, 4 * PAGE) == 0);
        CHECK(avail() == free_before); // rollback freed partial pages + tables
        give_back(held);
    }
    char verify_buf[6]{};
    CHECK(read_user_bytes(&a.space, oom, 5, verify_buf, 5) &&
          std::memcmp(verify_buf, "PAGE0", 5) == 0);
    CHECK(read_user_bytes(&a.space, oom, PAGE + 5, verify_buf, 5) &&
          std::memcmp(verify_buf, "PAGE1", 5) == 0);
    CHECK(read_user_bytes(&a.space, oom, 2 * PAGE + 5, verify_buf, 5) &&
          std::memcmp(verify_buf, "PAGE2", 5) == 0);
    CHECK(Process::free_user_memory(oom));

    // 6. When all 64 allocation slots are busy, realloc still succeeds by reusing
    // the caller's own slot once the copy completes.
    uint64_t slots[64]{};
    for (size_t i = 0; i < 64; ++i)
    {
        slots[i] = Process::allocate_user_memory(16);
        CHECK(slots[i] != 0);
    }
    CHECK(Process::allocate_user_memory(16) == 0); // slot table full
    CHECK(Process::resolve_user_memory_fault(slots[0], PF_USER));
    CHECK(write_user_bytes(&a.space, slots[0], 0, "FULL64", 7));
    const uint64_t grown = Process::reallocate_user_memory(slots[0], 2 * PAGE);
    CHECK(grown != 0 && grown != slots[0]);
    char full_check[7]{};
    CHECK(read_user_bytes(&a.space, grown, 0, full_check, 7) &&
          std::memcmp(full_check, "FULL64", 7) == 0);
    slots[0] = grown;
    // Free first 63; keep slots[63] to verify exit-time automatic cleanup.
    for (size_t i = 0; i < 63; ++i)
        CHECK(Process::free_user_memory(slots[i]));
    CHECK(Process::resolve_user_memory_fault(slots[63], PF_USER));

    // 7. Reaping processes frees all remaining user allocations and tables.
    switch_to_kernel(kt);
    int32_t exit_code = 0;
    CHECK(Process::wait_for_process(a.pid, &exit_code));
    CHECK(Process::wait_for_process(b.pid, &exit_code));
    CHECK(avail() == baseline_free - 4);
    CHECK(Memory::Physical::free_page(a.code_pa));
    CHECK(Memory::Physical::free_page(a.stack_pa));
    CHECK(Memory::Physical::free_page(b.code_pa));
    CHECK(Memory::Physical::free_page(b.stack_pa));
    CHECK(avail() == baseline_free);

    (void)kt;
    Memory::host_phys_base = nullptr;
    if (failures != 0)
        return 1;
    std::puts("PASS: real process.cpp exact-size tracking, realloc, isolation, failure preservation, and cleanup");
    return 0;
}
