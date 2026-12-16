// Host test for the real per-process tracked regions and the bounded
// VirtualQuery handler in kernel/process/process.cpp, linked against
// unmodified virtual.cpp and physical.cpp on simulated RAM.
//
// Only scheduler thread-slot bookkeeping, Cpu::enter_user_mode, IDT gate
// setup, and logger output are host test doubles. Not covered here (QEMU
// only): hardware ring-3 #PF entry and int 0x80 dispatch.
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
    constexpr uint64_t PF_USER = 1ULL << 2;

    /* Addresses used only to identify regions; the host test populates the
       tracked-region table directly. The PE loader uses real high addresses
       in QEMU. Only BUFFER_ADDR is actually mapped (a single page at 0x400000
       is the one address the host map_user_page path reliably supports). */
    constexpr uint64_t IMAGE_BASE = 0x100000ULL;
    constexpr uint64_t STACK_BASE = 0x200000ULL;
    constexpr uint64_t STACK_SIZE = PAGE;
    constexpr uint64_t BUFFER_ADDR = 0x400000ULL;
    constexpr uint64_t UNKNOWN_ADDR = 0x5000000000ULL;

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
    uint64_t g_spawn_gs = 0;
    bool g_regions_at_spawn = false;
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
        uint64_t buffer_pa = 0;
    };

    /* Create a process that owns a private address space with one writable
       buffer page at BUFFER_ADDR. */
    UserProc spawn_user_proc(bool with_teb = false)
    {
        UserProc p{};
        CHECK(V::create_address_space(&p.space));
        p.buffer_pa = Memory::Physical::allocate_page();
        CHECK(p.buffer_pa != 0);
        CHECK(V::map_user_page(&p.space, BUFFER_ADDR, p.buffer_pa,
                               V::USER_PAGE_READ_WRITE));
        V::AddressSpace copy = p.space;
        if (with_teb)
        {
            WA::TrackedRegion initial{BUFFER_ADDR, BUFFER_ADDR, PAGE,
                                     WA::PAGE_READWRITE, WA::MEM_PRIVATE};
            uint64_t rejected_pid = 99;
            CHECK(!Process::create_user_process(&copy, BUFFER_ADDR, BUFFER_ADDR + PAGE - 8,
                &rejected_pid, Process::UserProcessKind::Application, BUFFER_ADDR + 1));
            CHECK(rejected_pid == 0 && copy.root_physical_address == p.space.root_physical_address);
            CHECK(!Process::create_user_process(&copy, BUFFER_ADDR, BUFFER_ADDR + PAGE - 8,
                &rejected_pid, Process::UserProcessKind::Application, UNKNOWN_ADDR));
            CHECK(rejected_pid == 0 && copy.root_physical_address == p.space.root_physical_address);
            CHECK(Process::create_user_process(&copy, BUFFER_ADDR, BUFFER_ADDR + PAGE - 8,
                &p.pid, Process::UserProcessKind::Application, BUFFER_ADDR, &initial, 1));
            CHECK(g_spawn_gs == BUFFER_ADDR && g_regions_at_spawn);
            initial.base = UNKNOWN_ADDR; // must have copied, not retained a pointer
            WA::TrackedRegion found{};
            CHECK(WA::query_memory_region(p.pid, BUFFER_ADDR, &found) && found.base == BUFFER_ADDR);
        }
        else
        {
            CHECK(Process::create_user_process(
                &copy, BUFFER_ADDR, BUFFER_ADDR + PAGE - 8, &p.pid,
                Process::UserProcessKind::Application));
            CHECK(g_spawn_gs == 0);
        }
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

    uint64_t read_user_u64(const V::AddressSpace* space, uint64_t address)
    {
        uint64_t value = 0;
        CHECK(read_user_bytes(space, address, 0, &value, sizeof(value)));
        return value;
    }

    uint32_t read_u32_le(const V::AddressSpace* space, uint64_t address)
    {
        uint8_t bytes[4] = {};
        CHECK(read_user_bytes(space, address, 0, bytes, sizeof(bytes)));
        return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
               ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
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
                                               uint64_t pid, uint64_t,
                                               uint64_t* tid, bool, uint64_t gs)
    {
        g_spawn_gs = gs;
        WA::TrackedRegion region{};
        g_regions_at_spawn = gs && WA::query_memory_region(pid, BUFFER_ADDR, &region) &&
            region.protect == WA::PAGE_READWRITE;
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

    /* Process A owns an address space with a writable buffer page. Track its
       regions exactly as the PE loader would, then exercise VirtualQuery. */
    UserProc a = spawn_user_proc(true);
    CHECK(a.pid != 0);

    switch_to(a);
    CHECK(WA::track_memory_region(a.pid, IMAGE_BASE, IMAGE_BASE, PAGE,
                                  WA::PAGE_READONLY, WA::MEM_IMAGE));
    CHECK(WA::track_memory_region(a.pid, IMAGE_BASE + PAGE, IMAGE_BASE, PAGE,
                                  WA::PAGE_EXECUTE_READ, WA::MEM_IMAGE));
    CHECK(WA::track_memory_region(a.pid, IMAGE_BASE + 2 * PAGE, IMAGE_BASE,
                                  PAGE, WA::PAGE_READWRITE, WA::MEM_IMAGE));
    CHECK(WA::track_memory_region(a.pid, STACK_BASE, STACK_BASE, STACK_SIZE,
                                  WA::PAGE_READWRITE, WA::MEM_PRIVATE));

    /* Valid query on the read-only headers page; last-error preserved. */
    Scheduler::set_current_last_error(0xDEADBEEFu);
    const uint64_t result =
        WA::virtual_query(IMAGE_BASE, 0, BUFFER_ADDR,
                          sizeof(WA::MemoryBasicInformation64));
    CHECK(result == sizeof(WA::MemoryBasicInformation64));
    CHECK(Scheduler::current_last_error() == 0xDEADBEEFu);
    CHECK(read_user_u64(&a.space, BUFFER_ADDR) == IMAGE_BASE);        /* BaseAddress */
    CHECK(read_user_u64(&a.space, BUFFER_ADDR + 8) == IMAGE_BASE);    /* AllocationBase */
    CHECK(read_user_u64(&a.space, BUFFER_ADDR + 24) == 0x1000u);      /* State = MEM_COMMIT */
    CHECK(read_u32_le(&a.space, BUFFER_ADDR + 36) == WA::PAGE_READONLY); /* Protect */
    CHECK(read_u32_le(&a.space, BUFFER_ADDR + 40) == WA::MEM_IMAGE);     /* Type */

    /* Valid query on the executable image page. */
    CHECK(WA::virtual_query(IMAGE_BASE + PAGE, 0, BUFFER_ADDR,
                            sizeof(WA::MemoryBasicInformation64)) ==
          sizeof(WA::MemoryBasicInformation64));
    CHECK(read_user_u64(&a.space, BUFFER_ADDR) == IMAGE_BASE + PAGE);
    CHECK(read_u32_le(&a.space, BUFFER_ADDR + 40) == WA::MEM_IMAGE);

    /* Valid query on the stack. */
    CHECK(WA::virtual_query(STACK_BASE, 0, BUFFER_ADDR,
                            sizeof(WA::MemoryBasicInformation64)) ==
          sizeof(WA::MemoryBasicInformation64));
    CHECK(read_user_u64(&a.space, BUFFER_ADDR) == STACK_BASE);
    CHECK(read_u32_le(&a.space, BUFFER_ADDR + 40) == WA::MEM_PRIVATE);
    CHECK(read_u32_le(&a.space, BUFFER_ADDR + 36) == WA::PAGE_READWRITE);

    /* Unknown address: fail closed, zero result, ERROR_INVALID_PARAMETER. */
    CHECK(WA::virtual_query(UNKNOWN_ADDR, 0, BUFFER_ADDR,
                            sizeof(WA::MemoryBasicInformation64)) == 0);
    CHECK(Scheduler::current_last_error() == 87u);

    /* Non-zero flags rejected without touching the output buffer. */
    uint8_t sentinel[sizeof(WA::MemoryBasicInformation64)];
    std::memset(sentinel, 0xAA, sizeof(sentinel));
    CHECK(V::copy_to_user(BUFFER_ADDR, sentinel, sizeof(sentinel)));
    CHECK(WA::virtual_query(IMAGE_BASE, 1, BUFFER_ADDR,
                            sizeof(WA::MemoryBasicInformation64)) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    uint8_t untouched[sizeof(sentinel)];
    CHECK(read_user_bytes(&a.space, BUFFER_ADDR, 0, untouched,
                          sizeof(untouched)));
    bool still_sentinel = true;
    for (size_t i = 0; i < sizeof(untouched); ++i)
        still_sentinel = still_sentinel && untouched[i] == 0xAA;
    CHECK(still_sentinel);

    /* NULL output buffer rejected. */
    CHECK(WA::virtual_query(IMAGE_BASE, 0, 0,
                            sizeof(WA::MemoryBasicInformation64)) == 0);
    CHECK(Scheduler::current_last_error() == 87u);

    /* Short buffer rejected. */
    CHECK(WA::virtual_query(IMAGE_BASE, 0, BUFFER_ADDR, 1) == 0);
    CHECK(Scheduler::current_last_error() == 87u);
    CHECK(WA::virtual_query(IMAGE_BASE, 0, BUFFER_ADDR,
                            sizeof(WA::MemoryBasicInformation64) - 1) == 0);
    CHECK(Scheduler::current_last_error() == 87u);

    /* Cross-process isolation: create a second process as a child of process 0
       (so it can be reaped from process 0), switch to it, and confirm it has no
       tracked regions, so querying process A's address from B fails closed. */
    switch_to_kernel(kt);
    UserProc b = spawn_user_proc();
    CHECK(b.pid != 0 && b.pid != a.pid);
    switch_to(b);
    CHECK(WA::virtual_query(IMAGE_BASE, 0, BUFFER_ADDR,
                            sizeof(WA::MemoryBasicInformation64)) == 0);
    CHECK(Scheduler::current_last_error() == 87u);

    /* Reaping clears the tracked regions and releases all pages. Both
       processes are children of process 0, so both can be reaped from here. */
    switch_to_kernel(kt);
    int32_t exit_code = 0;
    CHECK(Process::wait_for_process(a.pid, &exit_code));
    CHECK(Process::wait_for_process(b.pid, &exit_code));
    CHECK(Memory::Physical::free_page(a.buffer_pa));
    CHECK(Memory::Physical::free_page(b.buffer_pa));
    CHECK(avail() == baseline_free);

    (void)kt;
    Memory::host_phys_base = nullptr;
    if (failures != 0)
        return 1;
    std::puts("PASS: bounded VirtualQuery region tracking, permission splits, "
              "failure isolation, and process teardown");
    return 0;
}
