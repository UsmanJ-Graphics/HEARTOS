// Host test for the real per-process local atom table in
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
#include <array>
#include <map>
#include <string>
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
    uint64_t g_current_tid = 11;
    std::map<uint64_t, uint64_t> g_thread_to_pid;
    std::map<uint64_t, uint64_t> g_process_to_tid;
    std::map<uint64_t, std::array<uint64_t,
        Scheduler::MAX_THREAD_TLS_SLOTS>> g_thread_tls_values;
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
        uint64_t data_pa = 0;
        uint64_t ro_pa = 0;
        static constexpr uint64_t CODE_VA = 0x140001000ULL;
        static constexpr uint64_t DATA_VA = 0x140002000ULL;
        static constexpr uint64_t RO_VA = 0x140004000ULL;
        static constexpr uint64_t STACK_TOP = 0x140002FF8ULL;
    };

    UserProc spawn_user_proc(Process::UserProcessKind kind)
    {
        UserProc p{};
        CHECK(V::create_address_space(&p.space));
        p.code_pa = Memory::Physical::allocate_page();
        p.data_pa = Memory::Physical::allocate_page();
        p.ro_pa = Memory::Physical::allocate_page();
        CHECK(p.code_pa != 0 && p.data_pa != 0 && p.ro_pa != 0);
        CHECK(V::map_user_page(&p.space, UserProc::CODE_VA, p.code_pa,
                               V::USER_PAGE_READ_EXECUTE));
        CHECK(V::map_user_page(&p.space, UserProc::DATA_VA, p.data_pa,
                               V::USER_PAGE_READ_WRITE));
        CHECK(V::map_user_page(&p.space, UserProc::RO_VA, p.ro_pa,
                               V::USER_PAGE_READ));
        V::AddressSpace copy = p.space;
        CHECK(Process::create_user_process(
            &copy, UserProc::CODE_VA, UserProc::STACK_TOP, &p.pid, kind));
        return p;
    }

    void switch_to(const UserProc& p)
    {
        g_current_pid = p.pid;
        g_current_tid = g_process_to_tid[p.pid];
        CHECK(V::activate_address_space(&p.space));
    }

    void switch_to_kernel(const KernelTables& kt)
    {
        g_current_pid = 0;
        g_current_tid = 0;
        V::AddressSpace k{kt.root};
        CHECK(V::activate_address_space(&k));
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
    uint64_t current_thread_id() { return g_current_tid; }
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
        g_process_to_tid[process_id] = id;
        g_thread_tls_values[id] = {};
        if (tid) *tid = id;
        return true;
    }
    bool current_tls_value(uint32_t index, uint64_t* value)
    {
        if (index >= MAX_THREAD_TLS_SLOTS || !value)
            return false;
        *value = g_thread_tls_values[g_current_tid][index];
        return true;
    }
    bool set_current_tls_value(uint32_t index, uint64_t value)
    {
        if (index >= MAX_THREAD_TLS_SLOTS)
            return false;
        g_thread_tls_values[g_current_tid][index] = value;
        return true;
    }
    void clear_current_tls_values()
    {
        g_thread_tls_values[g_current_tid] = {};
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
    const uint64_t base_free = avail();

    UserProc p1 = spawn_user_proc(Process::UserProcessKind::Application);
    UserProc p2 = spawn_user_proc(Process::UserProcessKind::Application);
    switch_to(p1);

    // Critical sections use the caller's Win64 structure in its private
    // address space; the host-copy seam routes checked copies to simulated RAM.
    std::memset(Memory::phys_to_ptr(p1.data_pa), 0, PAGE);
    CHECK(Process::initialize_critical_section(UserProc::DATA_VA) == 0);
    Process::Win64CriticalSection* const p1_section =
        reinterpret_cast<Process::Win64CriticalSection*>(
            Memory::phys_to_ptr(p1.data_pa));
    CHECK(p1_section->lock_count == -1 &&
          p1_section->recursion_count == 0 &&
          p1_section->owning_thread == 0);
    CHECK(Process::initialize_critical_section(UserProc::DATA_VA) == 0);
    const uint64_t p1_cs_thread_id = g_current_tid;
    CHECK(Process::set_critical_section_spin_count(
              UserProc::DATA_VA, 25) == 0);
    CHECK(Process::set_critical_section_spin_count(
              UserProc::DATA_VA, 50) == 25);
    CHECK(p1_section->spin_count == 50);
    CHECK(Process::try_enter_critical_section(UserProc::DATA_VA) == 1);
    CHECK(p1_section->lock_count == 0 &&
          p1_section->recursion_count == 1 &&
          p1_section->owning_thread == p1_cs_thread_id);
    CHECK(Process::enter_critical_section(UserProc::DATA_VA) == 0);
    CHECK(Process::enter_critical_section(UserProc::DATA_VA) == 0);
    CHECK(p1_section->lock_count == 2 &&
          p1_section->recursion_count == 3);

    // The same virtual address resolves to private backing in Process 2.
    switch_to(p2);
    std::memset(Memory::phys_to_ptr(p2.data_pa), 0, PAGE);
    CHECK(Process::try_enter_critical_section(UserProc::DATA_VA) == -22);
    CHECK(Process::initialize_critical_section(UserProc::DATA_VA) == 0);
    Process::Win64CriticalSection* const p2_section =
        reinterpret_cast<Process::Win64CriticalSection*>(
            Memory::phys_to_ptr(p2.data_pa));
    CHECK(p2_section->owning_thread == 0 && p2_section->lock_count == -1);
    CHECK(Process::try_enter_critical_section(UserProc::DATA_VA) == 1);
    CHECK(Process::leave_critical_section(UserProc::DATA_VA) == 0);
    CHECK(Process::delete_critical_section(UserProc::DATA_VA) == 0);

    switch_to(p1);
    CHECK(p1_section->recursion_count == 3 &&
          p1_section->owning_thread == p1_cs_thread_id);
    const uint64_t owner_thread = g_current_tid;
    g_current_tid = owner_thread + 1000;
    CHECK(Process::try_enter_critical_section(UserProc::DATA_VA) == 0);
    CHECK(Process::leave_critical_section(UserProc::DATA_VA) == -1);
    CHECK(Process::enter_critical_section(UserProc::DATA_VA) == -16);
    CHECK(Process::delete_critical_section(UserProc::DATA_VA) == -16);
    g_current_tid = owner_thread;
    CHECK(Process::leave_critical_section(UserProc::DATA_VA) == 0);
    CHECK(p1_section->recursion_count == 2 && p1_section->lock_count == 1);
    CHECK(Process::leave_critical_section(UserProc::DATA_VA) == 0);
    CHECK(Process::leave_critical_section(UserProc::DATA_VA) == 0);
    CHECK(p1_section->lock_count == -1 &&
          p1_section->recursion_count == 0 &&
          p1_section->owning_thread == 0);
    CHECK(Process::delete_critical_section(UserProc::DATA_VA) == 0);
    CHECK(Process::enter_critical_section(UserProc::DATA_VA) == -22);
    CHECK(Process::delete_critical_section(UserProc::DATA_VA) == -22);
    CHECK(Process::initialize_critical_section(UserProc::DATA_VA) == 0);

    // Overflow is rejected without changing the owner/count; initialization
    // needs no kernel metadata, so this many independent objects fit.
    *p1_section = {0, INT32_MAX - 1, INT32_MAX, owner_thread, 0, 0};
    CHECK(Process::enter_critical_section(UserProc::DATA_VA) == -75);
    CHECK(Process::try_enter_critical_section(UserProc::DATA_VA) == -75);
    CHECK(p1_section->recursion_count == INT32_MAX &&
          p1_section->owning_thread == owner_thread);
    std::memset(Memory::phys_to_ptr(p1.data_pa), 0, PAGE);
    for (uint64_t index = 0; index < 64; ++index)
        CHECK(Process::initialize_critical_section(
                  UserProc::DATA_VA + index *
                      sizeof(Process::Win64CriticalSection)) == 0);

    CHECK(Process::initialize_critical_section(0) == -22);
    CHECK(Process::initialize_critical_section(UserProc::DATA_VA + 1) == -22);
    CHECK(Process::initialize_critical_section(0x140009000ULL) == -14);
    CHECK(Process::initialize_critical_section(UserProc::RO_VA) == -14);
    CHECK(Process::initialize_critical_section(
              UserProc::DATA_VA + PAGE - 16) == -14);

    // TLS indexes belong to a process, while values belong to the current
    // scheduler thread. New thread IDs start with zeroed values.
    const int32_t tls_index = Process::allocate_local_tls_index();
    CHECK(tls_index == 0);
    uint64_t tls_value = UINT64_MAX;
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 && tls_value == 0);
    CHECK(Process::set_local_tls_value(0, 0x1234567887654321ULL) == 0);
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 &&
          tls_value == 0x1234567887654321ULL);
    const uint64_t p1_thread_id = g_current_tid;
    g_current_tid = p1_thread_id + 1000;
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 && tls_value == 0);
    CHECK(Process::set_local_tls_value(0, 0xABCDEFULL) == 0);
    g_current_tid = p1_thread_id;
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 &&
          tls_value == 0x1234567887654321ULL);
    g_current_tid = p1_thread_id + 1000;
    Scheduler::clear_current_tls_values();
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 && tls_value == 0);
    g_current_tid = p1_thread_id;
    CHECK(Process::get_local_tls_value(Process::MAX_PROCESS_TLS_SLOTS,
                                       &tls_value) == -22);
    CHECK(Process::get_local_tls_value(0, nullptr) == -22);
    CHECK(Process::set_local_tls_value(Process::MAX_PROCESS_TLS_SLOTS, 1) ==
          -22);
    for (size_t index = 1; index < Process::MAX_PROCESS_TLS_SLOTS; ++index)
        CHECK(Process::allocate_local_tls_index() ==
              static_cast<int32_t>(index));
    CHECK(Process::allocate_local_tls_index() == -12);

    // 1. Add, find, and retrieve local atom; verify ASCII case-insensitivity and
    // preservation of first-added casing.
    const int32_t a1 = Process::add_local_atom("HeartAtom");
    CHECK(a1 == Process::FIRST_LOCAL_ATOM);
    CHECK(Process::find_local_atom("HEARTATOM") == a1);
    CHECK(Process::find_local_atom("heartatom") == a1);
    CHECK(Process::add_local_atom("hEaRtAtOm") == a1);
    char out[64]{};
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out,
                                       sizeof(out)) == 9);
    CHECK(std::strcmp(out, "HeartAtom") == 0);

    // 2. Truncation, NUL termination, 1-byte buffer, zero/negative sizes, and
    // invalid/unallocated atom IDs.
    std::memset(out, 0xAA, sizeof(out));
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out, 5) == 4);
    CHECK(std::strcmp(out, "Hear") == 0);
    CHECK(static_cast<uint8_t>(out[5]) == 0xAA);

    out[0] = 0x55;
    out[1] = 0x66;
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out, 1) == 0);
    CHECK(out[0] == '\0' && static_cast<uint8_t>(out[1]) == 0x66);

    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out, 0) == -22);
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out, -5) == -22);
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), nullptr, 16) == -22);
    CHECK(Process::get_local_atom_name(0, out, 16) == -9);
    CHECK(Process::get_local_atom_name(Process::FIRST_LOCAL_ATOM - 1, out, 16) == -9);
    CHECK(Process::get_local_atom_name(Process::FIRST_LOCAL_ATOM + 1, out, 16) == -9);
    CHECK(Process::get_local_atom_name(
              static_cast<uint16_t>(Process::FIRST_LOCAL_ATOM +
                                    Process::MAX_LOCAL_ATOMS),
              out, 16) == -9);

    // 3. Empty, null, missing, exact 255-byte, and overlong 256-byte names.
    CHECK(Process::add_local_atom(nullptr) == -22);
    CHECK(Process::add_local_atom("") == -22);
    CHECK(Process::find_local_atom(nullptr) == -22);
    CHECK(Process::find_local_atom("") == -22);
    CHECK(Process::find_local_atom("MissingAtom") == -2);

    const std::string max_name(Process::MAX_LOCAL_ATOM_NAME_LENGTH, 'M');
    const std::string overlong(Process::MAX_LOCAL_ATOM_NAME_LENGTH + 1, 'X');
    CHECK(Process::add_local_atom(overlong.c_str()) == -22);
    CHECK(Process::find_local_atom(overlong.c_str()) == -22);
    const int32_t amax = Process::add_local_atom(max_name.c_str());
    CHECK(amax == Process::FIRST_LOCAL_ATOM + 1);
    char max_out[Process::MAX_LOCAL_ATOM_NAME_LENGTH + 1]{};
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(amax), max_out,
                                       sizeof(max_out)) ==
          static_cast<int32_t>(Process::MAX_LOCAL_ATOM_NAME_LENGTH));
    CHECK(max_name == max_out);

    // 4. Exhaust fixed 32-entry table; 33rd unique fails (-ENOMEM = -12) while
    // duplicates of existing atoms still succeed.
    for (size_t i = 2; i < Process::MAX_LOCAL_ATOMS; ++i)
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AtomEntry_%zu", i);
        const int32_t added = Process::add_local_atom(buf);
        CHECK(added == static_cast<int32_t>(Process::FIRST_LOCAL_ATOM + i));
    }
    CHECK(Process::add_local_atom("OverflowAtom") == -12);
    CHECK(Process::add_local_atom("atomentry_17") ==
          static_cast<int32_t>(Process::FIRST_LOCAL_ATOM + 17));
    CHECK(Process::add_local_atom("HEARTATOM") == a1);

    // 5. Real Memory::Virtual user-pointer safety checks matching Syscall path:
    // reject unmapped addresses, RO pages, kernel addresses, and cross-page strings.
    uint64_t pa = 0;
    CHECK(!V::user_range_readable(0x140009000ULL, 1)); // unmapped user VA
    CHECK(!V::user_range_readable(0xFFFFFFFF80000000ULL, 1)); // kernel VA
    // Place an unterminated string right at the end of DATA_VA (mapped),
    // spilling onto DATA_VA + PAGE (unmapped) at offset +2.
    Memory::phys_to_ptr(p1.data_pa)[PAGE - 2] = 'A';
    Memory::phys_to_ptr(p1.data_pa)[PAGE - 1] = 'B';
    CHECK(V::translate_user_in_address_space(
              &p1.space, UserProc::DATA_VA + PAGE - 2, &pa, false) &&
          Memory::phys_to_ptr(pa)[0] == 'A');
    CHECK(V::translate_user_in_address_space(
              &p1.space, UserProc::DATA_VA + PAGE - 1, &pa, false) &&
          Memory::phys_to_ptr(pa)[0] == 'B');
    CHECK(!V::user_range_readable(UserProc::DATA_VA + PAGE, 1));
    // Output buffer must be writable and must not spill past writable page.
    std::memset(Memory::phys_to_ptr(p1.ro_pa), 0xCC, PAGE);
    CHECK(!V::user_range_writable(UserProc::RO_VA, 10));
    CHECK(!V::user_range_writable(0x140009000ULL, 10));
    CHECK(!V::user_range_writable(UserProc::DATA_VA + PAGE - 4, 10));
    CHECK(V::user_range_writable(UserProc::DATA_VA, 10));
    CHECK(V::translate_user_in_address_space(
        &p1.space, UserProc::DATA_VA, &pa, true));
    std::memcpy(Memory::phys_to_ptr(pa), "HeartAtom", 10);
    CHECK(std::strcmp(reinterpret_cast<const char*>(
                          Memory::phys_to_ptr(p1.data_pa)),
                      "HeartAtom") == 0);
    // Confirm RO page remained untouched.
    CHECK(Memory::phys_to_ptr(p1.ro_pa)[0] == 0xCC);

    // 6. Bounded process-local events: manual reset remains signaled until
    // reset; auto reset is consumed by one successful wait.
    const int32_t manual_event = Process::create_local_event(true, false);
    const int32_t auto_event = Process::create_local_event(false, true);
    CHECK(manual_event == static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
    CHECK(auto_event == manual_event + 1);
    CHECK(Process::try_wait_local_event(static_cast<uint32_t>(manual_event)) ==
          Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::set_local_event(static_cast<uint32_t>(manual_event)) == 0);
    CHECK(Process::try_wait_local_event(static_cast<uint32_t>(manual_event)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_local_event(static_cast<uint32_t>(manual_event)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::reset_local_event(static_cast<uint32_t>(manual_event)) == 0);
    CHECK(Process::try_wait_local_event(static_cast<uint32_t>(manual_event)) ==
          Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::try_wait_local_event(static_cast<uint32_t>(auto_event)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_local_event(static_cast<uint32_t>(auto_event)) ==
          Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::set_local_event(0xFFFFFFFFu) == -9);
    CHECK(Process::reset_local_event(0xFFFFFFFFu) == -9);
    CHECK(Process::close_local_event(0xFFFFFFFFu) == -9);
    CHECK(Process::close_local_event(static_cast<uint32_t>(manual_event)) == 0);
    CHECK(Process::close_local_event(static_cast<uint32_t>(auto_event)) == 0);
    uint32_t event_handles[Process::MAX_PROCESS_EVENTS]{};
    for (size_t i = 0; i < Process::MAX_PROCESS_EVENTS; ++i)
    {
        const int32_t handle = Process::create_local_event(false, false);
        CHECK(handle >= static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
        event_handles[i] = static_cast<uint32_t>(handle);
    }
    CHECK(Process::create_local_event(false, false) == -12);
    CHECK(Process::close_local_event(event_handles[3]) == 0);
    CHECK(Process::create_local_event(false, false) ==
          static_cast<int32_t>(event_handles[3]));
    for (size_t i = 0; i < Process::MAX_PROCESS_EVENTS; ++i)
    {
        if (i != 3)
            CHECK(Process::close_local_event(event_handles[i]) == 0);
    }
    CHECK(Process::close_local_event(event_handles[3]) == 0);

    // 7. Bounded process-local mutexes and semaphores share the event object
    // table; mutex recursion and owner-only release are thread-ID based.
    const int32_t free_mutex =
        Process::create_local_mutex(false);
    CHECK(free_mutex == static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(free_mutex)) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(free_mutex)) == 0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(free_mutex)) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(free_mutex)) == 0);
    const int32_t owned_mutex = Process::create_local_mutex(true);
    CHECK(owned_mutex == free_mutex + 1);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(owned_mutex)) == 0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(owned_mutex)) == -1);

    bool already_exists = true;
    const int32_t named_mutex = Process::create_local_mutex(
        true, "gcc-shmem-tdm2-test", &already_exists);
    CHECK(named_mutex == owned_mutex + 1);
    CHECK(!already_exists);
    const int32_t named_alias = Process::create_local_mutex(
        false, "gcc-shmem-tdm2-test", &already_exists);
    CHECK(named_alias == named_mutex + 1);
    CHECK(already_exists);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(named_alias)) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(named_mutex)) == 0);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(named_mutex)) == 0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(named_alias)) == 0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(named_alias)) == -1);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(named_alias)) == 0);
    already_exists = true;
    const int32_t named_recreated = Process::create_local_mutex(
        false, "gcc-shmem-tdm2-test", &already_exists);
    CHECK(named_recreated >= static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
    CHECK(!already_exists);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(named_recreated)) == 0);
    CHECK(Process::create_local_mutex(false, "", &already_exists) == -22);
    char long_mutex_name[Process::MAX_LOCAL_MUTEX_NAME_LENGTH + 2];
    std::memset(long_mutex_name, 'm', Process::MAX_LOCAL_MUTEX_NAME_LENGTH + 1);
    long_mutex_name[Process::MAX_LOCAL_MUTEX_NAME_LENGTH + 1] = '\0';
    CHECK(Process::create_local_mutex(false, long_mutex_name, &already_exists) == -22);

    // Duplicated current-thread handle resolves in get_user_thread_priority
    // and rejects non-thread sync handles before clean release.
    const int32_t dup_thread = Process::duplicate_current_thread_handle();
    CHECK(dup_thread >= static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
    int32_t thread_prio = -99;
    CHECK(Process::get_user_thread_priority(UINT64_MAX - 1, &thread_prio) == 0 &&
          thread_prio == 0);
    thread_prio = -99;
    CHECK(Process::get_user_thread_priority(
              static_cast<uint64_t>(dup_thread), &thread_prio) == 0 &&
          thread_prio == 0);
    CHECK(Process::get_user_thread_priority(
              static_cast<uint64_t>(free_mutex), &thread_prio) == -9);
    CHECK(Process::close_local_event(static_cast<uint32_t>(dup_thread)) == 0);
    CHECK(Process::get_user_thread_priority(
              static_cast<uint64_t>(dup_thread), &thread_prio) == -9);

    const int32_t semaphore =
        Process::create_local_semaphore(1, 3);
    CHECK(semaphore == owned_mutex + 1);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(semaphore)) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(semaphore)) == Process::EVENT_WAIT_TIMEOUT);
    uint32_t previous = 0;
    CHECK(Process::release_local_semaphore(
              static_cast<uint32_t>(semaphore), 2, &previous) == 0);
    CHECK(previous == 0);
    CHECK(Process::release_local_semaphore(
              static_cast<uint32_t>(semaphore), 2, &previous) == -22);
    CHECK(previous == 0);
    CHECK(Process::create_local_semaphore(0, 0) == -22);
    CHECK(Process::create_local_semaphore(4, 3) == -22);
    CHECK(Process::close_local_event(static_cast<uint32_t>(free_mutex)) == 0);
    CHECK(Process::close_local_event(static_cast<uint32_t>(owned_mutex)) == 0);
    CHECK(Process::close_local_event(static_cast<uint32_t>(semaphore)) == 0);

    // Multi-object waits reject duplicates and invalid handles before changing
    // any object's state, and return the lowest ready index for wait-any.
    const int32_t any_first = Process::create_local_event(false, true);
    const int32_t any_second = Process::create_local_event(false, true);
    const uint32_t any_handles[] = {
        static_cast<uint32_t>(any_first), static_cast<uint32_t>(any_second)};
    CHECK(Process::try_wait_synchronization_objects(
              any_handles, 2, false) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_objects(
              any_handles, 2, false) == Process::EVENT_WAIT_OBJECT_0 + 1);
    CHECK(Process::try_wait_synchronization_objects(
              any_handles, 2, false) == Process::EVENT_WAIT_TIMEOUT);

    // A failed wait-all does not consume an earlier auto-reset event or a
    // semaphore; once both are ready, both are consumed in one operation.
    const int32_t atomic_event = Process::create_local_event(false, true);
    const int32_t atomic_semaphore = Process::create_local_semaphore(0, 1);
    const uint32_t atomic_handles[] = {
        static_cast<uint32_t>(atomic_event),
        static_cast<uint32_t>(atomic_semaphore)};
    CHECK(Process::try_wait_synchronization_objects(
              atomic_handles, 2, true) == Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(atomic_event)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::set_local_event(static_cast<uint32_t>(atomic_event)) == 0);
    CHECK(Process::release_local_semaphore(
              static_cast<uint32_t>(atomic_semaphore), 1, nullptr) == 0);
    CHECK(Process::try_wait_synchronization_objects(
              atomic_handles, 2, true) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(atomic_event)) ==
          Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(atomic_semaphore)) ==
          Process::EVENT_WAIT_TIMEOUT);

    // Manual-reset events stay signaled; auto-reset events are consumed.
    const int32_t multi_manual = Process::create_local_event(true, true);
    const uint32_t manual_handles[] = {
        static_cast<uint32_t>(multi_manual)};
    CHECK(Process::try_wait_synchronization_objects(
              manual_handles, 1, true) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_objects(
              manual_handles, 1, true) == Process::EVENT_WAIT_OBJECT_0);

    const int32_t multi_mutex = Process::create_local_mutex(true);
    const uint32_t mutex_handles[] = {static_cast<uint32_t>(multi_mutex)};
    CHECK(Process::try_wait_synchronization_objects(
              mutex_handles, 1, true) == Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::release_local_mutex(static_cast<uint32_t>(multi_mutex)) == 0);
    CHECK(Process::release_local_mutex(static_cast<uint32_t>(multi_mutex)) == 0);

    const uint32_t duplicate_handles[] = {
        static_cast<uint32_t>(atomic_semaphore),
        static_cast<uint32_t>(atomic_semaphore)};
    CHECK(Process::try_wait_synchronization_objects(
              duplicate_handles, 2, false) == -22);
    CHECK(Process::release_local_semaphore(
              static_cast<uint32_t>(atomic_semaphore), 1, nullptr) == 0);
    const uint32_t invalid_handles[] = {
        static_cast<uint32_t>(atomic_semaphore), 0x1234};
    CHECK(Process::try_wait_synchronization_objects(
              invalid_handles, 2, false) == -9);
    CHECK(Process::try_wait_synchronization_objects(nullptr, 1, false) == -22);
    CHECK(Process::try_wait_synchronization_objects(any_handles, 0, false) == -22);
    CHECK(Process::try_wait_synchronization_objects(
              any_handles, Process::MAX_PROCESS_EVENTS + 1, false) == -22);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(atomic_semaphore)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(atomic_semaphore)) ==
          Process::EVENT_WAIT_TIMEOUT);

    for (const int32_t handle : {any_first, any_second, atomic_event,
                                 atomic_semaphore, multi_manual, multi_mutex})
    {
        CHECK(Process::close_local_event(static_cast<uint32_t>(handle)) == 0);
    }

    // Handle-information exposes only zero-valued flags. Duplicate handles
    // alias the same object and keep it alive after either alias closes.
    uint32_t handle_flags = 0xFFFFFFFFu;
    CHECK(Process::get_handle_information(1, &handle_flags) == 0);
    CHECK(handle_flags == 0);
    CHECK(Process::get_handle_information(0x1234, &handle_flags) == -9);
    CHECK(Process::get_handle_information(
              Process::FIRST_EVENT_HANDLE, nullptr) == -22);
    const int32_t duplicate_source = Process::create_local_event(true, false);
    const int32_t duplicate_alias = Process::duplicate_local_sync_handle(
        static_cast<uint32_t>(duplicate_source));
    CHECK(duplicate_alias == duplicate_source + 1);
    CHECK(Process::get_handle_information(
              static_cast<uint32_t>(duplicate_alias), &handle_flags) == 0);
    CHECK(handle_flags == 0);
    CHECK(Process::set_local_event(
              static_cast<uint32_t>(duplicate_source)) == 0);
    CHECK(Process::try_wait_local_event(
              static_cast<uint32_t>(duplicate_alias)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(duplicate_source)) == 0);
    CHECK(Process::get_handle_information(
              static_cast<uint32_t>(duplicate_source), &handle_flags) == -9);
    CHECK(Process::try_wait_local_event(
              static_cast<uint32_t>(duplicate_alias)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(duplicate_alias)) == 0);
    CHECK(Process::get_handle_information(
              static_cast<uint32_t>(duplicate_alias), &handle_flags) == -9);

    const int32_t duplicate_mutex = Process::create_local_mutex(false);
    const int32_t duplicate_mutex_alias =
        Process::duplicate_local_sync_handle(
            static_cast<uint32_t>(duplicate_mutex));
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_mutex)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_mutex_alias)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(duplicate_mutex_alias)) == 0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(duplicate_mutex)) == 0);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(duplicate_mutex)) == 0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_mutex_alias)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::release_local_mutex(
              static_cast<uint32_t>(duplicate_mutex_alias)) == 0);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(duplicate_mutex_alias)) == 0);

    const int32_t duplicate_semaphore =
        Process::create_local_semaphore(1, 2);
    const int32_t duplicate_semaphore_alias =
        Process::duplicate_local_sync_handle(
            static_cast<uint32_t>(duplicate_semaphore));
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_semaphore_alias)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_semaphore)) ==
          Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::release_local_semaphore(
              static_cast<uint32_t>(duplicate_semaphore_alias), 1,
              nullptr) == 0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_semaphore)) ==
          Process::EVENT_WAIT_OBJECT_0);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(duplicate_semaphore)) == 0);
    CHECK(Process::try_wait_synchronization_object(
              static_cast<uint32_t>(duplicate_semaphore_alias)) ==
          Process::EVENT_WAIT_TIMEOUT);
    CHECK(Process::close_local_event(
              static_cast<uint32_t>(duplicate_semaphore_alias)) == 0);

    // A duplicate consumes one of the same 16 handle slots. Creation and
    // duplication fail cleanly at capacity, and slots are reusable on close.
    const int32_t full_source = Process::create_local_event(true, false);
    const int32_t full_alias = Process::duplicate_local_sync_handle(
        static_cast<uint32_t>(full_source));
    int32_t full_handles[Process::MAX_PROCESS_EVENTS - 2]{};
    for (size_t index = 0; index < Process::MAX_PROCESS_EVENTS - 2; ++index)
    {
        full_handles[index] = Process::create_local_event(false, false);
        CHECK(full_handles[index] ==
              full_alias + 1 + static_cast<int32_t>(index));
    }
    CHECK(Process::duplicate_local_sync_handle(
              static_cast<uint32_t>(full_source)) == -12);
    CHECK(Process::create_local_event(false, false) == -12);
    CHECK(Process::close_local_event(static_cast<uint32_t>(full_source)) == 0);
    const int32_t reused_handle = Process::create_local_event(false, false);
    CHECK(reused_handle == full_source);
    CHECK(Process::close_local_event(static_cast<uint32_t>(full_alias)) == 0);
    CHECK(Process::close_local_event(static_cast<uint32_t>(reused_handle)) == 0);
    for (const int32_t handle : full_handles)
        CHECK(Process::close_local_event(static_cast<uint32_t>(handle)) == 0);

    const int32_t p1_isolation_event =
        Process::create_local_event(false, false);
    CHECK(p1_isolation_event ==
          static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
    const int32_t p1_isolation_duplicate =
        Process::duplicate_local_sync_handle(
            static_cast<uint32_t>(p1_isolation_event));
    CHECK(p1_isolation_duplicate == p1_isolation_event + 1);

    // 7. Per-process isolation: Process 2 cannot see Process 1's atoms/events.
    // at 0xC000 independently.
    switch_to(p2);
    CHECK(Process::allocate_local_tls_index() == 0);
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 && tls_value == 0);
    CHECK(Process::set_local_tls_value(0, 0xFEDCBAULL) == 0);
    CHECK(Process::find_local_atom("HeartAtom") == -2);
    CHECK(Process::set_local_event(Process::FIRST_EVENT_HANDLE) == -9);
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out,
                                       sizeof(out)) == -9);
    const int32_t b1 = Process::add_local_atom("Proc2Atom");
    CHECK(b1 == Process::FIRST_LOCAL_ATOM);
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(b1), out,
                                       sizeof(out)) == 9);
    CHECK(std::strcmp(out, "Proc2Atom") == 0);
    const int32_t p2_event = Process::create_local_event(false, false);
    CHECK(p2_event == static_cast<int32_t>(Process::FIRST_EVENT_HANDLE));
    uint32_t p2_flags = 0;
    CHECK(Process::get_handle_information(
              static_cast<uint32_t>(p1_isolation_duplicate),
              &p2_flags) == -9);
    CHECK(Process::duplicate_local_sync_handle(
              static_cast<uint32_t>(p1_isolation_duplicate)) == -9);
    CHECK(Process::set_local_event(static_cast<uint32_t>(p2_event)) == 0);

    switch_to(p1);
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 &&
          tls_value == 0x1234567887654321ULL);
    switch_to(p2);
    CHECK(Process::get_local_tls_value(0, &tls_value) == 0 &&
          tls_value == 0xFEDCBAULL);
    switch_to(p1);
    CHECK(Process::find_local_atom("Proc2Atom") == -2);
    CHECK(Process::find_local_atom("HeartAtom") == a1);
    CHECK(Process::try_wait_local_event(
              static_cast<uint32_t>(p1_isolation_event)) ==
          Process::EVENT_WAIT_TIMEOUT);

    // 8. Process-exit cleanup: reaping Process 1 clears its atom/event tables;
    // spawning a new Process 3 reuses slot and sees empty atom table at 0xC000.
    switch_to_kernel(kt);
    int32_t status = 0;
    CHECK(Process::wait_for_process(p1.pid, &status));
    CHECK(Memory::Physical::free_page(p1.code_pa));
    CHECK(Memory::Physical::free_page(p1.data_pa));
    CHECK(Memory::Physical::free_page(p1.ro_pa));

    UserProc p3 = spawn_user_proc(Process::UserProcessKind::Application);
    switch_to(p3);
    CHECK(Process::allocate_local_tls_index() == 0);
    CHECK(Process::find_local_atom("HeartAtom") == -2);
    CHECK(Process::find_local_atom("AtomEntry_2") == -2);
    CHECK(Process::get_local_atom_name(static_cast<uint16_t>(a1), out,
                                       sizeof(out)) == -9);
    CHECK(Process::add_local_atom("FreshAfterExit") == Process::FIRST_LOCAL_ATOM);
    CHECK(Process::get_handle_information(
              static_cast<uint32_t>(p1_isolation_duplicate),
              &handle_flags) == -9);
    CHECK(Process::try_wait_local_event(Process::FIRST_EVENT_HANDLE) == -9);

    // Reap remaining processes and confirm zero physical page leaks.
    switch_to_kernel(kt);
    CHECK(Process::wait_for_process(p2.pid, &status));
    CHECK(Memory::Physical::free_page(p2.code_pa));
    CHECK(Memory::Physical::free_page(p2.data_pa));
    CHECK(Memory::Physical::free_page(p2.ro_pa));
    CHECK(Process::wait_for_process(p3.pid, &status));
    CHECK(Memory::Physical::free_page(p3.code_pa));
    CHECK(Memory::Physical::free_page(p3.data_pa));
    CHECK(Memory::Physical::free_page(p3.ro_pa));
    CHECK(avail() == base_free);

    Memory::host_phys_base = nullptr;
    if (failures != 0)
        return 1;
    std::puts("PASS: per-process atoms, synchronization objects, duplicated handles, critical sections, atomic waits, isolation, cleanup");
    return 0;
}
