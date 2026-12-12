// Host test for the real page-table code in kernel/memory/virtual.cpp.
//
// This links the unmodified kernel/memory/virtual.cpp, physical.cpp, and the
// real IRQ spinlock guards. Physical memory is a page-aligned host buffer that
// Memory::phys_to_ptr maps (phys_access.hpp), so every page-table word the
// kernel code reads or writes lives in simulated RAM. Only the privileged
// operations that cannot run on a host (CR3 read/write, INVLPG, CPUID, EFER
// MSR) are replaced by the simulated state in Memory::Virtual::HostTest.
//
// Not covered here (boot/QEMU only): real CR3 switches and TLB behavior, the
// hardware NX enforcement itself, page faults, the ring-3 user mappings, and
// the successful path of copy_to_user/copy_from_user, which dereference user
// virtual addresses. Those two functions are only called below on paths that
// are rejected during page-table validation, before any dereference.
#include "kernel/memory/critical_section.hpp"
#include "kernel/memory/nx.hpp"
#include "kernel/memory/phys_access.hpp"
#include "kernel/memory/physical.hpp"
#include "kernel/memory/user_permissions.hpp"
#include "kernel/memory/virtual.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

    // Architectural x86-64 entry bits. OWNED_TABLE is the implementation's
    // software-available bit 9 that marks tables the kernel allocated itself.
    constexpr uint64_t P = 1ULL;
    constexpr uint64_t W = 1ULL << 1;
    constexpr uint64_t US = 1ULL << 2;
    constexpr uint64_t PS = 1ULL << 7;
    constexpr uint64_t OWNED = 1ULL << 9;
    constexpr uint64_t NX = 1ULL << 63;
    constexpr uint64_t MASK = 0x000FFFFFFFFFF000ULL;

    constexpr uint64_t VA_PML4_1 = 0x8000000000ULL;      // PML4 slot 1: nothing pre-existing
    constexpr uint64_t VA_USER = 0x4000000000ULL;        // 256 GiB, inside isolated PML4[0]
    constexpr uint64_t GIB = 0x40000000ULL;
    constexpr uint64_t MIB2 = 0x200000ULL;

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

    // Physical address of a clone's private PDPT (PML4[0] of the clone).
    uint64_t clone_root_pdpt(const Memory::Virtual::AddressSpace& space)
    {
        return table(space.root_physical_address)[0] & MASK;
    }

    std::vector<uint64_t> snapshot(uint64_t physical)
    {
        const uint64_t* t = table(physical);
        return std::vector<uint64_t>(t, t + 512);
    }

    bool unchanged(uint64_t physical, const std::vector<uint64_t>& before)
    {
        return std::memcmp(table(physical), before.data(), 512 * 8) == 0;
    }

    // Test-side read-only inspection of the raw PTE; never used to compute
    // results the kernel code is expected to produce.
    const uint64_t* walk_pte(uint64_t root, uint64_t va)
    {
        uint64_t e = table(root)[(va >> 39) & 0x1FF];
        if (!(e & P) || (e & PS)) return nullptr;
        e = table(e)[(va >> 30) & 0x1FF];
        if (!(e & P) || (e & PS)) return nullptr;
        e = table(e)[(va >> 21) & 0x1FF];
        if (!(e & P) || (e & PS)) return nullptr;
        return &table(e)[(va >> 12) & 0x1FF];
    }

    bool leaf_present(uint64_t root, uint64_t va)
    {
        const uint64_t* pte = walk_pte(root, va);
        return pte && (*pte & P);
    }

    HeartOSBootInfo boot{};

    void build_boot_info()
    {
        std::memset(&boot, 0, sizeof(boot));
        boot.magic = HEARTOS_BOOT_MAGIC;
        boot.version = HEARTOS_BOOT_VERSION;
        boot.size = sizeof(HeartOSBootInfo);
        boot.boot_protocol = HEARTOS_BOOT_PROTOCOL_UEFI;
        boot.memory_map = MAP_ADDRESS;
        boot.memory_map_descriptor_size = sizeof(HeartOSMemoryMap);
        boot.memory_map_descriptor_version = 1;
        boot.memory_map_size = sizeof(HeartOSMemoryMap);
        HeartOSMemoryMap* map = reinterpret_cast<HeartOSMemoryMap*>(
            Memory::phys_to_ptr(MAP_ADDRESS));
        map[0] = {7, 0, FIRST_MANAGED, 0, (RAM_BYTES - FIRST_MANAGED) / PAGE, 0};
    }

    // Fresh simulated RAM, allocator, and virtual-memory state for each case.
    void begin_case()
    {
        std::memset(Memory::host_phys_base, 0xA5, RAM_BYTES);
        build_boot_info();
        CHECK(Memory::Physical::initialize(&boot));
        CHECK(avail() == TOTAL_PAGES);
        HT::reset_state();
    }

    uint64_t take()
    {
        const uint64_t page = Memory::Physical::allocate_page();
        CHECK(page != 0);
        return page;
    }

    // Leave exactly `keep` pages free; returns the pages taken.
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
        for (uint64_t page : pages)
            CHECK(Memory::Physical::free_page(page));
        pages.clear();
    }

    // Stand-in for the UEFI/boot identity map: a shared (not kernel-owned)
    // tree with 2 MiB leaves covering the first 16 MiB, three 1 GiB leaves,
    // and an empty shared PD at PDPT[5].
    struct Kernel
    {
        uint64_t root = 0, pdpt = 0, pd0 = 0, pd5 = 0;
        std::vector<uint64_t> pdpt_before, pd0_before, pd5_before;
    };

    void set_cpu(bool nx, uint64_t efer)
    {
        HT::hardware.cpuid_max_extended_leaf = V::CPUID_EXTENDED_FEATURES_LEAF;
        HT::hardware.cpuid_extended_edx = nx ? V::CPUID_NX_EDX_BIT : 0;
        HT::hardware.efer = efer;
    }

    Kernel make_tables()
    {
        Kernel k;
        k.root = take();
        k.pdpt = take();
        k.pd0 = take();
        k.pd5 = take();
        table(k.root)[0] = k.pdpt | P | W;
        table(k.pdpt)[0] = k.pd0 | P | W;
        table(k.pdpt)[1] = 0x40000000ULL | P | W | PS;
        table(k.pdpt)[2] = 0x80000000ULL | P | W | PS;
        table(k.pdpt)[3] = 0xC0000000ULL | P | W | PS;
        table(k.pdpt)[5] = k.pd5 | P | W;
        for (uint64_t i = 0; i < 8; ++i)
            table(k.pd0)[i] = (i * MIB2) | P | W | PS;
        k.pdpt_before = snapshot(k.pdpt);
        k.pd0_before = snapshot(k.pd0);
        k.pd5_before = snapshot(k.pd5);
        return k;
    }

    // `nx` true goes through the real V::initialize() with an NX-capable CPU.
    Kernel boot_kernel(bool nx)
    {
        begin_case();
        Kernel k = make_tables();
        if (nx)
        {
            set_cpu(true, 0x500);
            HT::hardware.cr3 = k.root;
            CHECK(V::initialize());
            CHECK(V::nx_enabled());
        }
        else
        {
            CHECK(HT::seed_active_root(k.root, false));
            CHECK(!V::nx_enabled());
        }
        CHECK(V::active_root() == k.root);
        return k;
    }

    // Checks that the shared boot tables were not disturbed, releases them,
    // and verifies the page count and the active root are back to the start.
    void finish_case(const Kernel& k)
    {
        CHECK(unchanged(k.pdpt, k.pdpt_before));
        CHECK(unchanged(k.pd0, k.pd0_before));
        CHECK(unchanged(k.pd5, k.pd5_before));
        CHECK(V::active_root() == k.root);
        CHECK(Memory::host_irq_depth == 0);
        CHECK(Memory::Physical::free_page(k.root));
        CHECK(Memory::Physical::free_page(k.pdpt));
        CHECK(Memory::Physical::free_page(k.pd0));
        CHECK(Memory::Physical::free_page(k.pd5));
        CHECK(avail() == TOTAL_PAGES);
    }
}

static void test_initialize_and_nx_failsafe()
{
    // CPU without extended leaf 0x80000001.
    begin_case();
    Kernel k = make_tables();
    set_cpu(true, 0x500);
    HT::hardware.cpuid_max_extended_leaf = 0x80000000u;
    HT::hardware.cr3 = k.root;
    CHECK(!V::initialize());
    CHECK(!V::nx_enabled());
    CHECK(HT::hardware.efer_writes == 0 && HT::hardware.efer == 0x500);
    uint64_t pa = 0;
    CHECK(!V::translate(0x10000, &pa));                     // paging never armed
    uint64_t data = take();
    CHECK(!V::map_page(VA_PML4_1, data, true));
    CHECK(table(k.root)[1] == 0);
    V::AddressSpace none{};
    CHECK(!V::create_address_space(&none) && none.root_physical_address == 0);

    // Leaf present but CPUID does not report NX: EFER must stay untouched.
    set_cpu(false, 0x500);
    CHECK(!V::initialize() && !V::nx_enabled());
    CHECK(HT::hardware.efer_writes == 0 && HT::hardware.efer == 0x500);
    CHECK(!V::map_page(VA_PML4_1, data, true));

    // NX capable: EFER.NXE is set while the other EFER bits are preserved.
    set_cpu(true, 0x501);
    CHECK(V::initialize());
    CHECK(V::nx_enabled());
    CHECK(HT::hardware.efer_writes == 1);
    CHECK(HT::hardware.efer == (0x501u | V::EFER_NXE_BIT));
    CHECK(V::translate(0x10000, &pa) && pa == 0x10000);
    CHECK(V::active_root() == k.root);

    // Invalid roots fail initialization and leave paging unusable.
    HT::reset_state();
    set_cpu(true, 0x500);
    HT::hardware.cr3 = 0;
    CHECK(!V::initialize());
    CHECK(!V::translate(0x10000, &pa));
    HT::hardware.cr3 = 0x100000000ULL;                      // not below 4 GiB
    CHECK(!V::initialize());
    CHECK(!V::map_page(VA_PML4_1, data, true));
    const uint64_t empty_root = take();                     // no identity mapping
    HT::hardware.cr3 = empty_root;
    CHECK(!V::initialize());
    CHECK(!V::translate(0x10000, &pa));
    CHECK(!V::map_page(VA_PML4_1, data, true));
    CHECK(Memory::Physical::free_page(empty_root));
    CHECK(Memory::Physical::free_page(data));

    // Seeding validates the root too.
    CHECK(!HT::seed_active_root(0, true));
    CHECK(!HT::seed_active_root(k.root + 8, true));
    CHECK(!HT::seed_active_root(0x100000000ULL, true));

    HT::hardware.cr3 = k.root;
    finish_case(k);
}

static void test_alignment_canonical_range_rejection()
{
    Kernel k = boot_kernel(true);
    const uint64_t data = take();
    const uint64_t before = avail();
    const std::vector<uint64_t> root_before = snapshot(k.root);
    uint64_t pa = 0;

    CHECK(!V::map_page(VA_PML4_1 + 1, data, true));                 // VA unaligned
    CHECK(!V::map_page(VA_PML4_1 + 0xFFF, data, true));
    CHECK(!V::map_page(VA_PML4_1, data + 1, true));                 // PA unaligned
    CHECK(!V::map_page(VA_PML4_1, data + 0x800, false));
    CHECK(!V::map_page(0x0000800000000000ULL, data, true));        // first non-canonical
    CHECK(!V::map_page(0x0001000000000000ULL, data, true));
    CHECK(!V::map_page(0xFFFF7FFFFFFFF000ULL, data, true));        // last non-canonical page
    CHECK(!V::map_page(VA_PML4_1, 0x100000000ULL, true));          // PA not below 4 GiB
    CHECK(!V::map_page(VA_PML4_1, 0xFFFFFFFFFFFFF000ULL, true));
    CHECK(!V::unmap_page(VA_PML4_1 + 1));
    CHECK(!V::unmap_page(0x0000800000000000ULL));
    CHECK(!V::unmap_page(VA_PML4_1));                               // nothing mapped
    CHECK(!V::translate(0x0000800000000000ULL, &pa));
    CHECK(!V::translate(0xFFFF7FFFFFFFF000ULL, &pa));
    CHECK(!V::translate(VA_PML4_1, &pa));
    CHECK(!V::translate(0x10000, nullptr));

    CHECK(avail() == before);
    CHECK(unchanged(k.root, root_before));
    CHECK(HT::hardware.invlpg_count == 0);                          // nothing was edited

    // Positive controls: the canonical boundaries on either side are accepted.
    CHECK(V::map_page(0x00007FFFFFFFF000ULL, data, true));          // last low-half page
    CHECK(V::translate(0x00007FFFFFFFF123ULL, &pa) && pa == data + 0x123);
    CHECK(V::unmap_page(0x00007FFFFFFFF000ULL));
    CHECK(V::map_page(0xFFFF800000000000ULL, data, true));          // first high-half page
    CHECK(V::translate(0xFFFF800000000000ULL, &pa) && pa == data);
    CHECK(V::unmap_page(0xFFFF800000000000ULL));
    CHECK(avail() == before);
    CHECK(unchanged(k.root, root_before));

    // User mapping range and policy rejection (tests below cover the rest).
    V::AddressSpace space{};
    CHECK(V::create_address_space(&space));
    const uint64_t with_space = avail();
    const std::vector<uint64_t> user_root_before = snapshot(space.root_physical_address);
    const V::UserPagePermissions rw = V::USER_PAGE_READ_WRITE;
    CHECK(!V::map_user_page(&space, 0, data, rw));
    CHECK(!V::map_user_page(&space, 0xFFFFF000ULL, data, rw));      // below 4 GiB
    CHECK(!V::map_user_page(&space, GIB, data, rw));
    CHECK(!V::map_user_page(&space, 0x8000000000ULL, data, rw));    // 512 GiB and above
    CHECK(!V::map_user_page(&space, 0x0000800000000000ULL, data, rw));
    CHECK(!V::map_user_page(&space, 0xFFFF800000000000ULL, data, rw));
    CHECK(!V::map_user_page(&space, VA_USER + 1, data, rw));        // unaligned VA
    CHECK(!V::map_user_page(&space, VA_USER, data + 1, rw));        // unaligned PA
    CHECK(!V::map_user_page(&space, VA_USER, 0x100000000ULL, rw));  // PA >= 4 GiB
    CHECK(!V::map_user_page(nullptr, VA_USER, data, rw));
    V::AddressSpace zero{};
    CHECK(!V::map_user_page(&zero, VA_USER, data, rw));
    V::AddressSpace kernel_space{k.root};
    CHECK(!V::map_user_page(&kernel_space, VA_USER, data, rw));     // never the kernel root
    V::AddressSpace unaligned{space.root_physical_address + 8};
    CHECK(!V::map_user_page(&unaligned, VA_USER, data, rw));
    CHECK(!V::unmap_user_page(&space, 0xFFFFF000ULL));
    CHECK(!V::unmap_user_page(&space, 0x8000000000ULL));
    CHECK(!V::unmap_user_page(&space, VA_USER + 1));
    CHECK(!V::unmap_user_page(nullptr, VA_USER));
    CHECK(!V::unmap_user_page(&space, VA_USER));                    // nothing mapped
    CHECK(avail() == with_space);
    CHECK(unchanged(space.root_physical_address, user_root_before));
    CHECK(unchanged(k.root, root_before));

    CHECK(V::destroy_address_space(&space));
    CHECK(Memory::Physical::free_page(data));
    CHECK(avail() == TOTAL_PAGES - 4);
    finish_case(k);
}

static void test_map_translate_unmap_and_reclaim()
{
    Kernel k = boot_kernel(true);
    const uint64_t data = take();
    const uint64_t other = take();
    const uint64_t before = avail();
    uint64_t pa = 0;
    const unsigned entries_before = Memory::host_irq_entries.load();

    // A fresh PML4 slot needs a PDPT, a PD, and a PT.
    CHECK(V::map_page(VA_PML4_1, data, true));
    CHECK(Memory::host_irq_entries.load() > entries_before);    // guarded entry points
    CHECK(Memory::host_irq_depth == 0);                         // and left in balance
    CHECK(avail() == before - 3);
    CHECK(HT::hardware.invlpg_count == 1 && HT::hardware.last_invlpg == VA_PML4_1);
    CHECK(V::translate(VA_PML4_1, &pa) && pa == data);
    CHECK(V::translate(VA_PML4_1 + 0xABC, &pa) && pa == data + 0xABC);
    CHECK(!V::translate(VA_PML4_1 + PAGE, &pa));                // neighbour not mapped
    const uint64_t* pte = walk_pte(k.root, VA_PML4_1);
    CHECK(pte && (*pte & MASK) == data);
    CHECK(pte && (*pte & (P | W)) == (P | W) && !(*pte & US) && !(*pte & NX));
    const uint64_t pml4e = table(k.root)[1];
    CHECK((pml4e & (P | W | OWNED)) == (P | W | OWNED) && !(pml4e & US));

    // Mapping in the same PT allocates nothing; read-only drops only W.
    CHECK(V::map_page(VA_PML4_1 + PAGE, other, false));
    CHECK(avail() == before - 3);
    const uint64_t* ro = walk_pte(k.root, VA_PML4_1 + PAGE);
    CHECK(ro && (*ro & (P | W)) == P && (*ro & MASK) == other);

    // Duplicate mappings are rejected without changing anything.
    const uint64_t pte_value = pte ? *pte : 0;
    const unsigned invlpg = HT::hardware.invlpg_count;
    CHECK(!V::map_page(VA_PML4_1, data, true));
    CHECK(!V::map_page(VA_PML4_1, other, false));
    CHECK(pte && *pte == pte_value);
    CHECK(avail() == before - 3);
    CHECK(HT::hardware.invlpg_count == invlpg);
    CHECK(V::translate(VA_PML4_1, &pa) && pa == data);

    // Unmapping one of two pages keeps the tables; the last unmap frees all.
    CHECK(V::unmap_page(VA_PML4_1));
    CHECK(!V::translate(VA_PML4_1, &pa));
    CHECK(!V::unmap_page(VA_PML4_1));                           // already gone
    CHECK(avail() == before - 3);
    CHECK(table(k.root)[1] != 0);
    CHECK(V::unmap_page(VA_PML4_1 + PAGE));
    CHECK(avail() == before);
    CHECK(table(k.root)[1] == 0);
    CHECK(!V::unmap_page(VA_PML4_1 + PAGE));
    CHECK(HT::hardware.invlpg_count >= 3);

    // Under the pre-existing shared PD only the PT is ours to reclaim.
    const uint64_t under_pd = 8 * MIB2;                         // PD0[8] is empty
    CHECK(V::map_page(under_pd, data, true));
    CHECK(avail() == before - 1);
    CHECK((table(k.pd0)[8] & (P | OWNED)) == (P | OWNED));
    CHECK(V::translate(under_pd + 0x10, &pa) && pa == data + 0x10);
    CHECK(V::map_page(under_pd + 2 * PAGE, other, true));
    CHECK(V::unmap_page(under_pd));
    CHECK(avail() == before - 1);
    CHECK(V::unmap_page(under_pd + 2 * PAGE));
    CHECK(avail() == before);
    CHECK(table(k.pd0)[8] == 0);
    CHECK(unchanged(k.pd0, k.pd0_before));                      // shared PD and its leaves intact

    // A PT inside a shared PDPT slot (PDPT[5] -> shared PD) is reclaimed alone.
    CHECK(V::map_page(5 * GIB, data, true));
    CHECK(avail() == before - 1);
    CHECK(V::unmap_page(5 * GIB));
    CHECK(avail() == before);
    CHECK(unchanged(k.pd5, k.pd5_before));

    CHECK(Memory::Physical::free_page(data));
    CHECK(Memory::Physical::free_page(other));
    finish_case(k);
}

static void test_preserve_large_leaves()
{
    Kernel k = boot_kernel(true);
    const uint64_t data = take();
    const uint64_t before = avail();
    uint64_t pa = 0;

    // 2 MiB leaves translate through the real walker, with offsets.
    CHECK(V::translate(0x1FF123, &pa) && pa == 0x1FF123);
    CHECK(V::translate(0x6ABCDE, &pa) && pa == 0x6ABCDE);
    // 1 GiB leaves, including an offset that spans most of the page.
    CHECK(V::translate(GIB + 0x12345678, &pa) && pa == GIB + 0x12345678);
    CHECK(V::translate(3 * GIB + 0x3FFFF000, &pa) && pa == 3 * GIB + 0x3FFFF000);

    // 4 KiB maps and unmaps never edit or split the large leaves.
    CHECK(!V::map_page(0x600000, data, true));                  // inside PD0[3] 2 MiB leaf
    CHECK(!V::map_page(0x1FF000, data, true));
    CHECK(!V::map_page(GIB, data, true));                       // PDPT[1] 1 GiB leaf
    CHECK(!V::map_page(GIB + 0x200000, data, false));
    CHECK(!V::map_page(3 * GIB + 0x3FFFF000, data, true));
    CHECK(!V::unmap_page(0x600000));
    CHECK(!V::unmap_page(GIB + PAGE));
    CHECK(!V::unmap_page(2 * GIB));
    CHECK(avail() == before);                                   // nothing allocated or leaked
    CHECK(unchanged(k.pdpt, k.pdpt_before));
    CHECK(unchanged(k.pd0, k.pd0_before));
    CHECK(HT::hardware.invlpg_count == 0);
    CHECK((table(k.pdpt)[1] & (P | PS)) == (P | PS));
    CHECK((table(k.pd0)[3] & (P | PS)) == (P | PS));

    // Neighbouring edits leave the leaves byte-identical afterwards.
    CHECK(V::map_page(8 * MIB2, data, true));
    CHECK(V::unmap_page(8 * MIB2));
    CHECK(V::translate(0x1FF123, &pa) && pa == 0x1FF123);
    CHECK(V::translate(GIB + 0x1234, &pa) && pa == GIB + 0x1234);
    CHECK(avail() == before);

    CHECK(Memory::Physical::free_page(data));
    finish_case(k);
}

static void test_clone_activate_destroy_and_isolation()
{
    Kernel k = boot_kernel(true);
    const uint64_t before = avail();
    const uint64_t cr3_writes = HT::hardware.cr3_writes;
    uint64_t pa = 0;

    V::AddressSpace a{};
    CHECK(V::create_address_space(&a));
    CHECK(avail() == before - 2);                               // new PML4 + cloned PDPT
    CHECK(a.root_physical_address != 0 && a.root_physical_address != k.root);
    CHECK((a.root_physical_address & (PAGE - 1)) == 0 && a.root_physical_address < 0x100000000ULL);
    CHECK(HT::hardware.cr3 == k.root);                          // creation does not switch
    CHECK(HT::hardware.cr3_writes == cr3_writes);

    const uint64_t* clone_root = table(a.root_physical_address);
    const uint64_t clone_pdpt_pa = clone_root[0] & MASK;
    CHECK((clone_root[0] & (P | W | OWNED)) == (P | W | OWNED) && !(clone_root[0] & US));
    CHECK(clone_pdpt_pa != k.pdpt);
    for (unsigned i = 1; i < 512; ++i)
        CHECK(clone_root[i] == table(k.root)[i]);
    const uint64_t* clone_pdpt = table(clone_pdpt_pa);
    for (unsigned i = 0; i < 512; ++i)
    {
        CHECK(!(clone_pdpt[i] & (OWNED | US)));                 // shared kernel entries stay shared
        CHECK(clone_pdpt[i] == k.pdpt_before[i]);
    }

    // Kernel mappings, including 2 MiB and 1 GiB leaves, are visible in the clone.
    CHECK(V::translate_in_address_space(&a, 0x10000, &pa) && pa == 0x10000);
    CHECK(V::translate_in_address_space(&a, GIB + 0x12345, &pa) && pa == GIB + 0x12345);
    CHECK(!V::translate_in_address_space(&a, VA_USER, &pa));
    CHECK(!V::translate_in_address_space(nullptr, 0x10000, &pa));
    V::AddressSpace zero{};
    CHECK(!V::translate_in_address_space(&zero, 0x10000, &pa));
    CHECK(!V::translate_user_in_address_space(&a, 0x10000, &pa));   // not a user page

    // Isolation: two clones map the same user VA to different frames.
    V::AddressSpace b{};
    CHECK(V::create_address_space(&b));
    const uint64_t pa_a = take();
    const uint64_t pa_b = take();
    CHECK(V::map_user_page(&a, VA_USER, pa_a, V::USER_PAGE_READ_WRITE));
    CHECK(V::map_user_page(&b, VA_USER, pa_b, V::USER_PAGE_READ_WRITE));
    CHECK(V::translate_user_in_address_space(&a, VA_USER + 8, &pa) && pa == pa_a + 8);
    CHECK(V::translate_user_in_address_space(&b, VA_USER + 8, &pa) && pa == pa_b + 8);
    CHECK(!V::translate(VA_USER, &pa));                         // active kernel root unaffected
    CHECK(table(k.pdpt)[256] == 0);                             // shared kernel PDPT untouched
    CHECK(unchanged(k.pdpt, k.pdpt_before));

    // A later kernel mapping at the same VA does not alias either clone.
    CHECK(V::map_page(VA_USER, pa_b, true));                  // kernel map, same VA
    CHECK(V::translate_user_in_address_space(&a, VA_USER, &pa) && pa == pa_a);
    CHECK(V::translate_user_in_address_space(&b, VA_USER, &pa) && pa == pa_b);
    CHECK(V::unmap_page(VA_USER));

    // Activation updates the simulated CR3, and only valid roots are accepted.
    CHECK(V::activate_address_space(&a));
    CHECK(HT::hardware.cr3 == a.root_physical_address);
    CHECK(HT::hardware.cr3_writes == cr3_writes + 1);
    CHECK(V::active_root() == a.root_physical_address);
    // INVLPG is issued for a PTE edit only when the edited space is active.
    // (Releasing an emptied owned table also invalidates, so keep a second
    // page mapped in each space to leave the tables in place.)
    const uint64_t pa_c = take();
    const uint64_t pa_d = take();
    const unsigned invlpg = HT::hardware.invlpg_count;
    CHECK(V::map_user_page(&b, VA_USER + PAGE, pa_d, V::USER_PAGE_READ));      // inactive b
    CHECK(V::unmap_user_page(&b, VA_USER));
    CHECK(V::map_user_page(&b, VA_USER, pa_b, V::USER_PAGE_READ_WRITE));
    CHECK(V::unmap_user_page(&b, VA_USER + PAGE));
    CHECK(HT::hardware.invlpg_count == invlpg);
    CHECK(V::map_user_page(&a, VA_USER + PAGE, pa_c, V::USER_PAGE_READ));      // active a
    CHECK(HT::hardware.invlpg_count == invlpg + 1 &&
          HT::hardware.last_invlpg == VA_USER + PAGE);
    CHECK(V::unmap_user_page(&a, VA_USER + PAGE));
    CHECK(HT::hardware.invlpg_count == invlpg + 2);
    CHECK(Memory::Physical::free_page(pa_c));
    CHECK(Memory::Physical::free_page(pa_d));

    const uint64_t writes = HT::hardware.cr3_writes;
    V::AddressSpace bad_unaligned{a.root_physical_address + 8};
    V::AddressSpace bad_high{0x100000000ULL};
    CHECK(!V::activate_address_space(nullptr));
    CHECK(!V::activate_address_space(&zero));
    CHECK(!V::activate_address_space(&bad_unaligned));
    CHECK(!V::activate_address_space(&bad_high));
    CHECK(HT::hardware.cr3 == a.root_physical_address && HT::hardware.cr3_writes == writes);

    // Active roots and the kernel root cannot be destroyed.
    CHECK(!V::destroy_address_space(&a));
    CHECK(a.root_physical_address != 0);
    V::AddressSpace kernel_space{k.root};
    CHECK(!V::destroy_address_space(&kernel_space));
    CHECK(kernel_space.root_physical_address == k.root);
    CHECK(!V::destroy_address_space(nullptr));
    CHECK(!V::destroy_address_space(&zero));
    const uint64_t plain = take();                              // zeroed page, not a clone
    V::AddressSpace fake{plain};
    CHECK(!V::destroy_address_space(&fake) && fake.root_physical_address == plain);
    CHECK(!V::map_user_page(&fake, VA_USER, pa_a, V::USER_PAGE_READ));
    CHECK(Memory::Physical::free_page(plain));

    // Return to the original root, then tear down; tables are reclaimed.
    const V::AddressSpace original{k.root};
    CHECK(V::activate_address_space(&original));
    CHECK(V::active_root() == k.root);
    CHECK(V::destroy_address_space(&a));
    CHECK(a.root_physical_address == 0);
    CHECK(!V::destroy_address_space(&a));
    CHECK(V::translate_user_in_address_space(&b, VA_USER, &pa) && pa == pa_b);  // b unaffected
    CHECK(V::destroy_address_space(&b));
    CHECK(Memory::Physical::free_page(pa_a));
    CHECK(Memory::Physical::free_page(pa_b));
    CHECK(avail() == before);
    CHECK(unchanged(k.pdpt, k.pdpt_before));
    finish_case(k);
}

static void test_user_permissions_wx_and_page_table_validation()
{
    Kernel k = boot_kernel(true);
    const uint64_t before = avail();
    uint64_t pa = 0;
    V::AddressSpace s{};
    CHECK(V::create_address_space(&s));
    const uint64_t with_space = avail();

    uint64_t pages[5];
    for (uint64_t& page : pages) page = take();
    const uint64_t after_pages = avail();

    // RW, RW, RX, R, RW across consecutive pages.
    const V::UserPagePermissions perms[5] = {
        V::USER_PAGE_READ_WRITE, V::USER_PAGE_READ_WRITE,
        V::USER_PAGE_READ_EXECUTE, V::USER_PAGE_READ, V::USER_PAGE_READ_WRITE};
    for (unsigned i = 0; i < 5; ++i)
        CHECK(V::map_user_page(&s, VA_USER + i * PAGE, pages[i], perms[i]));
    CHECK(avail() == after_pages - 2);                          // one PD + one PT for all five

    for (unsigned i = 0; i < 5; ++i)
    {
        const uint64_t* pte = walk_pte(s.root_physical_address, VA_USER + i * PAGE);
        CHECK(pte && (*pte & MASK) == pages[i] && (*pte & (P | US)) == (P | US));
        CHECK(pte && ((*pte & W) != 0) == V::user_page_permission_has(perms[i], V::UserPageWrite));
        CHECK(pte && ((*pte & NX) == 0) == V::user_page_permission_has(perms[i], V::UserPageExecute));
        CHECK(pte && !((*pte & W) && !(*pte & NX)));            // never W and X together
        V::UserPagePermissions actual = 0;
        CHECK(V::user_page_permissions_in_address_space(&s, VA_USER + i * PAGE, &actual));
        CHECK(actual == perms[i]);
        CHECK(V::translate_user_in_address_space(&s, VA_USER + i * PAGE + 7, &pa) &&
              pa == pages[i] + 7);
        const bool writable = V::user_page_permission_has(perms[i], V::UserPageWrite);
        CHECK(V::translate_user_in_address_space(&s, VA_USER + i * PAGE, &pa, true) == writable);
    }
    V::UserPagePermissions out = 0;
    CHECK(!V::user_page_permissions_in_address_space(&s, VA_USER + 5 * PAGE, &out));
    CHECK(!V::user_page_permissions_in_address_space(&s, VA_USER, nullptr));
    CHECK(!V::user_page_permissions_in_address_space(nullptr, VA_USER, &out));
    CHECK(!V::user_page_permissions_in_address_space(&s, 0x10000, &out));   // kernel region
    V::AddressSpace kernel_space{k.root};
    CHECK(!V::user_page_permissions_in_address_space(&kernel_space, VA_USER, &out));

    // W^X and malformed permission sets are rejected with no side effects.
    const uint64_t free_now = avail();
    const std::vector<uint64_t> root_snapshot = snapshot(s.root_physical_address);
    const uint64_t nowhere = VA_USER + 0x10000000ULL;           // would need new PD + PT
    CHECK(!V::map_user_page(&s, nowhere, pages[0], V::USER_PAGE_READ_WRITE | V::UserPageExecute));
    CHECK(!V::map_user_page(&s, nowhere, pages[0], 0x07));
    CHECK(!V::map_user_page(&s, nowhere, pages[0], V::UserPageWrite));          // no read
    CHECK(!V::map_user_page(&s, nowhere, pages[0], V::UserPageExecute));        // no read
    CHECK(!V::map_user_page(&s, nowhere, pages[0], 0));
    CHECK(!V::map_user_page(&s, nowhere, pages[0], 0x81));
    CHECK(!V::map_user_page(&s, nowhere, pages[0], 0xFF));
    CHECK(!V::map_user_page(&s, VA_USER + 6 * PAGE, pages[0], V::USER_PAGE_READ_WRITE | V::UserPageExecute));
    CHECK(avail() == free_now);
    CHECK(unchanged(s.root_physical_address, root_snapshot));
    CHECK(!walk_pte(s.root_physical_address, nowhere));         // no tables were created
    CHECK(!leaf_present(s.root_physical_address, VA_USER + 6 * PAGE));

    // Duplicate user mappings fail and leave the PTE and tables untouched.
    const uint64_t* dup_pte = walk_pte(s.root_physical_address, VA_USER);
    const uint64_t dup_value = dup_pte ? *dup_pte : 0;
    CHECK(!V::map_user_page(&s, VA_USER, pages[4], V::USER_PAGE_READ));
    CHECK(dup_pte && *dup_pte == dup_value);
    CHECK(avail() == free_now);

    // User mappings never reach into a shared kernel subtree.
    const uint64_t shared_pdpt_entry = table(clone_root_pdpt(s))[5];
    CHECK((shared_pdpt_entry & (P | OWNED)) == P);
    CHECK(!V::map_user_page(&s, 5 * GIB, pages[0], V::USER_PAGE_READ_WRITE));
    CHECK(table(clone_root_pdpt(s))[5] == shared_pdpt_entry);
    CHECK(!(table(clone_root_pdpt(s))[5] & US));
    CHECK(unchanged(k.pd5, k.pd5_before));
    CHECK(avail() == free_now);

    // user_range_writable validates the active tables only (no dereference).
    CHECK(!V::user_range_writable(VA_USER, 1));                 // kernel root active: no user pages
    CHECK(V::activate_address_space(&s));
    CHECK(V::user_range_writable(VA_USER, 0));                  // empty range
    CHECK(V::user_range_writable(VA_USER, PAGE));
    CHECK(V::user_range_writable(VA_USER + 0xFF0, 0x20));       // RW -> RW
    CHECK(!V::user_range_writable(VA_USER + 0x1FF0, 0x20));     // RW -> RX
    CHECK(!V::user_range_writable(VA_USER + 2 * PAGE, 1));      // RX
    CHECK(!V::user_range_writable(VA_USER + 3 * PAGE, 1));      // R
    CHECK(V::user_range_writable(VA_USER + 4 * PAGE, PAGE));
    CHECK(!V::user_range_writable(VA_USER + 4 * PAGE + 0xFF0, 0x20));   // runs into unmapped
    CHECK(!V::user_range_writable(VA_USER + 5 * PAGE, 1));
    CHECK(!V::user_range_writable(UINT64_MAX - 0x10, 0x100));   // wraps
    CHECK(!V::user_range_writable(0x10000, 8));                 // kernel identity map
    CHECK(!V::user_range_writable(0x8000000000ULL, 8));         // outside the user window

    // user_range_readable uses the same page walk without the write bit, so it
    // accepts exactly the ranges copy_from_user may read, and nothing else.
    CHECK(V::user_range_readable(VA_USER, 0));                   // empty range
    CHECK(V::user_range_readable(VA_USER, PAGE));
    CHECK(V::user_range_readable(VA_USER + 0xFF0, 0x20));        // RW -> RW
    CHECK(V::user_range_readable(VA_USER + 0x1FF0, 0x20));       // RW -> RX: readable
    CHECK(V::user_range_readable(VA_USER + 2 * PAGE, 1));        // RX
    CHECK(V::user_range_readable(VA_USER + 3 * PAGE, PAGE));     // R
    CHECK(V::user_range_readable(VA_USER, 5 * PAGE));            // pages 0..4 all mapped
    CHECK(!V::user_range_readable(VA_USER, 5 * PAGE + 1));       // one byte into unmapped page 5
    CHECK(!V::user_range_readable(VA_USER + 4 * PAGE + 0xFF0, 0x20));   // runs into unmapped
    CHECK(!V::user_range_readable(VA_USER + 5 * PAGE, 1));       // unmapped
    CHECK(!V::user_range_readable(UINT64_MAX - 0x10, 0x100));    // wraps
    CHECK(!V::user_range_readable(UINT64_MAX, 2));               // wraps by one byte
    CHECK(!V::user_range_readable(0, 1));                        // null
    CHECK(!V::user_range_readable(0x10000, 8));                  // kernel identity map
    CHECK(!V::user_range_readable(0x8000000000ULL, 8));          // outside the user window
    // Readable must be a superset of writable on the same range.
    CHECK(V::user_range_readable(VA_USER + 4 * PAGE, PAGE) &&
          V::user_range_writable(VA_USER + 4 * PAGE, PAGE));
    CHECK(V::user_range_readable(VA_USER + 3 * PAGE, 1) &&
          !V::user_range_writable(VA_USER + 3 * PAGE, 1));       // read-only page

    // copy_to_user/copy_from_user: only rejected paths, which stop during
    // validation and never touch the (fake) user addresses.
    uint8_t scratch[16] = {};
    CHECK(V::copy_from_user(scratch, VA_USER, 0));
    CHECK(V::copy_to_user(VA_USER, scratch, 0));
    CHECK(!V::copy_from_user(scratch, VA_USER + 5 * PAGE, 8));          // unmapped
    CHECK(!V::copy_to_user(VA_USER + 5 * PAGE, scratch, 8));
    CHECK(!V::copy_to_user(VA_USER + 2 * PAGE, scratch, 8));            // RX page: not writable
    CHECK(!V::copy_from_user(scratch, 0x10000, 8));                     // kernel-only identity
    CHECK(!V::copy_from_user(nullptr, VA_USER, 8));
    CHECK(!V::copy_to_user(VA_USER, nullptr, 8));
    CHECK(!V::copy_from_user(scratch, UINT64_MAX - 4, 8));              // overflow

    // Unmapping reclaims the owned PD/PT and clears user translations.
    const V::AddressSpace original{k.root};
    CHECK(V::activate_address_space(&original));
    CHECK(!V::user_range_writable(VA_USER, 1));
    CHECK(!V::user_range_readable(VA_USER, 1));                 // kernel root active again
    CHECK(!V::unmap_user_page(&s, VA_USER + 5 * PAGE));         // never mapped
    CHECK(!V::unmap_user_page(&s, VA_USER + 0x100000));         // tables absent for that PT
    for (unsigned i = 0; i < 5; ++i)
    {
        CHECK(V::unmap_user_page(&s, VA_USER + i * PAGE));
        CHECK(!V::translate_in_address_space(&s, VA_USER + i * PAGE, &pa));
        CHECK(!V::unmap_user_page(&s, VA_USER + i * PAGE));
    }
    CHECK(avail() == after_pages);                              // PD + PT reclaimed
    CHECK(table(clone_root_pdpt(s))[256] == 0);

    CHECK(V::destroy_address_space(&s));
    for (uint64_t page : pages) CHECK(Memory::Physical::free_page(page));
    CHECK(avail() == before);
    (void)with_space;
    finish_case(k);
}

static void test_clone_shares_kernel_tables_without_owning_them()
{
    Kernel k = boot_kernel(true);
    const uint64_t data = take();
    const uint64_t data2 = take();
    uint64_t pa = 0;

    // Kernel-owned tables exist before the clone: PD+PT under kernel PDPT[256]
    // and a whole PDPT/PD/PT chain under PML4[1].
    CHECK(V::map_page(VA_USER, data, true));
    CHECK(V::map_page(VA_PML4_1, data2, true));
    CHECK((table(k.pdpt)[256] & OWNED) != 0);
    CHECK((table(k.root)[1] & OWNED) != 0);
    const uint64_t pte_before = *walk_pte(k.root, VA_USER);
    const uint64_t before = avail();

    V::AddressSpace c{};
    CHECK(V::create_address_space(&c));
    CHECK(avail() == before - 2);
    const uint64_t* clone_root = table(c.root_physical_address);
    const uint64_t* clone_pdpt = table(clone_root_pdpt(c));
    // Copied entries point at the same kernel tables but are marked shared,
    // so destroying the clone can never free them.
    CHECK((clone_pdpt[256] & MASK) == (table(k.pdpt)[256] & MASK));
    CHECK(!(clone_pdpt[256] & (OWNED | US)));
    CHECK((clone_root[1] & MASK) == (table(k.root)[1] & MASK));
    CHECK(!(clone_root[1] & (OWNED | US)));
    CHECK(V::translate_in_address_space(&c, VA_USER + 0x10, &pa) && pa == data + 0x10);

    // The shared subtree is neither made user-accessible nor editable.
    const uint64_t p = take();
    CHECK(!V::map_user_page(&c, VA_USER, p, V::USER_PAGE_READ_WRITE));
    CHECK(!V::map_user_page(&c, VA_USER + PAGE, p, V::USER_PAGE_READ_WRITE));
    CHECK(!V::unmap_user_page(&c, VA_USER));               // supervisor PTE is not a user page
    CHECK(!V::translate_user_in_address_space(&c, VA_USER, &pa));
    CHECK(*walk_pte(k.root, VA_USER) == pte_before);
    CHECK(!(clone_pdpt[256] & US));
    CHECK(Memory::Physical::free_page(p));

    // Destroying the clone returns only its own two pages.
    CHECK(V::destroy_address_space(&c));
    CHECK(avail() == before);
    CHECK(V::translate(VA_USER, &pa) && pa == data);
    CHECK(V::translate(VA_PML4_1, &pa) && pa == data2);
    CHECK(*walk_pte(k.root, VA_USER) == pte_before);

    CHECK(V::unmap_page(VA_USER));
    CHECK(V::unmap_page(VA_PML4_1));
    CHECK(Memory::Physical::free_page(data));
    CHECK(Memory::Physical::free_page(data2));
    finish_case(k);
}

static void test_user_mapping_requires_nx()
{
    Kernel k = boot_kernel(false);                              // NX not active, paging is
    const uint64_t before = avail();
    uint64_t pa = 0;
    const uint64_t data = take();
    CHECK(V::map_page(VA_PML4_1, data, true));                  // kernel mappings still work
    CHECK(V::translate(VA_PML4_1, &pa) && pa == data);
    CHECK(V::unmap_page(VA_PML4_1));

    V::AddressSpace s{};
    CHECK(V::create_address_space(&s));
    const uint64_t with_space = avail();
    CHECK(!V::map_user_page(&s, VA_USER, data, V::USER_PAGE_READ_WRITE));
    CHECK(!V::map_user_page(&s, VA_USER, data, V::USER_PAGE_READ_EXECUTE));
    CHECK(!V::map_user_page(&s, VA_USER, data, V::USER_PAGE_READ));
    CHECK(avail() == with_space);
    CHECK(!walk_pte(s.root_physical_address, VA_USER));
    CHECK(V::destroy_address_space(&s));
    CHECK(Memory::Physical::free_page(data));
    CHECK(avail() == before);
    finish_case(k);
}

static void test_allocation_exhaustion_and_rollback()
{
    Kernel k = boot_kernel(true);
    const uint64_t data = take();
    const uint64_t before = avail();
    uint64_t pa = 0;
    const std::vector<uint64_t> root_before = snapshot(k.root);

    // A map into an empty PML4 slot needs three tables; with fewer it fails
    // and every table it did allocate is returned and unlinked.
    for (uint64_t keep = 0; keep < 3; ++keep)
    {
        std::vector<uint64_t> taken = squeeze(keep);
        CHECK(!V::map_page(VA_PML4_1, data, true));
        CHECK(avail() == keep);
        CHECK(unchanged(k.root, root_before));
        CHECK(!V::translate(VA_PML4_1, &pa));
        give_back(taken);
        CHECK(avail() == before);
    }
    {
        std::vector<uint64_t> taken = squeeze(3);               // exactly enough
        CHECK(V::map_page(VA_PML4_1, data, true));
        CHECK(avail() == 0);
        CHECK(V::translate(VA_PML4_1, &pa) && pa == data);

        // Existing tables: a second page in the same PT needs no allocation.
        CHECK(V::map_page(VA_PML4_1 + PAGE, data, true));
        CHECK(V::unmap_page(VA_PML4_1 + PAGE));
        CHECK(avail() == 0);
        CHECK(V::unmap_page(VA_PML4_1));
        CHECK(avail() == 3);
        give_back(taken);
        CHECK(avail() == before);
    }

    // Partial rollback: with the first mapping in place, a new PD+PT or a new
    // PT alone fails cleanly and the first mapping survives.
    CHECK(V::map_page(VA_PML4_1, data, true));
    const uint64_t with_first = avail();
    const uint64_t pdpt3 = table(k.root)[1] & MASK;
    const std::vector<uint64_t> pdpt3_before = snapshot(pdpt3);
    {
        std::vector<uint64_t> taken = squeeze(1);               // needs PD + PT = 2
        CHECK(!V::map_page(VA_PML4_1 + GIB, data, true));
        CHECK(avail() == 1);
        CHECK(unchanged(pdpt3, pdpt3_before));
        give_back(taken);
    }
    {
        std::vector<uint64_t> taken = squeeze(0);               // needs one PT
        CHECK(!V::map_page(VA_PML4_1 + MIB2, data, true));
        CHECK(avail() == 0);
        CHECK(unchanged(pdpt3, pdpt3_before));
        const uint64_t pd3 = table(pdpt3)[0] & MASK;
        CHECK(table(pd3)[1] == 0);
        give_back(taken);
    }
    CHECK(avail() == with_first);
    CHECK(V::translate(VA_PML4_1, &pa) && pa == data);
    CHECK(V::unmap_page(VA_PML4_1));
    CHECK(avail() == before);
    CHECK(unchanged(k.root, root_before));

    // Address-space creation: one page is not enough; nothing is leaked.
    {
        std::vector<uint64_t> taken = squeeze(0);
        V::AddressSpace s{0xDEAD000};
        CHECK(!V::create_address_space(&s) && s.root_physical_address == 0);
        CHECK(avail() == 0);
        give_back(taken);
    }
    {
        std::vector<uint64_t> taken = squeeze(1);
        V::AddressSpace s{};
        CHECK(!V::create_address_space(&s) && s.root_physical_address == 0);
        CHECK(avail() == 1);                                    // the root page was returned
        give_back(taken);
    }
    CHECK(avail() == before);

    // User mapping rollback inside a clone.
    V::AddressSpace s{};
    CHECK(V::create_address_space(&s));
    const uint64_t with_space = avail();
    const std::vector<uint64_t> user_root = snapshot(s.root_physical_address);
    const uint64_t user_pdpt = table(s.root_physical_address)[0] & MASK;
    const std::vector<uint64_t> user_pdpt_before = snapshot(user_pdpt);
    {
        std::vector<uint64_t> taken = squeeze(1);               // PD + PT needed
        CHECK(!V::map_user_page(&s, VA_USER, data, V::USER_PAGE_READ_WRITE));
        CHECK(avail() == 1);
        CHECK(unchanged(s.root_physical_address, user_root));
        CHECK(unchanged(user_pdpt, user_pdpt_before));
        give_back(taken);
    }
    {
        std::vector<uint64_t> taken = squeeze(2);
        CHECK(V::map_user_page(&s, VA_USER, data, V::USER_PAGE_READ_WRITE));
        CHECK(avail() == 0);
        // Same PT: no allocation; a different PT in the same PD: allocation fails.
        CHECK(V::map_user_page(&s, VA_USER + PAGE, data, V::USER_PAGE_READ));
        CHECK(!V::map_user_page(&s, VA_USER + MIB2, data, V::USER_PAGE_READ));
        const uint64_t user_pd = table(user_pdpt)[256] & MASK;
        CHECK(table(user_pd)[1] == 0);
        CHECK(V::translate_user_in_address_space(&s, VA_USER, &pa) && pa == data);
        CHECK(V::unmap_user_page(&s, VA_USER + PAGE));
        CHECK(V::unmap_user_page(&s, VA_USER));
        CHECK(avail() == 2);
        give_back(taken);
    }
    CHECK(avail() == with_space);
    CHECK(table(user_pdpt)[256] == 0);
    CHECK(V::destroy_address_space(&s));
    CHECK(Memory::Physical::free_page(data));
    CHECK(avail() == before + 1);
    finish_case(k);
}

static void test_low_user_large_page_split_and_isolation()
{
    Kernel k = boot_kernel(true);
    const uint64_t before = avail();
    const uint64_t low_base = 0x400000ULL;
    const uint64_t low_end_test = 0x3FFFF000ULL;
    uint64_t pa = 0;

    V::AddressSpace a{};
    V::AddressSpace b{};
    CHECK(V::create_address_space(&a));
    CHECK(V::create_address_space(&b));

    const uint64_t code_a = take();
    const uint64_t data_a = take();
    const uint64_t code_b = take();
    const uint64_t high_a = take();
    const uint64_t after_pages = avail();

    // Null and kernel guard [0, 0x400000) and [1 GiB, 4 GiB) must be rejected
    // cleanly without touching tables or leaking pages.
    CHECK(!V::map_user_page(&a, 0, code_a, V::USER_PAGE_READ));
    CHECK(!V::map_user_page(&a, PAGE, code_a, V::USER_PAGE_READ));
    CHECK(!V::map_user_page(&a, 0x10000ULL, code_a, V::USER_PAGE_READ));
    CHECK(!V::map_user_page(&a, 0x100000ULL, code_a, V::USER_PAGE_READ));
    CHECK(!V::map_user_page(&a, 0x3FF000ULL, code_a, V::USER_PAGE_READ));
    CHECK(!V::map_user_page(&a, GIB, code_a, V::USER_PAGE_READ_WRITE));
    CHECK(!V::map_user_page(&a, 0x80000000ULL, code_a, V::USER_PAGE_READ_WRITE));
    CHECK(!V::map_user_page(&a, 0xFFFFF000ULL, code_a, V::USER_PAGE_READ_WRITE));
    CHECK(avail() == after_pages);
    CHECK(unchanged(k.pdpt, k.pdpt_before));
    CHECK(unchanged(k.pd0, k.pd0_before));

    // Mapping at 0x400000 splits cloned PD (1 page) + PT for pd0[2] (1 page).
    CHECK(V::map_user_page(&a, low_base, code_a, V::USER_PAGE_READ_EXECUTE));
    CHECK(avail() == after_pages - 2);
    // Mapping a second page inside the same 2 MiB block allocates 0 tables.
    CHECK(V::map_user_page(&a, low_base + PAGE, data_a, V::USER_PAGE_READ_WRITE));
    CHECK(avail() == after_pages - 2);
    // Mapping near top of safe <1 GiB window (pd0[511]) allocates 1 PT.
    CHECK(V::map_user_page(&a, low_end_test, high_a, V::USER_PAGE_READ));
    CHECK(avail() == after_pages - 3);

    // Shared kernel tables must remain byte-for-byte untouched and supervisor-only.
    CHECK(unchanged(k.pdpt, k.pdpt_before));
    CHECK(unchanged(k.pd0, k.pd0_before));
    CHECK((table(k.pd0)[2] & (P | PS | US)) == (P | PS));
    CHECK(!V::translate_user_in_address_space(&a, 0x10000ULL, &pa));
    CHECK(!V::translate_user_in_address_space(&a, 0x200000ULL, &pa));
    // Unclaimed 4 KiB sibling in split pd0[2] remains supervisor identity map,
    // NOT user-accessible.
    CHECK(!V::translate_user_in_address_space(&a, low_base + 2 * PAGE, &pa));
    CHECK(V::translate_in_address_space(&a, low_base + 2 * PAGE, &pa) &&
          pa == low_base + 2 * PAGE);
    const uint64_t* sibling_pte = walk_pte(a.root_physical_address, low_base + 2 * PAGE);
    CHECK(sibling_pte && (*sibling_pte & (P | W | US)) == (P | W));
    CHECK(!V::unmap_user_page(&a, low_base + 2 * PAGE));

    // Verify user PTE permissions, translation, and W^X / duplicate rejection.
    const uint64_t* pte0 = walk_pte(a.root_physical_address, low_base);
    const uint64_t* pte1 = walk_pte(a.root_physical_address, low_base + PAGE);
    CHECK(pte0 && (*pte0 & MASK) == code_a &&
          (*pte0 & (P | W | US | NX)) == (P | US));
    CHECK(pte1 && (*pte1 & MASK) == data_a &&
          (*pte1 & (P | W | US | NX)) == (P | W | US | NX));
    V::UserPagePermissions perm = 0;
    CHECK(V::user_page_permissions_in_address_space(&a, low_base, &perm) &&
          perm == V::USER_PAGE_READ_EXECUTE);
    CHECK(V::user_page_permissions_in_address_space(&a, low_base + PAGE, &perm) &&
          perm == V::USER_PAGE_READ_WRITE);
    CHECK(!V::user_page_permissions_in_address_space(&a, low_base + 2 * PAGE, &perm));
    CHECK(!V::map_user_page(&a, low_base, code_b, V::USER_PAGE_READ)); // duplicate user page
    CHECK(V::translate_user_in_address_space(&a, low_base + 0x42, &pa) &&
          pa == code_a + 0x42);
    CHECK(V::translate_user_in_address_space(&a, low_base + PAGE, &pa, true) &&
          pa == data_a);
    CHECK(!V::translate_user_in_address_space(&a, low_base, &pa, true));

    // Unclaimed PDE pd0[0..1] in clone a remains supervisor-only 2 MiB leaf.
    const uint64_t a_pd = table(clone_root_pdpt(a))[0] & MASK;
    CHECK((table(a_pd)[0] & (P | PS | US | OWNED)) == (P | PS));
    CHECK((table(a_pd)[1] & (P | PS | US | OWNED)) == (P | PS));
    CHECK((table(a_pd)[2] & (P | W | US | OWNED)) == (P | W | US | OWNED));

    // Process isolation: clone b maps the exact same VA 0x400000 independently,
    // while active kernel root still translates 0x400000 -> 0x400000 supervisor.
    CHECK(V::map_user_page(&b, low_base, code_b, V::USER_PAGE_READ_EXECUTE));
    CHECK(V::translate_user_in_address_space(&b, low_base, &pa) && pa == code_b);
    CHECK(V::translate_user_in_address_space(&a, low_base, &pa) && pa == code_a);
    CHECK(V::translate(low_base, &pa) && pa == low_base);
    CHECK(V::activate_address_space(&a));
    CHECK(V::user_range_readable(low_base, 2 * PAGE));
    CHECK(!V::user_range_readable(low_base, 3 * PAGE));
    CHECK(V::user_range_writable(low_base + PAGE, PAGE));
    CHECK(!V::user_range_writable(low_base, PAGE));
    CHECK(!V::user_range_readable(0x3FF000ULL, PAGE));
    const V::AddressSpace original_k{k.root};
    CHECK(V::activate_address_space(&original_k));

    // Unmapping every user page in a restores split PT -> 2 MiB leaf and PD -> shared PD.
    CHECK(V::unmap_user_page(&a, low_base));
    CHECK(V::unmap_user_page(&a, low_base + PAGE));
    CHECK((table(a_pd)[2] & (P | PS | US | OWNED)) == (P | PS));
    CHECK(V::unmap_user_page(&a, low_end_test));
    CHECK(table(clone_root_pdpt(a))[0] == k.pdpt_before[0]);
    CHECK(avail() == after_pages - 2); // only clone b holds PD + PT

    // OOM rollback during low-address split (needs PD + PT = 2 pages on clean clone).
    {
        CHECK(V::destroy_address_space(&a));
        CHECK(V::create_address_space(&a));
        const std::vector<uint64_t> a_pdpt_before = snapshot(clone_root_pdpt(a));
        {
            std::vector<uint64_t> taken = squeeze(0);
            CHECK(!V::map_user_page(&a, low_base, code_a, V::USER_PAGE_READ_EXECUTE));
            CHECK(avail() == 0);
            CHECK(unchanged(clone_root_pdpt(a), a_pdpt_before));
            give_back(taken);
        }
        {
            std::vector<uint64_t> taken = squeeze(1); // enough for PD, not PT
            CHECK(!V::map_user_page(&a, low_base, code_a, V::USER_PAGE_READ_EXECUTE));
            CHECK(avail() == 1);
            CHECK(unchanged(clone_root_pdpt(a), a_pdpt_before));
            give_back(taken);
        }
    }

    // destroy_address_space frees b's owned PD+PT cleanly without freeing shared leaves.
    CHECK(V::destroy_address_space(&a));
    CHECK(V::destroy_address_space(&b));
    CHECK(avail() == before - 4);
    CHECK(Memory::Physical::free_page(code_a));
    CHECK(Memory::Physical::free_page(data_a));
    CHECK(Memory::Physical::free_page(code_b));
    CHECK(Memory::Physical::free_page(high_a));
    CHECK(avail() == before);
    finish_case(k);
}

static void test_low_user_hardening_tlb_reserved_and_direct_map()
{
    // 1. Inactive vs active CR3 INVLPG behavior when splitting/coalescing low
    // 2 MiB leaves, plus cloning/isolation of supervisor PML4[510] & PML4[511].
    {
        Kernel k = boot_kernel(true);
        const uint64_t high_pdpt = take();
        for (uint64_t g = 0; g < 4; ++g)
            table(high_pdpt)[g] = table(k.pdpt)[g];
        table(k.root)[510] = high_pdpt | P | W | OWNED;
        table(k.root)[511] = k.pdpt | P | W;
        const std::vector<uint64_t> high_pdpt_before = snapshot(high_pdpt);
        const uint64_t before = avail();

        V::AddressSpace s{};
        CHECK(V::create_address_space(&s));
        const uint64_t* s_root = table(s.root_physical_address);
        CHECK((s_root[510] & MASK) == high_pdpt);
        CHECK(!(s_root[510] & (OWNED | US)));
        CHECK((s_root[511] & MASK) == k.pdpt);
        CHECK(!(s_root[511] & (OWNED | US)));

        const uint64_t code = take();
        const uint64_t data = take();
        // Direct-map & higher-half slots cannot be mapped or queried as user pages.
        CHECK(!V::map_user_page(&s, 0xFFFFFF0000100000ULL, code, V::USER_PAGE_READ_WRITE));
        CHECK(!V::map_user_page(&s, 0xFFFFFFFF80100000ULL, code, V::USER_PAGE_READ_WRITE));
        uint64_t pa = 0;
        CHECK(!V::translate_user_in_address_space(&s, 0xFFFFFF0000100000ULL, &pa));
        V::UserPagePermissions perms = 0;
        CHECK(!V::user_page_permissions_in_address_space(&s, 0xFFFFFF0000100000ULL, &perms));

        // Inactive CR3 map/unmap collapsing PT -> 2M and PD -> orig_pdpt0 must emit 0 invlpgs.
        const unsigned invlpg_inactive = HT::hardware.invlpg_count;
        CHECK(V::map_user_page(&s, 0x400000ULL, code, V::USER_PAGE_READ_EXECUTE));
        CHECK(V::unmap_user_page(&s, 0x400000ULL));
        CHECK(HT::hardware.invlpg_count == invlpg_inactive);

        // Active CR3 map/unmap must invalidate the virtual address, never a low PA.
        CHECK(V::map_user_page(&s, 0x400000ULL, code, V::USER_PAGE_READ_EXECUTE));
        CHECK(V::activate_address_space(&s));
        const unsigned invlpg_active = HT::hardware.invlpg_count;
        CHECK(V::map_user_page(&s, 0x401000ULL, data, V::USER_PAGE_READ_WRITE));
        CHECK(HT::hardware.invlpg_count == invlpg_active + 1 &&
              HT::hardware.last_invlpg == 0x401000ULL);
        CHECK(V::unmap_user_page(&s, 0x400000ULL));
        CHECK(HT::hardware.invlpg_count == invlpg_active + 2 &&
              HT::hardware.last_invlpg == 0x400000ULL);
        const unsigned invlpg_before_collapse = HT::hardware.invlpg_count;
        CHECK(V::unmap_user_page(&s, 0x401000ULL));
        CHECK(HT::hardware.invlpg_count >= invlpg_before_collapse + 1 &&
              HT::hardware.last_invlpg == 0x401000ULL);
        CHECK(table(clone_root_pdpt(s))[0] == k.pdpt_before[0]);

        const V::AddressSpace original_k{k.root};
        CHECK(V::activate_address_space(&original_k));
        CHECK(Memory::Physical::free_page(code));
        CHECK(Memory::Physical::free_page(data));
        CHECK(V::destroy_address_space(&s));
        CHECK(avail() == before);
        CHECK(unchanged(high_pdpt, high_pdpt_before));
        CHECK(Memory::Physical::free_page(high_pdpt));
        finish_case(k);
    }

    // 2. Direct map_user_page defense-in-depth rejects < 1 GiB reserved/MMIO/RSDP pages.
    {
        begin_case();
        boot.kernel_base = 0x410000ULL;
        boot.kernel_size = PAGE;
        boot.framebuffer.base = 0x420000ULL;
        boot.framebuffer.size = PAGE;
        boot.rsdp = 0x430000ULL;
        HeartOSMemoryMap* map = reinterpret_cast<HeartOSMemoryMap*>(
            Memory::phys_to_ptr(MAP_ADDRESS));
        map[0] = {7, 0, FIRST_MANAGED, 0, (0x440000ULL - FIRST_MANAGED) / PAGE, 0};
        map[1] = {11, 0, 0x440000ULL, 0, 2, 0}; // EfiMemoryMappedIO
        map[2] = {7, 0, 0x442000ULL, 0, (RAM_BYTES - 0x442000ULL) / PAGE, 0};
        boot.memory_map_size = 3 * sizeof(HeartOSMemoryMap);
        CHECK(Memory::Physical::initialize(&boot));

        Kernel k = make_tables();
        set_cpu(true, 0x500);
        HT::hardware.cr3 = k.root;
        CHECK(V::initialize());

        V::AddressSpace s{};
        CHECK(V::create_address_space(&s));
        const uint64_t frame = take();
        const uint64_t before = avail();
        const std::vector<uint64_t> pdpt_before = snapshot(clone_root_pdpt(s));
        CHECK(!V::map_user_page(&s, 0x410000ULL, frame, V::USER_PAGE_READ_WRITE));
        CHECK(!V::map_user_page(&s, 0x420000ULL, frame, V::USER_PAGE_READ_WRITE));
        CHECK(!V::map_user_page(&s, 0x430000ULL, frame, V::USER_PAGE_READ_WRITE));
        CHECK(!V::map_user_page(&s, 0x440000ULL, frame, V::USER_PAGE_READ_WRITE));
        CHECK(avail() == before);
        CHECK(unchanged(clone_root_pdpt(s), pdpt_before));

        CHECK(Memory::Physical::free_page(frame));
        CHECK(V::destroy_address_space(&s));
        CHECK(unchanged(k.pdpt, k.pdpt_before));
        CHECK(unchanged(k.pd0, k.pd0_before));
        CHECK(unchanged(k.pd5, k.pd5_before));
        CHECK(Memory::Physical::free_page(k.root));
        CHECK(Memory::Physical::free_page(k.pdpt));
        CHECK(Memory::Physical::free_page(k.pd0));
        CHECK(Memory::Physical::free_page(k.pd5));
        CHECK(avail() == TOTAL_PAGES - 4);
    }

    // 3. Splitting & coalescing when firmware maps [0, 1 GiB) as a 1 GiB leaf.
    {
        begin_case();
        const uint64_t root = take();
        const uint64_t pdpt = take();
        table(root)[0] = pdpt | P | W;
        table(pdpt)[0] = 0x0ULL | P | W | PS; // 1 GiB leaf at pdpt[0]
        const std::vector<uint64_t> pdpt_before = snapshot(pdpt);

        set_cpu(true, 0x500);
        HT::hardware.cr3 = root;
        CHECK(V::initialize());

        V::AddressSpace s{};
        CHECK(V::create_address_space(&s));
        const uint64_t code = take();
        const uint64_t before = avail();

        CHECK(V::map_user_page(&s, 0x400000ULL, code, V::USER_PAGE_READ_EXECUTE));
        CHECK(avail() == before - 2); // cloned pd + split pt for 2 MiB block
        uint64_t pa = 0;
        CHECK(V::translate_user_in_address_space(&s, 0x400000ULL, &pa) && pa == code);
        CHECK(!V::translate_user_in_address_space(&s, 0x401000ULL, &pa));
        CHECK(V::translate_in_address_space(&s, 0x401000ULL, &pa) && pa == 0x401000ULL);
        CHECK(V::translate_in_address_space(&s, 0x10000ULL, &pa) && pa == 0x10000ULL);

        CHECK(V::unmap_user_page(&s, 0x400000ULL));
        CHECK(avail() == before);
        CHECK(table(clone_root_pdpt(s))[0] == pdpt_before[0]);

        CHECK(V::destroy_address_space(&s));
        CHECK(Memory::Physical::free_page(code));
        CHECK(unchanged(pdpt, pdpt_before));
        CHECK(Memory::Physical::free_page(root));
        CHECK(Memory::Physical::free_page(pdpt));
        CHECK(avail() == TOTAL_PAGES);
    }
}

static void test_real_self_tests_on_simulated_ram()
{
    // The kernel's own boot self-tests run against the simulated root. The
    // hardware-aliasing step of user_mapping_self_test is compiled out of
    // host builds because it dereferences the fake user VA.
    Kernel k = boot_kernel(true);
    const uint64_t before = avail();
    CHECK(V::address_space_self_test());
    CHECK(avail() == before);
    CHECK(V::active_root() == k.root);
    CHECK(V::user_mapping_self_test());
    CHECK(avail() == before);
    CHECK(V::active_root() == k.root);
    finish_case(k);
}

int main()
{
    std::vector<uint8_t> backing(RAM_BYTES + PAGE);
    const uintptr_t raw = reinterpret_cast<uintptr_t>(backing.data());
    uint8_t* const ram = reinterpret_cast<uint8_t*>((raw + PAGE - 1) &
                                                    ~uintptr_t(PAGE - 1));
    Memory::host_phys_base = ram;

    test_initialize_and_nx_failsafe();
    test_alignment_canonical_range_rejection();
    test_map_translate_unmap_and_reclaim();
    test_preserve_large_leaves();
    test_clone_activate_destroy_and_isolation();
    test_user_permissions_wx_and_page_table_validation();
    test_clone_shares_kernel_tables_without_owning_them();
    test_user_mapping_requires_nx();
    test_allocation_exhaustion_and_rollback();
    test_low_user_large_page_split_and_isolation();
    test_low_user_hardening_tlb_reserved_and_direct_map();
    test_real_self_tests_on_simulated_ram();

    Memory::host_phys_base = nullptr;
    if (failures != 0)
    {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    std::puts("PASS: real virtual.cpp page-table routines on simulated RAM");
    return 0;
}
