// Host stress and fault tests for the physical page allocator and kernel heap.
//
// RAM is simulated by a page-aligned buffer (Memory::host_phys_base), so the
// real physical.cpp and heap.cpp run unmodified apart from the address
// translation hooks in phys_access.hpp. The host IrqGuard counts critical
// sections instead of touching RFLAGS; the tests check every guarded entry
// point enters and leaves one in balance. Page-table code (virtual.cpp) needs
// real paging hardware and is covered by the boot self-tests instead.
#include "kernel/memory/critical_section.hpp"
#include "kernel/memory/heap.hpp"
#include "kernel/memory/phys_access.hpp"
#include "kernel/memory/physical.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <vector>

namespace
{
    constexpr uint64_t RAM_BYTES = 16ULL * 1024 * 1024;
    constexpr uint64_t PAGE = Memory::Physical::PAGE_SIZE;
    constexpr uint64_t FIRST_MANAGED = 0x100000;
    constexpr uint64_t KERNEL_BASE = 0x200000;
    constexpr uint64_t KERNEL_SIZE = 0x10000;                 // 16 reserved pages
    constexpr uint64_t MAP_ADDRESS = 0x2000;                  // inside simulated RAM
    constexpr uint64_t LOADER_BASE = 0x800000;                // EfiLoaderData hole
    constexpr uint64_t LOADER_PAGES = 16;
    constexpr uint64_t MAP_DESCRIPTORS = 4;
    constexpr uint64_t EXPECTED_TOTAL =
        (RAM_BYTES - FIRST_MANAGED) / PAGE - LOADER_PAGES - KERNEL_SIZE / PAGE;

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

    struct Rng
    {
        uint64_t state = 0x9E3779B97F4A7C15ULL;
        uint64_t next()
        {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            return state;
        }
        uint64_t below(uint64_t n) { return next() % n; }
    };

    HeartOSBootInfo boot{};

    void build_boot_info(bool with_map)
    {
        std::memset(&boot, 0, sizeof(boot));
        boot.magic = HEARTOS_BOOT_MAGIC;
        boot.version = HEARTOS_BOOT_VERSION;
        boot.size = sizeof(HeartOSBootInfo);
        boot.boot_protocol = HEARTOS_BOOT_PROTOCOL_UEFI;
        boot.kernel_base = KERNEL_BASE;
        boot.kernel_size = KERNEL_SIZE;
        boot.memory_map = MAP_ADDRESS;
        boot.memory_map_descriptor_size = sizeof(HeartOSMemoryMap);
        boot.memory_map_descriptor_version = 1;
        boot.memory_map_size = with_map ? MAP_DESCRIPTORS * sizeof(HeartOSMemoryMap) : 0;
        HeartOSMemoryMap* map = reinterpret_cast<HeartOSMemoryMap*>(
            Memory::phys_to_ptr(MAP_ADDRESS));
        const uint64_t loader_end = LOADER_BASE + LOADER_PAGES * PAGE;
        map[0] = {7, 0, FIRST_MANAGED, 0, (LOADER_BASE - FIRST_MANAGED) / PAGE, 0};
        map[1] = {2, 0, LOADER_BASE, 0, LOADER_PAGES, 0};          // loader data: never managed
        map[2] = {7, 0, loader_end, 0, (RAM_BYTES - loader_end) / PAGE, 0};
        map[3] = {7, 0, 0x300000000ULL, 0, 4, 0};                 // conventional, not simulated
    }

    uint64_t alloc_all(std::vector<uint64_t>& pages)
    {
        for (;;)
        {
            const uint64_t page = Memory::Physical::allocate_page();
            if (!page)
                break;
            pages.push_back(page);
        }
        return pages.size();
    }
}

static void test_uninitialized_and_bad_boot_info()
{
    CHECK(Memory::Physical::allocate_page() == 0);
    CHECK(!Memory::Physical::free_page(FIRST_MANAGED));
    CHECK(Memory::Physical::available_pages() == 0);
    CHECK(Memory::Physical::total_pages() == 0);
    CHECK(!Memory::Heap::initialize());                     // no pages yet
    CHECK(Memory::Heap::allocate(16) == nullptr);

    CHECK(!Memory::Physical::initialize(nullptr));
    build_boot_info(true);
    boot.magic ^= 1;
    CHECK(!Memory::Physical::initialize(&boot));
    build_boot_info(true);
    boot.boot_protocol = HEARTOS_BOOT_PROTOCOL_BIOS;
    CHECK(!Memory::Physical::initialize(&boot));
    build_boot_info(true);
    boot.memory_map_descriptor_size = 24;                   // smaller than a descriptor
    CHECK(!Memory::Physical::initialize(&boot));
    build_boot_info(true);
    boot.memory_map_size = MAP_DESCRIPTORS * sizeof(HeartOSMemoryMap) + 8; // not a multiple
    CHECK(!Memory::Physical::initialize(&boot));
    build_boot_info(false);                                  // empty map
    CHECK(!Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::allocate_page() == 0);           // failed init leaves it unusable
    CHECK(Memory::host_irq_depth == 0);
}

static void test_physical_exhaustion_and_reuse()
{
    std::memset(Memory::host_phys_base, 0xAA, RAM_BYTES);
    build_boot_info(true);
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::total_pages() == EXPECTED_TOTAL);
    CHECK(Memory::Physical::available_pages() == EXPECTED_TOTAL);

    std::vector<uint64_t> pages;
    CHECK(alloc_all(pages) == EXPECTED_TOTAL);
    CHECK(Memory::Physical::available_pages() == 0);
    CHECK(Memory::Physical::allocate_page() == 0);          // stays exhausted

    std::set<uint64_t> unique(pages.begin(), pages.end());
    CHECK(unique.size() == pages.size());
    bool all_valid = true;
    for (uint64_t page : pages)
    {
        const bool in_reserved = page < KERNEL_BASE + KERNEL_SIZE &&
                                 page + PAGE > KERNEL_BASE;
        const bool in_loader = page < LOADER_BASE + LOADER_PAGES * PAGE &&
                               page + PAGE > LOADER_BASE;
        const bool in_map = page < MAP_ADDRESS + MAP_DESCRIPTORS * sizeof(HeartOSMemoryMap) &&
                            page + PAGE > MAP_ADDRESS;
        all_valid = all_valid && page % PAGE == 0 && page >= FIRST_MANAGED &&
                    page + PAGE <= RAM_BYTES && !in_reserved && !in_map && !in_loader;
        const uint8_t* bytes = Memory::phys_to_ptr(page);
        for (size_t i = 0; i < PAGE && all_valid; ++i)
            all_valid = bytes[i] == 0;                      // pages are returned zeroed
    }
    CHECK(all_valid);

    // Rejections must not change the counters.
    const uint64_t good = pages[pages.size() / 2];
    const uint64_t rejected[] = {
        good + 1,                       // unaligned
        0, 0x1000, FIRST_MANAGED - PAGE,// below the managed range
        KERNEL_BASE,                    // reserved kernel image
        MAP_ADDRESS & ~(PAGE - 1),      // reserved memory map page
        RAM_BYTES + PAGE,               // not in a conventional descriptor
        LOADER_BASE,                    // loader-data descriptor
        0x100000000ULL, 0x300000000ULL, // at/above 4 GiB
        UINT64_MAX & ~(PAGE - 1)};
    for (uint64_t address : rejected)
        CHECK(!Memory::Physical::free_page(address));
    CHECK(Memory::Physical::available_pages() == 0);

    CHECK(Memory::Physical::free_page(good));
    CHECK(!Memory::Physical::free_page(good));              // double free
    CHECK(Memory::Physical::available_pages() == 1);
    CHECK(Memory::Physical::allocate_page() == good);       // reused

    // Free a scattered set (high, low, middle): all come back, lowest first.
    const uint64_t high = *std::max_element(pages.begin(), pages.end());
    const uint64_t low = *std::min_element(pages.begin(), pages.end());
    const uint64_t middle = pages[pages.size() / 3];
    for (uint64_t page : {high, low, middle})
        CHECK(Memory::Physical::free_page(page));
    CHECK(Memory::Physical::allocate_page() == low);
    std::set<uint64_t> rest = {Memory::Physical::allocate_page(),
                               Memory::Physical::allocate_page()};
    CHECK(rest == (std::set<uint64_t>{high, middle}));
    CHECK(Memory::Physical::allocate_page() == 0);

    for (uint64_t page : pages)
        CHECK(Memory::Physical::free_page(page));
    CHECK(Memory::Physical::available_pages() == EXPECTED_TOTAL);
    CHECK(Memory::host_irq_depth == 0);
}

static void test_physical_random_stress()
{
    std::vector<bool> used(RAM_BYTES / PAGE, false);
    std::vector<uint64_t> live;
    Rng rng;
    uint64_t model_free = EXPECTED_TOTAL;
    for (int step = 0; step < 300000; ++step)
    {
        const uint64_t action = rng.below(10);
        if (action < 5 || live.empty())
        {
            const uint64_t page = Memory::Physical::allocate_page();
            if (model_free == 0)
            {
                CHECK(page == 0);
            }
            else
            {
                CHECK(page != 0 && !used[page / PAGE]);
                used[page / PAGE] = true;
                live.push_back(page);
                --model_free;
            }
        }
        else if (action < 9)
        {
            const size_t index = rng.below(live.size());
            const uint64_t page = live[index];
            live[index] = live.back(); live.pop_back();
            CHECK(Memory::Physical::free_page(page));
            used[page / PAGE] = false;
            ++model_free;
        }
        else
        {
            // Invalid frees of random addresses must be refused unless the page is live.
            const uint64_t address = (rng.below(RAM_BYTES / PAGE)) * PAGE;
            const bool legal = address >= FIRST_MANAGED && used[address / PAGE];
            if (!legal)
                CHECK(!Memory::Physical::free_page(address));
        }
        if (Memory::Physical::available_pages() != model_free)
        {
            CHECK(false && "free-page count diverged from the model");
            break;
        }
    }
    for (uint64_t page : live)
        CHECK(Memory::Physical::free_page(page));
    CHECK(Memory::Physical::available_pages() == EXPECTED_TOTAL);
}

static void test_physical_calls_are_guarded()
{
    const unsigned a = Memory::host_irq_entries;
    const uint64_t page = Memory::Physical::allocate_page();
    CHECK(Memory::host_irq_entries > a && Memory::host_irq_depth == 0);
    const unsigned b = Memory::host_irq_entries;
    CHECK(Memory::Physical::free_page(page));
    CHECK(Memory::host_irq_entries > b && Memory::host_irq_depth == 0);
    const unsigned c = Memory::host_irq_entries;
    CHECK(!Memory::Physical::free_page(page));              // failure path also balanced
    CHECK(Memory::host_irq_entries > c && Memory::host_irq_depth == 0);
    const unsigned d = Memory::host_irq_entries;
    build_boot_info(true);
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::host_irq_entries > d && Memory::host_irq_depth == 0);
}

static void test_heap_basics_and_invalid_frees()
{
    CHECK(Memory::Heap::initialize());
    const uint64_t pages_before = Memory::Physical::available_pages();
    CHECK(Memory::Heap::allocate(4033) == nullptr);
    CHECK(Memory::Heap::allocate(SIZE_MAX) == nullptr);
    CHECK(Memory::Heap::live_allocations() == 0);

    std::vector<void*> blocks;
    for (size_t size : {size_t{0}, size_t{1}, size_t{15}, size_t{16}, size_t{17},
                        size_t{100}, size_t{4032}})
    {
        void* block = Memory::Heap::allocate(size);
        CHECK(block != nullptr);
        CHECK(reinterpret_cast<uintptr_t>(block) % 16 == 0);
        if (block)
            std::memset(block, 0x5A, size ? size : 1);
        blocks.push_back(block);
    }
    CHECK(Memory::Heap::live_allocations() == blocks.size());

    // Refused frees: nothing changes.
    uint8_t stack_byte = 0;
    CHECK(Memory::Heap::free(nullptr));                     // free(NULL) is a no-op success
    CHECK(!Memory::Heap::free(&stack_byte));                // foreign pointer, never dereferenced
    CHECK(!Memory::Heap::free(static_cast<uint8_t*>(blocks[3]) + 1));   // interior pointer
    CHECK(!Memory::Heap::free(static_cast<uint8_t*>(blocks[6]) - 32));  // header, not payload
    CHECK(!Memory::Heap::free(Memory::phys_to_ptr(RAM_BYTES - PAGE)));  // page that is no arena
    CHECK(Memory::Heap::live_allocations() == blocks.size());

    for (void* block : blocks)
        CHECK(Memory::Heap::free(block));
    CHECK(!Memory::Heap::free(blocks[0]));                  // double free
    CHECK(Memory::Heap::live_allocations() == 0);
    CHECK(Memory::Physical::available_pages() == pages_before);   // arenas returned
    CHECK(Memory::host_irq_depth == 0);
}

static void test_heap_coalescing()
{
    const uint64_t pages_before = Memory::Physical::available_pages();
    for (int order = 0; order < 6; ++order)
    {
        void* a = Memory::Heap::allocate(1000);
        void* b = Memory::Heap::allocate(1000);
        void* c = Memory::Heap::allocate(1000);
        CHECK(a && b && c);
        void* blocks[3] = {a, b, c};
        static const int perms[6][3] = {{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
        for (int index : perms[order])
            CHECK(Memory::Heap::free(blocks[index]));
        CHECK(Memory::Physical::available_pages() == pages_before);   // fully coalesced arena freed
    }
    // After a middle free, the hole is reusable by an equal-size request, in place.
    void* a = Memory::Heap::allocate(500);
    void* b = Memory::Heap::allocate(500);
    void* c = Memory::Heap::allocate(500);
    CHECK(Memory::Heap::free(b));
    void* again = Memory::Heap::allocate(500);
    CHECK(again == b);
    CHECK(Memory::Heap::free(a) && Memory::Heap::free(again) && Memory::Heap::free(c));
    CHECK(Memory::Heap::live_allocations() == 0);
}

static void test_heap_random_stress_with_pattern_checks()
{
    struct Live { size_t size; uint8_t pattern; };
    std::map<uint8_t*, Live> live;
    Rng rng;
    const uint64_t pages_before = Memory::Physical::available_pages();
    auto verify = [&](uint8_t* block, const Live& info)
    {
        for (size_t i = 0; i < info.size; ++i)
            if (block[i] != info.pattern) return false;
        return true;
    };
    for (int step = 0; step < 60000; ++step)
    {
        if (rng.below(100) < 55 || live.empty())
        {
            const size_t size = 1 + rng.below(rng.below(4) == 0 ? 4032 : 200);
            uint8_t* block = static_cast<uint8_t*>(Memory::Heap::allocate(size));
            if (!block) continue;
            CHECK(live.find(block) == live.end());
            const Live info{size, static_cast<uint8_t>(rng.next() | 1)};
            std::memset(block, info.pattern, size);
            live[block] = info;
        }
        else
        {
            auto it = live.begin();
            std::advance(it, rng.below(live.size()));
            CHECK(verify(it->first, it->second));           // neighbours did not scribble on it
            CHECK(Memory::Heap::free(it->first));
            live.erase(it);
        }
        if (step % 5000 == 0)
            for (auto& entry : live)
                CHECK(verify(entry.first, entry.second));
        CHECK(Memory::Heap::live_allocations() == live.size());
    }
    // Ranges must never overlap.
    uint8_t* previous_end = nullptr;
    for (auto& entry : live)
    {
        CHECK(previous_end == nullptr || entry.first >= previous_end);
        previous_end = entry.first + entry.second.size;
    }
    for (auto& entry : live)
        CHECK(Memory::Heap::free(entry.first));
    CHECK(Memory::Heap::live_allocations() == 0);
    CHECK(Memory::Physical::available_pages() == pages_before);
}

static void test_heap_exhaustion_and_recovery()
{
    const uint64_t pages_before = Memory::Physical::available_pages();
    std::vector<void*> blocks;
    while (void* block = Memory::Heap::allocate(4032))
        blocks.push_back(block);
    CHECK(blocks.size() == pages_before);                   // one arena per full-size block
    CHECK(Memory::Physical::available_pages() == 0);
    CHECK(Memory::Heap::allocate(1) == nullptr);            // heap cannot grow
    CHECK(Memory::Heap::allocate(4032) == nullptr);
    for (void* block : blocks)
        CHECK(Memory::Heap::free(block));
    CHECK(Memory::Physical::available_pages() == pages_before);
    void* block = Memory::Heap::allocate(64);               // recovers after exhaustion
    CHECK(block != nullptr);
    CHECK(Memory::Heap::free(block));
}

static void test_heap_calls_are_guarded()
{
    const unsigned a = Memory::host_irq_entries;
    void* block = Memory::Heap::allocate(32);
    CHECK(Memory::host_irq_entries > a && Memory::host_irq_depth == 0);
    const unsigned b = Memory::host_irq_entries;
    CHECK(Memory::Heap::free(block));
    CHECK(Memory::host_irq_entries > b && Memory::host_irq_depth == 0);
    const unsigned c = Memory::host_irq_entries;
    CHECK(!Memory::Heap::free(block));                      // failure path also balanced
    CHECK(Memory::host_irq_entries > c && Memory::host_irq_depth == 0);
}

int main()
{
    // std::aligned_alloc is missing in some MinGW C runtimes. Over-allocate a
    // vector and align the simulated base manually for portable host tests.
    std::vector<uint8_t> ram(static_cast<size_t>(RAM_BYTES + PAGE - 1));
    const uintptr_t raw = reinterpret_cast<uintptr_t>(ram.data());
    const uintptr_t aligned = (raw + PAGE - 1) & ~(PAGE - 1);
    Memory::host_phys_base = reinterpret_cast<uint8_t*>(aligned);
    std::memset(Memory::host_phys_base, 0, RAM_BYTES);

    test_uninitialized_and_bad_boot_info();
    test_physical_exhaustion_and_reuse();
    test_physical_random_stress();
    test_physical_calls_are_guarded();
    test_heap_basics_and_invalid_frees();
    test_heap_coalescing();
    test_heap_random_stress_with_pattern_checks();
    test_heap_exhaustion_and_recovery();
    test_heap_calls_are_guarded();

    if (failures)
    {
        std::fprintf(stderr, "%d memory test check(s) failed\n", failures);
        return 1;
    }
    std::puts("PASS: physical allocator and heap stress, fault, and critical-section checks");
    return 0;
}
