// Host stress and fault tests for the physical page allocator and kernel heap.
//
// RAM is simulated by a page-aligned buffer (Memory::host_phys_base), so the
// real physical.cpp and heap.cpp run unmodified apart from the address
// translation hooks in phys_access.hpp. The host lock guard uses atomic spin
// operations and thread-local IRQ-depth accounting; the tests check guarded
// calls, contention, and concurrent allocator operations. Page-table code
// (virtual.cpp) needs real paging hardware and is covered by boot tests.
#include "kernel/memory/critical_section.hpp"
#include "kernel/memory/heap.hpp"
#include "kernel/memory/phys_access.hpp"
#include "kernel/memory/physical.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <atomic>
#include <thread>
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

static void install_map(const HeartOSMemoryMap* entries, size_t count)
{
    HeartOSMemoryMap* map = reinterpret_cast<HeartOSMemoryMap*>(
        Memory::phys_to_ptr(MAP_ADDRESS));
    for (size_t index = 0; index < count; ++index)
        map[index] = entries[index];
    boot.memory_map_size = count * sizeof(HeartOSMemoryMap);
}

static bool range_overlaps(uint64_t page, uint64_t base, uint64_t size)
{
    return size != 0 && page < base + size && page + PAGE > base;
}

// Roadmap Phase 3 evidence: the page-frame bookkeeping reserves every range the
// README promises (boot stack, framebuffer, kernel, memory map, first MiB),
// manages only EfiConventionalMemory below 4 GiB, never double counts
// overlapping descriptors, and refuses malformed maps without leaving a
// half-initialized allocator behind. The boot-info structure's own reservation
// uses its real address and is checked by the boot self-test, not here.
static void test_reserved_ranges_and_descriptor_edge_cases()
{
    constexpr uint64_t STACK_BASE = 0x400000;
    constexpr uint64_t STACK_SIZE = 8 * PAGE;
    constexpr uint64_t FB_BASE = 0x600800;             // unaligned: spans 2 pages
    constexpr uint64_t FB_SIZE = 0x1000;
    constexpr uint64_t DATA_BASE = 0x900000;           // BootServicesData hole

    // 1. Stack and framebuffer ranges are excluded and cannot be freed.
    build_boot_info(true);
    boot.stack_base = STACK_BASE;
    boot.stack_size = STACK_SIZE;
    boot.framebuffer.base = FB_BASE;
    boot.framebuffer.size = FB_SIZE;
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::total_pages() == EXPECTED_TOTAL - 8 - 2);
    CHECK(!Memory::Physical::free_page(STACK_BASE));
    CHECK(!Memory::Physical::free_page(FB_BASE & ~(PAGE - 1)));
    CHECK(!Memory::Physical::free_page((FB_BASE & ~(PAGE - 1)) + PAGE));
    std::vector<uint64_t> pages;
    CHECK(alloc_all(pages) == EXPECTED_TOTAL - 8 - 2);
    bool none_reserved = true;
    for (uint64_t page : pages)
        none_reserved = none_reserved &&
            !range_overlaps(page, STACK_BASE, STACK_SIZE) &&
            !range_overlaps(page, FB_BASE, FB_SIZE) &&
            !range_overlaps(page, KERNEL_BASE, KERNEL_SIZE);
    CHECK(none_reserved);
    for (uint64_t page : pages)
        CHECK(Memory::Physical::free_page(page));
    CHECK(Memory::Physical::available_pages() == EXPECTED_TOTAL - 8 - 2);

    // 2. Only EfiConventionalMemory is managed: other types, descriptors with
    //    zero pages, and conventional memory below 1 MiB are all ignored, and
    //    a descriptor listed twice (overlap) is counted once.
    build_boot_info(false);
    const HeartOSMemoryMap typed_map[] = {
        {7, 0, 0x0,        0, 0x100000 / PAGE, 0},    // below 1 MiB: unmanaged
        {7, 0, 0x100000,   0, 0x300000 / PAGE, 0},    // 768 pages managed
        {7, 0, 0x200000,   0, 0x100000 / PAGE, 0},    // overlaps the entry above
        {4, 0, DATA_BASE,  0, 16, 0},                 // BootServicesData
        {7, 0, 0xA00000,   0, 0, 0},                  // zero pages
        {0, 0, 0xB00000,   0, 16, 0},                 // reserved type
        {9, 0, 0xC00000,   0, 16, 0},                 // ACPI reclaim
    };
    install_map(typed_map, sizeof(typed_map) / sizeof(typed_map[0]));
    boot.kernel_size = 0;                              // no kernel carve-out here
    CHECK(Memory::Physical::initialize(&boot));
    constexpr uint64_t MANAGED = 0x300000 / PAGE;
    CHECK(Memory::Physical::total_pages() == MANAGED);
    CHECK(Memory::Physical::available_pages() == MANAGED);
    CHECK(!Memory::Physical::free_page(DATA_BASE));
    CHECK(!Memory::Physical::free_page(0xC00000));
    CHECK(!Memory::Physical::free_page(0x80000));      // below 1 MiB
    pages.clear();
    CHECK(alloc_all(pages) == MANAGED);
    for (uint64_t page : pages)
        CHECK(Memory::Physical::free_page(page));

    // 3. A descriptor that straddles 4 GiB is clamped, one entirely above it
    //    is ignored. Only counts are checked; the frames are not simulated.
    const HeartOSMemoryMap high_map[] = {
        {7, 0, 0x100000,    0, 0x100000 / PAGE, 0},   // 256 pages
        {7, 0, 0xFFFF0000ULL, 0, 0x20, 0},            // 16 pages below 4 GiB
        {7, 0, 0x100000000ULL, 0, 64, 0},             // at 4 GiB: ignored
        {7, 0, 0x300000000ULL, 0, 64, 0},             // above: ignored
    };
    install_map(high_map, sizeof(high_map) / sizeof(high_map[0]));
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::total_pages() == 256 + 16);
    CHECK(Memory::Physical::available_pages() == 256 + 16);

    // 4. Malformed maps are rejected and leave the allocator unusable. Every
    //    bad descriptor sits beside a valid one, so initialization can only
    //    fail because that specific check fired, not because nothing was
    //    left to manage. Start and end alignment are each isolated: clamping
    //    to 4 GiB hides a bad end, clamping to 1 MiB hides a bad start.
    const HeartOSMemoryMap good = {7, 0, 0x100000, 0, 16, 0};
    const HeartOSMemoryMap bad_maps[][2] = {
        {good, {7, 0, 0x200800, 0, 16, 0}},              // start and end unaligned
        {good, {7, 0, 0xFFFFF800ULL, 0, 1, 0}},          // bad start, end clamped
        {good, {7, 0, 0xF0800, 0, 0x20, 0}},             // bad end, start clamped
        {good, {7, 0, 0xFFFFFFFFFFFFF000ULL, 0, 4, 0}},  // start + size wraps
        {good, {7, 0, 0x300000, 0, UINT64_MAX / PAGE + 1, 0}}, // size in bytes wraps
    };
    for (const auto& pair : bad_maps)
    {
        install_map(pair, 2);
        CHECK(!Memory::Physical::initialize(&boot));
        CHECK(Memory::Physical::allocate_page() == 0);
        CHECK(Memory::Physical::available_pages() == 0);
        CHECK(Memory::Physical::total_pages() == 0);
        CHECK(Memory::host_irq_depth == 0);
    }
    install_map(&good, 1);                               // the valid half alone works
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::total_pages() == 16);

    // 5. Memory that is entirely reserved leaves nothing to manage.
    const HeartOSMemoryMap all_reserved[] = {
        {7, 0, KERNEL_BASE, 0, KERNEL_SIZE / PAGE, 0}};
    install_map(all_reserved, 1);
    boot.kernel_base = KERNEL_BASE;
    boot.kernel_size = KERNEL_SIZE;
    CHECK(!Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::allocate_page() == 0);

    // 6. Re-initializing with the standard map fully restores the allocator,
    //    so a failed or unusual earlier map cannot poison later state.
    build_boot_info(true);
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::total_pages() == EXPECTED_TOTAL);
    CHECK(Memory::Physical::available_pages() == EXPECTED_TOTAL);
    CHECK(Memory::host_irq_depth == 0);
}

static void test_low_user_range_and_overlapping_non_conventional()
{
    build_boot_info(false);
    boot.kernel_base = 0x200000ULL;
    boot.kernel_size = 0x20000ULL;
    boot.framebuffer.base = 0x430000ULL;
    boot.framebuffer.size = PAGE;
    boot.rsdp = 0x440000ULL;

    // Firmware bug / overlap case: a large EfiConventionalMemory descriptor
    // covers [0x400000, 0x500000), while smaller reserved & MMIO descriptors
    // overlap subranges inside it. Non-conventional must win cleanly.
    const HeartOSMemoryMap overlap_map[] = {
        {7, 0, FIRST_MANAGED, 0, (0x600000ULL - FIRST_MANAGED) / PAGE, 0},
        {0, 0, 0x410000ULL,   0, 4, 0},   // EfiReservedMemoryType
        {11, 0, 0x420000ULL,  0, 2, 0},   // EfiMemoryMappedIO
    };
    install_map(overlap_map, sizeof(overlap_map) / sizeof(overlap_map[0]));
    CHECK(Memory::Physical::initialize(&boot));

    const uint64_t expected_pages =
        (0x600000ULL - FIRST_MANAGED) / PAGE - (0x20000ULL / PAGE) - 4 - 2 - 1;
    CHECK(Memory::Physical::total_pages() == expected_pages);
    CHECK(Memory::Physical::available_pages() == expected_pages);

    // Overlapped non-conventional pages must never be handed out or accepted on free.
    CHECK(!Memory::Physical::free_page(0x410000ULL));
    CHECK(!Memory::Physical::free_page(0x413000ULL));
    CHECK(!Memory::Physical::free_page(0x420000ULL));
    CHECK(!Memory::Physical::free_page(0x430000ULL));
    CHECK(Memory::Physical::available_pages() == expected_pages);

    std::vector<uint64_t> pages;
    CHECK(alloc_all(pages) == expected_pages);
    for (uint64_t p : pages)
    {
        CHECK(!range_overlaps(p, 0x410000ULL, 4 * PAGE));
        CHECK(!range_overlaps(p, 0x420000ULL, 2 * PAGE));
        CHECK(!range_overlaps(p, boot.framebuffer.base, boot.framebuffer.size));
        CHECK(!range_overlaps(p, boot.kernel_base, boot.kernel_size));
    }
    for (uint64_t p : pages)
        CHECK(Memory::Physical::free_page(p));

    // Low-user placement validation & reserved-range detection.
    CHECK(Memory::Physical::is_low_user_range_safe(0x400000ULL, 0x10000ULL));
    CHECK(!Memory::Physical::is_low_user_range_reserved(0x400000ULL, 0x10000ULL));
    CHECK(!Memory::Physical::is_low_user_range_safe(0x400000ULL, 0x11000ULL));
    CHECK(Memory::Physical::is_low_user_range_reserved(0x400000ULL, 0x11000ULL));
    CHECK(!Memory::Physical::is_low_user_range_safe(0x420000ULL, PAGE));
    CHECK(Memory::Physical::is_low_user_range_reserved(0x420000ULL, PAGE));
    CHECK(!Memory::Physical::is_low_user_range_safe(0x430000ULL, PAGE));
    CHECK(Memory::Physical::is_low_user_range_reserved(0x430000ULL, PAGE));
    CHECK(!Memory::Physical::is_low_user_range_safe(0x440000ULL, PAGE));
    CHECK(Memory::Physical::is_low_user_range_reserved(0x440000ULL, PAGE));
    CHECK(!Memory::Physical::is_low_user_range_safe(0x3FF000ULL, 2 * PAGE));
    CHECK(Memory::Physical::is_low_user_range_reserved(0x3FF000ULL, 2 * PAGE));
    CHECK(!Memory::Physical::is_low_user_range_safe(0x40000000ULL, PAGE));
    CHECK(Memory::Physical::is_low_user_range_reserved(0x40000000ULL, PAGE));

    build_boot_info(true);
    CHECK(Memory::Physical::initialize(&boot));
    CHECK(Memory::Physical::total_pages() == EXPECTED_TOTAL);
    CHECK(Memory::Physical::available_pages() == EXPECTED_TOTAL);
    CHECK(Memory::host_irq_depth == 0);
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

static void test_smp_spinlock_and_allocator_contention()
{
    Memory::IrqSpinLock lock;
    uint64_t protected_counter = 0;
    std::atomic<bool> failed{false};
    constexpr unsigned THREADS = 4;
    constexpr unsigned ITERATIONS = 20000;
    std::thread workers[THREADS];
    const uint64_t pages_before = Memory::Physical::available_pages();
    for (unsigned index = 0; index < THREADS; ++index)
    {
        workers[index] = std::thread([&]() {
            for (unsigned step = 0; step < ITERATIONS; ++step)
            {
                {
                    Memory::IrqSpinLockGuard guard(lock);
                    ++protected_counter;
                }
                const uint64_t page = Memory::Physical::allocate_page();
                if (!page || !Memory::Physical::free_page(page))
                    failed.store(true, std::memory_order_relaxed);
            }
            if (Memory::host_irq_depth != 0)
                failed.store(true, std::memory_order_relaxed);
        });
    }
    for (std::thread& worker : workers)
        worker.join();
    CHECK(!failed.load(std::memory_order_relaxed));
    CHECK(protected_counter == static_cast<uint64_t>(THREADS) * ITERATIONS);
    CHECK(Memory::Physical::available_pages() == pages_before);
    CHECK(Memory::host_irq_depth == 0);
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
    test_reserved_ranges_and_descriptor_edge_cases();
    test_low_user_range_and_overlapping_non_conventional();
    test_heap_basics_and_invalid_frees();
    test_heap_coalescing();
    test_heap_random_stress_with_pattern_checks();
    test_heap_exhaustion_and_recovery();
    test_heap_calls_are_guarded();
    test_smp_spinlock_and_allocator_contention();

    if (failures)
    {
        std::fprintf(stderr, "%d memory test check(s) failed\n", failures);
        return 1;
    }
    std::puts("PASS: physical allocator, heap, IRQ spinlock contention, and fault checks");
    return 0;
}
