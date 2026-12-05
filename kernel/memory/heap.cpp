#include "heap.hpp"

#include "physical.hpp"
#include "critical_section.hpp"
#include "phys_access.hpp"

#include <stdint.h>

namespace
{
    constexpr uint64_t ARENA_MAGIC = 0x4845415254415245ULL;
    constexpr uint64_t FREE_BLOCK_MAGIC = 0x4845415254465245ULL;
    constexpr uint64_t USED_BLOCK_MAGIC = 0x4845415254555345ULL;
    constexpr size_t ALIGNMENT = 16;
    constexpr size_t ARENA_HEADER_SIZE = 32;
    constexpr size_t BLOCK_HEADER_SIZE = 32;
    constexpr size_t MAX_ALLOCATION =
        Memory::Physical::PAGE_SIZE - ARENA_HEADER_SIZE - BLOCK_HEADER_SIZE;

    struct alignas(16) Arena
    {
        uint64_t magic;
        Arena* previous;
        Arena* next;
        struct Block* first;
    };

    struct alignas(16) Block
    {
        uint64_t magic;
        size_t size;
        Block* previous;
        Block* next;
    };

    static_assert(sizeof(Arena) == ARENA_HEADER_SIZE,
                  "Heap arena header must remain 32 bytes");
    static_assert(sizeof(Block) == BLOCK_HEADER_SIZE,
                  "Heap block header must remain 32 bytes");

    Arena* arena_list = nullptr;
    uint64_t allocation_count = 0;
    bool heap_initialized = false;
    Memory::IrqSpinLock heap_lock;

    static size_t align_size(size_t size)
    {
        return (size + (ALIGNMENT - 1)) & ~(ALIGNMENT - 1);
    }

    static Arena* create_arena()
    {
        const uint64_t page_address = Memory::Physical::allocate_page();
        if (page_address == 0)
            return nullptr;

        Arena* const arena = reinterpret_cast<Arena*>(
            Memory::phys_to_ptr(page_address));
        arena->magic = ARENA_MAGIC;
        arena->previous = nullptr;
        arena->next = arena_list;
        arena->first = reinterpret_cast<Block*>(
            reinterpret_cast<uint8_t*>(arena) + sizeof(Arena));
        if (arena_list)
            arena_list->previous = arena;
        arena_list = arena;

        Block* const first = arena->first;
        first->magic = FREE_BLOCK_MAGIC;
        first->size = static_cast<size_t>(Memory::Physical::PAGE_SIZE) -
                      sizeof(Arena) - sizeof(Block);
        first->previous = nullptr;
        first->next = nullptr;
        return arena;
    }

    static void* allocate_from_block(Block* block, size_t size)
    {
        const size_t remaining = block->size - size;
        if (remaining >= sizeof(Block) + ALIGNMENT)
        {
            Block* const split = reinterpret_cast<Block*>(
                reinterpret_cast<uint8_t*>(block + 1) + size);
            split->magic = FREE_BLOCK_MAGIC;
            split->size = remaining - sizeof(Block);
            split->previous = block;
            split->next = block->next;
            if (split->next)
                split->next->previous = split;
            block->next = split;
            block->size = size;
        }

        block->magic = USED_BLOCK_MAGIC;
        ++allocation_count;
        return block + 1;
    }

    static void unlink_arena(Arena* arena)
    {
        if (arena->previous)
            arena->previous->next = arena->next;
        else
            arena_list = arena->next;
        if (arena->next)
            arena->next->previous = arena->previous;
        arena->previous = nullptr;
        arena->next = nullptr;
    }

    static void prepend_arena(Arena* arena)
    {
        arena->previous = nullptr;
        arena->next = arena_list;
        if (arena_list)
            arena_list->previous = arena;
        arena_list = arena;
    }
}

namespace Memory
{
    namespace Heap
    {
        bool initialize()
        {
            IrqSpinLockGuard lock_guard(heap_lock);
            if (heap_initialized)
                return true;
            if (Physical::available_pages() == 0)
                return false;

            arena_list = nullptr;
            allocation_count = 0;
            heap_initialized = true;
            return true;
        }

        void* allocate(size_t size)
        {
            IrqSpinLockGuard lock_guard(heap_lock);
            if (!heap_initialized || size > MAX_ALLOCATION)
                return nullptr;
            if (size == 0)
                size = 1;
            size = align_size(size);

            for (Arena* arena = arena_list; arena; arena = arena->next)
            {
                for (Block* block = arena->first; block; block = block->next)
                {
                    if (block->magic == FREE_BLOCK_MAGIC && block->size >= size)
                        return allocate_from_block(block, size);
                }
            }

            Arena* const arena = create_arena();
            if (!arena)
                return nullptr;
            return allocate_from_block(arena->first, size);
        }

        bool free(void* allocation)
        {
            IrqSpinLockGuard lock_guard(heap_lock);
            if (!allocation)
                return true;
            if (!heap_initialized || allocation_count == 0)
                return false;

            const uintptr_t page_address =
                reinterpret_cast<uintptr_t>(allocation) &
                ~(static_cast<uintptr_t>(Physical::PAGE_SIZE) - 1);
            Arena* arena = nullptr;
            for (Arena* candidate = arena_list; candidate;
                 candidate = candidate->next)
            {
                if (reinterpret_cast<uintptr_t>(candidate) == page_address &&
                    candidate->magic == ARENA_MAGIC)
                {
                    arena = candidate;
                    break;
                }
            }
            if (!arena)
                return false;

            Block* block = nullptr;
            for (Block* candidate = arena->first; candidate;
                 candidate = candidate->next)
            {
                if (static_cast<void*>(candidate + 1) == allocation)
                {
                    block = candidate;
                    break;
                }
            }
            if (!block || block->magic != USED_BLOCK_MAGIC)
                return false;

            block->magic = FREE_BLOCK_MAGIC;
            --allocation_count;

            if (block->previous && block->previous->magic == FREE_BLOCK_MAGIC)
            {
                Block* const previous = block->previous;
                previous->size += sizeof(Block) + block->size;
                previous->next = block->next;
                if (previous->next)
                    previous->next->previous = previous;
                block = previous;
            }

            if (block->next && block->next->magic == FREE_BLOCK_MAGIC)
            {
                Block* const next = block->next;
                block->size += sizeof(Block) + next->size;
                block->next = next->next;
                if (block->next)
                    block->next->previous = block;
            }

            if (block == arena->first && !block->previous && !block->next &&
                block->size == MAX_ALLOCATION)
            {
                unlink_arena(arena);
                arena->magic = 0;
                if (!Physical::free_page(ptr_to_phys(
                        reinterpret_cast<const void*>(page_address))))
                {
                    arena->magic = ARENA_MAGIC;
                    prepend_arena(arena);
                    return false;
                }
            }
            return true;
        }

        uint64_t live_allocations()
        {
            IrqSpinLockGuard lock_guard(heap_lock);
            return allocation_count;
        }
    }
}
