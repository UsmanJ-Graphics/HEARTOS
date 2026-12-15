#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace WinAPI
{
    /* Win32 page-protection and region-type values that HeartOS can establish
       from its own page tables. W+X is never offered, mirroring
       Memory::Virtual::valid_user_page_permissions. */
    constexpr uint32_t PAGE_NOACCESS = 0x01u;
    constexpr uint32_t PAGE_READONLY = 0x02u;
    constexpr uint32_t PAGE_READWRITE = 0x04u;
    constexpr uint32_t PAGE_WRITECOPY = 0x08u;
    constexpr uint32_t PAGE_EXECUTE_READ = 0x20u;
    constexpr uint32_t PAGE_EXECUTE_READWRITE = 0x40u;

    constexpr uint32_t MEM_COMMIT = 0x1000u;
    constexpr uint32_t MEM_RESERVE = 0x2000u;
    constexpr uint32_t MEM_IMAGE = 0x1000000u;
    constexpr uint32_t MEM_PRIVATE = 0x20000u;

    constexpr uint32_t ERROR_INVALID_PARAMETER = 87u;
    constexpr uint32_t ERROR_NOACCESS = 998u;

    /* One tracked, current-process region that VirtualQuery can describe.
       Regions are non-overlapping and describe real mappings: PE image pages
       (split where page permissions differ), the command-line page, the
       WinAPI stub page, and the process stack. */
    struct TrackedRegion
    {
        uint64_t base;           /* region base virtual address */
        uint64_t allocation_base; /* allocation base (image base for image pages) */
        uint64_t size;           /* region size in bytes */
        uint32_t protect;        /* Win32 PAGE_* protection */
        uint32_t type;           /* Win32 MEM_* type */
    };

    constexpr size_t MAX_TRACKED_REGIONS = 64;

    /* Bounded per-process region tracking, owned by the process control block
       and cleared when the process is torn down. */
    bool track_memory_region(uint64_t process_id, uint64_t base,
                             uint64_t allocation_base, uint64_t size,
                             uint32_t protect, uint32_t type);
    bool query_memory_region(uint64_t process_id, uint64_t address,
                             TrackedRegion* region);

    /* 64-bit Windows MEMORY_BASIC_INFORMATION (winnt.h, _WIN64 layout).
       Padding that the Windows compiler inserts implicitly is spelled out so
       the 48-byte image is deterministic and the padding bytes can be zeroed
       explicitly. */
    struct MemoryBasicInformation64
    {
        uint64_t base_address;        /* PVOID  BaseAddress */
        uint64_t allocation_base;     /* PVOID  AllocationBase */
        uint32_t allocation_protect;  /* DWORD  AllocationProtect */
        uint16_t partition_id;        /* WORD   PartitionId */
        uint16_t reserved0;           /* padding before the SIZE_T field */
        uint64_t region_size;         /* SIZE_T RegionSize */
        uint32_t state;               /* DWORD  State */
        uint32_t protect;             /* DWORD  Protect */
        uint32_t type;                /* DWORD  Type */
        uint32_t reserved1;           /* trailing padding to a multiple of 8 */
    };

    constexpr size_t MEMORY_BASIC_INFORMATION64_SIZE = 48;

    static_assert(sizeof(MemoryBasicInformation64) ==
                      MEMORY_BASIC_INFORMATION64_SIZE,
                  "MEMORY_BASIC_INFORMATION x64 size must be 48 bytes");
    static_assert(alignof(MemoryBasicInformation64) == 8,
                  "MEMORY_BASIC_INFORMATION x64 alignment must be 8");
    static_assert(offsetof(MemoryBasicInformation64, base_address) == 0,
                  "BaseAddress offset");
    static_assert(offsetof(MemoryBasicInformation64, allocation_base) == 8,
                  "AllocationBase offset");
    static_assert(offsetof(MemoryBasicInformation64, allocation_protect) == 16,
                  "AllocationProtect offset");
    static_assert(offsetof(MemoryBasicInformation64, partition_id) == 20,
                  "PartitionId offset");
    static_assert(offsetof(MemoryBasicInformation64, reserved0) == 22,
                  "PartitionId padding offset");
    static_assert(offsetof(MemoryBasicInformation64, region_size) == 24,
                  "RegionSize offset");
    static_assert(offsetof(MemoryBasicInformation64, state) == 32,
                  "State offset");
    static_assert(offsetof(MemoryBasicInformation64, protect) == 36,
                  "Protect offset");
    static_assert(offsetof(MemoryBasicInformation64, type) == 40,
                  "Type offset");
    static_assert(offsetof(MemoryBasicInformation64, reserved1) == 44,
                  "trailing padding offset");

    /* Bounded KERNEL32 VirtualQuery(lpAddress, lpBuffer, dwLength). Returns the
       structure size (48) on success and zero on failure. On success the thread
       last-error is preserved; on failure an appropriate Win32 error is set. */
    uint64_t virtual_query(uint64_t lp_address, uint32_t flags,
                           uint64_t lp_buffer, uint64_t dw_length);

    /* Bounded KERNEL32 VirtualProtect(address, size, newProtect, oldProtect).
       Rounds the requested byte range down/up to page boundaries with overflow
       checks and changes the page-table permissions of every page in that
       aligned range for the current, active process. Only protections the page
       tables can represent are accepted (PAGE_READONLY, PAGE_READWRITE,
       PAGE_EXECUTE_READ); PAGE_NOACCESS, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE
       (W+X), and unknown values are rejected. Every page must be mapped and
       tracked, and the tracked-region table must have room for the whole-page
       split/merge before anything is mutated. The previous protection of the
       first affected page is written to oldProtect. If the oldProtect write or
       the metadata update fails, every changed page permission is restored and
       region metadata is left unchanged. Returns TRUE (1) on success or FALSE
       (0) on failure. On success the thread's last-error is preserved; on
       failure an appropriate Win32 error is set.

       Syscall ABI note: the Win64 stub passes lpAddress in RCX, dwSize in RDX,
       flNewProtect in R8 (only the low 32 bits are used), and lpflOldProtect in
       R9; this maps directly onto the int 0x80 ABI, so no argument shuffle is
       needed. The operation is limited to the caller's own (active) address
       space, because page permissions are changed in the active page tables. */
    uint64_t virtual_protect(uint64_t process_id, uint64_t address,
                             uint64_t size, uint32_t new_protect,
                             uint64_t old_protect_ptr);
}
}
