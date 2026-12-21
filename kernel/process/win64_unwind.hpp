#pragma once

#include "win64_runtime.hpp"

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace Win64
{
namespace Unwind
{
    constexpr size_t MAX_UNWIND_CODES = 256;
    constexpr size_t MAX_UNWIND_CHAIN_DEPTH = 8;
    constexpr size_t MAX_DYNAMIC_FUNCTION_TABLES = 8;
    constexpr size_t MAX_PDATA_ENTRIES = 4096;

    struct DynamicFunctionTable
    {
        bool used;
        uint64_t base_address;
        uint64_t entries_va;
        uint32_t entry_count;
    };

    /* Callback that safely reads guest bytes at [address, address + length).
       Returns false if the range is invalid, unmapped, or crosses limits. */
    using ReadMemoryFn = bool (*)(void* user_data, uint64_t address,
                                  void* output, size_t length);

    /* Validates a single RUNTIME_FUNCTION entry against image_size. */
    inline bool valid_runtime_function(const RuntimeFunction64& rf,
                                       uint64_t image_size)
    {
        return rf.begin_address < rf.end_address &&
               rf.end_address <= image_size &&
               rf.unwind_info_address != 0 &&
               (rf.unwind_info_address & 3u) == 0 &&
               rf.unwind_info_address + 4 <= image_size;
    }

    /* Looks up the RUNTIME_FUNCTION covering control_pc inside one table
       accessible via read_mem. Returns true and copies entry + table_base. */
    bool lookup_function_in_table(uint64_t control_pc,
                                  uint64_t image_base,
                                  uint64_t table_va,
                                  uint32_t entry_count,
                                  uint64_t max_image_size,
                                  ReadMemoryFn read_mem,
                                  void* user_data,
                                  RuntimeFunction64* out_entry,
                                  uint64_t* out_entry_va = nullptr);

    /* Bounded AMD64 RtlVirtualUnwind implementation.
       Parses UNWIND_INFO (version 1, chained up to MAX_UNWIND_CHAIN_DEPTH),
       applies unwind codes in reverse prologue order, updates context, and
       returns optional language handler + handler data + establisher frame. */
    bool virtual_unwind(uint8_t handler_type,
                        uint64_t image_base,
                        uint64_t image_size,
                        uint64_t control_pc,
                        const RuntimeFunction64& function_entry,
                        Context64* context,
                        ReadMemoryFn read_mem,
                        void* user_data,
                        uint64_t* out_handler,
                        uint64_t* out_handler_data,
                        uint64_t* out_establisher_frame);
}
}
}
