#pragma once

#include "win64_runtime.hpp"

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace Win64
{
    inline void write_u16(uint8_t* page, size_t offset, uint16_t value)
    {
        page[offset + 0] = static_cast<uint8_t>(value & 0xFFu);
        page[offset + 1] = static_cast<uint8_t>((value >> 8) & 0xFFu);
    }

    inline void write_u32(uint8_t* page, size_t offset, uint32_t value)
    {
        for (size_t i = 0; i < 4; ++i)
            page[offset + i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFFu);
    }

    inline void write_u64(uint8_t* page, size_t offset, uint64_t value)
    {
        for (size_t i = 0; i < 8; ++i)
            page[offset + i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFFu);
    }

    inline bool build_peb_page(uint8_t* page, size_t page_size,
                               uint64_t peb_va,
                               uint64_t image_base,
                               uint64_t command_line_wide_va,
                               uint16_t command_line_wide_bytes,
                               uint64_t env_va)
    {
        if (!page || page_size < 4096 || !peb_va || !image_base)
            return false;
        for (size_t i = 0; i < 4096; ++i)
            page[i] = 0;

        const uint64_t params_va = peb_va + PEB_PARAMETERS_OFFSET;
        /* PEB64 subset. */
        page[PEB_BEING_DEBUGGED_OFFSET] = 0;
        write_u64(page, PEB_MUTANT_OFFSET, UINT64_MAX);
        write_u64(page, PEB_IMAGE_BASE_OFFSET, image_base);
        write_u64(page, PEB_LDR_OFFSET, 0); /* No dynamic DLL loader yet (Phase 19). */
        write_u64(page, PEB_PROCESS_PARAMETERS_OFFSET, params_va);
        write_u64(page, PEB_PROCESS_HEAP_OFFSET, 1); /* Matches GetProcessHeap() shim. */
        write_u32(page, PEB_NUMBER_OF_PROCESSORS_OFFSET, 1);
        write_u32(page, PEB_OS_MAJOR_VERSION_OFFSET, 10);
        write_u32(page, PEB_OS_MINOR_VERSION_OFFSET, 0);

        /* RTL_USER_PROCESS_PARAMETERS64 subset. */
        uint8_t* const params = page + PEB_PARAMETERS_OFFSET;
        write_u32(params, PARAMS_MAX_LENGTH_OFFSET, PARAMS_SIZE);
        write_u32(params, PARAMS_LENGTH_OFFSET, PARAMS_SIZE);
        write_u32(params, PARAMS_FLAGS_OFFSET, 1); /* RTL_USER_PROC_PARAMS_NORMALIZED */
        write_u64(params, PARAMS_STD_INPUT_OFFSET, 1);
        write_u64(params, PARAMS_STD_OUTPUT_OFFSET, 1);
        write_u64(params, PARAMS_STD_ERROR_OFFSET, 1);
        if (command_line_wide_va && command_line_wide_bytes)
        {
            write_u16(params, PARAMS_COMMAND_LINE_OFFSET + 0, command_line_wide_bytes);
            write_u16(params, PARAMS_COMMAND_LINE_OFFSET + 2,
                      static_cast<uint16_t>(command_line_wide_bytes + 2));
            write_u64(params, PARAMS_COMMAND_LINE_OFFSET + 8, command_line_wide_va);
        }
        write_u64(params, PARAMS_ENVIRONMENT_OFFSET, env_va);
        return true;
    }

    inline bool build_teb_page(uint8_t* page, size_t page_size,
                               uint64_t teb_va,
                               uint64_t peb_va,
                               uint64_t stack_base,
                               uint64_t stack_limit,
                               uint64_t process_id,
                               uint64_t thread_id,
                               uint64_t static_tls_data_va = 0)
    {
        if (!page || page_size < 4096 || !teb_va || stack_base <= stack_limit)
            return false;
        for (size_t i = 0; i < 4096; ++i)
            page[i] = 0;

        write_u64(page, TEB_EXCEPTION_LIST_OFFSET, UINT64_MAX);
        write_u64(page, TEB_STACK_BASE_OFFSET, stack_base);
        write_u64(page, TEB_STACK_LIMIT_OFFSET, stack_limit);
        write_u64(page, TEB_SELF_OFFSET, teb_va);
        write_u64(page, TEB_CLIENT_PID_OFFSET, process_id);
        write_u64(page, TEB_CLIENT_TID_OFFSET, thread_id);
        if (static_tls_data_va)
        {
            const uint64_t vector_va = teb_va + TEB_STATIC_TLS_VECTOR_OFFSET;
            write_u64(page, TEB_TLS_POINTER_OFFSET, vector_va);
            write_u64(page, TEB_STATIC_TLS_VECTOR_OFFSET, static_tls_data_va);
        }
        write_u64(page, TEB_PEB_OFFSET, peb_va);
        write_u32(page, TEB_LAST_ERROR_OFFSET, 0);
        return true;
    }
}
}
