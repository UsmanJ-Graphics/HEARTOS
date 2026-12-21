#include "win64_unwind.hpp"

namespace Process
{
namespace Win64
{
namespace Unwind
{
    static uint16_t read_u16_le(const uint8_t* p)
    {
        return static_cast<uint16_t>(p[0]) |
               static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8);
    }

    static uint32_t read_u32_le(const uint8_t* p)
    {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }

    static bool unwind_info_frame_step(uint64_t image_base,
                                       uint64_t image_size,
                                       uint32_t unwind_rva,
                                       uint64_t control_rva,
                                       Context64* context,
                                       ReadMemoryFn read_mem,
                                       void* user_data,
                                       uint64_t* establisher_frame,
                                       bool is_chained_step,
                                       bool* out_has_handler,
                                       uint64_t* out_handler,
                                       uint64_t* out_handler_data,
                                       bool* out_chained,
                                       RuntimeFunction64* out_chained_rf,
                                       bool* out_machframe_popped)
    {
        if (out_has_handler) *out_has_handler = false;
        if (out_chained) *out_chained = false;
        if (out_machframe_popped) *out_machframe_popped = false;
        if (!context || !read_mem || (unwind_rva & 3u) != 0 ||
            unwind_rva >= image_size || image_size - unwind_rva < 4)
            return false;

        uint8_t header[4];
        if (!read_mem(user_data, image_base + unwind_rva, header, sizeof(header)))
            return false;

        const uint8_t version = header[0] & 0x07u;
        const uint8_t flags = (header[0] >> 3) & 0x1Fu;
        const uint8_t count_of_codes = header[2];
        const uint8_t frame_reg = header[3] & 0x0Fu;
        const uint8_t frame_offset = (header[3] >> 4) & 0x0Fu;

        if (version != 1)
            return false;
        if (count_of_codes > MAX_UNWIND_CODES)
            return false;

        const uint32_t codes_bytes = static_cast<uint32_t>(count_of_codes) * 2u;
        const uint32_t aligned_codes_bytes = (codes_bytes + 3u) & ~3u;
        if (unwind_rva + 4u > image_size ||
            image_size - (unwind_rva + 4u) < aligned_codes_bytes)
            return false;

        uint8_t codes[MAX_UNWIND_CODES * 2];
        if (codes_bytes > 0 &&
            !read_mem(user_data, image_base + unwind_rva + 4u, codes, codes_bytes))
            return false;

        /* Establisher frame is RSP if no frame register, otherwise frame_reg - 16*frame_offset. */
        if (!is_chained_step && establisher_frame)
        {
            if (frame_reg == 0)
            {
                *establisher_frame = context->rsp;
            }
            else
            {
                uint64_t* fp = context_gp_register(*context, frame_reg);
                if (!fp) return false;
                const uint64_t bias = static_cast<uint64_t>(frame_offset) * 16ULL;
                if (*fp < bias) return false;
                *establisher_frame = *fp - bias;
            }
        }

        const uint64_t frame_base = (frame_reg == 0)
            ? context->rsp
            : ([&]() -> uint64_t {
                uint64_t* fp = context_gp_register(*context, frame_reg);
                const uint64_t bias = static_cast<uint64_t>(frame_offset) * 16ULL;
                return (fp && *fp >= bias) ? (*fp - bias) : 0;
            })();

        /* Note: if control_rva is inside prologue, skip ops with code_offset > control_rva. */
        size_t i = 0;
        while (i < count_of_codes)
        {
            const uint8_t code_offset = codes[i * 2];
            const uint8_t op = codes[i * 2 + 1] & 0x0Fu;
            const uint8_t info = (codes[i * 2 + 1] >> 4) & 0x0Fu;

            size_t slots = 1;
            switch (op)
            {
            case UWOP_PUSH_NONVOL: slots = 1; break;
            case UWOP_ALLOC_LARGE: slots = (info == 0) ? 2 : 3; break;
            case UWOP_ALLOC_SMALL: slots = 1; break;
            case UWOP_SET_FPREG:   slots = 1; break;
            case UWOP_SAVE_NONVOL: slots = 2; break;
            case UWOP_SAVE_NONVOL_FAR: slots = 3; break;
            case UWOP_EPILOG:      slots = 1; break;
            case UWOP_SAVE_XMM128: slots = 2; break;
            case UWOP_SAVE_XMM128_FAR: slots = 3; break;
            case UWOP_PUSH_MACHFRAME: slots = 1; break;
            default: return false; /* Unknown/unsupported unwind op. */
            }
            if (i + slots > count_of_codes)
                return false;

            const bool active = is_chained_step || (code_offset <= control_rva);
            if (active)
            {
                switch (op)
                {
                case UWOP_PUSH_NONVOL:
                {
                    uint64_t* reg = context_gp_register(*context, info);
                    if (!reg) return false;
                    uint64_t value = 0;
                    if (!read_mem(user_data, context->rsp, &value, sizeof(value)))
                        return false;
                    *reg = value;
                    if (context->rsp > UINT64_MAX - 8) return false;
                    context->rsp += 8;
                    break;
                }
                case UWOP_ALLOC_LARGE:
                {
                    uint64_t amount = 0;
                    if (info == 0)
                    {
                        amount = static_cast<uint64_t>(read_u16_le(&codes[(i + 1) * 2])) * 8ULL;
                    }
                    else if (info == 1)
                    {
                        amount = static_cast<uint64_t>(read_u32_le(&codes[(i + 1) * 2]));
                    }
                    else
                    {
                        return false;
                    }
                    if (context->rsp > UINT64_MAX - amount) return false;
                    context->rsp += amount;
                    break;
                }
                case UWOP_ALLOC_SMALL:
                {
                    const uint64_t amount = static_cast<uint64_t>(info) * 8ULL + 8ULL;
                    if (context->rsp > UINT64_MAX - amount) return false;
                    context->rsp += amount;
                    break;
                }
                case UWOP_SET_FPREG:
                {
                    if (frame_reg == 0) return false;
                    uint64_t* fp = context_gp_register(*context, frame_reg);
                    if (!fp) return false;
                    const uint64_t bias = static_cast<uint64_t>(frame_offset) * 16ULL;
                    if (*fp < bias) return false;
                    context->rsp = *fp - bias;
                    break;
                }
                case UWOP_SAVE_NONVOL:
                {
                    uint64_t* reg = context_gp_register(*context, info);
                    if (!reg) return false;
                    const uint64_t disp = static_cast<uint64_t>(read_u16_le(&codes[(i + 1) * 2])) * 8ULL;
                    if (frame_base > UINT64_MAX - disp) return false;
                    uint64_t value = 0;
                    if (!read_mem(user_data, frame_base + disp, &value, sizeof(value)))
                        return false;
                    *reg = value;
                    break;
                }
                case UWOP_SAVE_NONVOL_FAR:
                {
                    uint64_t* reg = context_gp_register(*context, info);
                    if (!reg) return false;
                    const uint64_t disp = static_cast<uint64_t>(read_u32_le(&codes[(i + 1) * 2]));
                    if (frame_base > UINT64_MAX - disp) return false;
                    uint64_t value = 0;
                    if (!read_mem(user_data, frame_base + disp, &value, sizeof(value)))
                        return false;
                    *reg = value;
                    break;
                }
                case UWOP_SAVE_XMM128:
                case UWOP_SAVE_XMM128_FAR:
                {
                    if (info >= 16) return false;
                    const uint64_t disp = (op == UWOP_SAVE_XMM128)
                        ? static_cast<uint64_t>(read_u16_le(&codes[(i + 1) * 2])) * 16ULL
                        : static_cast<uint64_t>(read_u32_le(&codes[(i + 1) * 2]));
                    if (frame_base > UINT64_MAX - disp) return false;
                    M128A value{};
                    if (!read_mem(user_data, frame_base + disp, &value, sizeof(value)))
                        return false;
                    /* VectorRegister[0..15] maps XMM0..XMM15 in Context64. */
                    context->vector_register[info] = value;
                    break;
                }
                case UWOP_PUSH_MACHFRAME:
                {
                    const uint64_t err_skip = (info != 0) ? 8ULL : 0ULL;
                    if (context->rsp > UINT64_MAX - (err_skip + 40ULL)) return false;
                    uint64_t new_rip = 0, new_rsp = 0;
                    if (!read_mem(user_data, context->rsp + err_skip, &new_rip, 8) ||
                        !read_mem(user_data, context->rsp + err_skip + 24, &new_rsp, 8))
                        return false;
                    context->rip = new_rip;
                    context->rsp = new_rsp;
                    if (out_machframe_popped) *out_machframe_popped = true;
                    break;
                }
                case UWOP_EPILOG:
                    break;
                default:
                    return false;
                }
            }
            i += slots;
        }

        const uint32_t tail_rva = unwind_rva + 4u + aligned_codes_bytes;
        if ((flags & UNW_FLAG_CHAININFO) != 0)
        {
            if (tail_rva > image_size || image_size - tail_rva < sizeof(RuntimeFunction64))
                return false;
            RuntimeFunction64 chained{};
            if (!read_mem(user_data, image_base + tail_rva, &chained, sizeof(chained)))
                return false;
            if (!valid_runtime_function(chained, image_size))
                return false;
            if (out_chained) *out_chained = true;
            if (out_chained_rf) *out_chained_rf = chained;
            return true;
        }

        if (!is_chained_step &&
            (((flags & UNW_FLAG_EHANDLER) != 0) || ((flags & UNW_FLAG_UHANDLER) != 0)))
        {
            if (tail_rva > image_size || image_size - tail_rva < 4u)
                return false;
            uint32_t handler_rva = 0;
            if (!read_mem(user_data, image_base + tail_rva, &handler_rva, 4u))
                return false;
            if (handler_rva == 0 || handler_rva >= image_size)
                return false;
            if (out_has_handler) *out_has_handler = true;
            if (out_handler) *out_handler = image_base + handler_rva;
            if (out_handler_data) *out_handler_data = image_base + tail_rva + 4u;
        }
        return true;
    }

    bool lookup_function_in_table(uint64_t control_pc,
                                  uint64_t image_base,
                                  uint64_t table_va,
                                  uint32_t entry_count,
                                  uint64_t max_image_size,
                                  ReadMemoryFn read_mem,
                                  void* user_data,
                                  RuntimeFunction64* out_entry,
                                  uint64_t* out_entry_va)
    {
        if (!read_mem || !out_entry || !image_base || !table_va ||
            entry_count == 0 || entry_count > MAX_PDATA_ENTRIES ||
            control_pc < image_base || max_image_size == 0)
            return false;

        const uint64_t rva = control_pc - image_base;
        if (rva >= max_image_size)
            return false;

        /* Linear bounded scan handles both sorted and slightly unsorted dynamic tables
           safely while reading only 12 bytes per slot via read_mem. */
        uint32_t lo = 0;
        uint32_t hi = entry_count;
        /* Fast binary search first; falls back only if non-monotonic. */
        bool monotonic = true;
        uint32_t prev_begin = 0;
        while (lo < hi)
        {
            const uint32_t mid = lo + (hi - lo) / 2;
            const uint64_t slot_va = table_va + static_cast<uint64_t>(mid) * sizeof(RuntimeFunction64);
            RuntimeFunction64 rf{};
            if (!read_mem(user_data, slot_va, &rf, sizeof(rf)))
                return false;
            if (rf.begin_address >= rf.end_address || rf.end_address > max_image_size)
            {
                monotonic = false;
                break;
            }
            if (rva < rf.begin_address)
                hi = mid;
            else if (rva >= rf.end_address)
                lo = mid + 1;
            else
            {
                if (!valid_runtime_function(rf, max_image_size))
                    return false;
                *out_entry = rf;
                if (out_entry_va) *out_entry_va = slot_va;
                return true;
            }
        }
        if (monotonic)
            return false;

        for (uint32_t i = 0; i < entry_count; ++i)
        {
            const uint64_t slot_va = table_va + static_cast<uint64_t>(i) * sizeof(RuntimeFunction64);
            RuntimeFunction64 rf{};
            if (!read_mem(user_data, slot_va, &rf, sizeof(rf)))
                return false;
            (void)prev_begin;
            if (valid_runtime_function(rf, max_image_size) &&
                rva >= rf.begin_address && rva < rf.end_address)
            {
                *out_entry = rf;
                if (out_entry_va) *out_entry_va = slot_va;
                return true;
            }
        }
        return false;
    }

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
                        uint64_t* out_establisher_frame)
    {
        if (out_handler) *out_handler = 0;
        if (out_handler_data) *out_handler_data = 0;
        if (out_establisher_frame) *out_establisher_frame = 0;

        if (!context || !read_mem || !image_base || image_size == 0 ||
            control_pc < image_base || control_pc - image_base >= image_size ||
            (handler_type != UNW_HANDLER_EXCEPTION &&
             handler_type != UNW_HANDLER_UNWIND &&
             handler_type != 0))
            return false;
        if (!valid_runtime_function(function_entry, image_size))
            return false;

        const uint64_t control_rva = control_pc - image_base;
        if (control_rva < function_entry.begin_address ||
            control_rva >= function_entry.end_address)
            return false;
        const uint64_t prologue_offset = control_rva - function_entry.begin_address;

        RuntimeFunction64 current = function_entry;
        uint64_t establisher = 0;
        uint64_t handler = 0;
        uint64_t handler_data = 0;
        bool has_handler = false;
        bool machframe_popped = false;

        for (size_t depth = 0; depth < MAX_UNWIND_CHAIN_DEPTH; ++depth)
        {
            bool chained = false;
            RuntimeFunction64 next_rf{};
            const bool is_chained_step = (depth != 0);
            if (!unwind_info_frame_step(image_base, image_size,
                                        current.unwind_info_address,
                                        prologue_offset,
                                        context, read_mem, user_data,
                                        &establisher, is_chained_step,
                                        is_chained_step ? nullptr : &has_handler,
                                        is_chained_step ? nullptr : &handler,
                                        is_chained_step ? nullptr : &handler_data,
                                        &chained, &next_rf, &machframe_popped))
                return false;
            if (!chained)
            {
                /* Pop caller return address unless already modified by UWOP_PUSH_MACHFRAME. */
                if (!machframe_popped)
                {
                    uint64_t ret_ip = 0;
                    if (!read_mem(user_data, context->rsp, &ret_ip, sizeof(ret_ip)))
                        return false;
                    if (context->rsp > UINT64_MAX - 8)
                        return false;
                    context->rip = ret_ip;
                    context->rsp += 8;
                }
                if (out_establisher_frame) *out_establisher_frame = establisher;
                if (has_handler && handler_type != 0)
                {
                    if (out_handler) *out_handler = handler;
                    if (out_handler_data) *out_handler_data = handler_data;
                }
                return true;
            }
            current = next_rf;
        }
        return false; /* Exceeded MAX_UNWIND_CHAIN_DEPTH. */
    }
}
}
}
