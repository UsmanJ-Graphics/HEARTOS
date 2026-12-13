#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace WinAPI
{
namespace CodePage
{
    constexpr uint32_t CP_UTF8 = 65001;
    constexpr uint32_t CP1252 = 1252;

    constexpr uint32_t MB_ERR_INVALID_CHARS = 0x00000008u;
    constexpr uint32_t WC_NO_BEST_FIT_CHARS = 0x00000400u;
    constexpr uint32_t WC_ERR_INVALID_CHARS = 0x00000080u;

    constexpr uint32_t ERROR_INVALID_PARAMETER = 87;
    constexpr uint32_t ERROR_INSUFFICIENT_BUFFER = 122;
    constexpr uint32_t ERROR_INVALID_FLAGS = 1004;
    constexpr uint32_t ERROR_NO_UNICODE_TRANSLATION = 1113;
    constexpr uint32_t ERROR_NOACCESS = 998;

    constexpr size_t MAX_INPUT_BYTES = 4096;
    constexpr size_t MAX_WIDE_UNITS = 4096;
    constexpr size_t MAX_OUTPUT_BYTES = MAX_WIDE_UNITS * 3;

    enum class Status : uint8_t
    {
        Ok,
        InvalidParameter,
        InvalidFlags,
        InvalidCodePage,
        NoUnicodeTranslation,
        InsufficientBuffer
    };

    struct GuestAccess
    {
        bool (*read)(void* context, void* destination, uint64_t source,
                     size_t length);
        bool (*write)(void* context, uint64_t destination,
                      const void* source, size_t length);
        bool (*writable)(void* context, uint64_t destination, size_t length);
        void* context;
    };

    struct Scratch
    {
        uint8_t narrow_input[MAX_INPUT_BYTES];
        uint16_t wide_input[MAX_WIDE_UNITS];
        uint16_t wide_output[MAX_WIDE_UNITS];
        uint8_t narrow_output[MAX_OUTPUT_BYTES];
    };

    struct CallResult
    {
        uint32_t count;
        uint32_t error;
    };

    static constexpr uint16_t CP1252_HIGH_TABLE[32] = {
        0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
        0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
        0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
        0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178};

    inline uint16_t cp1252_high(uint8_t byte)
    {
        return CP1252_HIGH_TABLE[byte - 0x80];
    }

    inline bool cp1252_low(uint16_t unit, uint8_t* byte)
    {
        if (unit <= 0x7F || (unit >= 0xA0 && unit <= 0xFF))
        {
            *byte = static_cast<uint8_t>(unit);
            return true;
        }
        for (uint8_t value = 0x80; value <= 0x9F; ++value)
        {
            if (cp1252_high(value) == unit)
            {
                *byte = value;
                return true;
            }
        }
        return false;
    }

    inline Status decode_utf8(const uint8_t* source, size_t length,
                              size_t* index, uint32_t* code_point)
    {
        const uint8_t first = source[*index];
        if (first < 0x80)
        {
            *code_point = first;
            ++*index;
            return Status::Ok;
        }

        size_t continuation = 0;
        uint32_t value = 0;
        uint32_t minimum = 0;
        if (first >= 0xC2 && first <= 0xDF)
        {
            continuation = 1;
            value = first & 0x1F;
            minimum = 0x80;
        }
        else if (first >= 0xE0 && first <= 0xEF)
        {
            continuation = 2;
            value = first & 0x0F;
            minimum = 0x800;
        }
        else if (first >= 0xF0 && first <= 0xF4)
        {
            continuation = 3;
            value = first & 0x07;
            minimum = 0x10000;
        }
        else
        {
            return Status::NoUnicodeTranslation;
        }

        if (continuation > length - *index - 1)
            return Status::NoUnicodeTranslation;
        for (size_t offset = 1; offset <= continuation; ++offset)
        {
            const uint8_t byte = source[*index + offset];
            if ((byte & 0xC0) != 0x80)
                return Status::NoUnicodeTranslation;
            value = (value << 6) | (byte & 0x3F);
        }
        if (value < minimum || value > 0x10FFFF ||
            (value >= 0xD800 && value <= 0xDFFF))
        {
            return Status::NoUnicodeTranslation;
        }
        *code_point = value;
        *index += continuation + 1;
        return Status::Ok;
    }

    inline size_t encode_utf8(uint32_t code_point, uint8_t* destination,
                              size_t capacity, size_t position)
    {
        if (code_point <= 0x7F)
        {
            if (position < capacity)
                destination[position] = static_cast<uint8_t>(code_point);
            return position + 1;
        }
        if (code_point <= 0x7FF)
        {
            if (position + 1 < capacity)
            {
                destination[position] =
                    static_cast<uint8_t>(0xC0 | (code_point >> 6));
                destination[position + 1] =
                    static_cast<uint8_t>(0x80 | (code_point & 0x3F));
            }
            return position + 2;
        }
        if (code_point <= 0xFFFF)
        {
            if (position + 2 < capacity)
            {
                destination[position] =
                    static_cast<uint8_t>(0xE0 | (code_point >> 12));
                destination[position + 1] =
                    static_cast<uint8_t>(0x80 | ((code_point >> 6) & 0x3F));
                destination[position + 2] =
                    static_cast<uint8_t>(0x80 | (code_point & 0x3F));
            }
            return position + 3;
        }
        if (position + 3 < capacity)
        {
            destination[position] =
                static_cast<uint8_t>(0xF0 | (code_point >> 18));
            destination[position + 1] =
                static_cast<uint8_t>(0x80 | ((code_point >> 12) & 0x3F));
            destination[position + 2] =
                static_cast<uint8_t>(0x80 | ((code_point >> 6) & 0x3F));
            destination[position + 3] =
                static_cast<uint8_t>(0x80 | (code_point & 0x3F));
        }
        return position + 4;
    }

    inline Status validate_multi_byte_to_wide(uint32_t code_page,
                                              uint32_t flags)
    {
        if (code_page == CP_UTF8)
            return (flags & ~MB_ERR_INVALID_CHARS) == 0
                ? Status::Ok : Status::InvalidFlags;
        if (code_page == CP1252)
            return flags == 0 ? Status::Ok : Status::InvalidFlags;
        return Status::InvalidCodePage;
    }

    inline Status validate_wide_to_multi_byte(uint32_t code_page,
                                              uint32_t flags)
    {
        if (code_page == CP_UTF8)
            return (flags & ~WC_ERR_INVALID_CHARS) == 0
                ? Status::Ok : Status::InvalidFlags;
        if (code_page == CP1252)
            return (flags & ~WC_NO_BEST_FIT_CHARS) == 0
                ? Status::Ok : Status::InvalidFlags;
        return Status::InvalidCodePage;
    }

    inline Status multi_byte_to_wide_core(
        uint32_t code_page, uint32_t flags, const uint8_t* source,
        size_t source_bytes, uint16_t* destination, size_t destination_capacity,
        size_t* required)
    {
        if (!required)
            return Status::InvalidParameter;
        *required = 0;
        if (source_bytes > MAX_INPUT_BYTES)
            return Status::InvalidParameter;
        if (!source && source_bytes != 0)
            return Status::InvalidParameter;
        if (!destination && destination_capacity != 0)
            return Status::InvalidParameter;

        const Status validation = validate_multi_byte_to_wide(code_page, flags);
        if (validation != Status::Ok)
            return validation;

        size_t position = 0;
        if (code_page == CP1252)
        {
            for (size_t index = 0; index < source_bytes; ++index)
            {
                const uint8_t byte = source[index];
                const uint16_t unit = byte < 0x80 || byte >= 0xA0
                    ? byte : cp1252_high(byte);
                if (destination && position < destination_capacity)
                    destination[position] = unit;
                ++position;
            }
        }
        else
        {
            const bool strict = (flags & MB_ERR_INVALID_CHARS) != 0;
            size_t index = 0;
            while (index < source_bytes)
            {
                uint32_t code_point = 0;
                const size_t before = index;
                const Status status =
                    decode_utf8(source, source_bytes, &index, &code_point);
                if (status != Status::Ok)
                {
                    if (strict)
                    {
                        *required = 0;
                        return Status::NoUnicodeTranslation;
                    }
                    code_point = 0xFFFD;
                    index = before + 1;
                }
                if (code_point <= 0xFFFF)
                {
                    if (destination && position < destination_capacity)
                        destination[position] =
                            static_cast<uint16_t>(code_point);
                    ++position;
                }
                else
                {
                    const uint32_t value = code_point - 0x10000;
                    const uint16_t high =
                        static_cast<uint16_t>(0xD800 | (value >> 10));
                    const uint16_t low =
                        static_cast<uint16_t>(0xDC00 | (value & 0x3FF));
                    if (destination && position < destination_capacity)
                        destination[position] = high;
                    ++position;
                    if (destination && position < destination_capacity)
                        destination[position] = low;
                    ++position;
                }
            }
        }

        *required = position;
        if (destination && position > destination_capacity)
            return Status::InsufficientBuffer;
        return Status::Ok;
    }

    inline Status wide_to_multi_byte_core(
        uint32_t code_page, uint32_t flags, const uint16_t* source,
        size_t source_units, uint8_t* destination,
        size_t destination_capacity, uint8_t default_char, size_t* required,
        bool* default_used)
    {
        if (!required || !default_used)
            return Status::InvalidParameter;
        *required = 0;
        *default_used = false;
        if (source_units > MAX_WIDE_UNITS)
            return Status::InvalidParameter;
        if (!source && source_units != 0)
            return Status::InvalidParameter;
        if (!destination && destination_capacity != 0)
            return Status::InvalidParameter;

        const Status validation = validate_wide_to_multi_byte(code_page, flags);
        if (validation != Status::Ok)
            return validation;

        size_t position = 0;
        if (code_page == CP1252)
        {
            for (size_t index = 0; index < source_units; ++index)
            {
                const uint16_t unit = source[index];
                uint8_t byte = default_char;
                bool mapped = false;
                if (unit >= 0xD800 && unit <= 0xDBFF)
                {
                    if (index + 1 < source_units)
                    {
                        const uint16_t next = source[index + 1];
                        if (next >= 0xDC00 && next <= 0xDFFF)
                            ++index;
                    }
                }
                else if (unit >= 0xDC00 && unit <= 0xDFFF)
                {
                    mapped = false;
                }
                else
                {
                    mapped = cp1252_low(unit, &byte);
                }
                if (!mapped)
                    *default_used = true;
                if (destination && position < destination_capacity)
                    destination[position] = byte;
                ++position;
            }
        }
        else
        {
            const bool strict = (flags & WC_ERR_INVALID_CHARS) != 0;
            size_t index = 0;
            while (index < source_units)
            {
                const uint16_t unit = source[index];
                uint32_t code_point = unit;
                if (unit >= 0xD800 && unit <= 0xDBFF)
                {
                    if (index + 1 < source_units)
                    {
                        const uint16_t next = source[index + 1];
                        if (next >= 0xDC00 && next <= 0xDFFF)
                        {
                            code_point = 0x10000 +
                                ((static_cast<uint32_t>(unit - 0xD800) << 10) |
                                 (next - 0xDC00));
                            ++index;
                        }
                        else
                        {
                            if (strict)
                            {
                                *required = 0;
                                return Status::NoUnicodeTranslation;
                            }
                            code_point = 0xFFFD;
                        }
                    }
                    else
                    {
                        if (strict)
                        {
                            *required = 0;
                            return Status::NoUnicodeTranslation;
                        }
                        code_point = 0xFFFD;
                    }
                }
                else if (unit >= 0xDC00 && unit <= 0xDFFF)
                {
                    if (strict)
                    {
                        *required = 0;
                        return Status::NoUnicodeTranslation;
                    }
                    code_point = 0xFFFD;
                }
                position = encode_utf8(code_point, destination,
                                       destination_capacity, position);
                ++index;
            }
        }

        *required = position;
        if (destination && position > destination_capacity)
            return Status::InsufficientBuffer;
        return Status::Ok;
    }

    inline uint32_t error_for(Status status)
    {
        switch (status)
        {
        case Status::Ok:
            return 0;
        case Status::InvalidParameter:
        case Status::InvalidCodePage:
            return ERROR_INVALID_PARAMETER;
        case Status::InvalidFlags:
            return ERROR_INVALID_FLAGS;
        case Status::NoUnicodeTranslation:
            return ERROR_NO_UNICODE_TRANSLATION;
        case Status::InsufficientBuffer:
            return ERROR_INSUFFICIENT_BUFFER;
        }
        return ERROR_INVALID_PARAMETER;
    }

    inline CallResult multi_byte_to_wide(
        GuestAccess& memory, Scratch& scratch, uint32_t code_page,
        uint32_t flags, uint64_t source, int32_t source_bytes,
        uint64_t destination, int32_t destination_units)
    {
        if (!memory.read || !memory.write || !memory.writable)
            return {0, ERROR_INVALID_PARAMETER};
        const Status validation = validate_multi_byte_to_wide(code_page, flags);
        if (validation != Status::Ok)
            return {0, error_for(validation)};
        if (!source || source_bytes == 0 || source_bytes < -1)
            return {0, ERROR_INVALID_PARAMETER};
        if (destination_units < 0)
            return {0, ERROR_INVALID_PARAMETER};
        if (destination_units > 0 && !destination)
            return {0, ERROR_INVALID_PARAMETER};

        size_t length = 0;
        if (source_bytes == -1)
        {
            while (length < MAX_INPUT_BYTES)
            {
                if (source > UINT64_MAX - length)
                    return {0, ERROR_NOACCESS};
                uint8_t byte = 0;
                if (!memory.read(memory.context, &byte, source + length, 1))
                    return {0, ERROR_NOACCESS};
                scratch.narrow_input[length++] = byte;
                if (byte == 0)
                    break;
            }
            if (length == 0 || scratch.narrow_input[length - 1] != 0)
                return {0, ERROR_INVALID_PARAMETER};
        }
        else
        {
            if (static_cast<uint32_t>(source_bytes) > MAX_INPUT_BYTES)
                return {0, ERROR_INVALID_PARAMETER};
            length = static_cast<size_t>(source_bytes);
            if (!memory.read(memory.context, scratch.narrow_input, source,
                             length))
                return {0, ERROR_NOACCESS};
        }

        size_t required = 0;
        uint16_t* const output = destination_units > 0
            ? scratch.wide_output : nullptr;
        const size_t capacity = destination_units > 0
            ? static_cast<size_t>(destination_units) : 0;
        const Status status = multi_byte_to_wide_core(
            code_page, flags, scratch.narrow_input, length, output, capacity,
            &required);
        if (status == Status::InsufficientBuffer && destination_units != 0)
            return {0, ERROR_INSUFFICIENT_BUFFER};
        if (status != Status::Ok && status != Status::InsufficientBuffer)
            return {0, error_for(status)};

        if (destination_units > 0)
        {
            const size_t bytes = required * sizeof(uint16_t);
            if (bytes != 0)
            {
                if (!memory.writable(memory.context, destination, bytes) ||
                    !memory.write(memory.context, destination,
                                  scratch.wide_output, bytes))
                    return {0, ERROR_NOACCESS};
            }
        }
        return {static_cast<uint32_t>(required), 0};
    }

    inline CallResult wide_to_multi_byte(
        GuestAccess& memory, Scratch& scratch, uint32_t code_page,
        uint32_t flags, uint64_t source, int32_t source_units,
        uint64_t destination, int32_t destination_bytes,
        uint64_t default_character, uint64_t used_default)
    {
        if (!memory.read || !memory.write || !memory.writable)
            return {0, ERROR_INVALID_PARAMETER};
        const Status validation = validate_wide_to_multi_byte(code_page, flags);
        if (validation != Status::Ok)
            return {0, error_for(validation)};
        if (!source || source_units == 0 || source_units < -1)
            return {0, ERROR_INVALID_PARAMETER};
        if (destination_bytes < 0)
            return {0, ERROR_INVALID_PARAMETER};
        if (destination_bytes > 0 && !destination)
            return {0, ERROR_INVALID_PARAMETER};

        size_t units = 0;
        if (source_units == -1)
        {
            while (units < MAX_WIDE_UNITS)
            {
                if (units > (UINT64_MAX - source) / sizeof(uint16_t))
                    return {0, ERROR_NOACCESS};
                uint16_t unit = 0;
                if (!memory.read(memory.context, &unit,
                                 source + units * sizeof(uint16_t),
                                 sizeof(uint16_t)))
                    return {0, ERROR_NOACCESS};
                scratch.wide_input[units++] = unit;
                if (unit == 0)
                    break;
            }
            if (units == 0 || scratch.wide_input[units - 1] != 0)
                return {0, ERROR_INVALID_PARAMETER};
        }
        else
        {
            if (static_cast<uint32_t>(source_units) > MAX_WIDE_UNITS)
                return {0, ERROR_INVALID_PARAMETER};
            units = static_cast<size_t>(source_units);
            if (!memory.read(memory.context, scratch.wide_input, source,
                             units * sizeof(uint16_t)))
                return {0, ERROR_NOACCESS};
        }

        uint8_t default_char = '?';
        if (default_character != 0 &&
            !memory.read(memory.context, &default_char, default_character,
                         sizeof(default_char)))
            return {0, ERROR_NOACCESS};
        if (used_default != 0 &&
            !memory.writable(memory.context, used_default, sizeof(uint32_t)))
            return {0, ERROR_NOACCESS};

        size_t required = 0;
        bool used = false;
        uint8_t* const output = destination_bytes > 0
            ? scratch.narrow_output : nullptr;
        const size_t capacity = destination_bytes > 0
            ? static_cast<size_t>(destination_bytes) : 0;
        const Status status = wide_to_multi_byte_core(
            code_page, flags, scratch.wide_input, units, output, capacity,
            default_char, &required, &used);
        if (status == Status::InsufficientBuffer && destination_bytes != 0)
            return {0, ERROR_INSUFFICIENT_BUFFER};
        if (status != Status::Ok && status != Status::InsufficientBuffer)
            return {0, error_for(status)};

        if (destination_bytes > 0 && required != 0)
        {
            if (!memory.writable(memory.context, destination, required) ||
                !memory.write(memory.context, destination,
                              scratch.narrow_output, required))
                return {0, ERROR_NOACCESS};
        }
        if (used_default != 0)
        {
            const uint32_t value = used ? 1u : 0u;
            if (!memory.write(memory.context, used_default, &value,
                              sizeof(value)))
                return {0, ERROR_NOACCESS};
        }
        return {static_cast<uint32_t>(required), 0};
    }
}
}
}
