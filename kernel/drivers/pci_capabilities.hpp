#pragma once

/*
 * Read-only parser for the standard PCI capability list in a 256-byte
 * conventional configuration space.
 *
 * Discovery only: nothing here enables MSI/MSI-X, writes any register, or
 * touches BAR MMIO. The parser never asks its reader for an offset outside
 * 0..255. It depends on <stdint.h> only so it builds both freestanding in
 * the kernel and in the standalone host test.
 */

#include <stdint.h>

namespace PCI
{
namespace Capabilities
{
    constexpr uint16_t CONFIG_SPACE_SIZE = 256;
    /* First byte after the 64-byte standard header; list pointers below
     * this would point into the header itself. */
    constexpr uint8_t LIST_START = 0x40;
    /* Hard cap on links followed. Dword alignment allows at most 48
     * records in 0x40..0xFC; 32 is far above anything real devices use. */
    constexpr uint8_t MAX_LINKS = 32;

    constexpr uint8_t CAP_ID_MSI = 0x05;
    constexpr uint8_t CAP_ID_MSIX = 0x11;

    /* Reads one byte of configuration space. Returns false if unreadable. */
    typedef bool (*ConfigByteReader)(void* context, uint16_t offset,
                                     uint8_t* value);

    enum class Status : uint8_t
    {
        Ok,             /* list walked and validated; may hold MSI/MSI-X */
        NoCapabilities, /* valid: no capability list present */
        Malformed,      /* list or MSI/MSI-X record failed validation */
        Unreadable,     /* configuration space could not be read */
        Unsupported     /* header type not handled (not 0 or 1) */
    };

    enum class Error : uint8_t
    {
        None,
        ReadFailed,
        UnsupportedHeaderType,
        BadPointerAlignment,
        PointerOutOfRange,
        TruncatedCapability,
        Cycle,
        LinkLimit,
        DuplicateCapability,
        BadMsi,
        BadMsix
    };

    struct Entry
    {
        uint8_t id;
        uint8_t offset;
    };

    struct MsiInfo
    {
        uint8_t offset;
        uint8_t length;            /* 10, 14, 20 or 24 bytes */
        uint8_t vectors_supported; /* 1, 2, 4, 8, 16 or 32 */
        bool address_64bit;
        bool per_vector_masking;
        bool enabled;              /* state as found; never changed here */
    };

    struct MsixInfo
    {
        uint8_t offset;            /* record is always 12 bytes */
        uint16_t table_size;       /* 1..2048 entries */
        uint8_t table_bir;
        uint32_t table_offset;     /* byte offset within the BAR, 8-aligned */
        uint8_t pba_bir;
        uint32_t pba_offset;       /* byte offset within the BAR, 8-aligned */
        bool enabled;
        bool function_masked;
    };

    struct Result
    {
        Status status;
        Error error;            /* None unless Malformed/Unreadable/Unsupported */
        uint16_t error_offset;  /* offending pointer/record/offset */
        uint8_t header_type;    /* header type with multi-function bit masked */
        uint8_t count;          /* records visited (kept for diagnostics) */
        bool has_msi;           /* only ever set when status == Ok */
        bool has_msix;          /* only ever set when status == Ok */
        MsiInfo msi;
        MsixInfo msix;
        Entry entries[MAX_LINKS];
    };

    inline bool list_is_valid(const Result& result)
    {
        return result.status == Status::Ok ||
               result.status == Status::NoCapabilities;
    }

    /* Static, bounded text for diagnostics. */
    inline const char* describe(Error error)
    {
        switch (error)
        {
        case Error::None: return "none";
        case Error::ReadFailed: return "configuration space read failed";
        case Error::UnsupportedHeaderType: return "unsupported header type";
        case Error::BadPointerAlignment: return "capability pointer not dword aligned";
        case Error::PointerOutOfRange: return "capability pointer below 0x40";
        case Error::TruncatedCapability: return "capability record exceeds 256 bytes";
        case Error::Cycle: return "capability list cycle";
        case Error::LinkLimit: return "capability list exceeds link limit";
        case Error::DuplicateCapability: return "duplicate MSI/MSI-X capability";
        case Error::BadMsi: return "invalid MSI capability";
        case Error::BadMsix: return "invalid MSI-X capability";
        }
        return "unknown";
    }

    namespace detail
    {
        struct Cursor
        {
            ConfigByteReader read;
            void* context;
            Error fault;
            uint16_t fault_offset;
        };

        /* Records the first fault only; always returns false. */
        inline bool set_fault(Cursor& c, Error error, uint16_t offset)
        {
            if (c.fault == Error::None)
            {
                c.fault = error;
                c.fault_offset = offset;
            }
            return false;
        }

        /* The only place the reader is called: guards 0..255. */
        inline bool read8(Cursor& c, uint16_t offset, uint8_t& value)
        {
            if (offset >= CONFIG_SPACE_SIZE)
                return set_fault(c, Error::TruncatedCapability, offset);
            uint8_t byte = 0;
            if (c.read == nullptr || !c.read(c.context, offset, &byte))
                return set_fault(c, Error::ReadFailed, offset);
            value = byte;
            return true;
        }

        inline bool read16(Cursor& c, uint16_t offset, uint16_t& value)
        {
            uint8_t lo = 0, hi = 0;
            if (!read8(c, offset, lo) ||
                !read8(c, static_cast<uint16_t>(offset + 1), hi))
                return false;
            value = static_cast<uint16_t>(lo | (hi << 8));
            return true;
        }

        inline bool read32(Cursor& c, uint16_t offset, uint32_t& value)
        {
            uint32_t result = 0;
            for (uint16_t i = 0; i < 4; ++i)
            {
                uint8_t byte = 0;
                if (!read8(c, static_cast<uint16_t>(offset + i), byte))
                    return false;
                result |= static_cast<uint32_t>(byte) << (8U * i);
            }
            value = result;
            return true;
        }

        /* Message control: bit 7 64-bit, bit 8 per-vector mask, bits 3:1
         * multiple message capable (log2 vectors, 0..5 valid), bit 0 enable. */
        inline bool parse_msi(Cursor& c, Result& r, uint8_t offset)
        {
            if (r.has_msi)
                return set_fault(c, Error::DuplicateCapability, offset);

            uint16_t control = 0;
            if (!read16(c, static_cast<uint16_t>(offset + 2), control))
                return false;

            const bool is64 = (control & 0x0080U) != 0;
            const bool masking = (control & 0x0100U) != 0;
            const uint8_t length = is64 ? (masking ? 24 : 14)
                                        : (masking ? 20 : 10);
            if (offset + length > CONFIG_SPACE_SIZE)
                return set_fault(c, Error::TruncatedCapability, offset);

            const uint8_t log2_vectors =
                static_cast<uint8_t>((control >> 1) & 7U);
            if (log2_vectors > 5)
                return set_fault(c, Error::BadMsi, offset);

            r.msi.offset = offset;
            r.msi.length = length;
            r.msi.vectors_supported = static_cast<uint8_t>(1U << log2_vectors);
            r.msi.address_64bit = is64;
            r.msi.per_vector_masking = masking;
            r.msi.enabled = (control & 0x0001U) != 0;
            r.has_msi = true;
            return true;
        }

        /* Control: bit 15 enable, bit 14 function mask, bits 10:0 size-1.
         * Table/PBA dwords: bits 2:0 BIR, bits 31:3 8-byte aligned offset.
         * The BAR itself is never read, so offsets are not checked against
         * the BAR's real size. */
        inline bool parse_msix(Cursor& c, Result& r, uint8_t offset)
        {
            if (r.has_msix)
                return set_fault(c, Error::DuplicateCapability, offset);
            if (offset + 12 > CONFIG_SPACE_SIZE)
                return set_fault(c, Error::TruncatedCapability, offset);

            uint16_t control = 0;
            uint32_t table = 0, pba = 0;
            if (!read16(c, static_cast<uint16_t>(offset + 2), control) ||
                !read32(c, static_cast<uint16_t>(offset + 4), table) ||
                !read32(c, static_cast<uint16_t>(offset + 8), pba))
                return false;

            const uint8_t bar_count = (r.header_type == 1) ? 2 : 6;
            const uint8_t table_bir = static_cast<uint8_t>(table & 7U);
            const uint8_t pba_bir = static_cast<uint8_t>(pba & 7U);
            if (table_bir >= bar_count || pba_bir >= bar_count)
                return set_fault(c, Error::BadMsix, offset);

            const uint16_t size = static_cast<uint16_t>((control & 0x07FFU) + 1);
            const uint64_t table_start = table & ~7U;
            const uint64_t pba_start = pba & ~7U;
            const uint64_t table_end = table_start + static_cast<uint64_t>(size) * 16U;
            const uint64_t pba_end = pba_start + ((static_cast<uint64_t>(size) + 63U) / 64U) * 8U;
            if (table_end > 0x100000000ULL || pba_end > 0x100000000ULL)
                return set_fault(c, Error::BadMsix, offset);
            if (table_bir == pba_bir &&
                table_start < pba_end && pba_start < table_end)
                return set_fault(c, Error::BadMsix, offset);

            r.msix.offset = offset;
            r.msix.table_size = size;
            r.msix.table_bir = table_bir;
            r.msix.table_offset = static_cast<uint32_t>(table_start);
            r.msix.pba_bir = pba_bir;
            r.msix.pba_offset = static_cast<uint32_t>(pba_start);
            r.msix.enabled = (control & 0x8000U) != 0;
            r.msix.function_masked = (control & 0x4000U) != 0;
            r.has_msix = true;
            return true;
        }

        inline Result finish_fault(Result& r, const Cursor& c)
        {
            r.status = (c.fault == Error::ReadFailed) ? Status::Unreadable
                                                      : Status::Malformed;
            r.error = c.fault;
            r.error_offset = c.fault_offset;
            r.has_msi = false;
            r.has_msix = false;
            return r;
        }
    }

    /*
     * Walks the capability list. Consume r.msi / r.msix only when
     * status == Ok. On Malformed/Unreadable/Unsupported, has_msi/has_msix
     * are cleared; error, error_offset, count and entries remain for
     * diagnostics.
     */
    inline Result parse(ConfigByteReader reader, void* context)
    {
        Result r{};
        r.status = Status::NoCapabilities;
        r.error = Error::None;
        detail::Cursor c{reader, context, Error::None, 0};

        uint16_t status_register = 0;
        uint8_t header = 0;
        if (!detail::read16(c, 0x06, status_register) ||
            !detail::read8(c, 0x0E, header))
            return detail::finish_fault(r, c);
        r.header_type = static_cast<uint8_t>(header & 0x7FU);

        if ((status_register & 0x0010U) == 0) /* Capabilities List bit */
            return r;

        if (r.header_type != 0 && r.header_type != 1)
        {
            r.status = Status::Unsupported;
            r.error = Error::UnsupportedHeaderType;
            r.error_offset = 0x0E;
            return r;
        }

        uint8_t pointer = 0;
        if (!detail::read8(c, 0x34, pointer))
            return detail::finish_fault(r, c);
        if (pointer == 0)
            return r;

        r.status = Status::Ok;
        uint64_t visited = 0; /* one bit per dword: offset >> 2 is 0..63 */
        while (pointer != 0)
        {
            if ((pointer & 3U) != 0)
                { detail::set_fault(c, Error::BadPointerAlignment, pointer); break; }
            if (pointer < LIST_START)
                { detail::set_fault(c, Error::PointerOutOfRange, pointer); break; }
            const uint64_t bit = 1ULL << (pointer >> 2);
            if ((visited & bit) != 0)
                { detail::set_fault(c, Error::Cycle, pointer); break; }
            if (r.count >= MAX_LINKS)
                { detail::set_fault(c, Error::LinkLimit, pointer); break; }
            visited |= bit;

            uint8_t id = 0, next = 0;
            if (!detail::read8(c, pointer, id) ||
                !detail::read8(c, static_cast<uint16_t>(pointer + 1), next))
                break;
            r.entries[r.count].id = id;
            r.entries[r.count].offset = pointer;
            ++r.count;

            if (id == CAP_ID_MSI && !detail::parse_msi(c, r, pointer))
                break;
            if (id == CAP_ID_MSIX && !detail::parse_msix(c, r, pointer))
                break;
            pointer = next;
        }

        if (c.fault != Error::None)
            return detail::finish_fault(r, c);
        return r;
    }
}
}
