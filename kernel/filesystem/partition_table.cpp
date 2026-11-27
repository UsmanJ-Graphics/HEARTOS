#include "partition_table.hpp"

namespace
{
    constexpr uint32_t SECTOR_SIZE = 512;
    constexpr uint32_t GPT_HEADER_MIN_SIZE = 92;
    constexpr uint32_t GPT_ENTRY_SIZE = 128;
    constexpr uint32_t GPT_MAX_ENTRIES = 128;
    constexpr uint32_t GPT_PRIMARY_HEADER_LBA = 1;
    constexpr uint8_t PROTECTIVE_MBR_TYPE = 0xEE;
    constexpr uint8_t GPT_SIGNATURE[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};

    static uint32_t read_le32(const uint8_t* bytes)
    {
        return static_cast<uint32_t>(bytes[0]) |
               (static_cast<uint32_t>(bytes[1]) << 8) |
               (static_cast<uint32_t>(bytes[2]) << 16) |
               (static_cast<uint32_t>(bytes[3]) << 24);
    }

    static uint64_t read_le64(const uint8_t* bytes)
    {
        return static_cast<uint64_t>(read_le32(bytes)) |
               (static_cast<uint64_t>(read_le32(bytes + 4)) << 32);
    }

    static bool all_zero(const uint8_t* bytes, uint32_t length)
    {
        for (uint32_t index = 0; index < length; ++index)
        {
            if (bytes[index] != 0)
                return false;
        }
        return true;
    }

    static uint32_t crc32_update(uint32_t crc, const uint8_t* bytes,
                                 uint32_t length)
    {
        for (uint32_t index = 0; index < length; ++index)
        {
            crc ^= bytes[index];
            for (uint32_t bit = 0; bit < 8; ++bit)
            {
                const uint32_t low_bit = crc & 1U;
                crc >>= 1;
                if (low_bit)
                    crc ^= 0xEDB88320U;
            }
        }
        return crc;
    }

    static uint32_t crc32(const uint8_t* bytes, uint32_t length)
    {
        return crc32_update(0xFFFFFFFFU, bytes, length) ^ 0xFFFFFFFFU;
    }

    static bool has_protective_mbr(const uint8_t* sector)
    {
        if (sector[510] != 0x55 || sector[511] != 0xAA)
            return false;

        for (uint32_t entry = 0; entry < 4; ++entry)
        {
            const uint32_t offset = 446 + entry * 16;
            if (sector[offset + 4] == PROTECTIVE_MBR_TYPE)
                return true;
        }
        return false;
    }
}

namespace PartitionTable
{
    bool scan_primary(SectorReader read_sector, uint64_t disk_sector_count,
                      Summary* summary)
    {
        if (!summary)
            return false;
        *summary = {};

        if (!read_sector || disk_sector_count < 3)
            return false;

        uint8_t sector[SECTOR_SIZE];
        if (!read_sector(0, sector) || !has_protective_mbr(sector))
            return false;
        summary->protective_mbr = true;

        if (!read_sector(GPT_PRIMARY_HEADER_LBA, sector))
            return false;
        for (uint32_t index = 0; index < sizeof(GPT_SIGNATURE); ++index)
        {
            if (sector[index] != GPT_SIGNATURE[index])
                return false;
        }

        const uint32_t revision = read_le32(sector + 8);
        const uint32_t header_size = read_le32(sector + 12);
        const uint32_t expected_header_crc = read_le32(sector + 16);
        if ((revision >> 16) != 1 ||
            header_size < GPT_HEADER_MIN_SIZE ||
            header_size > SECTOR_SIZE || read_le32(sector + 20) != 0)
        {
            return false;
        }

        uint8_t header_copy[SECTOR_SIZE];
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
            header_copy[index] = sector[index];
        header_copy[16] = 0;
        header_copy[17] = 0;
        header_copy[18] = 0;
        header_copy[19] = 0;
        if (crc32(header_copy, header_size) != expected_header_crc)
            return false;

        const uint64_t current_lba = read_le64(sector + 24);
        const uint64_t backup_lba = read_le64(sector + 32);
        const uint64_t first_usable_lba = read_le64(sector + 40);
        const uint64_t last_usable_lba = read_le64(sector + 48);
        const uint64_t entries_lba = read_le64(sector + 72);
        const uint32_t entry_count = read_le32(sector + 80);
        const uint32_t entry_size = read_le32(sector + 84);
        const uint32_t expected_entries_crc = read_le32(sector + 88);

        if (current_lba != GPT_PRIMARY_HEADER_LBA ||
            backup_lba <= current_lba || backup_lba >= disk_sector_count ||
            first_usable_lba < 2 || first_usable_lba > last_usable_lba ||
            last_usable_lba >= disk_sector_count ||
            backup_lba <= last_usable_lba ||
            all_zero(sector + 56, 16) || entry_count == 0 ||
            entry_count > GPT_MAX_ENTRIES || entry_size != GPT_ENTRY_SIZE)
        {
            return false;
        }

        const uint64_t entries_bytes =
            static_cast<uint64_t>(entry_count) * entry_size;
        const uint64_t entries_sectors =
            (entries_bytes + SECTOR_SIZE - 1) / SECTOR_SIZE;
        if (entries_lba < 2 || entries_lba >= disk_sector_count ||
            entries_sectors > disk_sector_count - entries_lba ||
            entries_lba + entries_sectors > first_usable_lba ||
            entries_lba + entries_sectors > backup_lba)
        {
            return false;
        }

        summary->entry_count = entry_count;
        summary->first_usable_lba = first_usable_lba;
        summary->last_usable_lba = last_usable_lba;

        uint64_t partition_starts[GPT_MAX_ENTRIES];
        uint64_t partition_ends[GPT_MAX_ENTRIES];
        uint32_t parsed_entries = 0;
        uint32_t partitions_found = 0;
        uint64_t remaining_bytes = entries_bytes;
        uint32_t entries_crc = 0xFFFFFFFFU;

        for (uint64_t sector_index = 0;
             sector_index < entries_sectors;
             ++sector_index)
        {
            if (!read_sector(entries_lba + sector_index, sector))
                return false;

            const uint32_t bytes_this_sector = remaining_bytes < SECTOR_SIZE
                ? static_cast<uint32_t>(remaining_bytes)
                : SECTOR_SIZE;
            entries_crc = crc32_update(entries_crc, sector,
                                       bytes_this_sector);

            for (uint32_t offset = 0;
                 offset + GPT_ENTRY_SIZE <= bytes_this_sector &&
                     parsed_entries < entry_count;
                 offset += GPT_ENTRY_SIZE, ++parsed_entries)
            {
                const uint8_t* const entry = sector + offset;
                if (all_zero(entry, 16))
                    continue;

                const uint64_t first_lba = read_le64(entry + 32);
                const uint64_t last_lba = read_le64(entry + 40);
                if (all_zero(entry + 16, 16) || first_lba > last_lba ||
                    first_lba < first_usable_lba ||
                    last_lba > last_usable_lba)
                {
                    return false;
                }

                for (uint32_t previous = 0;
                     previous < partitions_found; ++previous)
                {
                    if (first_lba <= partition_ends[previous] &&
                        partition_starts[previous] <= last_lba)
                    {
                        return false;
                    }
                }

                if (partitions_found == 0)
                {
                    summary->first_partition_start_lba = first_lba;
                    summary->first_partition_end_lba = last_lba;
                }
                partition_starts[partitions_found] = first_lba;
                partition_ends[partitions_found] = last_lba;
                ++partitions_found;
            }
            remaining_bytes -= bytes_this_sector;
        }

        if (parsed_entries != entry_count || remaining_bytes != 0 ||
            (entries_crc ^ 0xFFFFFFFFU) != expected_entries_crc)
        {
            return false;
        }

        summary->partition_count = partitions_found;
        summary->valid_primary_gpt = true;
        return true;
    }
}
