#pragma once

#include <stdint.h>

namespace PartitionTable
{
    using SectorReader = bool (*)(uint64_t lba, uint8_t* destination);

    struct Summary
    {
        bool protective_mbr;
        bool valid_primary_gpt;
        uint32_t partition_count;
        uint32_t entry_count;
        uint64_t first_usable_lba;
        uint64_t last_usable_lba;
        uint64_t first_partition_start_lba;
        uint64_t first_partition_end_lba;
    };

    /* Validates the protective MBR and primary GPT header/entry-array CRCs. */
    bool scan_primary(SectorReader read_sector, uint64_t disk_sector_count,
                      Summary* summary);
}
