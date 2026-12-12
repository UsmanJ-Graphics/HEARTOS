#include "fat32.hpp"
#include "vfs.hpp"

namespace
{
    constexpr uint32_t SECTOR_SIZE = 512;
    constexpr uint32_t FAT32_MIN_CLUSTERS = 65525;
    constexpr uint32_t FAT32_MAX_CLUSTERS = 0x0FFFFFEEU;
    constexpr uint32_t FAT32_EOC_MIN = 0x0FFFFFF8U;
    constexpr uint32_t FAT32_BAD_CLUSTER = 0x0FFFFFF7U;
    constexpr uint32_t FAT32_MASK = 0x0FFFFFFFU;
    constexpr uint32_t FAT32_LFN_ENTRY_COUNT = 20;
    constexpr uint32_t FAT32_LFN_UNITS_PER_ENTRY = 13;
    constexpr uint32_t FAT32_LFN_MAX_UNITS =
        FAT32_LFN_ENTRY_COUNT * FAT32_LFN_UNITS_PER_ENTRY;
    constexpr size_t MAX_WRITE_SECTORS =
        FAT32::MAX_WRITE_SIZE / SECTOR_SIZE;
    constexpr size_t MAX_WRITE_CLUSTERS = MAX_WRITE_SECTORS;
    constexpr size_t MAX_SECTOR_MUTATIONS = 32;

    FAT32::SectorReader vfs_sector_reader = nullptr;
    FAT32::Volume vfs_volume{};
    FAT32::SectorReader guarded_read_sector = nullptr;
    FAT32::SectorWriter guarded_write_sector = nullptr;
    FAT32::SectorFlusher guarded_flush = nullptr;
    FAT32::Volume guarded_write_volume{};

    static VFS::ReadOnlyLoadResult map_fat32_load_result(
        FAT32::FileReadResult result)
    {
        if (result == FAT32::FileReadResult::NotFound)
            return VFS::ReadOnlyLoadResult::NotFound;
        if (result == FAT32::FileReadResult::TooLarge)
            return VFS::ReadOnlyLoadResult::TooLarge;
        if (result == FAT32::FileReadResult::Error)
            return VFS::ReadOnlyLoadResult::Error;
        return VFS::ReadOnlyLoadResult::Loaded;
    }

    static VFS::ReadOnlyLoadResult load_vfs_file(
        const char* path, uint8_t* destination, size_t capacity,
        size_t* file_size)
    {
        if (!path || !destination || !file_size || !vfs_sector_reader ||
            !vfs_volume.mounted || path[0] != '/')
        {
            return VFS::ReadOnlyLoadResult::Error;
        }
        *file_size = 0;

        size_t bytes_read = 0;
        const FAT32::FileReadResult result = FAT32::read_file_result(
            vfs_sector_reader, &vfs_volume, path, destination, capacity,
            &bytes_read);
        const VFS::ReadOnlyLoadResult mapped = map_fat32_load_result(result);
        if (mapped == VFS::ReadOnlyLoadResult::Loaded)
            *file_size = bytes_read;
        return mapped;
    }

    static VFS::ReadOnlyLoadResult stream_vfs_file(
        const char* path, size_t max_bytes, VFS::FileChunkSink sink,
        void* context, size_t* file_size)
    {
        if (!path || !sink || !file_size || !vfs_sector_reader ||
            !vfs_volume.mounted || path[0] != '/')
        {
            return VFS::ReadOnlyLoadResult::Error;
        }
        *file_size = 0;

        size_t bytes_read = 0;
        const FAT32::FileReadResult result = FAT32::stream_file_result(
            vfs_sector_reader, &vfs_volume, path, max_bytes, sink, context,
            &bytes_read);
        const VFS::ReadOnlyLoadResult mapped = map_fat32_load_result(result);
        if (mapped == VFS::ReadOnlyLoadResult::Loaded)
            *file_size = bytes_read;
        return mapped;
    }

    static bool list_vfs_directory(
        const char* path, VFS::DirectoryEntryVisitor visitor, void* context)
    {
        if (!path || !visitor || !vfs_sector_reader || !vfs_volume.mounted)
            return false;
        return FAT32::list_directory(vfs_sector_reader, &vfs_volume, path,
                                     visitor, context);
    }

    static uint16_t read_le16(const uint8_t* bytes)
    {
        return static_cast<uint16_t>(bytes[0]) |
               static_cast<uint16_t>(bytes[1] << 8);
    }

    static uint32_t read_le32(const uint8_t* bytes)
    {
        return static_cast<uint32_t>(bytes[0]) |
               (static_cast<uint32_t>(bytes[1]) << 8) |
               (static_cast<uint32_t>(bytes[2]) << 16) |
               (static_cast<uint32_t>(bytes[3]) << 24);
    }

    static bool power_of_two(uint32_t value)
    {
        return value != 0 && (value & (value - 1)) == 0;
    }

    static bool read_volume_sector(FAT32::SectorReader read_sector,
                                   const FAT32::Volume* volume,
                                   uint64_t relative_lba,
                                   uint8_t* destination)
    {
        if (!read_sector || !volume || !volume->mounted || !destination ||
            relative_lba >= volume->total_sectors ||
            relative_lba >= volume->partition_sector_count ||
            volume->partition_start_lba > UINT64_MAX - relative_lba)
        {
            return false;
        }
        return read_sector(volume->partition_start_lba + relative_lba,
                           destination);
    }

    static bool sectors_equal(const uint8_t* left, const uint8_t* right)
    {
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
        {
            if (left[index] != right[index])
                return false;
        }
        return true;
    }

    static bool valid_cluster(const FAT32::Volume* volume, uint32_t cluster)
    {
        return volume && cluster >= 2 &&
               cluster <= volume->cluster_count + 1;
    }

    static bool cluster_sector_lba(const FAT32::Volume* volume,
                                   uint32_t cluster,
                                   uint32_t sector_in_cluster,
                                   uint64_t* relative_lba)
    {
        if (!relative_lba || !valid_cluster(volume, cluster) ||
            sector_in_cluster >= volume->sectors_per_cluster)
        {
            return false;
        }

        const uint64_t cluster_index = cluster - 2;
        const uint64_t cluster_offset =
            cluster_index * volume->sectors_per_cluster;
        const uint64_t data_relative = volume->first_data_lba -
                                       volume->partition_start_lba;
        if (data_relative > UINT64_MAX - cluster_offset ||
            data_relative + cluster_offset > UINT64_MAX - sector_in_cluster)
        {
            return false;
        }
        *relative_lba = data_relative + cluster_offset + sector_in_cluster;
        return *relative_lba < volume->total_sectors;
    }

    static bool next_cluster(FAT32::SectorReader read_sector,
                             const FAT32::Volume* volume,
                             uint32_t cluster, uint32_t* next,
                             bool* at_end)
    {
        if (!next || !at_end || !valid_cluster(volume, cluster))
            return false;

        const uint64_t byte_offset = static_cast<uint64_t>(cluster) * 4;
        const uint64_t fat_sector_offset = byte_offset / SECTOR_SIZE;
        if (fat_sector_offset >= volume->fat_size_sectors ||
            volume->first_fat_lba > UINT64_MAX - fat_sector_offset)
        {
            return false;
        }

        const uint64_t fat_relative = volume->first_fat_lba -
                                      volume->partition_start_lba;
        if (fat_relative > UINT64_MAX - fat_sector_offset)
            return false;

        uint8_t sector[SECTOR_SIZE];
        if (!read_volume_sector(read_sector, volume,
                                fat_relative + fat_sector_offset, sector))
        {
            return false;
        }

        const uint32_t entry_offset = static_cast<uint32_t>(
            byte_offset % SECTOR_SIZE);
        const uint32_t value = read_le32(sector + entry_offset) & FAT32_MASK;
        if (value >= FAT32_EOC_MIN)
        {
            *at_end = true;
            *next = 0;
            return true;
        }
        if (value < 2 || value == FAT32_BAD_CLUSTER ||
            !valid_cluster(volume, value))
        {
            return false;
        }
        *at_end = false;
        *next = value;
        return true;
    }

    struct DirectoryEntry
    {
        uint32_t first_cluster;
        uint32_t size;
        uint8_t attributes;
        bool has_long_name;
        uint64_t sector_lba;
        uint32_t sector_offset;
        uint64_t long_name_sector_lba;
        uint32_t long_name_sector_offset;
        uint8_t long_name_entry_count;
        uint8_t short_name[11];
        char long_name[VFS::MAX_PATH_LENGTH + 1];
    };

    struct SectorMutation
    {
        uint64_t lba;
        uint8_t original[SECTOR_SIZE];
        uint8_t updated[SECTOR_SIZE];
    };

    static SectorMutation write_mutations[MAX_SECTOR_MUTATIONS];
    static uint8_t write_transaction_lock = 0;

    class WriteTransactionGuard
    {
    public:
        WriteTransactionGuard()
        {
            while (__atomic_test_and_set(&write_transaction_lock,
                                         __ATOMIC_ACQUIRE))
            {
                __asm__ __volatile__("pause");
            }
        }

        ~WriteTransactionGuard()
        {
            __atomic_clear(&write_transaction_lock, __ATOMIC_RELEASE);
        }

        WriteTransactionGuard(const WriteTransactionGuard&) = delete;
        WriteTransactionGuard& operator=(const WriteTransactionGuard&) = delete;
    };

    static bool find_or_add_mutation(
        FAT32::SectorReader read_sector, SectorMutation* mutations,
        size_t* mutation_count, uint64_t lba, SectorMutation** result)
    {
        if (!read_sector || !mutations || !mutation_count || !result)
            return false;
        for (size_t index = 0; index < *mutation_count; ++index)
        {
            if (mutations[index].lba == lba)
            {
                *result = &mutations[index];
                return true;
            }
        }
        if (*mutation_count >= MAX_SECTOR_MUTATIONS)
            return false;
        SectorMutation& mutation = mutations[*mutation_count];
        mutation.lba = lba;
        if (!read_sector(lba, mutation.original))
            return false;
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
            mutation.updated[index] = mutation.original[index];
        ++*mutation_count;
        *result = &mutation;
        return true;
    }

    static bool commit_mutations(FAT32::SectorWriter write_sector,
                                 FAT32::SectorFlusher flush,
                                 FAT32::SectorReader read_sector,
                                 SectorMutation* mutations,
                                 size_t mutation_count)
    {
        if (!write_sector || !flush || !read_sector || !mutations ||
            mutation_count == 0 || mutation_count > MAX_SECTOR_MUTATIONS)
            return false;
        uint8_t observed[SECTOR_SIZE];
        size_t attempted = 0;
        for (size_t index = 0; index < mutation_count; ++index)
        {
            attempted = index + 1;
            if (write_sector(mutations[index].lba, mutations[index].updated) &&
                flush() && read_sector(mutations[index].lba, observed) &&
                sectors_equal(observed, mutations[index].updated))
                continue;
            while (attempted != 0)
            {
                --attempted;
                (void)write_sector(mutations[attempted].lba,
                                   mutations[attempted].original);
                (void)flush();
                (void)read_sector(mutations[attempted].lba, observed);
                (void)sectors_equal(observed, mutations[attempted].original);
            }
            return false;
        }
        return true;
    }

    static bool read_fat_entry(FAT32::SectorReader read_sector,
                               const FAT32::Volume* volume,
                               uint32_t cluster, uint32_t* value)
    {
        if (!value || !valid_cluster(volume, cluster))
            return false;
        const uint64_t byte_offset = static_cast<uint64_t>(cluster) * 4;
        const uint64_t sector_offset = byte_offset / SECTOR_SIZE;
        if (sector_offset >= volume->fat_size_sectors ||
            volume->first_fat_lba < volume->partition_start_lba)
        {
            return false;
        }
        const uint64_t fat_relative = volume->first_fat_lba -
                                      volume->partition_start_lba;
        if (fat_relative > UINT64_MAX - sector_offset)
            return false;
        uint8_t sector[SECTOR_SIZE];
        if (!read_volume_sector(read_sector, volume,
                                fat_relative + sector_offset, sector))
        {
            return false;
        }
        *value = read_le32(sector + byte_offset % SECTOR_SIZE) & FAT32_MASK;
        return true;
    }

    static bool stage_fat_entry(FAT32::SectorReader read_sector,
                                const FAT32::Volume* volume,
                                SectorMutation* mutations,
                                size_t* mutation_count, uint32_t cluster,
                                uint32_t value)
    {
        if (!volume || !valid_cluster(volume, cluster))
            return false;
        const uint64_t byte_offset = static_cast<uint64_t>(cluster) * 4;
        const uint64_t sector_offset = byte_offset / SECTOR_SIZE;
        if (sector_offset >= volume->fat_size_sectors ||
            volume->first_fat_lba < volume->partition_start_lba)
        {
            return false;
        }
        const uint64_t base_relative = volume->first_fat_lba -
                                       volume->partition_start_lba;
        const uint32_t copy_count = volume->fat_mirroring_enabled
            ? volume->fat_count : 1;
        for (uint32_t copy = 0; copy < copy_count; ++copy)
        {
            const uint64_t copy_offset = static_cast<uint64_t>(copy) *
                                         volume->fat_size_sectors;
            if (base_relative > UINT64_MAX - copy_offset ||
                base_relative + copy_offset > UINT64_MAX - sector_offset)
            {
                return false;
            }
            const uint64_t relative_lba = base_relative + copy_offset +
                                          sector_offset;
            if (relative_lba >= volume->total_sectors ||
                relative_lba >= volume->partition_sector_count ||
                volume->partition_start_lba > UINT64_MAX - relative_lba)
            {
                return false;
            }
            const uint64_t absolute_lba = volume->partition_start_lba +
                                          relative_lba;
            SectorMutation* mutation = nullptr;
            if (!find_or_add_mutation(read_sector, mutations,
                                      mutation_count, absolute_lba,
                                      &mutation))
            {
                return false;
            }
            const uint32_t entry_offset = static_cast<uint32_t>(
                byte_offset % SECTOR_SIZE);
            const uint32_t old_value = read_le32(
                mutation->updated + entry_offset);
            const uint32_t new_value = (old_value & 0xF0000000U) |
                                       (value & FAT32_MASK);
            mutation->updated[entry_offset] =
                static_cast<uint8_t>(new_value);
            mutation->updated[entry_offset + 1] =
                static_cast<uint8_t>(new_value >> 8);
            mutation->updated[entry_offset + 2] =
                static_cast<uint8_t>(new_value >> 16);
            mutation->updated[entry_offset + 3] =
                static_cast<uint8_t>(new_value >> 24);
        }
        return true;
    }

    static bool fsinfo_signatures_valid(const uint8_t* sector)
    {
        return sector && read_le32(sector) == 0x41615252U &&
               read_le32(sector + 484) == 0x61417272U &&
               read_le32(sector + 508) == 0xAA550000U;
    }

    static bool stage_fsinfo_unknown(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        SectorMutation* mutations, size_t* mutation_count,
        uint32_t fs_info_sector)
    {
        if (fs_info_sector == 0 || fs_info_sector == 0xFFFFU ||
            fs_info_sector >= volume->reserved_sector_count)
        {
            return true;
        }
        const uint64_t lba = volume->partition_start_lba + fs_info_sector;
        uint8_t sector[SECTOR_SIZE];
        if (!read_sector(lba, sector))
            return false;
        if (!fsinfo_signatures_valid(sector))
            return true;

        SectorMutation* mutation = nullptr;
        if (!find_or_add_mutation(read_sector, mutations, mutation_count,
                                  lba, &mutation))
        {
            return false;
        }
        for (size_t index = 0; index < 4; ++index)
        {
            mutation->updated[488 + index] = 0xFF;
            mutation->updated[492 + index] = 0xFF;
        }
        return true;
    }

    static bool stage_fsinfo_updates(FAT32::SectorReader read_sector,
                                     const FAT32::Volume* volume,
                                     SectorMutation* mutations,
                                     size_t* mutation_count)
    {
        if (!stage_fsinfo_unknown(read_sector, volume, mutations,
                                  mutation_count, volume->fs_info_sector))
        {
            return false;
        }

        if (volume->backup_boot_sector == 0 ||
            volume->backup_boot_sector == 0xFFFFU ||
            volume->backup_boot_sector >= volume->reserved_sector_count ||
            volume->fs_info_sector == 0 ||
            volume->fs_info_sector == 0xFFFFU)
        {
            return true;
        }
        const uint64_t backup_fsinfo =
            static_cast<uint64_t>(volume->backup_boot_sector) +
            volume->fs_info_sector;
        if (backup_fsinfo >= volume->reserved_sector_count)
            return true;
        return stage_fsinfo_unknown(read_sector, volume, mutations,
                                    mutation_count,
                                    static_cast<uint32_t>(backup_fsinfo));
    }

    enum class EntryLookupResult
    {
        NotFound,
        Found,
        Error
    };

    struct LongFileNameState
    {
        bool active;
        bool valid;
        bool complete;
        uint8_t checksum;
        uint8_t expected_order;
        uint8_t entry_count;
        uint16_t characters[FAT32_LFN_MAX_UNITS];
    };

    static void reset_long_file_name(LongFileNameState* state)
    {
        if (!state)
            return;
        state->active = false;
        state->valid = false;
        state->complete = false;
        state->checksum = 0;
        state->expected_order = 0;
        state->entry_count = 0;
    }

    static void consume_long_file_name_entry(const uint8_t* entry,
                                             LongFileNameState* state)
    {
        if (!entry || !state)
            return;

        const uint8_t order = entry[0];
        const uint8_t ordinal = order & 0x1FU;
        const bool is_last = (order & 0x40U) != 0;
        if (is_last)
        {
            reset_long_file_name(state);
            state->active = true;
            state->valid = (order & 0xA0U) == 0 && ordinal >= 1 &&
                           ordinal <= FAT32_LFN_ENTRY_COUNT &&
                           entry[11] == 0x0F && entry[12] == 0 &&
                           entry[26] == 0 && entry[27] == 0;
            state->checksum = entry[13];
            state->expected_order = ordinal;
            state->entry_count = ordinal;
        }

        if (!state->active)
            return;
        if (!state->valid)
            return;

        if ((!is_last && (order & 0xE0U) != 0) || entry[11] != 0x0F ||
            entry[12] != 0 || entry[13] != state->checksum ||
            entry[26] != 0 || entry[27] != 0 ||
            ordinal != state->expected_order)
        {
            state->valid = false;
            return;
        }

        static const uint8_t character_offsets[FAT32_LFN_UNITS_PER_ENTRY] = {
            1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
        };
        const uint32_t base =
            static_cast<uint32_t>(ordinal - 1) * FAT32_LFN_UNITS_PER_ENTRY;
        for (uint32_t index = 0; index < FAT32_LFN_UNITS_PER_ENTRY; ++index)
        {
            state->characters[base + index] = read_le16(
                entry + character_offsets[index]);
        }

        --state->expected_order;
        if (state->expected_order == 0)
            state->complete = true;
    }

    static uint8_t short_name_checksum(const uint8_t* entry)
    {
        uint8_t checksum = 0;
        for (uint32_t index = 0; index < 11; ++index)
        {
            checksum = static_cast<uint8_t>(
                ((checksum & 1U) ? 0x80U : 0U) + (checksum >> 1) +
                entry[index]);
        }
        return checksum;
    }

    static bool valid_long_file_name_character(uint16_t character)
    {
        if (character < 0x20 || character > 0x7E)
            return false;
        switch (character)
        {
            case '"': case '*': case '/': case ':': case '<':
            case '>': case '?': case '\\': case '|':
                return false;
            default:
                return true;
        }
    }

    static bool format_long_file_name(const uint8_t* short_entry,
                                      const LongFileNameState* state,
                                      char* name, size_t capacity)
    {
        if (!short_entry || !state || !name || !state->active ||
            !state->valid || !state->complete || capacity == 0 ||
            state->checksum != short_name_checksum(short_entry))
        {
            return false;
        }

        const uint32_t unit_count =
            static_cast<uint32_t>(state->entry_count) *
            FAT32_LFN_UNITS_PER_ENTRY;
        size_t output_index = 0;
        bool terminated = false;
        for (uint32_t index = 0; index < unit_count; ++index)
        {
            const uint16_t character = state->characters[index];
            if (terminated)
            {
                if (character != 0xFFFF)
                    return false;
                continue;
            }
            if (character == 0)
            {
                terminated = true;
                continue;
            }
            if (character == 0xFFFF ||
                !valid_long_file_name_character(character) ||
                output_index >= VFS::MAX_PATH_LENGTH ||
                output_index + 1 >= capacity)
            {
                return false;
            }
            name[output_index++] = static_cast<char>(character);
        }

        if (output_index == 0 || name[output_index - 1] == ' ' ||
            name[output_index - 1] == '.' ||
            (output_index == 1 && name[0] == '.') ||
            (output_index == 2 && name[0] == '.' && name[1] == '.'))
        {
            return false;
        }
        name[output_index] = '\0';
        return true;
    }

    static size_t string_length(const char* text)
    {
        size_t length = 0;
        if (text)
        {
            while (text[length] != '\0')
                ++length;
        }
        return length;
    }

    static char ascii_lower(char character)
    {
        if (character >= 'A' && character <= 'Z')
            return static_cast<char>(character - 'A' + 'a');
        return character;
    }

    static bool valid_path_component(const char* component, size_t length)
    {
        if (!component || length == 0 || length > VFS::MAX_PATH_LENGTH ||
            (length == 1 && component[0] == '.') ||
            (length == 2 && component[0] == '.' && component[1] == '.') ||
            component[length - 1] == ' ' || component[length - 1] == '.')
        {
            return false;
        }

        for (size_t index = 0; index < length; ++index)
        {
            const uint8_t character = static_cast<uint8_t>(component[index]);
            if (character < 0x20 || character > 0x7E || character == '"' ||
                character == '*' || character == '/' || character == ':' ||
                character == '<' || character == '>' || character == '?' ||
                character == '\\' || character == '|')
            {
                return false;
            }
        }
        return true;
    }

    static bool long_file_name_matches(const uint8_t* short_entry,
                                       const LongFileNameState* state,
                                       const char* component,
                                       size_t component_length)
    {
        char long_name[VFS::MAX_PATH_LENGTH + 1];
        if (!component || !format_long_file_name(
                              short_entry, state, long_name,
                              sizeof(long_name)))
        {
            return false;
        }

        size_t index = 0;
        while (index < component_length && long_name[index] != '\0' &&
               ascii_lower(component[index]) == ascii_lower(long_name[index]))
        {
            ++index;
        }
        return index == component_length && long_name[index] == '\0';
    }

    static EntryLookupResult find_directory_entry(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        uint32_t directory_cluster, const char name_83[11],
        const char* component, size_t component_length,
        DirectoryEntry* result)
    {
        if (!result || (!name_83 && !component) || !volume || !volume->mounted ||
            !valid_cluster(volume, directory_cluster))
        {
            return EntryLookupResult::Error;
        }

        uint32_t cluster = directory_cluster;
        LongFileNameState long_name_state{};
        reset_long_file_name(&long_name_state);
        uint64_t long_name_sector_lba = 0;
        uint32_t long_name_sector_offset = 0;
        uint8_t long_name_entry_count = 0;
        for (uint32_t chain_length = 0;
             chain_length < volume->cluster_count;
             ++chain_length)
        {
            if (!valid_cluster(volume, cluster))
                return EntryLookupResult::Error;

            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster;
                 ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(volume, cluster, sector_index,
                                        &relative_lba) ||
                    !read_volume_sector(read_sector, volume, relative_lba,
                                        sector))
                {
                    return EntryLookupResult::Error;
                }

                for (uint32_t offset = 0; offset < SECTOR_SIZE; offset += 32)
                {
                    const uint8_t* const entry = sector + offset;
                    if (entry[0] == 0)
                        return EntryLookupResult::NotFound;
                    if (entry[0] == 0xE5)
                    {
                        reset_long_file_name(&long_name_state);
                        long_name_entry_count = 0;
                        continue;
                    }
                    if (entry[11] == 0x0F)
                    {
                        if (entry[0] & 0x40U)
                        {
                            long_name_sector_lba =
                                volume->partition_start_lba + relative_lba;
                            long_name_sector_offset = offset;
                            long_name_entry_count = 0;
                        }
                        if (long_name_entry_count < FAT32_LFN_ENTRY_COUNT)
                            ++long_name_entry_count;
                        else
                            long_name_entry_count = 0;
                        consume_long_file_name_entry(entry, &long_name_state);
                        continue;
                    }
                    if ((entry[11] & 0x08U) != 0)
                    {
                        reset_long_file_name(&long_name_state);
                        long_name_entry_count = 0;
                        continue;
                    }

                    bool matches = entry[0] != '.' && name_83;
                    for (uint32_t index = 0; matches && index < 11; ++index)
                    {
                        if (entry[index] !=
                            static_cast<uint8_t>(name_83[index]))
                        {
                            matches = false;
                            break;
                        }
                    }
                    if (!matches && entry[0] != '.' && component)
                    {
                        matches = long_file_name_matches(
                            entry, &long_name_state, component,
                            component_length);
                    }
                    const bool has_long_name = long_name_state.active;
                    char validated_long_name[
                        VFS::MAX_PATH_LENGTH + 1];
                    const bool valid_lfn = matches &&
                        format_long_file_name(entry, &long_name_state,
                                              validated_long_name,
                                              sizeof(validated_long_name));
                    reset_long_file_name(&long_name_state);
                    if (matches)
                    {
                        result->first_cluster =
                            (static_cast<uint32_t>(read_le16(entry + 20)) << 16) |
                            read_le16(entry + 26);
                        result->first_cluster &= FAT32_MASK;
                        result->size = read_le32(entry + 28);
                        result->attributes = entry[11];
                        result->has_long_name = has_long_name;
                        result->sector_lba = volume->partition_start_lba +
                                             relative_lba;
                        result->sector_offset = offset;
                        for (size_t index = 0; index < 11; ++index)
                            result->short_name[index] = entry[index];
                        result->long_name_entry_count = valid_lfn
                            ? long_name_entry_count : 0;
                        result->long_name_sector_lba = valid_lfn
                            ? long_name_sector_lba : 0;
                        result->long_name_sector_offset = valid_lfn
                            ? long_name_sector_offset : 0;
                        if (valid_lfn)
                        {
                            size_t name_index = 0;
                            do
                            {
                                result->long_name[name_index] =
                                    validated_long_name[name_index];
                            } while (validated_long_name[name_index++] != '\0');
                        }
                        return EntryLookupResult::Found;
                    }
                    long_name_entry_count = 0;
                }
            }

            uint32_t next = 0;
            bool at_end = false;
            if (!next_cluster(read_sector, volume, cluster, &next, &at_end))
                return EntryLookupResult::Error;
            if (at_end)
                return EntryLookupResult::NotFound;
            cluster = next;
        }
        return EntryLookupResult::Error;
    }

    static bool format_short_name(const uint8_t* entry, char* name,
                                  size_t capacity)
    {
        if (!entry || !name || capacity < 13 || entry[0] == 0x05)
            return false;

        size_t base_length = 8;
        while (base_length != 0 && entry[base_length - 1] == ' ')
            --base_length;
        size_t extension_length = 3;
        while (extension_length != 0 &&
               entry[8 + extension_length - 1] == ' ')
        {
            --extension_length;
        }
        if (base_length == 0)
            return false;

        size_t output_index = 0;
        for (size_t index = 0; index < base_length; ++index)
        {
            const char character = static_cast<char>(entry[index]);
            const bool valid_character =
                (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '_' || character == '-' || character == '~';
            if (!valid_character)
                return false;
            name[output_index++] = character;
        }
        if (extension_length != 0)
        {
            name[output_index++] = '.';
            for (size_t index = 0; index < extension_length; ++index)
            {
                const char character = static_cast<char>(entry[8 + index]);
                const bool valid_character =
                    (character >= 'A' && character <= 'Z') ||
                    (character >= '0' && character <= '9') ||
                    character == '_' || character == '-' || character == '~';
                if (!valid_character)
                    return false;
                name[output_index++] = character;
            }
        }
        name[output_index] = '\0';
        return true;
    }

    static bool parse_short_component(const char* component, size_t length,
                                      char name_83[11])
    {
        if (!component || !name_83 || length == 0 || length > 12)
            return false;
        for (size_t index = 0; index < 11; ++index)
            name_83[index] = ' ';

        size_t base_length = 0;
        size_t extension_length = 0;
        bool in_extension = false;
        for (size_t index = 0; index < length; ++index)
        {
            char character = component[index];
            if (character == '.' && !in_extension)
            {
                if (base_length == 0 || index + 1 == length)
                    return false;
                in_extension = true;
                continue;
            }
            if (character >= 'a' && character <= 'z')
                character = static_cast<char>(character - 'a' + 'A');
            const bool valid = (character >= 'A' && character <= 'Z') ||
                               (character >= '0' && character <= '9') ||
                               character == '_' || character == '-' ||
                               character == '~';
            if (!valid)
                return false;

            if (!in_extension)
            {
                if (base_length == 8)
                    return false;
                name_83[base_length++] = character;
            }
            else
            {
                if (extension_length == 3)
                    return false;
                name_83[8 + extension_length++] = character;
            }
        }
        return base_length != 0 && (!in_extension || extension_length != 0);
    }

    static char alias_character(char character)
    {
        if (character >= 'a' && character <= 'z')
            character = static_cast<char>(character - 'a' + 'A');
        if ((character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') || character == '_' ||
            character == '-' || character == '~')
            return character;
        return 0;
    }

    static bool generate_short_alias(FAT32::SectorReader read_sector,
                                     const FAT32::Volume* volume,
                                     uint32_t directory_cluster,
                                     const char* component, size_t length,
                                     char alias[11])
    {
        if (!component || !alias || length == 0)
            return false;
        size_t dot = length;
        for (size_t index = 0; index < length; ++index)
        {
            if (component[index] == '.')
                dot = index;
        }
        const size_t base_length = dot == length ? length : dot;
        const size_t extension_start = dot == length ? length : dot + 1;
        char base[8]{};
        size_t cleaned_base_length = 0;
        for (size_t index = 0; index < base_length && cleaned_base_length < 8;
             ++index)
        {
            const char character = alias_character(component[index]);
            if (character)
                base[cleaned_base_length++] = character;
        }
        if (cleaned_base_length == 0)
        {
            base[0] = 'F';
            base[1] = 'I';
            base[2] = 'L';
            base[3] = 'E';
            cleaned_base_length = 4;
        }

        char extension[3]{};
        size_t extension_length = 0;
        for (size_t index = extension_start;
             index < length && extension_length < 3; ++index)
        {
            const char character = alias_character(component[index]);
            if (character)
                extension[extension_length++] = character;
        }

        for (uint32_t attempt = 1; attempt <= 99999; ++attempt)
        {
            char digits[5];
            size_t digit_count = 0;
            uint32_t value = attempt;
            do
            {
                digits[digit_count++] = static_cast<char>('0' + value % 10);
                value /= 10;
            } while (value != 0 && digit_count < sizeof(digits));
            if (value != 0 || digit_count >= 8)
                continue;

            for (size_t index = 0; index < 11; ++index)
                alias[index] = ' ';
            const size_t prefix_length = 8 - digit_count - 1;
            const size_t copy_length = cleaned_base_length < prefix_length
                ? cleaned_base_length : prefix_length;
            for (size_t index = 0; index < copy_length; ++index)
                alias[index] = base[index];
            size_t alias_index = copy_length;
            alias[alias_index++] = '~';
            while (digit_count != 0)
                alias[alias_index++] = digits[--digit_count];
            for (size_t index = 0; index < extension_length; ++index)
                alias[8 + index] = extension[index];

            DirectoryEntry existing{};
            const EntryLookupResult lookup = find_directory_entry(
                read_sector, volume, directory_cluster, alias, nullptr, 0,
                &existing);
            if (lookup == EntryLookupResult::NotFound)
                return true;
            if (lookup == EntryLookupResult::Error)
                return false;
        }
        return false;
    }

    static bool split_path_parent_and_name(
        const char* path, char parent_path[VFS::MAX_PATH_LENGTH + 1],
        const char** name, size_t* name_length)
    {
        if (!path || !parent_path || !name || !name_length || path[0] != '/')
            return false;
        size_t path_length = 0;
        while (path_length <= VFS::MAX_PATH_LENGTH &&
               path[path_length] != '\0')
        {
            ++path_length;
        }
        if (path_length < 3 || path_length > VFS::MAX_PATH_LENGTH)
            return false;

        size_t name_start = path_length;
        while (name_start > 0 && path[name_start - 1] != '/')
            --name_start;
        if (name_start == 0 || name_start == path_length)
            return false;

        const size_t parent_length = name_start == 1 ? 1 : name_start - 1;
        for (size_t index = 0; index < parent_length; ++index)
            parent_path[index] = path[index];
        parent_path[parent_length] = '\0';
        *name = path + name_start;
        *name_length = path_length - name_start;
        return true;
    }

    static EntryLookupResult find_path_entry(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        const char* path, DirectoryEntry* result)
    {
        if (!read_sector || !volume || !volume->mounted || !path || !result ||
            path[0] != '/')
        {
            return EntryLookupResult::Error;
        }
        size_t path_length = 0;
        while (path_length <= VFS::MAX_PATH_LENGTH && path[path_length] != '\0')
            ++path_length;
        if (path_length < 2 || path_length > VFS::MAX_PATH_LENGTH)
            return EntryLookupResult::NotFound;

        uint32_t directory_cluster = volume->root_cluster;
        const char* component = path + 1;
        for (;;)
        {
            const char* end = component;
            while (*end != '\0' && *end != '/')
                ++end;
            const size_t component_length =
                static_cast<size_t>(end - component);
            if (!valid_path_component(component, component_length))
                return EntryLookupResult::NotFound;
            char name_83[11];
            const char* short_name =
                parse_short_component(component, component_length, name_83)
                    ? name_83 : nullptr;

            DirectoryEntry entry{};
            const EntryLookupResult lookup = find_directory_entry(
                read_sector, volume, directory_cluster, short_name, component,
                component_length, &entry);
            if (lookup != EntryLookupResult::Found)
                return lookup;

            if (*end == '\0')
            {
                *result = entry;
                return EntryLookupResult::Found;
            }
            if (entry.attributes & 0x10U)
            {
                if (!valid_cluster(volume, entry.first_cluster))
                    return EntryLookupResult::Error;
                directory_cluster = entry.first_cluster;
                component = end + 1;
                if (*component == '\0')
                    return EntryLookupResult::NotFound;
            }
            else
            {
                return EntryLookupResult::NotFound;
            }
        }
    }

    static bool resolve_directory_cluster(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        const char* path, uint32_t* directory_cluster)
    {
        if (!path || !directory_cluster || path[0] != '/')
            return false;
        if (path[1] == '\0')
        {
            *directory_cluster = volume->root_cluster;
            return true;
        }

        DirectoryEntry entry{};
        if (find_path_entry(read_sector, volume, path, &entry) !=
                EntryLookupResult::Found ||
            !(entry.attributes & 0x10U) ||
            !valid_cluster(volume, entry.first_cluster))
        {
            return false;
        }
        *directory_cluster = entry.first_cluster;
        return true;
    }

    struct ContiguousCopyContext
    {
        uint8_t* destination;
        size_t capacity;
    };

    static bool copy_chunk_to_contiguous_buffer(size_t offset,
                                                const uint8_t* data,
                                                size_t length, void* context)
    {
        ContiguousCopyContext* const copy =
            static_cast<ContiguousCopyContext*>(context);
        if (!copy || !copy->destination || offset > copy->capacity ||
            length > copy->capacity - offset)
            return false;
        for (size_t index = 0; index < length; ++index)
            copy->destination[offset + index] = data[index];
        return true;
    }

    static FAT32::FileReadResult stream_file_entry(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        const DirectoryEntry& file, size_t max_bytes,
        FAT32::FileChunkSink sink, void* context, size_t* bytes_read)
    {
        if (!sink || !bytes_read)
            return FAT32::FileReadResult::Error;
        if (file.attributes & 0x10U)
            return FAT32::FileReadResult::NotFound;
        if (file.size > max_bytes)
            return FAT32::FileReadResult::TooLarge;
        if (file.size != 0 && !valid_cluster(volume, file.first_cluster))
            return FAT32::FileReadResult::Error;
        if (file.size == 0)
            return FAT32::FileReadResult::Loaded;

        uint32_t cluster = file.first_cluster;
        uint32_t remaining = file.size;
        uint32_t clusters_read = 0;
        while (remaining != 0 && clusters_read < volume->cluster_count)
        {
            if (!valid_cluster(volume, cluster))
                return FAT32::FileReadResult::Error;
            ++clusters_read;
            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster && remaining != 0;
                 ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(volume, cluster, sector_index,
                                        &relative_lba) ||
                    !read_volume_sector(read_sector, volume, relative_lba,
                                        sector))
                {
                    return FAT32::FileReadResult::Error;
                }
                const uint32_t count = remaining < SECTOR_SIZE
                    ? remaining : SECTOR_SIZE;
                if (!sink(*bytes_read, sector, count, context))
                    return FAT32::FileReadResult::Error;
                *bytes_read += count;
                remaining -= count;
            }
            if (remaining == 0)
                return FAT32::FileReadResult::Loaded;

            uint32_t next = 0;
            bool at_end = false;
            if (!next_cluster(read_sector, volume, cluster, &next, &at_end) ||
                at_end)
            {
                return FAT32::FileReadResult::Error;
            }
            cluster = next;
        }
        return FAT32::FileReadResult::Error;
    }

    static FAT32::FileReadResult read_file_entry(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        const DirectoryEntry& file, uint8_t* destination,
        size_t destination_capacity, size_t* bytes_read)
    {
        if (destination_capacity != 0 && !destination)
            return FAT32::FileReadResult::Error;
        ContiguousCopyContext context{destination, destination_capacity};
        return stream_file_entry(read_sector, volume, file,
                                 destination_capacity,
                                 copy_chunk_to_contiguous_buffer, &context,
                                 bytes_read);
    }

    static bool list_directory_cluster(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        uint32_t directory_cluster, FAT32::DirectoryEntryVisitor visitor,
        void* context)
    {
        uint32_t cluster = directory_cluster;
        LongFileNameState long_name_state{};
        reset_long_file_name(&long_name_state);
        for (uint32_t chain_length = 0;
             chain_length < volume->cluster_count; ++chain_length)
        {
            if (!valid_cluster(volume, cluster))
                return false;
            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster; ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(volume, cluster, sector_index,
                                        &relative_lba) ||
                    !read_volume_sector(read_sector, volume, relative_lba,
                                        sector))
                {
                    return false;
                }
                for (uint32_t offset = 0; offset < SECTOR_SIZE; offset += 32)
                {
                    const uint8_t* const entry = sector + offset;
                    if (entry[0] == 0)
                        return true;
                    if (entry[0] == 0xE5)
                    {
                        reset_long_file_name(&long_name_state);
                        continue;
                    }
                    if (entry[11] == 0x0F)
                    {
                        consume_long_file_name_entry(entry, &long_name_state);
                        continue;
                    }
                    if ((entry[11] & 0x08U) != 0 || entry[0] == '.')
                    {
                        reset_long_file_name(&long_name_state);
                        continue;
                    }

                    char name[VFS::MAX_PATH_LENGTH + 1];
                    if (!format_long_file_name(entry, &long_name_state, name,
                                               sizeof(name)) &&
                        !format_short_name(entry, name, sizeof(name)))
                    {
                        reset_long_file_name(&long_name_state);
                        continue;
                    }
                    reset_long_file_name(&long_name_state);
                    if (!visitor(name, (entry[11] & 0x10U) != 0, context))
                        return false;
                }
            }
            uint32_t next = 0;
            bool at_end = false;
            if (!next_cluster(read_sector, volume, cluster, &next, &at_end))
                return false;
            if (at_end)
                return true;
            cluster = next;
        }
        return false;
    }


}

namespace FAT32
{
    bool attach_read_only_vfs(SectorReader read_sector,
                              const Volume* volume)
    {
        if (!read_sector || !volume || !volume->mounted)
            return false;

        vfs_sector_reader = read_sector;
        vfs_volume = *volume;
        VFS::set_read_only_file_loader(load_vfs_file);
        VFS::set_read_only_file_streamer(stream_vfs_file);
        VFS::set_read_only_directory_lister(list_vfs_directory);
        return true;
    }

    bool mount(SectorReader read_sector, uint64_t disk_sector_count,
               uint64_t partition_start_lba,
               uint64_t partition_sector_count, Volume* volume)
    {
        if (!volume)
            return false;
        *volume = {};

        if (!read_sector || partition_sector_count == 0 ||
            partition_start_lba >= disk_sector_count ||
            partition_sector_count > disk_sector_count - partition_start_lba)
        {
            return false;
        }

        uint8_t boot_sector[SECTOR_SIZE];
        if (!read_sector(partition_start_lba, boot_sector) ||
            boot_sector[510] != 0x55 || boot_sector[511] != 0xAA ||
            (boot_sector[0] != 0xEB && boot_sector[0] != 0xE9))
        {
            return false;
        }

        const uint32_t bytes_per_sector = read_le16(boot_sector + 11);
        const uint32_t sectors_per_cluster = boot_sector[13];
        const uint32_t reserved_sectors = read_le16(boot_sector + 14);
        const uint32_t fat_count = boot_sector[16];
        const uint32_t root_entry_count = read_le16(boot_sector + 17);
        const uint32_t total_sectors_16 = read_le16(boot_sector + 19);
        const uint32_t fat_size_16 = read_le16(boot_sector + 22);
        const uint32_t total_sectors_32 = read_le32(boot_sector + 32);
        const uint32_t fat_size_32 = read_le32(boot_sector + 36);
        const uint32_t extended_flags = read_le16(boot_sector + 40);
        const uint32_t filesystem_version = read_le16(boot_sector + 42);
        const uint32_t root_cluster = read_le32(boot_sector + 44) & FAT32_MASK;

        const uint64_t total_sectors = total_sectors_16 != 0
            ? total_sectors_16 : total_sectors_32;
        const uint32_t fat_size = fat_size_16 != 0
            ? fat_size_16 : fat_size_32;
        if (bytes_per_sector != SECTOR_SIZE ||
            !power_of_two(sectors_per_cluster) ||
            sectors_per_cluster > 64 || reserved_sectors == 0 ||
            fat_count == 0 || fat_count > 2 || root_entry_count != 0 ||
            fat_size == 0 || fat_size_16 != 0 || total_sectors_16 != 0 ||
            total_sectors_32 == 0 || filesystem_version != 0 ||
            total_sectors == 0 ||
            total_sectors > partition_sector_count ||
            (total_sectors_16 != 0 && total_sectors_32 != 0))
        {
            return false;
        }

        const uint64_t fats_sectors =
            static_cast<uint64_t>(fat_count) * fat_size;
        const uint64_t overhead = reserved_sectors + fats_sectors;
        if (overhead >= total_sectors)
            return false;

        const uint64_t data_sectors = total_sectors - overhead;
        const uint64_t cluster_count_64 =
            data_sectors / sectors_per_cluster;
        if (cluster_count_64 < FAT32_MIN_CLUSTERS ||
            cluster_count_64 > FAT32_MAX_CLUSTERS ||
            cluster_count_64 + 2 >
                (static_cast<uint64_t>(fat_size) * SECTOR_SIZE) / 4)
        {
            return false;
        }

        const uint32_t active_fat = (extended_flags & (1U << 7))
            ? extended_flags & 0x0FU : 0;
        if (active_fat >= fat_count ||
            root_cluster < 2 || root_cluster > cluster_count_64 + 1)
        {
            return false;
        }

        const uint64_t fat_relative = reserved_sectors +
            static_cast<uint64_t>(active_fat) * fat_size;
        if (partition_start_lba > UINT64_MAX - fat_relative)
            return false;
        const uint64_t first_fat_lba = partition_start_lba + fat_relative;
        const uint64_t data_relative = overhead;
        if (partition_start_lba > UINT64_MAX - data_relative)
            return false;

        volume->partition_start_lba = partition_start_lba;
        volume->partition_sector_count = partition_sector_count;
        volume->total_sectors = total_sectors;
        volume->reserved_sector_count = reserved_sectors;
        volume->fs_info_sector = read_le16(boot_sector + 48);
        volume->backup_boot_sector = read_le16(boot_sector + 50);
        volume->first_fat_lba = first_fat_lba;
        volume->first_data_lba = partition_start_lba + data_relative;
        volume->sectors_per_cluster = sectors_per_cluster;
        volume->fat_size_sectors = fat_size;
        volume->fat_count = fat_count;
        volume->active_fat = active_fat;
        volume->root_cluster = root_cluster;
        volume->cluster_count = static_cast<uint32_t>(cluster_count_64);
        volume->fat_mirroring_enabled =
            (extended_flags & (1U << 7)) == 0;
        volume->mounted = true;
        return true;
    }

    bool read_root_file(SectorReader read_sector, const Volume* volume,
                        const char name_83[11], uint8_t* destination,
                        size_t destination_capacity, size_t* bytes_read)
    {
        return read_root_file_result(read_sector, volume, name_83, destination,
                                     destination_capacity, bytes_read) ==
               FileReadResult::Loaded;
    }

    bool list_directory(SectorReader read_sector, const Volume* volume,
                        const char* path, DirectoryEntryVisitor visitor,
                        void* context)
    {
        if (!read_sector || !volume || !volume->mounted || !path || !visitor)
            return false;
        uint32_t directory_cluster = 0;
        return resolve_directory_cluster(read_sector, volume, path,
                                         &directory_cluster) &&
               list_directory_cluster(read_sector, volume, directory_cluster,
                                      visitor, context);
    }

    bool list_root_files(SectorReader read_sector, const Volume* volume,
                         DirectoryEntryVisitor visitor, void* context)
    {
        return list_directory(read_sector, volume, "/", visitor, context);
    }

    FileReadResult read_root_file_result(
        SectorReader read_sector, const Volume* volume,
        const char name_83[11], uint8_t* destination,
        size_t destination_capacity, size_t* bytes_read)
    {
        if (bytes_read)
            *bytes_read = 0;
        if (!read_sector || !volume || !volume->mounted || !name_83 ||
            !bytes_read || (destination_capacity != 0 && !destination))
        {
            return FileReadResult::Error;
        }

        DirectoryEntry file{};
        const EntryLookupResult lookup = find_directory_entry(
            read_sector, volume, volume->root_cluster, name_83, nullptr, 0,
            &file);
        if (lookup == EntryLookupResult::NotFound)
            return FileReadResult::NotFound;
        if (lookup == EntryLookupResult::Error)
            return FileReadResult::Error;
        return read_file_entry(read_sector, volume, file, destination,
                               destination_capacity, bytes_read);
    }

    FileReadResult read_file_result(
        SectorReader read_sector, const Volume* volume, const char* path,
        uint8_t* destination, size_t destination_capacity, size_t* bytes_read)
    {
        if (bytes_read)
            *bytes_read = 0;
        if (!read_sector || !volume || !volume->mounted || !path ||
            !bytes_read || (destination_capacity != 0 && !destination))
        {
            return FileReadResult::Error;
        }

        DirectoryEntry file{};
        const EntryLookupResult lookup = find_path_entry(
            read_sector, volume, path, &file);
        if (lookup == EntryLookupResult::NotFound)
            return FileReadResult::NotFound;
        if (lookup == EntryLookupResult::Error)
            return FileReadResult::Error;
        return read_file_entry(read_sector, volume, file, destination,
                               destination_capacity, bytes_read);
    }

    FileReadResult stream_file_result(
        SectorReader read_sector, const Volume* volume, const char* path,
        size_t max_bytes, FileChunkSink sink, void* context, size_t* bytes_read)
    {
        if (bytes_read)
            *bytes_read = 0;
        if (!read_sector || !volume || !volume->mounted || !path || !sink ||
            !bytes_read || max_bytes == 0)
        {
            return FileReadResult::Error;
        }

        DirectoryEntry file{};
        const EntryLookupResult lookup = find_path_entry(
            read_sector, volume, path, &file);
        if (lookup == EntryLookupResult::NotFound)
            return FileReadResult::NotFound;
        if (lookup == EntryLookupResult::Error)
            return FileReadResult::Error;
        return stream_file_entry(read_sector, volume, file, max_bytes, sink,
                                 context, bytes_read);
    }

    bool rewrite_file(
        SectorReader read_sector, SectorWriter write_sector,
        SectorFlusher flush, const Volume* volume, const char* path,
        const uint8_t* contents, size_t size)
    {
        if (!read_sector || !write_sector || !flush || !volume ||
            !volume->mounted || !path || !contents || size == 0 ||
            size > MAX_WRITE_SIZE || volume->sectors_per_cluster == 0)
        {
            return false;
        }

        WriteTransactionGuard transaction_guard;

        DirectoryEntry file{};
        if (find_path_entry(read_sector, volume, path, &file) !=
                EntryLookupResult::Found ||
            (file.attributes & (0x10U | 0x01U)) != 0 ||
            file.size > MAX_WRITE_SIZE ||
            (file.size != 0 && !valid_cluster(volume, file.first_cluster)))
        {
            return false;
        }

        const uint64_t cluster_bytes =
            static_cast<uint64_t>(volume->sectors_per_cluster) * SECTOR_SIZE;
        const size_t required_clusters = static_cast<size_t>(
            (size + cluster_bytes - 1) / cluster_bytes);
        const size_t required_sectors = (size + SECTOR_SIZE - 1) / SECTOR_SIZE;
        if (required_clusters == 0 ||
            required_clusters > MAX_WRITE_CLUSTERS ||
            required_sectors > MAX_WRITE_SECTORS ||
            file.sector_offset > SECTOR_SIZE - 32)
        {
            return false;
        }

        uint32_t clusters[MAX_WRITE_CLUSTERS]{};
        size_t cluster_count = 0;
        bool chain_ended = file.first_cluster == 0;
        uint32_t current_cluster = file.first_cluster;
        while (!chain_ended && cluster_count < MAX_WRITE_CLUSTERS)
        {
            if (!valid_cluster(volume, current_cluster))
                return false;
            clusters[cluster_count++] = current_cluster;
            uint32_t next = 0;
            if (!read_fat_entry(read_sector, volume, current_cluster, &next))
                return false;
            if (next >= FAT32_EOC_MIN)
            {
                chain_ended = true;
                break;
            }
            if (next < 2 || next == FAT32_BAD_CLUSTER ||
                !valid_cluster(volume, next))
            {
                return false;
            }
            current_cluster = next;
        }
        if (!chain_ended)
            return false;

        const size_t existing_cluster_count = cluster_count;
        while (cluster_count < required_clusters)
        {
            bool found_free_cluster = false;
            for (uint32_t candidate = 2;
                 candidate <= volume->cluster_count + 1;
                 ++candidate)
            {
                bool already_selected = false;
                for (size_t index = 0; index < cluster_count; ++index)
                    already_selected = already_selected ||
                                       clusters[index] == candidate;
                if (already_selected)
                    continue;

                uint32_t entry = 0;
                if (!read_fat_entry(read_sector, volume, candidate, &entry))
                    return false;
                if (entry == 0)
                {
                    clusters[cluster_count++] = candidate;
                    found_free_cluster = true;
                    break;
                }
            }
            if (!found_free_cluster)
                return false;
        }

        SectorMutation* const mutations = write_mutations;
        size_t mutation_count = 0;
        for (size_t sector_index = 0; sector_index < required_sectors;
             ++sector_index)
        {
            const size_t cluster_index =
                sector_index / volume->sectors_per_cluster;
            const uint32_t sector_in_cluster = static_cast<uint32_t>(
                sector_index % volume->sectors_per_cluster);
            uint64_t relative_lba = 0;
            if (cluster_index >= cluster_count ||
                !cluster_sector_lba(volume, clusters[cluster_index],
                                    sector_in_cluster, &relative_lba) ||
                relative_lba >= volume->total_sectors ||
                relative_lba >= volume->partition_sector_count ||
                volume->partition_start_lba > UINT64_MAX - relative_lba)
            {
                return false;
            }
            const uint64_t absolute_lba = volume->partition_start_lba +
                                          relative_lba;
            if (absolute_lba == file.sector_lba)
                return false;
            SectorMutation* mutation = nullptr;
            if (!find_or_add_mutation(read_sector, mutations,
                                      &mutation_count, absolute_lba,
                                      &mutation))
            {
                return false;
            }
            for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
                mutation->updated[index] = 0;
            const size_t content_offset = sector_index * SECTOR_SIZE;
            const size_t remaining = size - content_offset;
            const size_t copy_size = remaining < SECTOR_SIZE
                ? remaining : SECTOR_SIZE;
            for (size_t index = 0; index < copy_size; ++index)
                mutation->updated[index] = contents[content_offset + index];
        }

        bool fat_changed = false;
        if (cluster_count > existing_cluster_count)
        {
            for (size_t index = existing_cluster_count;
                 index < cluster_count; ++index)
            {
                const uint32_t next = index + 1 < cluster_count
                    ? clusters[index + 1] : FAT32_MASK;
                if (!stage_fat_entry(read_sector, volume, mutations,
                                     &mutation_count, clusters[index], next))
                {
                    return false;
                }
            }
            if (existing_cluster_count != 0 &&
                !stage_fat_entry(read_sector, volume, mutations,
                                 &mutation_count,
                                 clusters[existing_cluster_count - 1],
                                 clusters[existing_cluster_count]))
            {
                return false;
            }
            fat_changed = true;
        }
        else if (required_clusters < existing_cluster_count)
        {
            if (!stage_fat_entry(read_sector, volume, mutations,
                                 &mutation_count,
                                 clusters[required_clusters - 1], FAT32_MASK))
            {
                return false;
            }
            for (size_t index = required_clusters;
                 index < existing_cluster_count; ++index)
            {
                if (!stage_fat_entry(read_sector, volume, mutations,
                                     &mutation_count, clusters[index], 0))
                {
                    return false;
                }
            }
            fat_changed = true;
        }

        if (fat_changed &&
            !stage_fsinfo_updates(read_sector, volume, mutations,
                                  &mutation_count))
        {
            return false;
        }

        SectorMutation* directory_mutation = nullptr;
        if (!find_or_add_mutation(read_sector, mutations, &mutation_count,
                                  file.sector_lba, &directory_mutation) ||
            read_le32(directory_mutation->original + file.sector_offset + 28) !=
                file.size)
        {
            return false;
        }
        const uint32_t file_size = static_cast<uint32_t>(size);
        uint8_t* size_field = directory_mutation->updated +
                              file.sector_offset + 28;
        size_field[0] = static_cast<uint8_t>(file_size);
        size_field[1] = static_cast<uint8_t>(file_size >> 8);
        size_field[2] = static_cast<uint8_t>(file_size >> 16);
        size_field[3] = static_cast<uint8_t>(file_size >> 24);
        if (file.first_cluster == 0)
        {
            const uint32_t first_cluster = clusters[0];
            uint8_t* const cluster_high = directory_mutation->updated +
                                          file.sector_offset + 20;
            uint8_t* const cluster_low = directory_mutation->updated +
                                         file.sector_offset + 26;
            cluster_high[0] = static_cast<uint8_t>(first_cluster >> 16);
            cluster_high[1] = static_cast<uint8_t>(first_cluster >> 24);
            cluster_low[0] = static_cast<uint8_t>(first_cluster);
            cluster_low[1] = static_cast<uint8_t>(first_cluster >> 8);
        }

        uint8_t observed[SECTOR_SIZE];
        size_t attempted = 0;
        for (size_t index = 0; index < mutation_count; ++index)
        {
            attempted = index + 1;
            if (write_sector(mutations[index].lba, mutations[index].updated) &&
                flush() && read_sector(mutations[index].lba, observed) &&
                sectors_equal(observed, mutations[index].updated))
            {
                continue;
            }

            /* Restore every sector that may have been partially committed. */
            while (attempted != 0)
            {
                --attempted;
                (void)write_sector(mutations[attempted].lba,
                                   mutations[attempted].original);
                (void)flush();
                (void)read_sector(mutations[attempted].lba, observed);
                (void)sectors_equal(observed,
                                    mutations[attempted].original);
            }
            return false;
        }

        return true;
    }

    bool overwrite_single_sector_file(
        SectorReader read_sector, SectorWriter write_sector,
        SectorFlusher flush, const Volume* volume, const char* path,
        const uint8_t* contents, size_t size)
    {
        return rewrite_file(read_sector, write_sector, flush, volume, path,
                           contents, size);
    }

    bool enable_guarded_overwrite(SectorReader read_sector,
                                  SectorWriter write_sector,
                                  SectorFlusher flush,
                                  const Volume* volume)
    {
        if (!read_sector || !write_sector || !flush || !volume ||
            !volume->mounted)
        {
            return false;
        }
        guarded_read_sector = read_sector;
        guarded_write_sector = write_sector;
        guarded_flush = flush;
        guarded_write_volume = *volume;
        return true;
    }

    bool guarded_overwrite_file(const char* path, const uint8_t* contents,
                                size_t size)
    {
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !guarded_write_volume.mounted ||
            !rewrite_file(
                guarded_read_sector, guarded_write_sector, guarded_flush,
                &guarded_write_volume, path, contents, size))
        {
            return false;
        }
        return VFS::refresh_read_only_file(path, contents, size);
    }

    bool guarded_create_file(const char* path)
    {
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !guarded_write_volume.mounted || !path || path[0] != '/')
        {
            return false;
        }

        WriteTransactionGuard transaction_guard;
        char parent_path[VFS::MAX_PATH_LENGTH + 1];
        const char* name = nullptr;
        size_t name_length = 0;
        uint32_t directory_cluster = 0;
        if (!split_path_parent_and_name(path, parent_path, &name,
                                        &name_length) ||
            !resolve_directory_cluster(guarded_read_sector,
                                       &guarded_write_volume, parent_path,
                                       &directory_cluster))
        {
            return false;
        }

        char name_83[11];
        const bool short_name =
            parse_short_component(name, name_length, name_83);
        uint32_t long_entry_count = 0;
        if (!short_name)
        {
            if (!valid_path_component(name, name_length) ||
                !generate_short_alias(guarded_read_sector,
                                      &guarded_write_volume,
                                      directory_cluster, name, name_length,
                                      name_83))
                return false;
            long_entry_count = static_cast<uint32_t>(
                (name_length + 1 + FAT32_LFN_UNITS_PER_ENTRY - 1) /
                FAT32_LFN_UNITS_PER_ENTRY);
        }
        const uint32_t required_slots = long_entry_count + 1;
        DirectoryEntry existing{};
        const EntryLookupResult lookup = find_directory_entry(
            guarded_read_sector, &guarded_write_volume, directory_cluster,
            short_name ? name_83 : nullptr, name, name_length, &existing);
        if (lookup != EntryLookupResult::NotFound)
            return false;

        VFS::Handle cached_file = 0;
        if (VFS::open(path, VFS::READ, &cached_file) == 0)
        {
            (void)VFS::close(cached_file);
            return false;
        }

        uint32_t cluster = directory_cluster;
        uint64_t free_entry_lba = 0;
        uint32_t free_entry_offset = 0;
        bool found_free_entry = false;
        bool reached_chain_end = false;
        bool extending_directory = false;
        bool directory_end = false;
        for (uint32_t chain_index = 0;
             chain_index < guarded_write_volume.cluster_count &&
             !found_free_entry;
             ++chain_index)
        {
            if (!valid_cluster(&guarded_write_volume, cluster))
                return false;
            for (uint32_t sector_index = 0;
                 sector_index < guarded_write_volume.sectors_per_cluster &&
                 !found_free_entry;
                 ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(&guarded_write_volume, cluster,
                                        sector_index, &relative_lba) ||
                    !read_volume_sector(guarded_read_sector,
                                        &guarded_write_volume, relative_lba,
                                        sector))
                {
                    return false;
                }
                uint32_t free_run_start = 0;
                uint32_t free_run_length = 0;
                for (uint32_t offset = 0; offset < SECTOR_SIZE; offset += 32)
                {
                    if (sector[offset] == 0)
                        directory_end = true;
                    if (directory_end || sector[offset] == 0xE5)
                    {
                        if (free_run_length == 0)
                            free_run_start = offset;
                        ++free_run_length;
                        if (free_run_length < required_slots)
                            continue;
                        if (guarded_write_volume.partition_start_lba >
                            UINT64_MAX - relative_lba)
                        {
                            return false;
                        }
                        free_entry_lba =
                            guarded_write_volume.partition_start_lba +
                            relative_lba;
                        free_entry_offset = free_run_start;
                        found_free_entry = true;
                        break;
                    }
                    free_run_length = 0;
                }
            }
            if (!found_free_entry)
            {
                uint32_t next = 0;
                bool at_end = false;
                if (!next_cluster(guarded_read_sector,
                                  &guarded_write_volume, cluster, &next,
                                  &at_end))
                {
                    return false;
                }
                if (at_end)
                {
                    reached_chain_end = true;
                    break;
                }
                cluster = next;
            }
        }
        size_t mutation_count = 0;
        if (!found_free_entry)
        {
            if (!reached_chain_end ||
                guarded_write_volume.sectors_per_cluster > MAX_WRITE_SECTORS)
                return false;
            uint32_t new_cluster = 0;
            for (uint32_t candidate = 2;
                 candidate <= guarded_write_volume.cluster_count + 1;
                 ++candidate)
            {
                uint32_t value = 0;
                if (!read_fat_entry(guarded_read_sector,
                                    &guarded_write_volume, candidate, &value))
                    return false;
                if (value == 0)
                {
                    new_cluster = candidate;
                    break;
                }
            }
            if (new_cluster == 0)
                return false;

            for (uint32_t sector_index = 0;
                 sector_index < guarded_write_volume.sectors_per_cluster;
                 ++sector_index)
            {
                uint64_t relative_lba = 0;
                if (!cluster_sector_lba(&guarded_write_volume, new_cluster,
                                        sector_index, &relative_lba) ||
                    guarded_write_volume.partition_start_lba >
                        UINT64_MAX - relative_lba)
                    return false;
                SectorMutation* mutation = nullptr;
                if (!find_or_add_mutation(
                        guarded_read_sector, write_mutations, &mutation_count,
                        guarded_write_volume.partition_start_lba + relative_lba,
                        &mutation))
                    return false;
                for (size_t byte = 0; byte < SECTOR_SIZE; ++byte)
                    mutation->updated[byte] = 0;
            }

            if (!stage_fat_entry(guarded_read_sector, &guarded_write_volume,
                                 write_mutations, &mutation_count, cluster,
                                 new_cluster) ||
                !stage_fat_entry(guarded_read_sector, &guarded_write_volume,
                                 write_mutations, &mutation_count, new_cluster,
                                 FAT32_MASK) ||
                !stage_fsinfo_updates(guarded_read_sector,
                                      &guarded_write_volume, write_mutations,
                                      &mutation_count))
                return false;

            uint64_t relative_lba = 0;
            if (!cluster_sector_lba(&guarded_write_volume, new_cluster, 0,
                                    &relative_lba) ||
                guarded_write_volume.partition_start_lba >
                    UINT64_MAX - relative_lba)
                return false;
            free_entry_lba = guarded_write_volume.partition_start_lba +
                             relative_lba;
            free_entry_offset = 0;
            found_free_entry = true;
            extending_directory = true;
        }

        SectorMutation* mutation = nullptr;
        if (!find_or_add_mutation(guarded_read_sector, write_mutations,
                                  &mutation_count, free_entry_lba, &mutation))
        {
            return false;
        }
        if (free_entry_offset > SECTOR_SIZE - required_slots * 32)
            return false;
        if (!extending_directory && !directory_end)
        {
            for (uint32_t slot = 0; slot < required_slots; ++slot)
            {
                const uint8_t first = mutation->original[
                    free_entry_offset + slot * 32];
                if (first != 0 && first != 0xE5)
                    return false;
            }
        }
        for (uint32_t index = 0; index < required_slots * 32; ++index)
            mutation->updated[free_entry_offset + index] = 0;

        const uint32_t short_entry_offset = free_entry_offset +
                                            long_entry_count * 32;
        for (size_t index = 0; index < sizeof(name_83); ++index)
        {
            char character = name_83[index];
            if (character >= 'a' && character <= 'z')
                character = static_cast<char>(character - 'a' + 'A');
            mutation->updated[short_entry_offset + index] =
                static_cast<uint8_t>(character);
        }
        mutation->updated[short_entry_offset + 11] = 0x20;

        if (long_entry_count != 0)
        {
            const uint8_t checksum = short_name_checksum(
                mutation->updated + short_entry_offset);
            static const uint8_t character_offsets[
                FAT32_LFN_UNITS_PER_ENTRY] = {
                    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
                };
            for (uint32_t slot = 0; slot < long_entry_count; ++slot)
            {
                const uint32_t ordinal = long_entry_count - slot;
                uint8_t* entry = mutation->updated + free_entry_offset +
                                 slot * 32;
                entry[0] = static_cast<uint8_t>(ordinal |
                                                (slot == 0 ? 0x40U : 0));
                entry[11] = 0x0F;
                entry[12] = 0;
                entry[13] = checksum;
                entry[26] = 0;
                entry[27] = 0;
                const size_t base = static_cast<size_t>(ordinal - 1) *
                                    FAT32_LFN_UNITS_PER_ENTRY;
                for (uint32_t unit = 0;
                     unit < FAT32_LFN_UNITS_PER_ENTRY; ++unit)
                {
                    const size_t character_index = base + unit;
                    uint16_t character = 0xFFFF;
                    if (character_index < name_length)
                        character = static_cast<uint8_t>(name[character_index]);
                    else if (character_index == name_length)
                        character = 0;
                    entry[character_offsets[unit]] =
                        static_cast<uint8_t>(character);
                    entry[character_offsets[unit] + 1] =
                        static_cast<uint8_t>(character >> 8);
                }
            }
        }

        return commit_mutations(guarded_write_sector, guarded_flush,
                                guarded_read_sector, write_mutations,
                                mutation_count);
    }

    bool guarded_create_directory(const char* path)
    {
        const Volume* volume = &guarded_write_volume;
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !volume->mounted || !path || path[0] != '/' ||
            volume->sectors_per_cluster > MAX_WRITE_SECTORS)
            return false;

        WriteTransactionGuard transaction_guard;
        char parent_path[VFS::MAX_PATH_LENGTH + 1];
        const char* name = nullptr;
        size_t name_length = 0;
        uint32_t parent_cluster = 0;
        if (!split_path_parent_and_name(path, parent_path, &name,
                                        &name_length) ||
            !resolve_directory_cluster(guarded_read_sector, volume,
                                       parent_path, &parent_cluster))
            return false;

        char name_83[11];
        const bool short_name =
            parse_short_component(name, name_length, name_83);
        uint32_t long_entry_count = 0;
        if (!short_name)
        {
            if (!valid_path_component(name, name_length) ||
                !generate_short_alias(guarded_read_sector, volume,
                                      parent_cluster, name, name_length,
                                      name_83))
                return false;
            long_entry_count = static_cast<uint32_t>(
                (name_length + 1 + FAT32_LFN_UNITS_PER_ENTRY - 1) /
                FAT32_LFN_UNITS_PER_ENTRY);
        }
        const uint32_t required_slots = long_entry_count + 1;
        DirectoryEntry existing{};
        if (find_directory_entry(guarded_read_sector, volume, parent_cluster,
                                 short_name ? name_83 : nullptr, name,
                                 name_length, &existing) !=
            EntryLookupResult::NotFound)
            return false;

        uint32_t free_cluster = 0;
        for (uint32_t cluster = 2; cluster <= volume->cluster_count + 1;
             ++cluster)
        {
            uint32_t value = 0;
            if (!read_fat_entry(guarded_read_sector, volume, cluster, &value))
                return false;
            if (value == 0)
            {
                free_cluster = cluster;
                break;
            }
        }
        if (free_cluster == 0)
            return false;

        uint64_t free_entry_lba = 0;
        uint32_t free_entry_offset = 0;
        uint32_t directory_cluster = parent_cluster;
        bool found_free_entry = false;
        bool reached_chain_end = false;
        bool extending_parent = false;
        uint32_t parent_extension_cluster = 0;
        bool directory_end = false;
        SectorMutation* const mutations = write_mutations;
        size_t mutation_count = 0;
        for (uint32_t chain_index = 0;
             chain_index < volume->cluster_count && !found_free_entry;
             ++chain_index)
        {
            if (!valid_cluster(volume, directory_cluster))
                return false;
            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster &&
                 !found_free_entry; ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(volume, directory_cluster,
                                        sector_index, &relative_lba) ||
                    !read_volume_sector(guarded_read_sector, volume,
                                        relative_lba, sector))
                    return false;
                uint32_t free_run_start = 0;
                uint32_t free_run_length = 0;
                for (uint32_t offset = 0; offset < SECTOR_SIZE; offset += 32)
                {
                    if (sector[offset] == 0)
                        directory_end = true;
                    if (directory_end || sector[offset] == 0xE5)
                    {
                        if (free_run_length == 0)
                            free_run_start = offset;
                        ++free_run_length;
                        if (free_run_length < required_slots)
                            continue;
                        if (volume->partition_start_lba >
                            UINT64_MAX - relative_lba)
                            return false;
                        free_entry_lba = volume->partition_start_lba +
                                         relative_lba;
                        free_entry_offset = free_run_start;
                        found_free_entry = true;
                        break;
                    }
                    free_run_length = 0;
                }
            }
            if (!found_free_entry)
            {
                uint32_t next = 0;
                bool at_end = false;
                if (!next_cluster(guarded_read_sector, volume,
                                  directory_cluster, &next, &at_end))
                    return false;
                if (at_end)
                {
                    reached_chain_end = true;
                    break;
                }
                directory_cluster = next;
            }
        }
        if (!found_free_entry)
        {
            if (!reached_chain_end)
                return false;
            for (uint32_t candidate = 2;
                 candidate <= volume->cluster_count + 1;
                 ++candidate)
            {
                if (candidate == free_cluster)
                    continue;
                uint32_t value = 0;
                if (!read_fat_entry(guarded_read_sector, volume, candidate,
                                    &value))
                    return false;
                if (value == 0)
                {
                    parent_extension_cluster = candidate;
                    break;
                }
            }
            if (parent_extension_cluster == 0)
                return false;

            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster; ++sector_index)
            {
                uint64_t relative_lba = 0;
                if (!cluster_sector_lba(volume, parent_extension_cluster,
                                        sector_index, &relative_lba) ||
                    volume->partition_start_lba > UINT64_MAX - relative_lba)
                    return false;
                SectorMutation* mutation = nullptr;
                if (!find_or_add_mutation(
                        guarded_read_sector, mutations, &mutation_count,
                        volume->partition_start_lba + relative_lba, &mutation))
                    return false;
                for (size_t byte = 0; byte < SECTOR_SIZE; ++byte)
                    mutation->updated[byte] = 0;
            }
            uint64_t relative_lba = 0;
            if (!cluster_sector_lba(volume, parent_extension_cluster, 0,
                                    &relative_lba) ||
                volume->partition_start_lba > UINT64_MAX - relative_lba)
                return false;
            free_entry_lba = volume->partition_start_lba + relative_lba;
            free_entry_offset = 0;
            extending_parent = true;
            found_free_entry = true;
        }

        uint8_t dot_sector[SECTOR_SIZE]{};
        for (uint32_t sector_index = 0;
             sector_index < volume->sectors_per_cluster; ++sector_index)
        {
            uint64_t relative_lba = 0;
            uint64_t absolute_lba = 0;
            if (!cluster_sector_lba(volume, free_cluster, sector_index,
                                    &relative_lba) ||
                volume->partition_start_lba > UINT64_MAX - relative_lba)
                return false;
            absolute_lba = volume->partition_start_lba + relative_lba;
            SectorMutation* mutation = nullptr;
            if (!find_or_add_mutation(guarded_read_sector, mutations,
                                      &mutation_count, absolute_lba,
                                      &mutation))
                return false;
            for (size_t i = 0; i < SECTOR_SIZE; ++i)
                mutation->updated[i] = 0;
            if (sector_index == 0)
            {
                for (size_t i = 0; i < SECTOR_SIZE; ++i)
                    dot_sector[i] = 0;
                dot_sector[0] = '.';
                for (size_t i = 1; i < 11; ++i)
                    dot_sector[i] = ' ';
                dot_sector[11] = 0x10;
                dot_sector[20] = static_cast<uint8_t>(free_cluster >> 16);
                dot_sector[21] = static_cast<uint8_t>(free_cluster >> 24);
                dot_sector[26] = static_cast<uint8_t>(free_cluster);
                dot_sector[27] = static_cast<uint8_t>(free_cluster >> 8);
                dot_sector[32] = '.';
                dot_sector[33] = '.';
                for (size_t i = 34; i < 43; ++i)
                    dot_sector[i] = ' ';
                dot_sector[43] = 0x10;
                const uint32_t dotdot_cluster =
                    parent_cluster == volume->root_cluster ? 0 : parent_cluster;
                dot_sector[52] = static_cast<uint8_t>(dotdot_cluster >> 16);
                dot_sector[53] = static_cast<uint8_t>(dotdot_cluster >> 24);
                dot_sector[58] = static_cast<uint8_t>(dotdot_cluster);
                dot_sector[59] = static_cast<uint8_t>(dotdot_cluster >> 8);
                for (size_t i = 0; i < SECTOR_SIZE; ++i)
                    mutation->updated[i] = dot_sector[i];
            }
        }

        if ((extending_parent &&
             (!stage_fat_entry(guarded_read_sector, volume, mutations,
                               &mutation_count, directory_cluster,
                               parent_extension_cluster) ||
              !stage_fat_entry(guarded_read_sector, volume, mutations,
                               &mutation_count, parent_extension_cluster,
                               FAT32_MASK))) ||
            !stage_fat_entry(guarded_read_sector, volume, mutations,
                             &mutation_count, free_cluster, FAT32_MASK) ||
            !stage_fsinfo_updates(guarded_read_sector, volume, mutations,
                                  &mutation_count))
            return false;

        SectorMutation* parent_mutation = nullptr;
        if (!find_or_add_mutation(guarded_read_sector, mutations,
                                  &mutation_count, free_entry_lba,
                                  &parent_mutation) ||
            free_entry_offset > SECTOR_SIZE - required_slots * 32)
            return false;
        if (!extending_parent && !directory_end)
        {
            for (uint32_t slot = 0; slot < required_slots; ++slot)
            {
                const uint8_t first = parent_mutation->original[
                    free_entry_offset + slot * 32];
                if (first != 0 && first != 0xE5)
                    return false;
            }
        }
        for (uint32_t i = 0; i < required_slots * 32; ++i)
            parent_mutation->updated[free_entry_offset + i] = 0;

        const uint32_t short_entry_offset = free_entry_offset +
                                            long_entry_count * 32;
        for (size_t i = 0; i < sizeof(name_83); ++i)
            parent_mutation->updated[short_entry_offset + i] =
                static_cast<uint8_t>(name_83[i]);
        parent_mutation->updated[short_entry_offset + 11] = 0x10;
        parent_mutation->updated[short_entry_offset + 20] =
            static_cast<uint8_t>(free_cluster >> 16);
        parent_mutation->updated[short_entry_offset + 21] =
            static_cast<uint8_t>(free_cluster >> 24);
        parent_mutation->updated[short_entry_offset + 26] =
            static_cast<uint8_t>(free_cluster);
        parent_mutation->updated[short_entry_offset + 27] =
            static_cast<uint8_t>(free_cluster >> 8);

        if (long_entry_count != 0)
        {
            const uint8_t checksum = short_name_checksum(
                parent_mutation->updated + short_entry_offset);
            static const uint8_t character_offsets[
                FAT32_LFN_UNITS_PER_ENTRY] = {
                    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
                };
            for (uint32_t slot = 0; slot < long_entry_count; ++slot)
            {
                const uint32_t ordinal = long_entry_count - slot;
                uint8_t* entry = parent_mutation->updated + free_entry_offset +
                                 slot * 32;
                entry[0] = static_cast<uint8_t>(ordinal |
                                                (slot == 0 ? 0x40U : 0));
                entry[11] = 0x0F;
                entry[12] = 0;
                entry[13] = checksum;
                entry[26] = 0;
                entry[27] = 0;
                const size_t base = static_cast<size_t>(ordinal - 1) *
                                    FAT32_LFN_UNITS_PER_ENTRY;
                for (uint32_t unit = 0;
                     unit < FAT32_LFN_UNITS_PER_ENTRY; ++unit)
                {
                    const size_t character_index = base + unit;
                    uint16_t character = 0xFFFF;
                    if (character_index < name_length)
                        character = static_cast<uint8_t>(name[character_index]);
                    else if (character_index == name_length)
                        character = 0;
                    entry[character_offsets[unit]] =
                        static_cast<uint8_t>(character);
                    entry[character_offsets[unit] + 1] =
                        static_cast<uint8_t>(character >> 8);
                }
            }
        }

        return commit_mutations(guarded_write_sector, guarded_flush,
                                guarded_read_sector, mutations,
                                mutation_count);
    }

    bool guarded_rename_file(const char* source_path,
                             const char* destination_path)
    {
        const Volume* volume = &guarded_write_volume;
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !volume->mounted || !source_path || !destination_path ||
            source_path[0] != '/' || destination_path[0] != '/' ||
            volume->sectors_per_cluster > MAX_WRITE_SECTORS)
            return false;

        WriteTransactionGuard transaction_guard;
        char source_parent_path[VFS::MAX_PATH_LENGTH + 1];
        char destination_parent_path[VFS::MAX_PATH_LENGTH + 1];
        const char* source_name = nullptr;
        const char* destination_name = nullptr;
        size_t source_name_length = 0;
        size_t destination_name_length = 0;
        uint32_t source_parent_cluster = 0;
        uint32_t destination_parent_cluster = 0;
        if (!split_path_parent_and_name(source_path, source_parent_path,
                                        &source_name, &source_name_length) ||
            !split_path_parent_and_name(destination_path,
                                        destination_parent_path,
                                        &destination_name,
                                        &destination_name_length) ||
            !valid_path_component(source_name, source_name_length) ||
            !valid_path_component(destination_name,
                                  destination_name_length) ||
            !resolve_directory_cluster(guarded_read_sector, volume,
                                       source_parent_path,
                                       &source_parent_cluster) ||
            !resolve_directory_cluster(guarded_read_sector, volume,
                                       destination_parent_path,
                                       &destination_parent_cluster))
            return false;

        char source_short_name[11];
        const bool source_has_short_name =
            parse_short_component(source_name, source_name_length,
                                  source_short_name);
        DirectoryEntry source{};
        if (find_directory_entry(
                guarded_read_sector, volume, source_parent_cluster,
                source_has_short_name ? source_short_name : nullptr,
                source_name, source_name_length, &source) !=
                EntryLookupResult::Found ||
            (source.has_long_name &&
             (source.long_name_entry_count == 0 ||
              source.long_name_sector_lba != source.sector_lba ||
              source.long_name_sector_offset +
                      source.long_name_entry_count * 32 !=
                  source.sector_offset)) ||
            (source.attributes & (0x01U | 0x08U | 0x10U)) ||
            source.sector_offset > SECTOR_SIZE - 32)
            return false;

        char destination_short_name[11];
        const bool destination_has_short_name =
            parse_short_component(destination_name, destination_name_length,
                                  destination_short_name);
        DirectoryEntry existing{};
        const EntryLookupResult destination_lookup = find_directory_entry(
            guarded_read_sector, volume, destination_parent_cluster,
            destination_has_short_name ? destination_short_name : nullptr,
            destination_name, destination_name_length, &existing);
        if (destination_lookup == EntryLookupResult::Found)
            return source_parent_cluster == destination_parent_cluster &&
                   source.sector_lba == existing.sector_lba &&
                   source.sector_offset == existing.sector_offset;
        if (destination_lookup != EntryLookupResult::NotFound)
            return false;
        if (!destination_has_short_name &&
            !generate_short_alias(guarded_read_sector, volume,
                                  destination_parent_cluster,
                                  destination_name,
                                  destination_name_length,
                                  destination_short_name))
            return false;

        const uint32_t destination_long_entry_count =
            destination_has_short_name ? 0 : static_cast<uint32_t>(
                (destination_name_length + 1 +
                 FAT32_LFN_UNITS_PER_ENTRY - 1) /
                FAT32_LFN_UNITS_PER_ENTRY);
        const uint32_t required_slots =
            destination_long_entry_count + 1;
        uint64_t destination_sector_lba = 0;
        uint32_t destination_entry_offset = 0;
        bool found_destination_slots = false;
        bool directory_end = false;
        uint32_t cluster = destination_parent_cluster;
        for (uint32_t chain_index = 0;
             chain_index < volume->cluster_count &&
             !found_destination_slots; ++chain_index)
        {
            if (!valid_cluster(volume, cluster))
                return false;
            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster &&
                 !found_destination_slots; ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(volume, cluster, sector_index,
                                        &relative_lba) ||
                    !read_volume_sector(guarded_read_sector, volume,
                                        relative_lba, sector) ||
                    volume->partition_start_lba > UINT64_MAX - relative_lba)
                    return false;
                const uint64_t absolute_lba =
                    volume->partition_start_lba + relative_lba;
                uint32_t free_run_start = 0;
                uint32_t free_run_length = 0;
                for (uint32_t offset = 0; offset < SECTOR_SIZE;
                     offset += 32)
                {
                    if (sector[offset] == 0)
                        directory_end = true;
                    bool source_slot = false;
                    if (source_parent_cluster == destination_parent_cluster)
                    {
                        const uint64_t source_first_lba = source.has_long_name
                            ? source.long_name_sector_lba : source.sector_lba;
                        const uint32_t source_first_offset =
                            source.has_long_name
                                ? source.long_name_sector_offset
                                : source.sector_offset;
                        const uint32_t source_slots =
                            source.long_name_entry_count + 1;
                        source_slot = absolute_lba == source_first_lba &&
                            offset >= source_first_offset &&
                            offset < source_first_offset + source_slots * 32;
                    }
                    if (directory_end || sector[offset] == 0xE5 ||
                        source_slot)
                    {
                        if (free_run_length == 0)
                            free_run_start = offset;
                        ++free_run_length;
                        if (free_run_length >= required_slots &&
                            (!directory_end ||
                             free_run_start / 32 + required_slots <
                                 SECTOR_SIZE / 32))
                        {
                            destination_sector_lba = absolute_lba;
                            destination_entry_offset = free_run_start;
                            found_destination_slots = true;
                            break;
                        }
                    }
                    else
                    {
                        free_run_length = 0;
                    }
                }
            }
            if (!found_destination_slots)
            {
                uint32_t next = 0;
                bool at_end = false;
                if (!next_cluster(guarded_read_sector, volume, cluster,
                                  &next, &at_end))
                    return false;
                if (at_end)
                    break;
                cluster = next;
            }
        }
        if (!found_destination_slots)
            return false;

        SectorMutation* const mutations = write_mutations;
        size_t mutation_count = 0;
        SectorMutation* destination_mutation = nullptr;
        SectorMutation* source_mutation = nullptr;
        if (!find_or_add_mutation(guarded_read_sector, mutations,
                                  &mutation_count, destination_sector_lba,
                                  &destination_mutation) ||
            !find_or_add_mutation(guarded_read_sector, mutations,
                                  &mutation_count, source.sector_lba,
                                  &source_mutation))
            return false;

        for (size_t index = 0; index < sizeof(source.short_name); ++index)
        {
            if (source.short_name[index] !=
                source_mutation->original[source.sector_offset + index])
                return false;
        }
        for (uint32_t index = 0; index < source.long_name_entry_count; ++index)
        {
            const uint32_t offset = source.long_name_sector_offset + index * 32;
            if (offset > SECTOR_SIZE - 32 ||
                source_mutation->original[offset + 11] != 0x0F)
                return false;
        }

        char source_short_display[13];
        char destination_short_display[13];
        if (!format_short_name(source.short_name, source_short_display,
                               sizeof(source_short_display)) ||
            !format_short_name(
                reinterpret_cast<const uint8_t*>(destination_short_name),
                                destination_short_display,
                                sizeof(destination_short_display)))
            return false;
        char source_short_path[VFS::MAX_PATH_LENGTH + 1];
        char source_long_path[VFS::MAX_PATH_LENGTH + 1];
        char destination_cache_path[VFS::MAX_PATH_LENGTH + 1];
        char destination_short_path[VFS::MAX_PATH_LENGTH + 1];
        const char* const source_display = source.has_long_name
            ? source.long_name : source_short_display;
        const size_t source_display_length =
            source.has_long_name ? string_length(source.long_name)
                                 : string_length(source_short_display);
        const size_t destination_parent_length =
            string_length(destination_parent_path);
        const size_t source_parent_length = string_length(source_parent_path);
        const size_t destination_separator =
            destination_parent_length == 1 ? 0 : 1;
        const size_t source_separator = source_parent_length == 1 ? 0 : 1;
        if (destination_parent_length + destination_separator +
                destination_name_length > VFS::MAX_PATH_LENGTH ||
            destination_parent_length + destination_separator +
                string_length(destination_short_display) >
                    VFS::MAX_PATH_LENGTH ||
            source_parent_length + source_separator +
                source_display_length > VFS::MAX_PATH_LENGTH ||
            source_parent_length + source_separator +
                string_length(source_short_display) >
                    VFS::MAX_PATH_LENGTH)
            return false;
        size_t destination_path_length = 0;
        for (; destination_path_length < destination_parent_length;
             ++destination_path_length)
            destination_cache_path[destination_path_length] =
                destination_parent_path[destination_path_length];
        if (destination_separator)
            destination_cache_path[destination_path_length++] = '/';
        for (size_t index = 0; index < destination_name_length; ++index)
            destination_cache_path[destination_path_length++] =
                destination_name[index];
        destination_cache_path[destination_path_length] = '\0';

        destination_path_length = 0;
        for (; destination_path_length < destination_parent_length;
             ++destination_path_length)
            destination_short_path[destination_path_length] =
                destination_parent_path[destination_path_length];
        if (destination_separator)
            destination_short_path[destination_path_length++] = '/';
        for (size_t index = 0;
             index < string_length(destination_short_display); ++index)
            destination_short_path[destination_path_length++] =
                destination_short_display[index];
        destination_short_path[destination_path_length] = '\0';

        size_t source_path_length = 0;
        for (; source_path_length < source_parent_length; ++source_path_length)
            source_short_path[source_path_length] =
                source_parent_path[source_path_length];
        if (source_separator)
            source_short_path[source_path_length++] = '/';
        for (size_t index = 0; index < string_length(source_short_display);
             ++index)
            source_short_path[source_path_length++] = source_short_display[index];
        source_short_path[source_path_length] = '\0';

        source_path_length = 0;
        for (; source_path_length < source_parent_length; ++source_path_length)
            source_long_path[source_path_length] =
                source_parent_path[source_path_length];
        if (source_separator)
            source_long_path[source_path_length++] = '/';
        for (size_t index = 0; index < source_display_length; ++index)
            source_long_path[source_path_length++] = source_display[index];
        source_long_path[source_path_length] = '\0';

        if (!VFS::invalidate_read_only_file(source_path) ||
            !VFS::invalidate_read_only_file(source_short_path) ||
            !VFS::invalidate_read_only_file(source_long_path) ||
            !VFS::invalidate_read_only_file(destination_cache_path) ||
            !VFS::invalidate_read_only_file(destination_short_path))
            return false;

        const uint32_t source_first_offset = source.has_long_name
            ? source.long_name_sector_offset : source.sector_offset;
        for (uint32_t index = 0; index < source.long_name_entry_count; ++index)
            source_mutation->updated[source_first_offset + index * 32] = 0xE5;
        source_mutation->updated[source.sector_offset] = 0xE5;

        for (uint32_t index = 0; index < required_slots * 32; ++index)
            destination_mutation->updated[destination_entry_offset + index] = 0;
        const uint32_t destination_short_offset = destination_entry_offset +
                                                  destination_long_entry_count * 32;
        for (uint32_t index = 0; index < 32; ++index)
            destination_mutation->updated[destination_short_offset + index] =
                source_mutation->original[source.sector_offset + index];
        for (size_t index = 0; index < sizeof(destination_short_name); ++index)
            destination_mutation->updated[destination_short_offset + index] =
                static_cast<uint8_t>(destination_short_name[index]);

        if (destination_long_entry_count != 0)
        {
            const uint8_t checksum = short_name_checksum(
                destination_mutation->updated + destination_short_offset);
            static const uint8_t character_offsets[
                FAT32_LFN_UNITS_PER_ENTRY] = {
                    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
                };
            for (uint32_t slot = 0;
                 slot < destination_long_entry_count; ++slot)
            {
                const uint32_t ordinal =
                    destination_long_entry_count - slot;
                uint8_t* entry = destination_mutation->updated +
                    destination_entry_offset + slot * 32;
                entry[0] = static_cast<uint8_t>(ordinal |
                                                (slot == 0 ? 0x40U : 0));
                entry[11] = 0x0F;
                entry[12] = 0;
                entry[13] = checksum;
                entry[26] = 0;
                entry[27] = 0;
                const size_t base = static_cast<size_t>(ordinal - 1) *
                                    FAT32_LFN_UNITS_PER_ENTRY;
                for (uint32_t unit = 0;
                     unit < FAT32_LFN_UNITS_PER_ENTRY; ++unit)
                {
                    const size_t character_index = base + unit;
                    uint16_t character = 0xFFFF;
                    if (character_index < destination_name_length)
                        character = static_cast<uint8_t>(
                            destination_name[character_index]);
                    else if (character_index == destination_name_length)
                        character = 0;
                    entry[character_offsets[unit]] =
                        static_cast<uint8_t>(character);
                    entry[character_offsets[unit] + 1] =
                        static_cast<uint8_t>(character >> 8);
                }
            }
        }

        return commit_mutations(guarded_write_sector, guarded_flush,
                                guarded_read_sector, mutations,
                                mutation_count);
    }

    bool guarded_copy_file(const char* source_path,
                           const char* destination_path)
    {
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !guarded_write_volume.mounted || !source_path ||
            !destination_path || source_path[0] != '/' ||
            destination_path[0] != '/')
            return false;

        uint8_t contents[MAX_WRITE_SIZE];
        size_t size = 0;
        if (read_file_result(guarded_read_sector, &guarded_write_volume,
                             source_path, contents, sizeof(contents),
                             &size) != FileReadResult::Loaded)
            return false;

        if (!guarded_create_file(destination_path))
            return false;
        if (guarded_overwrite_file(destination_path, contents, size))
            return true;

        /* Best-effort cleanup if destination creation succeeded but data
           writing did not; the low-level write path rolls back its sectors. */
        (void)guarded_delete_file(destination_path);
        return false;
    }

    bool guarded_delete_file(const char* path)
    {
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !guarded_write_volume.mounted || !path || path[0] != '/')
        {
            return false;
        }

        WriteTransactionGuard transaction_guard;
        char parent_path[VFS::MAX_PATH_LENGTH + 1];
        const char* name = nullptr;
        size_t name_length = 0;
        uint32_t directory_cluster = 0;
        if (!split_path_parent_and_name(path, parent_path, &name,
                                        &name_length) ||
            !valid_path_component(name, name_length) ||
            !resolve_directory_cluster(guarded_read_sector,
                                       &guarded_write_volume, parent_path,
                                       &directory_cluster))
        {
            return false;
        }

        char name_83[11];
        const bool has_short_name =
            parse_short_component(name, name_length, name_83);
        DirectoryEntry file{};
        if (find_directory_entry(guarded_read_sector, &guarded_write_volume,
                                 directory_cluster,
                                 has_short_name ? name_83 : nullptr, name,
                                 name_length,
                                 &file) != EntryLookupResult::Found ||
            (file.has_long_name &&
             (file.long_name_entry_count == 0 ||
              file.long_name_sector_lba != file.sector_lba ||
              file.long_name_sector_offset +
                      file.long_name_entry_count * 32 != file.sector_offset)) ||
            (file.attributes & (0x01U | 0x08U | 0x10U)) ||
            file.size > MAX_WRITE_SIZE ||
            (file.size != 0 &&
             !valid_cluster(&guarded_write_volume, file.first_cluster)))
        {
            return false;
        }

        uint32_t clusters[MAX_WRITE_CLUSTERS]{};
        size_t cluster_count = 0;
        if (file.first_cluster != 0)
        {
            uint32_t cluster = file.first_cluster;
            bool chain_ended = false;
            while (!chain_ended && cluster_count < MAX_WRITE_CLUSTERS)
            {
                if (!valid_cluster(&guarded_write_volume, cluster))
                    return false;
                clusters[cluster_count++] = cluster;
                uint32_t next = 0;
                if (!read_fat_entry(guarded_read_sector,
                                    &guarded_write_volume, cluster, &next))
                {
                    return false;
                }
                if (next >= FAT32_EOC_MIN)
                {
                    chain_ended = true;
                    break;
                }
                if (next < 2 || next == FAT32_BAD_CLUSTER ||
                    !valid_cluster(&guarded_write_volume, next))
                {
                    return false;
                }
                cluster = next;
            }
            if (!chain_ended)
                return false;
        }

        SectorMutation* const mutations = write_mutations;
        size_t mutation_count = 0;
        for (size_t index = 0; index < cluster_count; ++index)
        {
            if (!stage_fat_entry(guarded_read_sector, &guarded_write_volume,
                                 mutations, &mutation_count, clusters[index],
                                 0))
            {
                return false;
            }
        }
        if (cluster_count != 0 &&
            !stage_fsinfo_updates(guarded_read_sector,
                                  &guarded_write_volume, mutations,
                                  &mutation_count))
        {
            return false;
        }

        SectorMutation* directory_mutation = nullptr;
        if (!find_or_add_mutation(guarded_read_sector, mutations,
                                  &mutation_count, file.sector_lba,
                                  &directory_mutation) ||
            file.sector_offset > SECTOR_SIZE - 32 ||
            read_le32(directory_mutation->original +
                      file.sector_offset + 28) != file.size)
        {
            return false;
        }
        bool name_matches = true;
        for (size_t index = 0; index < sizeof(file.short_name); ++index)
        {
            if (file.short_name[index] !=
                directory_mutation->original[file.sector_offset + index])
            {
                name_matches = false;
                break;
            }
        }
        if (!name_matches)
        {
            return false;
        }
        if (file.has_long_name)
        {
            char canonical_path[VFS::MAX_PATH_LENGTH + 1];
            size_t canonical_length = 0;
            for (; canonical_length < VFS::MAX_PATH_LENGTH &&
                   parent_path[canonical_length] != '\0'; ++canonical_length)
                canonical_path[canonical_length] =
                    parent_path[canonical_length];
            if (canonical_length == 1 && canonical_path[0] == '/')
                --canonical_length;
            else
                canonical_path[canonical_length++] = '/';
            size_t long_name_length = 0;
            while (file.long_name[long_name_length] != '\0')
                ++long_name_length;
            if (canonical_length + long_name_length <=
                VFS::MAX_PATH_LENGTH)
            {
                for (size_t index = 0; index < long_name_length; ++index)
                    canonical_path[canonical_length + index] =
                        file.long_name[index];
                canonical_path[canonical_length + long_name_length] = '\0';
                if (!VFS::invalidate_read_only_file(path) ||
                    !VFS::invalidate_read_only_file(canonical_path))
                    return false;
            }
            else if (!VFS::invalidate_read_only_file(path))
            {
                return false;
            }
        }
        else if (!VFS::invalidate_read_only_file(path))
        {
            return false;
        }
        for (uint32_t index = 0; index < file.long_name_entry_count; ++index)
        {
            const uint32_t entry_offset =
                file.long_name_sector_offset + index * 32;
            if (entry_offset > SECTOR_SIZE - 32 ||
                directory_mutation->original[entry_offset + 11] != 0x0F)
            {
                return false;
            }
            directory_mutation->updated[entry_offset] = 0xE5;
        }
        directory_mutation->updated[file.sector_offset] = 0xE5;

        uint8_t observed[SECTOR_SIZE];
        size_t attempted = 0;
        for (size_t index = 0; index < mutation_count; ++index)
        {
            attempted = index + 1;
            if (guarded_write_sector(mutations[index].lba,
                                     mutations[index].updated) &&
                guarded_flush() &&
                guarded_read_sector(mutations[index].lba, observed) &&
                sectors_equal(observed, mutations[index].updated))
            {
                continue;
            }

            while (attempted != 0)
            {
                --attempted;
                (void)guarded_write_sector(mutations[attempted].lba,
                                           mutations[attempted].original);
                (void)guarded_flush();
                (void)guarded_read_sector(mutations[attempted].lba, observed);
                (void)sectors_equal(observed,
                                    mutations[attempted].original);
            }
            return false;
        }
        return true;
    }

    bool guarded_delete_directory(const char* path)
    {
        const Volume* volume = &guarded_write_volume;
        if (!guarded_read_sector || !guarded_write_sector || !guarded_flush ||
            !volume->mounted || !path || path[0] != '/' ||
            volume->sectors_per_cluster > MAX_WRITE_SECTORS)
            return false;

        WriteTransactionGuard transaction_guard;
        char parent_path[VFS::MAX_PATH_LENGTH + 1];
        const char* name = nullptr;
        size_t name_length = 0;
        uint32_t parent_cluster = 0;
        if (!split_path_parent_and_name(path, parent_path, &name,
                                        &name_length) ||
            !valid_path_component(name, name_length) ||
            !resolve_directory_cluster(guarded_read_sector, volume,
                                       parent_path, &parent_cluster))
            return false;
        char name_83[11];
        const bool short_name =
            parse_short_component(name, name_length, name_83);

        DirectoryEntry directory{};
        if (find_directory_entry(guarded_read_sector, volume, parent_cluster,
                                 short_name ? name_83 : nullptr, name,
                                 name_length, &directory) !=
                EntryLookupResult::Found ||
            (directory.has_long_name &&
             (directory.long_name_entry_count == 0 ||
              directory.long_name_sector_lba != directory.sector_lba ||
              directory.long_name_sector_offset +
                      directory.long_name_entry_count * 32 !=
                  directory.sector_offset)) ||
            !(directory.attributes & 0x10U) ||
            !valid_cluster(volume, directory.first_cluster) ||
            directory.sector_offset > SECTOR_SIZE - 32)
            return false;

        uint32_t directory_clusters[MAX_WRITE_CLUSTERS]{};
        size_t directory_cluster_count = 0;
        uint32_t current_cluster = directory.first_cluster;
        bool chain_ended = false;
        while (!chain_ended &&
               directory_cluster_count < MAX_WRITE_CLUSTERS)
        {
            if (!valid_cluster(volume, current_cluster))
                return false;
            directory_clusters[directory_cluster_count++] = current_cluster;
            uint32_t next = 0;
            if (!read_fat_entry(guarded_read_sector, volume,
                                current_cluster, &next))
                return false;
            if (next >= FAT32_EOC_MIN)
                chain_ended = true;
            else if (next < 2 || next == FAT32_BAD_CLUSTER ||
                     !valid_cluster(volume, next))
                return false;
            else
                current_cluster = next;
        }
        if (!chain_ended)
            return false; /* Freeing more than eight clusters is not enabled. */

        bool saw_dot = false;
        bool saw_dotdot = false;
        for (size_t cluster_index = 0;
             cluster_index < directory_cluster_count; ++cluster_index)
        {
            for (uint32_t sector_index = 0;
                 sector_index < volume->sectors_per_cluster; ++sector_index)
            {
                uint64_t relative_lba = 0;
                uint8_t sector[SECTOR_SIZE];
                if (!cluster_sector_lba(volume,
                                        directory_clusters[cluster_index],
                                        sector_index, &relative_lba) ||
                    !read_volume_sector(guarded_read_sector, volume,
                                        relative_lba, sector))
                    return false;
                for (uint32_t offset = 0; offset < SECTOR_SIZE; offset += 32)
                {
                    const uint8_t* entry = sector + offset;
                    if (entry[0] == 0)
                        break;
                    if (entry[0] == 0xE5)
                        continue;

                    bool dot_padding = true;
                    bool dotdot_padding = true;
                    for (size_t name_index = 2; name_index < 11; ++name_index)
                    {
                        dot_padding = dot_padding &&
                                      entry[name_index] == ' ';
                        dotdot_padding = dotdot_padding &&
                                         entry[name_index] == ' ';
                    }
                    const bool is_dot = entry[0] == '.' && entry[1] == ' ' &&
                                        dot_padding;
                    const bool is_dotdot = entry[0] == '.' &&
                                           entry[1] == '.' && dotdot_padding;
                    if (entry[11] == 0x0F || (!is_dot && !is_dotdot) ||
                        !(entry[11] & 0x10U))
                        return false; /* A live ordinary entry means non-empty. */

                    const uint32_t entry_cluster =
                        (static_cast<uint32_t>(entry[20]) << 16) |
                        (static_cast<uint32_t>(entry[21]) << 24) |
                        entry[26] | (static_cast<uint32_t>(entry[27]) << 8);
                    if (is_dot)
                    {
                        if (saw_dot ||
                            entry_cluster != directory.first_cluster)
                            return false;
                        saw_dot = true;
                    }
                    else
                    {
                        const uint32_t expected_parent =
                            parent_cluster == volume->root_cluster
                                ? 0 : parent_cluster;
                        if (saw_dotdot || entry_cluster != expected_parent)
                            return false;
                        saw_dotdot = true;
                    }
                }
            }
        }
        if (!saw_dot || !saw_dotdot)
            return false;

        SectorMutation* const mutations = write_mutations;
        size_t mutation_count = 0;
        for (size_t cluster_index = 0;
             cluster_index < directory_cluster_count; ++cluster_index)
        {
            if (!stage_fat_entry(guarded_read_sector, volume, mutations,
                                 &mutation_count,
                                 directory_clusters[cluster_index], 0))
                return false;
        }
        if (!stage_fsinfo_updates(guarded_read_sector, volume, mutations,
                                  &mutation_count))
            return false;

        SectorMutation* parent_mutation = nullptr;
        if (!find_or_add_mutation(guarded_read_sector, mutations,
                                  &mutation_count, directory.sector_lba,
                                  &parent_mutation))
            return false;
        bool name_matches = true;
        for (size_t index = 0; index < sizeof(directory.short_name); ++index)
        {
            if (directory.short_name[index] !=
                parent_mutation->original[directory.sector_offset + index])
            {
                name_matches = false;
                break;
            }
        }
        if (!name_matches)
            return false;
        for (uint32_t index = 0;
             index < directory.long_name_entry_count; ++index)
        {
            const uint32_t entry_offset =
                directory.long_name_sector_offset + index * 32;
            if (entry_offset > SECTOR_SIZE - 32 ||
                parent_mutation->original[entry_offset + 11] != 0x0F)
                return false;
            parent_mutation->updated[entry_offset] = 0xE5;
        }
        parent_mutation->updated[directory.sector_offset] = 0xE5;

        uint8_t observed[SECTOR_SIZE];
        size_t attempted = 0;
        for (size_t index = 0; index < mutation_count; ++index)
        {
            attempted = index + 1;
            if (guarded_write_sector(mutations[index].lba,
                                     mutations[index].updated) &&
                guarded_flush() &&
                guarded_read_sector(mutations[index].lba, observed) &&
                sectors_equal(observed, mutations[index].updated))
                continue;
            while (attempted != 0)
            {
                --attempted;
                (void)guarded_write_sector(mutations[attempted].lba,
                                           mutations[attempted].original);
                (void)guarded_flush();
                (void)guarded_read_sector(mutations[attempted].lba, observed);
                (void)sectors_equal(observed,
                                    mutations[attempted].original);
            }
            return false;
        }
        return true;
    }
}
