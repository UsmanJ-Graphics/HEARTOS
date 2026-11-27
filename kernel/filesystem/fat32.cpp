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

    FAT32::SectorReader vfs_sector_reader = nullptr;
    FAT32::Volume vfs_volume{};
    FAT32::SectorReader guarded_read_sector = nullptr;
    FAT32::SectorWriter guarded_write_sector = nullptr;
    FAT32::SectorFlusher guarded_flush = nullptr;
    FAT32::Volume guarded_write_volume{};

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
        if (result == FAT32::FileReadResult::NotFound)
            return VFS::ReadOnlyLoadResult::NotFound;
        if (result == FAT32::FileReadResult::TooLarge)
            return VFS::ReadOnlyLoadResult::TooLarge;
        if (result == FAT32::FileReadResult::Error)
            return VFS::ReadOnlyLoadResult::Error;
        *file_size = bytes_read;
        return VFS::ReadOnlyLoadResult::Loaded;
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
        uint64_t sector_lba;
        uint32_t sector_offset;
    };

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
                        continue;
                    }
                    if (entry[11] == 0x0F)
                    {
                        consume_long_file_name_entry(entry, &long_name_state);
                        continue;
                    }
                    if ((entry[11] & 0x08U) != 0)
                    {
                        reset_long_file_name(&long_name_state);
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
                    reset_long_file_name(&long_name_state);
                    if (matches)
                    {
                        result->first_cluster =
                            (static_cast<uint32_t>(read_le16(entry + 20)) << 16) |
                            read_le16(entry + 26);
                        result->first_cluster &= FAT32_MASK;
                        result->size = read_le32(entry + 28);
                        result->attributes = entry[11];
                        result->sector_lba = volume->partition_start_lba +
                                             relative_lba;
                        result->sector_offset = offset;
                        return EntryLookupResult::Found;
                    }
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

    static FAT32::FileReadResult read_file_entry(
        FAT32::SectorReader read_sector, const FAT32::Volume* volume,
        const DirectoryEntry& file, uint8_t* destination,
        size_t destination_capacity, size_t* bytes_read)
    {
        if (file.attributes & 0x10U)
            return FAT32::FileReadResult::NotFound;
        if (file.size > destination_capacity)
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
                for (uint32_t index = 0; index < count; ++index)
                    destination[*bytes_read + index] = sector[index];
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
        volume->first_fat_lba = first_fat_lba;
        volume->first_data_lba = partition_start_lba + data_relative;
        volume->sectors_per_cluster = sectors_per_cluster;
        volume->fat_size_sectors = fat_size;
        volume->fat_count = fat_count;
        volume->active_fat = active_fat;
        volume->root_cluster = root_cluster;
        volume->cluster_count = static_cast<uint32_t>(cluster_count_64);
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

    bool overwrite_single_sector_file(
        SectorReader read_sector, SectorWriter write_sector,
        SectorFlusher flush, const Volume* volume, const char* path,
        const uint8_t* contents, size_t size)
    {
        if (!read_sector || !write_sector || !flush || !volume ||
            !volume->mounted || !path || !contents || size == 0 ||
            size > SECTOR_SIZE)
        {
            return false;
        }

        DirectoryEntry file{};
        if (find_path_entry(read_sector, volume, path, &file) !=
                EntryLookupResult::Found ||
            (file.attributes & (0x10U | 0x01U)) != 0 || file.size > SECTOR_SIZE ||
            !valid_cluster(volume, file.first_cluster))
        {
            return false;
        }

        uint64_t relative_lba = 0;
        if (!cluster_sector_lba(volume, file.first_cluster, 0,
                                &relative_lba))
        {
            return false;
        }

        if (relative_lba >= volume->total_sectors ||
            relative_lba >= volume->partition_sector_count ||
            volume->partition_start_lba > UINT64_MAX - relative_lba)
        {
            return false;
        }

        const uint64_t absolute_lba = volume->partition_start_lba +
                                      relative_lba;
        if (absolute_lba == file.sector_lba)
            return false;

        uint8_t original_data[SECTOR_SIZE];
        uint8_t replacement_data[SECTOR_SIZE];
        uint8_t observed[SECTOR_SIZE];
        uint8_t original_directory[SECTOR_SIZE];
        uint8_t replacement_directory[SECTOR_SIZE];
        if (!read_volume_sector(read_sector, volume, relative_lba,
                                original_data) ||
            !read_sector(file.sector_lba, original_directory) ||
            file.sector_offset > SECTOR_SIZE - 32 ||
            read_le32(original_directory + file.sector_offset + 28) !=
                file.size)
        {
            return false;
        }
        for (uint32_t index = 0; index < SECTOR_SIZE; ++index)
        {
            replacement_data[index] = 0;
            replacement_directory[index] = original_directory[index];
        }
        for (size_t index = 0; index < size; ++index)
            replacement_data[index] = contents[index];
        const uint32_t file_size = static_cast<uint32_t>(size);
        uint8_t* const size_field = replacement_directory +
                                    file.sector_offset + 28;
        size_field[0] = static_cast<uint8_t>(file_size);
        size_field[1] = static_cast<uint8_t>(file_size >> 8);
        size_field[2] = static_cast<uint8_t>(file_size >> 16);
        size_field[3] = static_cast<uint8_t>(file_size >> 24);

        const auto write_and_verify = [&](uint64_t lba,
                                          const uint8_t* expected) {
            return write_sector(lba, expected) && flush() &&
                   read_sector(lba, observed) &&
                   sectors_equal(observed, expected);
        };
        const auto restore_original = [&]() {
            (void)write_sector(absolute_lba, original_data);
            (void)flush();
            (void)write_sector(file.sector_lba, original_directory);
            (void)flush();
            (void)read_sector(absolute_lba, observed);
            const bool data_restored = sectors_equal(observed, original_data);
            (void)read_sector(file.sector_lba, observed);
            const bool directory_restored =
                sectors_equal(observed, original_directory);
            return data_restored && directory_restored;
        };

        if (write_and_verify(absolute_lba, replacement_data) &&
            write_and_verify(file.sector_lba, replacement_directory))
            return true;

        /* Restore both sectors if either data or directory metadata fails. */
        (void)restore_original();
        return false;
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
            !overwrite_single_sector_file(
                guarded_read_sector, guarded_write_sector, guarded_flush,
                &guarded_write_volume, path, contents, size))
        {
            return false;
        }
        return VFS::refresh_read_only_file(path, contents, size);
    }
}
