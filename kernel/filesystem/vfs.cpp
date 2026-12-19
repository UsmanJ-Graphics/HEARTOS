#include "vfs.hpp"

namespace
{
    constexpr int32_t EINVAL_VALUE = -22;
    constexpr int32_t ENOENT_VALUE = -2;
    constexpr int32_t EMFILE_VALUE = -24;
    constexpr int32_t EBADF_VALUE = -9;
    constexpr int32_t ENOSPC_VALUE = -28;
    constexpr int32_t EACCES_VALUE = -13;
    constexpr int32_t EIO_VALUE = -5;
    constexpr int32_t EFBIG_VALUE = -27;
    constexpr uint32_t VALID_FLAGS = VFS::READ | VFS::WRITE |
                                     VFS::CREATE | VFS::TRUNCATE | VFS::APPEND;
    constexpr unsigned int HANDLE_INDEX_BITS = 8;
    constexpr uint32_t HANDLE_INDEX_MASK = (1u << HANDLE_INDEX_BITS) - 1;

    struct File
    {
        bool used;
        bool read_only;
        char name[VFS::MAX_PATH_LENGTH + 1];
        uint8_t bytes[VFS::MAX_FILE_SIZE];
        size_t size;
    };

    struct OpenFile
    {
        bool used;
        uint8_t file_index;
        uint32_t flags;
        uint32_t generation;
        size_t position;
    };

    File files[VFS::MAX_FILES];
    OpenFile handles[VFS::MAX_HANDLES];
    VFS::ReadOnlyFileLoader read_only_file_loader = nullptr;
    VFS::ReadOnlyFileStreamer read_only_file_streamer = nullptr;
    VFS::ReadOnlyDirectoryLister read_only_directory_lister = nullptr;
    uint32_t next_generation = 1;
    bool initialized = false;

    static uint64_t save_and_disable_interrupts()
    {
#if defined(HEARTOS_HOST_TEST)
        return 0;
#else
        uint64_t flags;
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
        return flags;
#endif
    }

    static void restore_interrupts(uint64_t flags)
    {
#if defined(HEARTOS_HOST_TEST)
        (void)flags;
#else
        __asm__ __volatile__("pushq %0; popfq" :: "r"(flags) : "memory", "cc");
#endif
    }

    static bool valid_path(const char* path, size_t* length)
    {
        if (!path || !length || path[0] != '/')
            return false;

        size_t count = 0;
        while (count <= VFS::MAX_PATH_LENGTH && path[count] != '\0')
            ++count;
        if (count < 2 || count > VFS::MAX_PATH_LENGTH)
            return false;

        size_t component_start = 1;
        for (size_t index = 1; index <= count; ++index)
        {
            if (index == count || path[index] == '/')
            {
                const size_t component_length = index - component_start;
                if (component_length == 0 ||
                    (component_length == 1 && path[component_start] == '.') ||
                    (component_length == 2 && path[component_start] == '.' &&
                     path[component_start + 1] == '.') ||
                    path[index - 1] == ' ' || path[index - 1] == '.')
                {
                    return false;
                }
                component_start = index + 1;
                continue;
            }

            const uint8_t ch = static_cast<uint8_t>(path[index]);
            if (ch < 0x20 || ch > 0x7E || ch == '"' || ch == '*' ||
                ch == ':' || ch == '<' || ch == '>' || ch == '?' ||
                ch == '\\' || ch == '|')
                return false;
        }

        *length = count;
        return true;
    }

    static char ascii_lower(char character);

    static int find_file(const char* path)
    {
        for (size_t file_index = 0; file_index < VFS::MAX_FILES; ++file_index)
        {
            if (!files[file_index].used)
                continue;

            size_t name_index = 0;
            while (files[file_index].name[name_index] != '\0' &&
                   path[name_index] != '\0' &&
                   ascii_lower(path[name_index]) ==
                       ascii_lower(files[file_index].name[name_index]))
                ++name_index;
            if (path[name_index] == '\0' &&
                files[file_index].name[name_index] == '\0')
                return static_cast<int>(file_index);
        }
        return -1;
    }

    static int find_handle(VFS::Handle handle)
    {
        const uint32_t encoded_index = handle & HANDLE_INDEX_MASK;
        if (!encoded_index || encoded_index > VFS::MAX_HANDLES)
            return -1;
        const size_t index = encoded_index - 1;
        const uint32_t generation = handle >> HANDLE_INDEX_BITS;
        return handles[index].used && handles[index].generation == generation
            ? static_cast<int>(index) : -1;
    }

    static VFS::Handle encode_handle(size_t index, uint32_t generation)
    {
        return (generation << HANDLE_INDEX_BITS) |
               static_cast<uint32_t>(index + 1);
    }

    static int allocate_file(const char* path, size_t path_length,
                             const uint8_t* bytes, size_t size,
                             bool read_only)
    {
        if (size > VFS::MAX_FILE_SIZE || (size && !bytes))
            return -1;

        for (size_t index = 0; index < VFS::MAX_FILES; ++index)
        {
            if (files[index].used)
                continue;

            files[index] = {};
            files[index].used = true;
            files[index].read_only = read_only;
            for (size_t character = 0; character < path_length; ++character)
                files[index].name[character] = path[character];
            for (size_t byte = 0; byte < size; ++byte)
                files[index].bytes[byte] = bytes[byte];
            files[index].size = size;
            return static_cast<int>(index);
        }
        return -1;
    }

    static bool discard_directory_entry(const char*, bool, void*)
    {
        return true;
    }

    static int32_t open_handle(size_t file_index, uint32_t flags,
                               VFS::Handle* handle)
    {
        if (files[file_index].read_only && (flags & VFS::WRITE))
            return EACCES_VALUE;

        size_t handle_index = 0;
        while (handle_index < VFS::MAX_HANDLES && handles[handle_index].used)
            ++handle_index;
        if (handle_index == VFS::MAX_HANDLES)
            return EMFILE_VALUE;

        if (flags & VFS::TRUNCATE)
            files[file_index].size = 0;

        uint32_t generation = next_generation++;
        if (!generation || generation > (UINT32_MAX >> HANDLE_INDEX_BITS))
        {
            generation = 1;
            next_generation = 2;
        }
        handles[handle_index] = {
            true, static_cast<uint8_t>(file_index), flags, generation,
            (flags & VFS::APPEND) && !(flags & VFS::READ) ? files[file_index].size : 0
        };
        *handle = encode_handle(handle_index, generation);
        return 0;
    }

    static char ascii_lower(char character)
    {
        return character >= 'A' && character <= 'Z'
            ? static_cast<char>(character - 'A' + 'a') : character;
    }

    static bool is_direct_child(const char* file_path,
                                const char* directory_path,
                                const char** basename)
    {
        if (!file_path || !directory_path || !basename ||
            file_path[0] != '/' || directory_path[0] != '/')
        {
            return false;
        }

        size_t directory_length = 0;
        while (directory_path[directory_length] != '\0')
            ++directory_length;
        const char* child = nullptr;
        if (directory_length == 1 && directory_path[0] == '/')
        {
            child = file_path + 1;
        }
        else
        {
            for (size_t index = 0; index < directory_length; ++index)
            {
                if (file_path[index] == '\0' ||
                    ascii_lower(file_path[index]) !=
                        ascii_lower(directory_path[index]))
                {
                    return false;
                }
            }
            if (file_path[directory_length] != '/')
                return false;
            child = file_path + directory_length + 1;
        }

        if (!child || child[0] == '\0')
            return false;
        for (size_t index = 0; child[index] != '\0'; ++index)
        {
            if (child[index] == '/')
                return false;
        }
        *basename = child;
        return true;
    }

    struct DirectoryListState
    {
        char* output;
        size_t capacity;
        size_t bytes_used;
        const char (*ram_names)[VFS::MAX_PATH_LENGTH + 1];
        size_t ram_name_count;
        bool output_full;
        bool invalid_entry;
    };

    static bool matches_ram_name(const char* name, const char* ram_name)
    {
        if (!name || !ram_name)
            return false;

        size_t index = 0;
        while (name[index] != '\0' && ram_name[index] != '\0' &&
               ascii_lower(name[index]) == ascii_lower(ram_name[index]))
        {
            ++index;
        }
        return name[index] == '\0' && ram_name[index] == '\0';
    }

    static bool append_directory_entry(DirectoryListState* state,
                                       const char* name,
                                       bool is_directory)
    {
        if (!state || !name)
            return false;

        size_t length = 0;
        while (length <= VFS::MAX_PATH_LENGTH && name[length] != '\0')
        {
            const uint8_t character = static_cast<uint8_t>(name[length]);
            if (character < 0x20 || character > 0x7E || character == '"' ||
                character == '*' || character == '/' || character == ':' ||
                character == '<' || character == '>' || character == '?' ||
                character == '\\' || character == '|')
            {
                state->invalid_entry = true;
                return false;
            }
            ++length;
        }
        if (length == 0 || length > VFS::MAX_PATH_LENGTH ||
            name[length - 1] == ' ' || name[length - 1] == '.')
        {
            state->invalid_entry = true;
            return false;
        }

        const size_t required = length + (is_directory ? 2 : 1);
        if (state->bytes_used > state->capacity ||
            required > state->capacity - state->bytes_used)
        {
            state->output_full = true;
            return false;
        }
        for (size_t index = 0; index < length; ++index)
            state->output[state->bytes_used + index] = name[index];
        state->bytes_used += length;
        if (is_directory)
            state->output[state->bytes_used++] = '/';
        state->output[state->bytes_used++] = '\0';
        return true;
    }

    static bool append_disk_directory_entry(const char* name,
                                           bool is_directory,
                                           void* context)
    {
        DirectoryListState* const state =
            static_cast<DirectoryListState*>(context);
        if (!state || !name)
            return false;
        if (!is_directory)
        {
            for (size_t index = 0; index < state->ram_name_count; ++index)
            {
                if (matches_ram_name(name, state->ram_names[index]))
                    return true;
            }
        }
        return append_directory_entry(state, name, is_directory);
    }

}

namespace VFS
{
    bool initialize()
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        for (size_t index = 0; index < MAX_FILES; ++index)
            files[index] = {};
        for (size_t index = 0; index < MAX_HANDLES; ++index)
            handles[index] = {};
        if (!next_generation)
            next_generation = 1;
        initialized = true;
        restore_interrupts(saved_flags);
        return true;
    }

    void set_read_only_file_loader(ReadOnlyFileLoader loader)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        read_only_file_loader = loader;
        restore_interrupts(saved_flags);
    }

    void set_read_only_file_streamer(ReadOnlyFileStreamer streamer)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        read_only_file_streamer = streamer;
        restore_interrupts(saved_flags);
    }

    void set_read_only_directory_lister(ReadOnlyDirectoryLister lister)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        read_only_directory_lister = lister;
        restore_interrupts(saved_flags);
    }

    int64_t list_root(char* output, size_t capacity)
    {
        return list_directory("/", output, capacity);
    }

    int64_t list_directory(const char* path, char* output, size_t capacity)
    {
        size_t path_length = 0;
        const bool is_root = path && path[0] == '/' && path[1] == '\0';
        if (!output || capacity == 0)
            return EINVAL_VALUE;
        output[0] = '\0';
        if (!is_root && !valid_path(path, &path_length))
            return EINVAL_VALUE;

        char ram_names[MAX_FILES][MAX_PATH_LENGTH + 1] = {};
        size_t ram_name_count = 0;
        const uint64_t saved_flags = save_and_disable_interrupts();
        if (!initialized)
        {
            restore_interrupts(saved_flags);
            return EINVAL_VALUE;
        }
        for (size_t file_index = 0; file_index < MAX_FILES; ++file_index)
        {
            if (!files[file_index].used || files[file_index].read_only)
                continue;
            const char* basename = nullptr;
            if (!is_direct_child(files[file_index].name, path, &basename))
                continue;
            size_t name_index = 0;
            while (name_index < MAX_PATH_LENGTH && basename[name_index] != '\0')
            {
                ram_names[ram_name_count][name_index] = basename[name_index];
                ++name_index;
            }
            ++ram_name_count;
        }
        const ReadOnlyDirectoryLister lister = read_only_directory_lister;
        restore_interrupts(saved_flags);

        DirectoryListState state{
            output, capacity, 0, ram_names, ram_name_count, false, false
        };
        for (size_t index = 0; index < ram_name_count; ++index)
        {
            if (!append_directory_entry(&state, ram_names[index], false))
                return state.output_full ? ENOSPC_VALUE : EIO_VALUE;
        }

        if (lister && !lister(path, append_disk_directory_entry, &state))
        {
            if (state.output_full)
                return ENOSPC_VALUE;
            return EIO_VALUE;
        }
        if (state.invalid_entry)
            return EIO_VALUE;
        return static_cast<int64_t>(state.bytes_used);
    }

    int32_t open(const char* path, uint32_t flags, Handle* handle)
    {
        size_t path_length = 0;
        if (!handle || !valid_path(path, &path_length) ||
            (flags & ~VALID_FLAGS) || !(flags & (READ | WRITE)) ||
            ((flags & (TRUNCATE | APPEND)) && !(flags & WRITE)) ||
            ((flags & TRUNCATE) && (flags & APPEND)))
            return EINVAL_VALUE;

        uint64_t saved_flags = save_and_disable_interrupts();
        if (!initialized)
        {
            restore_interrupts(saved_flags);
            return EINVAL_VALUE;
        }

        int file_index = find_file(path);
        if (file_index >= 0)
        {
            const int32_t result = open_handle(
                static_cast<size_t>(file_index), flags, handle);
            restore_interrupts(saved_flags);
            return result;
        }

        const ReadOnlyFileLoader loader = read_only_file_loader;
        restore_interrupts(saved_flags);

        if (loader)
        {
            uint8_t source_bytes[MAX_FILE_SIZE];
            size_t source_size = 0;
            ReadOnlyLoadResult load_result = loader(
                path, source_bytes, sizeof(source_bytes), &source_size);
            // A transient backing-store read failure must not be treated as
            // absence. Retry the read-only lookup once; persistent errors
            // still fail closed, including for CREATE requests.
            if (load_result == ReadOnlyLoadResult::Error)
            {
                source_size = 0;
                load_result = loader(path, source_bytes, sizeof(source_bytes),
                                     &source_size);
            }
            if (load_result == ReadOnlyLoadResult::Error)
                return EIO_VALUE;
            if (load_result == ReadOnlyLoadResult::TooLarge)
                return EFBIG_VALUE;
            if (load_result == ReadOnlyLoadResult::Loaded)
            {
                if (source_size > MAX_FILE_SIZE)
                    return EFBIG_VALUE;
                if (flags & WRITE)
                    return EACCES_VALUE;

                saved_flags = save_and_disable_interrupts();
                if (!initialized)
                {
                    restore_interrupts(saved_flags);
                    return EINVAL_VALUE;
                }

                file_index = find_file(path);
                if (file_index < 0)
                {
                    file_index = allocate_file(path, path_length,
                                               source_bytes, source_size, true);
                }
                if (file_index < 0)
                {
                    restore_interrupts(saved_flags);
                    return ENOSPC_VALUE;
                }

                const int32_t result = open_handle(
                    static_cast<size_t>(file_index), flags, handle);
                restore_interrupts(saved_flags);
                return result;
            }
        }

        if (!(flags & CREATE))
            return ENOENT_VALUE;
        for (size_t index = 1; path[index] != '\0'; ++index)
        {
            if (path[index] == '/')
                return ENOENT_VALUE;
        }

        saved_flags = save_and_disable_interrupts();
        if (!initialized)
        {
            restore_interrupts(saved_flags);
            return EINVAL_VALUE;
        }

        file_index = find_file(path);
        if (file_index < 0)
            file_index = allocate_file(path, path_length, nullptr, 0, false);
        if (file_index < 0)
        {
            restore_interrupts(saved_flags);
            return ENOSPC_VALUE;
        }

        const int32_t result = open_handle(
            static_cast<size_t>(file_index), flags, handle);
        restore_interrupts(saved_flags);
        return result;
    }

    int32_t path_kind(const char* path)
    {
        const bool is_root = path && path[0] == '/' && path[1] == '\0';
        size_t path_length = 0;
        if (!is_root && !valid_path(path, &path_length))
            return EINVAL_VALUE;

        const uint64_t saved_flags = save_and_disable_interrupts();
        if (!initialized)
        {
            restore_interrupts(saved_flags);
            return EINVAL_VALUE;
        }
        if (is_root)
        {
            restore_interrupts(saved_flags);
            return static_cast<int32_t>(PathKind::Directory);
        }

        if (find_file(path) >= 0)
        {
            restore_interrupts(saved_flags);
            return static_cast<int32_t>(PathKind::File);
        }

        bool has_cached_child = false;
        for (size_t index = 0; index < MAX_FILES; ++index)
        {
            const char* basename = nullptr;
            if (files[index].used && is_direct_child(
                    files[index].name, path, &basename))
            {
                has_cached_child = true;
                break;
            }
        }
        const ReadOnlyFileLoader loader = read_only_file_loader;
        const ReadOnlyDirectoryLister lister = read_only_directory_lister;
        restore_interrupts(saved_flags);

        if (has_cached_child)
            return static_cast<int32_t>(PathKind::Directory);

        if (lister && lister(path, discard_directory_entry, nullptr))
            return static_cast<int32_t>(PathKind::Directory);

        if (!loader)
            return ENOENT_VALUE;
        uint8_t contents[1];
        size_t file_size = 0;
        const ReadOnlyLoadResult result = loader(
            path, contents, sizeof(contents), &file_size);
        if (result == ReadOnlyLoadResult::Loaded ||
            result == ReadOnlyLoadResult::TooLarge)
        {
            return static_cast<int32_t>(PathKind::File);
        }
        return result == ReadOnlyLoadResult::NotFound
            ? ENOENT_VALUE : EIO_VALUE;
    }

    FileLoadResult load_file(const char* path, uint8_t* destination,
                             size_t capacity, size_t* file_size)
    {
        size_t path_length = 0;
        if (!destination || !file_size || capacity == 0 ||
            !valid_path(path, &path_length))
        {
            return FileLoadResult::Error;
        }
        *file_size = 0;

        uint64_t saved_flags = save_and_disable_interrupts();
        if (!initialized)
        {
            restore_interrupts(saved_flags);
            return FileLoadResult::Error;
        }
        const int file_index = find_file(path);
        if (file_index >= 0)
        {
            const File& file = files[file_index];
            if (file.size > capacity)
            {
                restore_interrupts(saved_flags);
                return FileLoadResult::TooLarge;
            }
            for (size_t index = 0; index < file.size; ++index)
                destination[index] = file.bytes[index];
            *file_size = file.size;
            restore_interrupts(saved_flags);
            return FileLoadResult::Loaded;
        }
        const ReadOnlyFileLoader loader = read_only_file_loader;
        restore_interrupts(saved_flags);
        if (!loader)
            return FileLoadResult::NotFound;

        size_t loaded_size = 0;
        const FileLoadResult result = loader(path, destination, capacity,
                                             &loaded_size);
        if (result != FileLoadResult::Loaded)
            return result;
        if (loaded_size > capacity)
            return FileLoadResult::TooLarge;
        *file_size = loaded_size;
        return FileLoadResult::Loaded;
    }

    FileLoadResult load_file_stream(const char* path, size_t max_bytes,
                                    FileChunkSink sink, void* context,
                                    size_t* file_size)
    {
        size_t path_length = 0;
        if (!sink || !file_size || max_bytes == 0 ||
            !valid_path(path, &path_length))
        {
            return FileLoadResult::Error;
        }
        *file_size = 0;

        uint64_t saved_flags = save_and_disable_interrupts();
        if (!initialized)
        {
            restore_interrupts(saved_flags);
            return FileLoadResult::Error;
        }
        const int file_index = find_file(path);
        if (file_index >= 0)
        {
            const size_t ram_size = files[file_index].size;
            if (ram_size > max_bytes)
            {
                restore_interrupts(saved_flags);
                return FileLoadResult::TooLarge;
            }
            size_t offset = 0;
            restore_interrupts(saved_flags);
            while (offset < ram_size)
            {
                uint8_t chunk[256];
                saved_flags = save_and_disable_interrupts();
                const int locked_index = find_file(path);
                if (locked_index < 0 || files[locked_index].size != ram_size)
                {
                    restore_interrupts(saved_flags);
                    return FileLoadResult::Error;
                }
                const size_t remaining = ram_size - offset;
                const size_t count = remaining < sizeof(chunk)
                    ? remaining : sizeof(chunk);
                for (size_t i = 0; i < count; ++i)
                    chunk[i] = files[locked_index].bytes[offset + i];
                restore_interrupts(saved_flags);
                if (!sink(offset, chunk, count, context))
                    return FileLoadResult::Error;
                offset += count;
            }
            *file_size = ram_size;
            return FileLoadResult::Loaded;
        }
        const ReadOnlyFileStreamer streamer = read_only_file_streamer;
        restore_interrupts(saved_flags);
        if (!streamer)
            return FileLoadResult::NotFound;

        size_t loaded_size = 0;
        const FileLoadResult result = streamer(path, max_bytes, sink, context,
                                               &loaded_size);
        if (result != FileLoadResult::Loaded)
            return result;
        if (loaded_size > max_bytes)
            return FileLoadResult::TooLarge;
        *file_size = loaded_size;
        return FileLoadResult::Loaded;
    }

    int64_t read(Handle handle, void* buffer, size_t length)
    {
        if (length && !buffer)
            return EINVAL_VALUE;

        const uint64_t saved_flags = save_and_disable_interrupts();
        const int handle_index = find_handle(handle);
        if (handle_index < 0)
        {
            restore_interrupts(saved_flags);
            return EBADF_VALUE;
        }
        OpenFile& open_file = handles[handle_index];
        if (!(open_file.flags & READ))
        {
            restore_interrupts(saved_flags);
            return EACCES_VALUE;
        }

        File& file = files[open_file.file_index];
        /* A seek may leave the cursor beyond EOF; that read returns no bytes. */
        const size_t available = open_file.position < file.size
            ? file.size - open_file.position : 0;
        const size_t count = length < available ? length : available;
        uint8_t* output = static_cast<uint8_t*>(buffer);
        for (size_t index = 0; index < count; ++index)
            output[index] = file.bytes[open_file.position + index];
        open_file.position += count;
        restore_interrupts(saved_flags);
        return static_cast<int64_t>(count);
    }

    int64_t write(Handle handle, const void* buffer, size_t length)
    {
        if (length && !buffer)
            return EINVAL_VALUE;

        const uint64_t saved_flags = save_and_disable_interrupts();
        const int handle_index = find_handle(handle);
        if (handle_index < 0)
        {
            restore_interrupts(saved_flags);
            return EBADF_VALUE;
        }
        OpenFile& open_file = handles[handle_index];
        if (!(open_file.flags & WRITE))
        {
            restore_interrupts(saved_flags);
            return EACCES_VALUE;
        }

        File& file = files[open_file.file_index];
        if (file.read_only)
        {
            restore_interrupts(saved_flags);
            return EACCES_VALUE;
        }
        /* Append under the same lock as the write, even after a seek. */
        const size_t position = (open_file.flags & APPEND) && length
            ? file.size : open_file.position;
        /* Check position before subtraction; it may be beyond MAX_FILE_SIZE. */
        if (position > MAX_FILE_SIZE ||
            length > MAX_FILE_SIZE - position)
        {
            restore_interrupts(saved_flags);
            return ENOSPC_VALUE;
        }
        /* Do not expose stale arena bytes in the gap left by a seek. */
        if (length && position > file.size)
        {
            for (size_t index = file.size; index < position; ++index)
                file.bytes[index] = 0;
            file.size = position;
        }
        const uint8_t* input = static_cast<const uint8_t*>(buffer);
        for (size_t index = 0; index < length; ++index)
            file.bytes[position + index] = input[index];
        open_file.position = position + length;
        if (length && open_file.position > file.size)
            file.size = open_file.position;
        restore_interrupts(saved_flags);
        return static_cast<int64_t>(length);
    }

    int32_t seek(Handle handle, size_t offset)
    {
        if (offset > MAX_SEEK_POSITION)
            return EINVAL_VALUE;
        const int64_t result = seek_from(
            handle, static_cast<int64_t>(offset), SeekOrigin::Begin);
        return result < 0 ? static_cast<int32_t>(result) : 0;
    }

    int64_t seek_from(Handle handle, int64_t offset, SeekOrigin origin)
    {
        constexpr uint64_t MAX_POSITION = MAX_SEEK_POSITION;
        const uint64_t saved_flags = save_and_disable_interrupts();
        const int handle_index = find_handle(handle);
        if (handle_index < 0)
        {
            restore_interrupts(saved_flags);
            return EBADF_VALUE;
        }

        const OpenFile& open_file = handles[handle_index];
        const File& file = files[open_file.file_index];
        uint64_t base = 0;
        switch (origin)
        {
        case SeekOrigin::Begin:
            break;
        case SeekOrigin::Current:
            base = open_file.position;
            break;
        case SeekOrigin::End:
            base = file.size;
            break;
        default:
            restore_interrupts(saved_flags);
            return EINVAL_VALUE;
        }

        uint64_t target = 0;
        if (offset < 0)
        {
            const uint64_t magnitude =
                static_cast<uint64_t>(-(offset + 1)) + 1;
            if (magnitude > base)
            {
                restore_interrupts(saved_flags);
                return EINVAL_VALUE;
            }
            target = base - magnitude;
        }
        else
        {
            const uint64_t addition = static_cast<uint64_t>(offset);
            if (addition > MAX_POSITION - base)
            {
                restore_interrupts(saved_flags);
                return EINVAL_VALUE;
            }
            target = base + addition;
        }

        if (target > MAX_POSITION)
        {
            restore_interrupts(saved_flags);
            return EINVAL_VALUE;
        }
        handles[handle_index].position = static_cast<size_t>(target);
        restore_interrupts(saved_flags);
        return static_cast<int64_t>(target);
    }

    int64_t file_size(Handle handle)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        const int handle_index = find_handle(handle);
        if (handle_index < 0)
        {
            restore_interrupts(saved_flags);
            return EBADF_VALUE;
        }
        const size_t size = files[handles[handle_index].file_index].size;
        restore_interrupts(saved_flags);
        return static_cast<int64_t>(size);
    }

    int32_t close(Handle handle)
    {
        const uint64_t saved_flags = save_and_disable_interrupts();
        const int handle_index = find_handle(handle);
        if (handle_index < 0)
        {
            restore_interrupts(saved_flags);
            return EBADF_VALUE;
        }
        handles[handle_index] = {};
        restore_interrupts(saved_flags);
        return 0;
    }

    bool refresh_read_only_file(const char* path, const uint8_t* contents,
                                size_t size)
    {
        size_t path_length = 0;
        if (!contents || !valid_path(path, &path_length) ||
            size > MAX_FILE_SIZE)
        {
            return false;
        }
        (void)path_length;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        const int index = find_file(path);
        if (index < 0)
        {
            restore_interrupts(interrupt_flags);
            return true;
        }
        File& file = files[index];
        if (!file.read_only || size > MAX_FILE_SIZE)
        {
            restore_interrupts(interrupt_flags);
            return false;
        }
        for (size_t byte = 0; byte < size; ++byte)
            file.bytes[byte] = contents[byte];
        for (size_t byte = size; byte < file.size; ++byte)
            file.bytes[byte] = 0;
        file.size = size;
        restore_interrupts(interrupt_flags);
        return true;
    }

    bool invalidate_read_only_file(const char* path)
    {
        size_t path_length = 0;
        if (!valid_path(path, &path_length))
            return false;
        (void)path_length;
        const uint64_t interrupt_flags = save_and_disable_interrupts();
        const int index = find_file(path);
        if (index < 0)
        {
            restore_interrupts(interrupt_flags);
            return true;
        }
        if (!files[index].read_only)
        {
            restore_interrupts(interrupt_flags);
            return false;
        }
        for (size_t handle_index = 0; handle_index < MAX_HANDLES;
             ++handle_index)
        {
            if (handles[handle_index].used &&
                handles[handle_index].file_index ==
                    static_cast<uint8_t>(index))
            {
                restore_interrupts(interrupt_flags);
                return false;
            }
        }
        files[index].used = false;
        files[index].read_only = false;
        files[index].name[0] = '\0';
        files[index].size = 0;
        restore_interrupts(interrupt_flags);
        return true;
    }

    bool self_test()
    {
        bool passed = initialize();
        const uint8_t expected[] = {'H', 'O', 'S', 0, '!'};
        uint8_t received[sizeof(expected)] = {};
        Handle writer = 0;
        Handle reader = 0;

        passed = passed && open("/selftest.bin", READ | WRITE | CREATE,
                                &writer) == 0 && writer != 0;
        passed = passed && path_kind("/") ==
                                static_cast<int32_t>(PathKind::Directory);
        passed = passed && path_kind("/selftest.bin") ==
                                static_cast<int32_t>(PathKind::File);
        passed = passed && path_kind("/missing") == ENOENT_VALUE;
        passed = passed && write(writer, expected, sizeof(expected)) ==
                                static_cast<int64_t>(sizeof(expected));
        passed = passed && file_size(writer) ==
                                static_cast<int64_t>(sizeof(expected));
        passed = passed && seek(writer, 0) == 0;
        /* Querying the size must not move the handle's position. */
        passed = passed && file_size(writer) ==
                                static_cast<int64_t>(sizeof(expected));
        passed = passed && read(writer, received, sizeof(received)) ==
                                static_cast<int64_t>(sizeof(received));
        for (size_t index = 0; index < sizeof(expected); ++index)
            passed = passed && received[index] == expected[index];

        passed = passed && open("/selftest.bin", READ, &reader) == 0 &&
                                reader != 0;
        passed = passed && read(reader, received, sizeof(received)) ==
                                static_cast<int64_t>(sizeof(received));
        passed = passed && read(reader, received, 1) == 0;
        passed = passed && write(reader, expected, 1) == EACCES_VALUE;
        /* Seeking beyond EOF is valid; reads there return zero bytes. */
        passed = passed && seek(reader, sizeof(expected) + 1) == 0;
        passed = passed && read(reader, received, 1) == 0;
        passed = passed && seek(reader, static_cast<size_t>(MAX_SEEK_POSITION) + 1) ==
                                EINVAL_VALUE;
        passed = passed && seek(reader, 0) == 0;

        const int64_t expected_size = static_cast<int64_t>(sizeof(expected));
        passed = passed && seek_from(reader, 2, SeekOrigin::Begin) == 2;
        passed = passed && seek_from(reader, 1, SeekOrigin::Current) == 3;
        passed = passed && seek_from(reader, -2, SeekOrigin::Current) == 1;
        passed = passed && seek_from(reader, 0, SeekOrigin::Current) == 1;
        passed = passed && seek_from(reader, -1, SeekOrigin::End) == expected_size - 1;
        passed = passed && read(reader, received, sizeof(received)) == 1 &&
                                received[0] == expected[sizeof(expected) - 1];
        passed = passed && seek_from(reader, 0, SeekOrigin::End) == expected_size;
        passed = passed && seek_from(reader, 3, SeekOrigin::End) == expected_size + 3;
        passed = passed && read(reader, received, 1) == 0;
        passed = passed && seek_from(reader, -expected_size - 3,
                                     SeekOrigin::Current) == 0;
        passed = passed && seek_from(reader, MAX_SEEK_POSITION,
                                     SeekOrigin::Begin) == MAX_SEEK_POSITION;
        passed = passed && read(reader, received, 1) == 0;
        /* Failed seeks keep the position unchanged. */
        passed = passed && seek_from(reader, 1, SeekOrigin::Current) == EINVAL_VALUE;
        passed = passed && seek_from(reader, 1, SeekOrigin::Begin) == 1;
        passed = passed && seek_from(reader, -2, SeekOrigin::Current) == EINVAL_VALUE;
        passed = passed && seek_from(reader, -expected_size - 1,
                                     SeekOrigin::End) == EINVAL_VALUE;
        passed = passed && seek_from(reader, -1, SeekOrigin::Begin) == EINVAL_VALUE;
        passed = passed && seek_from(reader, INT64_MAX,
                                     SeekOrigin::End) == EINVAL_VALUE;
        passed = passed && seek_from(reader, INT64_MIN,
                                     SeekOrigin::Current) == EINVAL_VALUE;
        passed = passed && seek_from(reader, 0,
                    static_cast<SeekOrigin>(UINT32_MAX)) == EINVAL_VALUE;
        passed = passed && seek_from(0, 0, SeekOrigin::Begin) == EBADF_VALUE;
        passed = passed && read(reader, received, 1) == 1 &&
                                received[0] == expected[1];
        passed = passed && seek(reader, 0) == 0;
        passed = passed && open("/missing", READ, &reader) == ENOENT_VALUE;
        passed = passed && open("/bad/name", READ | CREATE, &reader) ==
                                ENOENT_VALUE;
        passed = passed && open("/bad//name", READ | CREATE, &reader) ==
                                EINVAL_VALUE;

        /* Writing after a seek beyond EOF zero-fills the gap. */
        Handle gap_handle = 0;
        uint8_t gap[sizeof(expected) + 3] = {};
        passed = passed && open("/gap.bin", READ | WRITE | CREATE, &gap_handle) == 0;
        passed = passed && seek_from(gap_handle, 2, SeekOrigin::End) == 2;
        passed = passed && write(gap_handle, expected, 1) == 1;
        passed = passed && file_size(gap_handle) == 3;
        passed = passed && seek(gap_handle, 0) == 0;
        passed = passed && read(gap_handle, gap, 3) == 3;
        passed = passed && gap[0] == 0 && gap[1] == 0 && gap[2] == expected[0];
        passed = passed && seek_from(gap_handle, MAX_FILE_SIZE + 1,
                                     SeekOrigin::Begin) ==
                                static_cast<int64_t>(MAX_FILE_SIZE) + 1;
        passed = passed && write(gap_handle, expected, 1) == ENOSPC_VALUE;
        passed = passed && file_size(gap_handle) == 3;
        passed = passed && close(gap_handle) == 0;
        passed = passed && close(writer) == 0;
        passed = passed && read(writer, received, 1) == EBADF_VALUE;
        passed = passed && file_size(writer) == EBADF_VALUE;
        passed = passed && file_size(0) == EBADF_VALUE;
        passed = passed && close(reader) == 0;

        Handle truncate_handle = 0;
        passed = passed && open("/selftest.bin", READ | WRITE | TRUNCATE,
                                &truncate_handle) == 0;
        passed = passed && file_size(truncate_handle) == 0;
        passed = passed && read(truncate_handle, received, 1) == 0;
        passed = passed && close(truncate_handle) == 0;

        uint8_t full_file[MAX_FILE_SIZE];
        for (size_t index = 0; index < sizeof(full_file); ++index)
            full_file[index] = static_cast<uint8_t>(index);
        Handle capacity_handle = 0;
        passed = passed && open("/capacity.bin", WRITE | CREATE,
                                &capacity_handle) == 0;
        passed = passed && write(capacity_handle, full_file,
                                 sizeof(full_file)) ==
                                static_cast<int64_t>(sizeof(full_file));
        passed = passed && write(capacity_handle, expected, 1) == ENOSPC_VALUE;
        passed = passed && close(capacity_handle) == 0;

        Handle many_handles[MAX_HANDLES] = {};
        for (size_t index = 0; index < MAX_HANDLES; ++index)
        {
            const int32_t result = open("/capacity.bin", READ,
                                        &many_handles[index]);
            passed = passed && result == 0 && many_handles[index] != 0;
        }
        Handle extra_handle = 0;
        passed = passed && open("/capacity.bin", READ, &extra_handle) ==
                                EMFILE_VALUE;
        for (size_t index = 0; index < MAX_HANDLES; ++index)
            passed = passed && close(many_handles[index]) == 0;

        initialize();
        Handle file_handles[MAX_FILES] = {};
        for (size_t index = 0; index < MAX_FILES; ++index)
        {
            char path[] = "/f0";
            path[2] = static_cast<char>('0' + index);
            const int32_t result = open(path, WRITE | CREATE,
                                        &file_handles[index]);
            passed = passed && result == 0 && file_handles[index] != 0;
        }
        passed = passed && open("/full", WRITE | CREATE, &extra_handle) ==
                                ENOSPC_VALUE;
        for (size_t index = 0; index < MAX_FILES; ++index)
            passed = passed && close(file_handles[index]) == 0;
        initialize();
        Handle reset_check = 0;
        passed = passed && open("/selftest.bin", READ, &reset_check) ==
                                ENOENT_VALUE;
        return passed;
    }
}
