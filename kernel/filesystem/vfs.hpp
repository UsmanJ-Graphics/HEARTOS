#pragma once

#include <stddef.h>
#include <stdint.h>

namespace VFS
{
    constexpr size_t MAX_FILES = 8;
    constexpr size_t MAX_HANDLES = 16;
    constexpr size_t MAX_PATH_LENGTH = 31;
    constexpr size_t MAX_FILE_SIZE = 4096;
    constexpr size_t MAX_DIRECTORY_LIST_BYTES = 2048;
    /* Reserve 0xFFFFFFFF as INVALID_SET_FILE_POINTER for the Win32 shim. */
    constexpr uint32_t MAX_SEEK_POSITION = 0xFFFFFFFEu;

    enum OpenFlags : uint32_t
    {
        READ = 1u << 0,
        WRITE = 1u << 1,
        CREATE = 1u << 2,
        TRUNCATE = 1u << 3,
        APPEND = 1u << 4
    };

    enum class ReadOnlyLoadResult : uint8_t
    {
        NotFound,
        Loaded,
        TooLarge,
        Error
    };

    using FileLoadResult = ReadOnlyLoadResult;

    using FileChunkSink = bool (*)(size_t offset, const uint8_t* data,
                                   size_t length, void* context);
    using ReadOnlyFileLoader = ReadOnlyLoadResult (*)(
        const char* path, uint8_t* buffer, size_t capacity,
        size_t* file_size);
    using ReadOnlyFileStreamer = ReadOnlyLoadResult (*)(
        const char* path, size_t max_bytes, FileChunkSink sink,
        void* context, size_t* file_size);
    using DirectoryEntryVisitor = bool (*)(const char* name,
                                           bool is_directory,
                                           void* context);
    using ReadOnlyDirectoryLister = bool (*)(
        const char* path, DirectoryEntryVisitor visitor, void* context);

    /* Handle zero is invalid. Handles become stale after close. */
    using Handle = uint32_t;

    enum class SeekOrigin : uint32_t
    {
        Begin = 0,
        Current = 1,
        End = 2
    };

    enum class PathKind : int32_t
    {
        File = 1,
        Directory = 2
    };

    bool initialize();
    /* Installs an optional, read-only file source used when RAM lookup misses. */
    void set_read_only_file_loader(ReadOnlyFileLoader loader);
    /* Installs an optional chunked reader for larger bounded loads (e.g. PE). */
    void set_read_only_file_streamer(ReadOnlyFileStreamer streamer);
    /* Installs an optional read-only provider for directory entries. */
    void set_read_only_directory_lister(ReadOnlyDirectoryLister lister);
    /* Writes NUL-delimited root entries; directory names end in '/'. */
    int64_t list_root(char* output, size_t capacity);
    /* Writes NUL-delimited entries; directory names end in '/'. */
    int64_t list_directory(const char* path, char* output, size_t capacity);
    int32_t open(const char* path, uint32_t flags, Handle* handle);
    /* Queries a normalized VFS path without opening a file handle. */
    int32_t path_kind(const char* path);
    /* Loads a bounded file into a kernel buffer without creating a VFS handle. */
    FileLoadResult load_file(const char* path, uint8_t* destination,
                             size_t capacity, size_t* file_size);
    /* Streams a bounded file in sequential chunks without one contiguous buffer. */
    FileLoadResult load_file_stream(const char* path, size_t max_bytes,
                                    FileChunkSink sink, void* context,
                                    size_t* file_size);
    int64_t read(Handle handle, void* buffer, size_t length);
    int64_t write(Handle handle, const void* buffer, size_t length);
    int32_t seek(Handle handle, size_t offset);
    /* Sets a bounded cursor and returns its new position, or negative errno. */
    int64_t seek_from(Handle handle, int64_t offset, SeekOrigin origin);
    /* Current byte size of the file behind an open handle; does not move
       the handle's position. Returns -EBADF for stale or invalid handles. */
    int64_t file_size(Handle handle);
    int32_t close(Handle handle);
    /* Refreshes an already cached read-only file after a guarded disk write. */
    bool refresh_read_only_file(const char* path, const uint8_t* contents,
                                size_t size);
    /* Removes a cached disk file when it is not open; absent cache is okay. */
    bool invalidate_read_only_file(const char* path);

    /* Runs deterministic VFS checks and leaves the filesystem empty. */
    bool self_test();
}
