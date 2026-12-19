#include <stddef.h>
#include <stdint.h>
#include "../../include/heartos_ipc.h"
#include "../../include/heartos_syscall.h"
#include "../../include/heartos_keyboard.h"
#include "../../include/heartos_mouse.h"
#include "../../include/heartos_telemetry.h"
#include "../../include/heartos_heart.h"
#include "../monitor/monitor.h"
#include "../gui/desktop.h"
#include "shell_api.h"
#include "shell_config.h"
#include "cpu_sample.h"
#include "../../heart/HeartAI/bridge_shell.h"

enum
{
    SYS_GET_TICKS = HEARTOS_SYSCALL_GET_TICKS,
    SYS_WRITE = HEARTOS_SYSCALL_WRITE,
    SYS_READ_CHAR = HEARTOS_SYSCALL_READ_CHAR,
    SYS_GET_FREE_PAGES = HEARTOS_SYSCALL_GET_FREE_PAGES,
    SYS_SEND_MESSAGE = HEARTOS_SYSCALL_SEND_MESSAGE,
    SYS_RECEIVE_MESSAGE = HEARTOS_SYSCALL_RECEIVE_MESSAGE,
    SYS_OPEN_FILE = HEARTOS_SYSCALL_OPEN_FILE,
    SYS_READ_FILE = HEARTOS_SYSCALL_READ_FILE,
    SYS_WRITE_FILE = HEARTOS_SYSCALL_WRITE_FILE,
    SYS_SEEK_FILE = HEARTOS_SYSCALL_SEEK_FILE,
    SYS_CLOSE_FILE = HEARTOS_SYSCALL_CLOSE_FILE,
    SYS_WAIT_CHAR = HEARTOS_SYSCALL_WAIT_CHAR,
    SYS_WAIT_KEY_OR_TICK = HEARTOS_SYSCALL_WAIT_KEY_OR_TICK,
    SYS_READ_MOUSE_EVENT = HEARTOS_SYSCALL_READ_MOUSE_EVENT,
    SYS_LIST_FILES = HEARTOS_SYSCALL_LIST_FILES,
    SYS_LIST_DIRECTORY = HEARTOS_SYSCALL_LIST_DIRECTORY,
    SYS_GUARDED_FAT32_OVERWRITE = HEARTOS_SYSCALL_GUARDED_FAT32_OVERWRITE,
    SYS_GUARDED_FAT32_CREATE = HEARTOS_SYSCALL_GUARDED_FAT32_CREATE,
    SYS_GUARDED_FAT32_DELETE = HEARTOS_SYSCALL_GUARDED_FAT32_DELETE,
    SYS_GUARDED_FAT32_MKDIR = HEARTOS_SYSCALL_GUARDED_FAT32_MKDIR,
    SYS_GUARDED_FAT32_RMDIR = HEARTOS_SYSCALL_GUARDED_FAT32_RMDIR,
    SYS_GUARDED_FAT32_RENAME = HEARTOS_SYSCALL_GUARDED_FAT32_RENAME,
    SYS_GUARDED_FAT32_COPY = HEARTOS_SYSCALL_GUARDED_FAT32_COPY,
    SYS_RUN_PROGRAM = HEARTOS_SYSCALL_RUN_PROGRAM,
    SYS_GET_TELEMETRY = HEARTOS_SYSCALL_GET_TELEMETRY,
    SYS_GET_HEART_RECORDS = HEARTOS_SYSCALL_GET_HEART_RECORDS,
    SYS_GET_CAPABILITIES = HEARTOS_SYSCALL_GET_CAPABILITIES,
    FILE_OPEN_READ = HEARTOS_FILE_OPEN_READ,
    FILE_OPEN_WRITE = HEARTOS_FILE_OPEN_WRITE,
    FILE_OPEN_CREATE = HEARTOS_FILE_OPEN_CREATE,
    FILE_OPEN_TRUNCATE = HEARTOS_FILE_OPEN_TRUNCATE,
    LINE_CAPACITY = HEARTOS_MAX_FAT32_WRITE_SIZE + 64,
    PROGRAM_ARGUMENT_CAPACITY = 257,
    PATH_CAPACITY = HEARTOS_MAX_FILE_PATH_LENGTH + 1,
    TREE_MAX_DIRECTORIES = 32,
    TREE_MAX_DEPTH = 8,
    HISTORY_COUNT = 16,
    HISTORY_LINE_CAPACITY = 128
};

enum { USERNAME_CAPACITY = 16 };

static char shell_current_directory[PATH_CAPACITY] = "/";
static char shell_session_username[USERNAME_CAPACITY] = "guest";
static HeartOSTelemetrySnapshot shell_cpu_baseline;
static int shell_have_cpu_baseline;
/* `hai` keeps its own baseline so it never disturbs `status` sampling. */
static HeartOSTelemetrySnapshot shell_hai_baseline;
static int shell_hai_have_baseline;
static char* shell_capture_output;
static size_t shell_capture_capacity;
static size_t shell_capture_length;

typedef struct
{
    char path[PATH_CAPACITY];
    uint8_t depth;
} TreeDirectory;

static uint64_t syscall0(uint64_t number)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        :
        : "memory", "cc", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall_write(const char* text, uint64_t length)
{
    uint64_t number = SYS_WRITE;
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(text), "S"(length)
        : "memory", "cc", "rcx", "rdx", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall2(uint64_t number, uint64_t argument1,
                         uint64_t argument2)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(argument1), "S"(argument2)
        : "memory", "cc", "rcx", "rdx", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall1(uint64_t number, uint64_t argument1)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(argument1)
        : "memory", "cc", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall3(uint64_t number, uint64_t argument1,
                         uint64_t argument2, uint64_t argument3)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(argument1), "S"(argument2), "d"(argument3)
        : "memory", "cc", "rcx", "r8", "r9", "r10", "r11");
    return number;
}

static void write_bytes(const char* text, size_t length)
{
    if (shell_capture_output)
    {
        const size_t available = shell_capture_capacity > shell_capture_length
            ? shell_capture_capacity - shell_capture_length - 1 : 0;
        const size_t copied = length < available ? length : available;
        for (size_t index = 0; index < copied; ++index)
            shell_capture_output[shell_capture_length++] = text[index];
        shell_capture_output[shell_capture_length] = '\0';
        return;
    }
    while (length != 0)
    {
        const uint64_t chunk = length > 256 ? 256 : length;
        const uint64_t written = syscall_write(text, chunk);
        if (written == 0 || written > chunk || written > (uint64_t)-4096)
            return;
        text += written;
        length -= (size_t)written;
    }
}

static size_t string_length(const char* text)
{
    size_t length = 0;
    while (text[length] != '\0')
        ++length;
    return length;
}

static int strings_equal_n(const char* left, const char* right,
                           size_t length)
{
    for (size_t index = 0; index < length; ++index)
    {
        if (left[index] != right[index])
            return 0;
    }
    return 1;
}

static char ascii_lower(char character)
{
    if (character >= 'A' && character <= 'Z')
        return (char)(character - 'A' + 'a');
    return character;
}

static void write_text(const char* text)
{
    write_bytes(text, string_length(text));
}

static void write_prompt(const char* current_directory,
                         const char* shell_username)
{
    static const char prefix[] = "HeartOS ";
    char prompt[sizeof(prefix) - 1 + USERNAME_CAPACITY +
                PATH_CAPACITY + 3];
    size_t length = 0;
    for (size_t index = 0; index < sizeof(prefix) - 1; ++index)
        prompt[length++] = prefix[index];
    for (size_t index = 0; shell_username[index] != '\0'; ++index)
        prompt[length++] = shell_username[index];
    prompt[length++] = ':';
    for (size_t index = 0; current_directory[index] != '\0'; ++index)
        prompt[length++] = current_directory[index];
    prompt[length++] = '>';
    prompt[length++] = ' ';
    write_bytes(prompt, length);
}

static int starts_with(const char* text, const char* prefix);
static int string_equals(const char* left, const char* right);

static int set_shell_username(char* shell_username, const char* name)
{
    if (!shell_username || !heart_shell_config_name_valid(name))
        return 0;
    const size_t name_length = string_length(name);
    for (size_t index = 0; index <= name_length; ++index)
        shell_username[index] = name[index];
    return 1;
}

static int32_t open_file(const char* path, uint32_t flags);
static void close_file(uint32_t descriptor);

/* Read the config record through the normal read-only VFS path.
   Returns the byte count, or -1 if missing/unreadable/oversized. */
static int read_shell_config_file(char* buffer, size_t capacity)
{
    const int32_t descriptor = open_file(HEART_SHELL_CONFIG_PATH,
                                         FILE_OPEN_READ);
    if (descriptor < 0)
        return -1;
    size_t total = 0;
    int ok = 1;
    for (;;)
    {
        if (total >= capacity)
        {
            /* Probe for more data: anything beyond capacity is rejected. */
            char extra;
            const uint64_t more = syscall3(
                SYS_READ_FILE, (uint32_t)descriptor,
                (uint64_t)(uintptr_t)&extra, 1);
            if (more != 0)
                ok = 0;
            break;
        }
        const uint64_t count = syscall3(
            SYS_READ_FILE, (uint32_t)descriptor,
            (uint64_t)(uintptr_t)(buffer + total), capacity - total);
        if (count == 0)
            break;
        if (count > capacity - total || count > (uint64_t)-4096)
        {
            ok = 0;
            break;
        }
        total += (size_t)count;
    }
    close_file((uint32_t)descriptor);
    return ok ? (int)total : -1;
}

/* Apply a stored display name. Returns 1 only for a valid record. */
static int load_shell_config(char* shell_username)
{
    char data[HEART_SHELL_CONFIG_MAX_SIZE];
    char name[HEART_SHELL_CONFIG_NAME_CAPACITY];
    const int length = read_shell_config_file(data, sizeof(data));
    if (length < 0 || !heart_shell_config_parse(data, (size_t)length, name))
        return 0;
    return set_shell_username(shell_username, name);
}

/* Persist only through the existing guarded test-disk overwrite syscall:
   capability check, ValveManager confirmation, and disposable-disk guard all
   apply in the kernel. The file must already exist; nothing is auto-saved. */
static void save_shell_config(const char* shell_username)
{
    char data[HEART_SHELL_CONFIG_MAX_SIZE];
    const size_t length = heart_shell_config_serialize(
        shell_username, data, sizeof(data));
    if (length == 0)
    {
        write_text("Hconfig save failed: current name is not valid.\r\n");
        return;
    }
    const uint64_t result = syscall3(
        SYS_GUARDED_FAT32_OVERWRITE,
        (uint64_t)(uintptr_t)HEART_SHELL_CONFIG_PATH,
        (uint64_t)(uintptr_t)data, length);
    if (result != length)
    {
        write_text("Hconfig save failed or was declined. It needs the guarded test disk, an existing /HSHELL.CFG (create it with Hcreate HSHELL.CFG), and confirmation.\r\n");
        return;
    }
    char name[HEART_SHELL_CONFIG_NAME_CAPACITY];
    char readback[HEART_SHELL_CONFIG_MAX_SIZE];
    const int read_length = read_shell_config_file(readback, sizeof(readback));
    if (read_length < 0 ||
        !heart_shell_config_parse(readback, (size_t)read_length, name) ||
        string_length(name) != string_length(shell_username) ||
        !strings_equal_n(name, shell_username, string_length(name)))
    {
        write_text("Hconfig save wrote the file but read-back verification failed.\r\n");
        return;
    }
    write_text("Display name saved to /HSHELL.CFG. This is not an account or login.\r\n");
}

static void execute_config(const char* arguments, char* shell_username)
{
    static const char user_option[] = "user ";
    if (string_equals(arguments, "save"))
    {
        save_shell_config(shell_username);
        return;
    }
    if (string_equals(arguments, "load"))
    {
        if (load_shell_config(shell_username))
            write_text("Display name loaded from /HSHELL.CFG.\r\n");
        else
            write_text("No valid /HSHELL.CFG; name unchanged.\r\n");
        return;
    }
    if (!starts_with(arguments, user_option))
    {
        write_text("Usage: Hconfig user <name> | Hconfig save | Hconfig load\r\n");
        return;
    }

    const char* const name = arguments + sizeof(user_option) - 1;
    if (!set_shell_username(shell_username, name))
    {
        write_text("Name must be 1 to 15 letters, digits, '_' or '-'.\r\n");
        return;
    }
    write_text("Shell name updated for this session (use Hconfig save to persist it; this is not authentication).\r\n");
}

static void execute_whoami(const char* shell_username)
{
    write_text(shell_username);
    write_text("\r\n");
}

static void write_repeated(char character, size_t count)
{
    char buffer[64];
    for (size_t index = 0; index < sizeof(buffer); ++index)
        buffer[index] = character;
    while (count != 0)
    {
        const size_t chunk = count < sizeof(buffer) ? count : sizeof(buffer);
        write_bytes(buffer, chunk);
        count -= chunk;
    }
}

static void redraw_input_line(const char* current_directory,
                              const char* shell_username,
                              const char* line,
                              size_t length,
                              size_t cursor,
                              size_t displayed_length)
{
    write_text("\r");
    write_prompt(current_directory, shell_username);
    write_bytes(line, length);
    if (displayed_length > length)
    {
        const size_t clear_count = displayed_length - length;
        write_repeated(' ', clear_count);
        write_repeated('\b', clear_count);
    }
    if (cursor < length)
        write_repeated('\b', length - cursor);
}

static int string_equals(const char* left, const char* right)
{
    while (*left != '\0' && *right != '\0' &&
           ascii_lower(*left) == ascii_lower(*right))
    {
        ++left;
        ++right;
    }
    return *left == *right;
}

static int starts_with(const char* text, const char* prefix)
{
    while (*prefix != '\0')
    {
        if (ascii_lower(*text) != ascii_lower(*prefix))
            return 0;
        ++text;
        ++prefix;
    }
    return 1;
}

static void write_hex(uint64_t value)
{
    static const char digits[] = "0123456789ABCDEF";
    char buffer[18];
    buffer[0] = '0';
    buffer[1] = 'x';
    for (unsigned int index = 0; index < 16; ++index)
    {
        const unsigned int shift = 60 - index * 4;
        buffer[index + 2] = digits[(value >> shift) & 0x0F];
    }
    write_bytes(buffer, sizeof(buffer));
}

static void write_telemetry_state(uint32_t state)
{
    switch (state)
    {
    case HEARTOS_STATE_NORMAL: write_text("NORMAL"); break;
    case HEARTOS_STATE_ALERT: write_text("ALERT"); break;
    case HEARTOS_STATE_PROTECT: write_text("PROTECT"); break;
    case HEARTOS_STATE_RECOVERY: write_text("RECOVERY"); break;
    default: write_text("UNKNOWN"); break;
    }
}

static void write_heart_signal(uint32_t signal)
{
    switch (signal)
    {
    case HEARTOS_HEART_SIGNAL_HIGH_LOAD: write_text("HIGH_LOAD"); break;
    case HEARTOS_HEART_SIGNAL_SEVERE_MEMORY_PRESSURE:
        write_text("SEVERE_MEMORY_PRESSURE"); break;
    case HEARTOS_HEART_SIGNAL_SECURITY_BREACH:
        write_text("SECURITY_BREACH"); break;
    case HEARTOS_HEART_SIGNAL_CRITICAL_FAILURE:
        write_text("CRITICAL_FAILURE"); break;
    case HEARTOS_HEART_SIGNAL_ALERT_CLEARED:
        write_text("ALERT_CLEARED"); break;
    case HEARTOS_HEART_SIGNAL_RECOVERY_STARTED:
        write_text("RECOVERY_STARTED"); break;
    case HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE:
        write_text("RECOVERY_COMPLETE"); break;
    default: write_text("UNKNOWN"); break;
    }
}

static void execute_heart_records(void)
{
    HeartOSHeartRecord records[HEARTOS_HEART_RECORD_CAPACITY] = {{0}};
    const uint64_t count = syscall2(
        SYS_GET_HEART_RECORDS, (uint64_t)(uintptr_t)records,
        HEARTOS_HEART_RECORD_CAPACITY);
    if (count > HEARTOS_HEART_RECORD_CAPACITY)
    {
        write_text("Heart event history unavailable.\r\n");
        return;
    }
    if (count == 0)
    {
        write_text("No Heart events recorded this boot.\r\n");
        return;
    }

    write_text("Heart event history (oldest shown first):\r\n");
    for (uint64_t index = 0; index < count; ++index)
    {
        const HeartOSHeartRecord* const record = &records[index];
        if (record->version != HEARTOS_HEART_RECORD_VERSION ||
            record->size != sizeof(HeartOSHeartRecord))
        {
            write_text("Heart event record format mismatch.\r\n");
            return;
        }

        write_text("#");
        write_hex(record->sequence);
        write_text(" ");
        write_heart_signal(record->signal);
        write_text(" | ");
        write_telemetry_state(record->previous_state);
        write_text(" -> ");
        write_telemetry_state(record->next_state);
        write_text("\r\n");
    }
}

static void write_decimal(uint64_t value)
{
    char digits[20];
    size_t length = 0;
    do
    {
        digits[length++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0 && length < sizeof(digits));

    for (size_t left = 0, right = length - 1; left < right;
         ++left, --right)
    {
        const char temporary = digits[left];
        digits[left] = digits[right];
        digits[right] = temporary;
    }
    write_bytes(digits, length);
}

static void display_cpu_activity(
    const HeartOSTelemetrySnapshot* snapshot,
    HeartOSTelemetrySnapshot* previous, int* have_previous)
{
    HeartOSCpuSample sample;
    switch (heartos_cpu_sample_compute(*have_previous ? previous : NULL,
                                       snapshot, &sample))
    {
    case HEARTOS_CPU_SAMPLE_NO_BASELINE:
        write_text("CPU activity: baseline captured; run status again after a short interval.\r\n");
        break;
    case HEARTOS_CPU_SAMPLE_VALID:
        write_text("CPU activity since previous status (PIT sample estimate, rounded down): idle=");
        write_decimal(sample.idle_percent);
        write_text("% kernel=");
        write_decimal(sample.kernel_percent);
        write_text("% process=");
        write_decimal(sample.process_percent);
        write_text("% over ");
        write_decimal(sample.elapsed_ticks);
        write_text(" ticks\r\n");
        break;
    case HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES:
        write_text("CPU activity: no new PIT samples since previous status.\r\n");
        break;
    case HEARTOS_CPU_SAMPLE_COUNTER_RESET:
        write_text("CPU activity: counters reset; collecting a new baseline.\r\n");
        break;
    default:
        /* Malformed: never print percentages or replace the baseline. */
        write_text("CPU activity unavailable: snapshot failed validation; baseline unchanged.\r\n");
        return;
    }

    *previous = *snapshot;
    *have_previous = 1;
}

static void execute_monitor(void)
{
    heart_monitor_run();
}

static void execute_mouse_test(void)
{
    write_text("Mouse input test: move or click; press Escape to return.\r\n");
    for (;;)
    {
        const uint64_t event = syscall0(SYS_READ_MOUSE_EVENT);
        if (event & HEARTOS_MOUSE_EVENT_VALID)
        {
            const int16_t dx = HEARTOS_MOUSE_EVENT_DX(event);
            const int16_t dy = HEARTOS_MOUSE_EVENT_DY(event);
            write_text("Mouse dx=");
            if (dx < 0)
            {
                write_text("-");
                write_decimal((uint16_t)(-(int32_t)dx));
            }
            else
                write_decimal((uint16_t)dx);
            write_text(" dy=");
            if (dy < 0)
            {
                write_text("-");
                write_decimal((uint16_t)(-(int32_t)dy));
            }
            else
                write_decimal((uint16_t)dy);
            write_text(" buttons=");
            write_decimal(HEARTOS_MOUSE_EVENT_BUTTONS(event));
            write_text("\r\n");
        }

        if (syscall0(SYS_WAIT_KEY_OR_TICK) == HEARTOS_KEY_ESCAPE)
            break;
    }
}

static int heart_records_syscall_self_test(void)
{
    HeartOSHeartRecord records[HEARTOS_HEART_RECORD_CAPACITY] = {{0}};
    const uint64_t count = syscall2(
        SYS_GET_HEART_RECORDS, (uint64_t)(uintptr_t)records,
        HEARTOS_HEART_RECORD_CAPACITY);
    if (count > HEARTOS_HEART_RECORD_CAPACITY ||
        syscall2(SYS_GET_HEART_RECORDS, (uint64_t)(uintptr_t)records, 0) !=
            (uint64_t)-22)
        return 0;

    for (uint64_t index = 0; index < count; ++index)
    {
        if (records[index].version != HEARTOS_HEART_RECORD_VERSION ||
            records[index].size != sizeof(HeartOSHeartRecord) ||
            records[index].sequence == 0 ||
            (index != 0 && records[index - 1].sequence >=
                               records[index].sequence))
            return 0;
    }
    return 1;
}

static int make_root_path(const char* name, size_t length,
                          char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1])
{
    if (!name || length == 0 || length >= HEARTOS_MAX_FILE_PATH_LENGTH)
        return 0;
    path[0] = '/';
    for (size_t index = 0; index < length; ++index)
        path[index + 1] = name[index];
    path[length + 1] = '\0';
    return 1;
}

static int make_path(const char* input, size_t length,
                     const char* current_directory,
                     char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1])
{
    if (!input || length == 0 || length > HEARTOS_MAX_FILE_PATH_LENGTH)
        return 0;

    size_t path_length = 1;
    path[0] = '/';
    if (input[0] == '/')
    {
        path_length = 1;
    }
    else if (current_directory[1] != '\0')
    {
        while (path_length < PATH_CAPACITY - 1 &&
               current_directory[path_length] != '\0')
        {
            path[path_length] = current_directory[path_length];
            ++path_length;
        }
    }

    size_t index = 0;
    while (index < length)
    {
        while (index < length && input[index] == '/')
            ++index;
        const size_t component_start = index;
        while (index < length && input[index] != '/')
            ++index;
        const size_t component_length = index - component_start;
        if (component_length == 0 ||
            (component_length == 1 && input[component_start] == '.'))
            continue;
        if (component_length == 2 && input[component_start] == '.' &&
            input[component_start + 1] == '.')
        {
            if (path_length > 1)
            {
                while (path_length > 1 && path[path_length - 1] != '/')
                    --path_length;
                if (path_length > 1)
                    --path_length;
            }
            continue;
        }

        const size_t separator = path_length > 1 ? 1 : 0;
        if (path_length > HEARTOS_MAX_FILE_PATH_LENGTH - separator ||
            component_length > HEARTOS_MAX_FILE_PATH_LENGTH -
                                   path_length - separator)
            return 0;
        if (separator)
            path[path_length++] = '/';
        for (size_t character = 0; character < component_length; ++character)
            path[path_length++] = input[component_start + character];
    }
    path[path_length] = '\0';
    return 1;
}

static void execute_cd(const char* directory, char* current_directory)
{
    const size_t length = string_length(directory);
    char path[PATH_CAPACITY];
    if (!make_path(directory, length, current_directory, path))
    {
        write_text("Usage: Hcd <directory path>\r\n");
        return;
    }

    char entries[HEARTOS_MAX_DIRECTORY_LIST_BYTES];
    const uint64_t result = syscall3(
        SYS_LIST_DIRECTORY, (uint64_t)(uintptr_t)path,
        (uint64_t)(uintptr_t)entries, sizeof(entries));
    if (result > (uint64_t)-4096)
    {
        write_text("Could not change directory.\r\n");
        return;
    }
    for (size_t index = 0; path[index] != '\0'; ++index)
        current_directory[index] = path[index];
    current_directory[string_length(path)] = '\0';
}

static void execute_pwd(const char* current_directory)
{
    write_text(current_directory);
    write_text("\r\n");
}

static int32_t open_file(const char* path, uint32_t flags)
{
    return (int32_t)syscall2(SYS_OPEN_FILE, (uint64_t)(uintptr_t)path, flags);
}

static void close_file(uint32_t descriptor)
{
    (void)syscall1(SYS_CLOSE_FILE, descriptor);
}

static void execute_touch(const char* name)
{
    const size_t length = string_length(name);
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_root_path(name, length, path))
    {
        write_text("Usage: Htouch <filename>\r\n");
        return;
    }
    const int32_t descriptor = open_file(
        path, FILE_OPEN_WRITE | FILE_OPEN_CREATE);
    if (descriptor < 0)
    {
        write_text("Could not create file.\r\n");
        return;
    }
    close_file((uint32_t)descriptor);
    write_text("File created.\r\n");
}

static void execute_write(const char* arguments)
{
    size_t name_length = 0;
    while (arguments[name_length] != '\0' && arguments[name_length] != ' ')
        ++name_length;
    if (arguments[name_length] != ' ' || arguments[name_length + 1] == '\0')
    {
        write_text("Usage: write <filename> <text>\r\n");
        return;
    }

    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_root_path(arguments, name_length, path))
    {
        write_text("Invalid filename.\r\n");
        return;
    }
    const char* const contents = arguments + name_length + 1;
    const size_t content_length = string_length(contents);
    const int32_t descriptor = open_file(
        path, FILE_OPEN_WRITE | FILE_OPEN_CREATE | FILE_OPEN_TRUNCATE);
    if (descriptor < 0)
    {
        write_text("Could not open file for writing.\r\n");
        return;
    }
    const uint64_t written = syscall3(
        SYS_WRITE_FILE, (uint32_t)descriptor,
        (uint64_t)(uintptr_t)contents, content_length);
    close_file((uint32_t)descriptor);
    if (written == content_length)
        write_text("File written.\r\n");
    else
        write_text("File write failed.\r\n");
}

static void execute_hwrite(const char* arguments,
                           const char* current_directory)
{
    size_t name_length = 0;
    while (arguments[name_length] != '\0' && arguments[name_length] != ' ')
        ++name_length;
    if (arguments[name_length] != ' ' || arguments[name_length + 1] == '\0')
    {
        write_text("Usage: Hwrite <existing-file> <text>\r\n");
        return;
    }

    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_path(arguments, name_length, current_directory, path))
    {
        write_text("Invalid file path.\r\n");
        return;
    }
    const char* const contents = arguments + name_length + 1;
    const size_t content_length = string_length(contents);
    if (content_length > HEARTOS_MAX_FAT32_WRITE_SIZE)
    {
        write_text("Hwrite supports at most 4096 bytes.\r\n");
        return;
    }
    const uint64_t result = syscall3(
        SYS_GUARDED_FAT32_OVERWRITE, (uint64_t)(uintptr_t)path,
        (uint64_t)(uintptr_t)contents, content_length);
    if (result == content_length)
        write_text("Disk file overwritten.\r\n");
    else
        write_text("Hwrite failed: file must exist and fit within 4096 bytes on the guarded test disk.\r\n");
}

static void execute_hcreate(const char* name, const char* current_directory)
{
    const size_t length = string_length(name);
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_path(name, length, current_directory, path))
    {
        write_text("Usage: Hcreate <directory/filename>");
        write_text("\r\n");
        return;
    }
    if (syscall1(SYS_GUARDED_FAT32_CREATE,
                 (uint64_t)(uintptr_t)path) == 0)
        write_text("Disk file created.\r\n");
    else
        write_text("Hcreate failed: use a new supported name in an existing directory on the guarded test disk.\r\n");
}

static void execute_hrm(const char* name, const char* current_directory)
{
    const size_t length = string_length(name);
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_path(name, length, current_directory, path))
    {
        write_text("Usage: Hrm <directory/filename>\r\n");
        return;
    }
    if (syscall1(SYS_GUARDED_FAT32_DELETE,
                 (uint64_t)(uintptr_t)path) == 0)
        write_text("Disk file deleted.\r\n");
    else
        write_text("Hrm failed: close the file and use an existing supported file in an existing directory on the guarded test disk.\r\n");
}

static void execute_hmkdir(const char* name, const char* current_directory)
{
    const size_t length = string_length(name);
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_path(name, length, current_directory, path))
    {
        write_text("Usage: Hmkdir <directory/name>\r\n");
        return;
    }
    if (syscall1(SYS_GUARDED_FAT32_MKDIR,
                 (uint64_t)(uintptr_t)path) == 0)
        write_text("Disk directory created.\r\n");
    else
        write_text("Hmkdir failed: use a new supported name inside an existing directory on the guarded test disk.\r\n");
}

static void execute_hrmdir(const char* name, const char* current_directory)
{
    const size_t length = string_length(name);
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_path(name, length, current_directory, path))
    {
        write_text("Usage: Hrmdir <directory/path>\r\n");
        return;
    }
    if (syscall1(SYS_GUARDED_FAT32_RMDIR,
                 (uint64_t)(uintptr_t)path) == 0)
        write_text("Disk directory removed.\r\n");
    else
        write_text("Hrmdir failed: directory must be empty and use a supported name on the guarded test disk.\r\n");
}

static void execute_hrename(const char* arguments,
                            const char* current_directory)
{
    size_t source_length = 0;
    while (arguments[source_length] != '\0' &&
           !(arguments[source_length] == ' ' &&
             arguments[source_length + 1] == '=' &&
             arguments[source_length + 2] == '>' &&
             arguments[source_length + 3] == ' '))
        ++source_length;
    if (arguments[source_length] == '\0' || source_length == 0 ||
        arguments[source_length + 4] == '\0')
    {
        write_text("Usage: Hrename <old path> => <new path>\r\n");
        return;
    }

    const char* const destination = arguments + source_length + 4;
    const size_t destination_length = string_length(destination);
    char source_path[PATH_CAPACITY];
    char destination_path[PATH_CAPACITY];
    if (!make_path(arguments, source_length, current_directory, source_path) ||
        !make_path(destination, destination_length, current_directory,
                   destination_path))
    {
        write_text("Invalid file path.\r\n");
        return;
    }
    if (syscall2(SYS_GUARDED_FAT32_RENAME,
                 (uint64_t)(uintptr_t)source_path,
                 (uint64_t)(uintptr_t)destination_path) == 0)
        write_text("Disk file renamed.\r\n");
    else
        write_text("Hrename failed: close the source and use a new supported name with free directory space.\r\n");
}

static void execute_hcopy(const char* arguments,
                          const char* current_directory)
{
    size_t source_length = 0;
    while (arguments[source_length] != '\0' &&
           !(arguments[source_length] == ' ' &&
             arguments[source_length + 1] == '=' &&
             arguments[source_length + 2] == '>' &&
             arguments[source_length + 3] == ' '))
        ++source_length;
    if (arguments[source_length] == '\0' || source_length == 0 ||
        arguments[source_length + 4] == '\0')
    {
        write_text("Usage: Hcopy <source path> => <new path>\r\n");
        return;
    }

    const char* const destination = arguments + source_length + 4;
    char source_path[PATH_CAPACITY];
    char destination_path[PATH_CAPACITY];
    if (!make_path(arguments, source_length, current_directory, source_path) ||
        !make_path(destination, string_length(destination), current_directory,
                   destination_path))
    {
        write_text("Invalid file path.\r\n");
        return;
    }
    if (syscall2(SYS_GUARDED_FAT32_COPY,
                 (uint64_t)(uintptr_t)source_path,
                 (uint64_t)(uintptr_t)destination_path) == 0)
        write_text("Disk file copied.\r\n");
    else
        write_text("Hcopy failed: source must be a file up to 4096 bytes and destination must be new.\r\n");
}

static void execute_cat(const char* name, const char* current_directory)
{
    const size_t length = string_length(name);
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!make_path(name, length, current_directory, path))
    {
        write_text("Usage: Hcat <filename>\r\n");
        return;
    }
    const int32_t descriptor = open_file(path, FILE_OPEN_READ);
    if (descriptor < 0)
    {
        write_text("Could not open file.\r\n");
        return;
    }

    char buffer[64];
    for (;;)
    {
        const uint64_t count = syscall3(
            SYS_READ_FILE, (uint32_t)descriptor,
            (uint64_t)(uintptr_t)buffer, sizeof(buffer));
        if (count == 0)
            break;
        if (count > sizeof(buffer) || count > (uint64_t)-4096)
        {
            write_text("File read failed.\r\n");
            break;
        }
        write_bytes(buffer, (size_t)count);
    }
    close_file((uint32_t)descriptor);
    write_text("\r\n");
}

static int prepare_program_invocation(const char* input_path,
                                      const char* current_directory,
                                      char* path, char* argument_text)
{
    char input_file[PATH_CAPACITY];
    if (!input_path || !path || !argument_text)
        return 0;
    size_t input_length = 0;
    const char* cursor = input_path;
    const int quoted_path = *cursor == '"';
    if (quoted_path)
        ++cursor;
    while (cursor[input_length] != '\0' &&
           (quoted_path ? cursor[input_length] != '"' :
            cursor[input_length] != ' ' && cursor[input_length] != '\t'))
    {
        if (input_length >= sizeof(input_file) - 1)
            return 0;
        input_file[input_length] = cursor[input_length];
        ++input_length;
    }
    if (input_length == 0 || (quoted_path && cursor[input_length] != '"'))
        return 0;
    input_file[input_length] = '\0';
    cursor += input_length;
    if (quoted_path)
    {
        ++cursor;
        if (*cursor != '\0' && *cursor != ' ' && *cursor != '\t')
            return 0;
    }
    while (*cursor == ' ' || *cursor == '\t')
        ++cursor;
    const size_t arguments_length = string_length(cursor);
    if (arguments_length >= PROGRAM_ARGUMENT_CAPACITY)
        return 0;
    for (size_t index = 0; index <= arguments_length; ++index)
        argument_text[index] = cursor[index];

    return make_path(input_file, input_length, current_directory, path);
}

static void execute_program(const char* input_path,
                            const char* current_directory)
{
    char path[PATH_CAPACITY];
    char argument_text[PROGRAM_ARGUMENT_CAPACITY];
    if (!prepare_program_invocation(input_path, current_directory, path,
                                    argument_text))
    {
        write_text("Usage: Hrun <path> [arguments]; quote paths or arguments containing spaces.\r\n");
        return;
    }

    int32_t exit_code = 0;
    const uint64_t result = syscall3(
        SYS_RUN_PROGRAM, (uint64_t)(uintptr_t)path,
        (uint64_t)(uintptr_t)argument_text,
        (uint64_t)(uintptr_t)&exit_code);
    if (result == 0)
    {
        if (argument_text[0] != '\0')
            write_text("\r\n");
        if (exit_code == HEARTOS_EXIT_PROTECT_TERMINATED)
        {
            write_text("Program stopped by Heart protection.\r\n");
        }
        else if (exit_code == HEARTOS_EXIT_USER_FAULT)
        {
            write_text("Program stopped after a CPU fault. See the serial log for details.\r\n");
        }
        else
        {
            write_text("Program completed with exit code ");
            write_hex((uint32_t)exit_code);
            write_text(".\r\n");
        }
    }
    else
    {
        if (result == (uint64_t)-13)
            write_text("Hrun denied or cancelled by ValveManager.\r\n");
        else
            write_text("Hrun failed: file is missing, invalid, or could not be launched.\r\n");
    }
}

static void execute_list(const char* directory,
                         const char* current_directory)
{
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!directory || directory[0] == '\0')
        directory = current_directory;
    const size_t path_length = string_length(directory);
    if (!make_path(directory, path_length, current_directory, path))
    {
        write_text("Usage: Hls [directory path]\r\n");
        return;
    }

    char names[HEARTOS_MAX_DIRECTORY_LIST_BYTES];
    const uint64_t byte_count = syscall3(
        SYS_LIST_DIRECTORY, (uint64_t)(uintptr_t)path,
        (uint64_t)(uintptr_t)names, sizeof(names));
    if (byte_count > (uint64_t)-4096)
    {
        write_text("Could not list files.\r\n");
        return;
    }
    if (byte_count > sizeof(names))
    {
        write_text("Directory listing is invalid.\r\n");
        return;
    }
    if (byte_count == 0)
    {
        write_text("No files found.\r\n");
        return;
    }

    size_t offset = 0;
    size_t visible_count = 0;
    while (offset < byte_count)
    {
        size_t name_length = 0;
        while (offset + name_length < byte_count &&
               names[offset + name_length] != '\0')
        {
            ++name_length;
        }
        if (offset + name_length == byte_count)
        {
            write_text("Directory listing is malformed.\r\n");
            return;
        }
        if (name_length != 0 && names[offset] != '.')
        {
            write_bytes(names + offset, name_length);
            write_text("\r\n");
            ++visible_count;
        }
        offset += name_length + 1;
    }
    if (visible_count == 0)
        write_text("No visible files.\r\n");
}

static int make_tree_entry_path(const char* directory, const char* entry,
                                char path[PATH_CAPACITY], int* is_directory)
{
    if (!directory || !entry || !path || !is_directory)
        return 0;
    size_t directory_length = string_length(directory);
    size_t entry_length = string_length(entry);
    *is_directory = entry_length != 0 && entry[entry_length - 1] == '/';
    if (*is_directory)
        --entry_length;
    if (entry_length == 0)
        return 0;

    size_t offset = 0;
    while (offset < directory_length && offset < PATH_CAPACITY - 1)
    {
        path[offset] = directory[offset];
        ++offset;
    }
    if (offset == 0)
        path[offset++] = '/';
    if (offset > 1 && path[offset - 1] != '/')
    {
        if (offset >= PATH_CAPACITY - 1)
            return 0;
        path[offset++] = '/';
    }
    if (entry_length > PATH_CAPACITY - 1 - offset)
        return 0;
    for (size_t index = 0; index < entry_length; ++index)
        path[offset++] = entry[index];
    path[offset] = '\0';
    return 1;
}

static int tree_directory_already_queued(const TreeDirectory* queue,
                                         size_t count, const char* path)
{
    for (size_t directory = 0; directory < count; ++directory)
    {
        size_t index = 0;
        while (queue[directory].path[index] != '\0' &&
               path[index] != '\0' &&
               ascii_lower(queue[directory].path[index]) ==
                   ascii_lower(path[index]))
            ++index;
        if (queue[directory].path[index] == '\0' && path[index] == '\0')
            return 1;
    }
    return 0;
}

static void execute_tree(const char* directory,
                         const char* current_directory)
{
    char root_path[PATH_CAPACITY];
    const size_t input_length = string_length(directory);
    if (!make_path(directory, input_length, current_directory, root_path))
    {
        write_text("Usage: Htree [directory path]\r\n");
        return;
    }

    TreeDirectory queue[TREE_MAX_DIRECTORIES] = {};
    size_t queue_count = 1;
    size_t queue_index = 0;
    size_t visible_count = 0;
    int limit_reported = 0;
    for (size_t index = 0; root_path[index] != '\0'; ++index)
        queue[0].path[index] = root_path[index];

    write_text(root_path);
    write_text("\r\n");
    while (queue_index < queue_count)
    {
        const TreeDirectory current = queue[queue_index++];
        char entries[HEARTOS_MAX_DIRECTORY_LIST_BYTES];
        const uint64_t byte_count = syscall3(
            SYS_LIST_DIRECTORY,
            (uint64_t)(uintptr_t)current.path,
            (uint64_t)(uintptr_t)entries, sizeof(entries));
        if (byte_count > (uint64_t)-4096 || byte_count > sizeof(entries))
        {
            write_text("Could not read directory: ");
            write_text(current.path);
            write_text("\r\n");
            continue;
        }

        size_t offset = 0;
        while (offset < byte_count)
        {
            size_t name_length = 0;
            while (offset + name_length < byte_count &&
                   entries[offset + name_length] != '\0')
                ++name_length;
            if (offset + name_length == byte_count)
            {
                write_text("Directory listing is malformed.\r\n");
                return;
            }
            if (name_length != 0 && entries[offset] != '.')
            {
                char child_path[PATH_CAPACITY];
                int is_directory = 0;
                if (!make_tree_entry_path(current.path, entries + offset,
                                          child_path, &is_directory))
                {
                    write_text("Htree skipped a path beyond the shell limit.\r\n");
                    offset += name_length + 1;
                    continue;
                }

                for (uint8_t level = 0; level <= current.depth; ++level)
                    write_text("  ");
                write_text(child_path);
                if (is_directory)
                    write_text("/");
                write_text("\r\n");
                ++visible_count;

                if (is_directory)
                {
                    if (current.depth >= TREE_MAX_DEPTH ||
                        queue_count >= TREE_MAX_DIRECTORIES)
                    {
                        if (!limit_reported)
                        {
                            write_text("Htree reached its directory/depth limit.\r\n");
                            limit_reported = 1;
                        }
                    }
                    else if (!tree_directory_already_queued(
                                 queue, queue_count, child_path))
                    {
                        TreeDirectory* const next = &queue[queue_count++];
                        for (size_t index = 0; child_path[index] != '\0'; ++index)
                            next->path[index] = child_path[index];
                        next->depth = current.depth + 1;
                    }
                }
            }
            offset += name_length + 1;
        }
    }
    if (visible_count == 0)
        write_text("No files found.\r\n");
}

static int file_self_test_result(const char* operation, uint64_t actual,
                                 uint64_t expected)
{
    if (actual == expected)
        return 1;
    write_text("[ERROR] File self-test ");
    write_text(operation);
    write_text(": actual=");
    write_hex(actual);
    write_text(" expected=");
    write_hex(expected);
    write_text("\r\n");
    return 0;
}

static int file_syscall_self_test(void)
{
    static const char path[] = "/.syscall-check";
    static const uint8_t expected[] = {'V', 'F', 'S', 0, '!'};
    uint8_t received[sizeof(expected)] = {};
    const int32_t descriptor = open_file(
        path, FILE_OPEN_READ | FILE_OPEN_WRITE | FILE_OPEN_CREATE |
                  FILE_OPEN_TRUNCATE);
    if (descriptor < 0)
    {
        write_text("[ERROR] File self-test open: result=");
        write_hex((uint64_t)(int64_t)descriptor);
        write_text("\r\n");
        return 0;
    }

    int passed = file_self_test_result("null write", syscall3(
        SYS_WRITE_FILE, (uint32_t)descriptor, 0, 1), (uint64_t)-14);
    passed &= file_self_test_result("write", syscall3(
        SYS_WRITE_FILE, (uint32_t)descriptor,
        (uint64_t)(uintptr_t)expected, sizeof(expected)), sizeof(expected));
    passed &= file_self_test_result("seek", syscall2(
        SYS_SEEK_FILE, (uint32_t)descriptor, 0), 0);
    passed &= file_self_test_result("null read", syscall3(
        SYS_READ_FILE, (uint32_t)descriptor, 0, 1), (uint64_t)-14);
    const uint64_t bytes_read = syscall3(
        SYS_READ_FILE, (uint32_t)descriptor,
        (uint64_t)(uintptr_t)received, sizeof(received));
    passed &= file_self_test_result("read", bytes_read, sizeof(expected));
    if (bytes_read == sizeof(expected))
        for (size_t index = 0; index < sizeof(expected); ++index)
            passed &= file_self_test_result("read byte", received[index],
                                            expected[index]);
    passed &= file_self_test_result("close", syscall1(
        SYS_CLOSE_FILE, (uint32_t)descriptor), 0);
    passed &= file_self_test_result("stale close", syscall1(
        SYS_CLOSE_FILE, (uint32_t)descriptor), (uint64_t)-9);
    return passed;
}

#ifdef HEARTOS_SHELL_HOST_TEST
/* Host-only seams: let tests script GET_TELEMETRY and GET_HEART_RECORDS
 * results independently. They are not compiled into the freestanding shell,
 * which always uses the real syscalls below. */
uint64_t (*heartos_shell_test_telemetry_hook)(HeartOSTelemetrySnapshot*);
int64_t (*heartos_shell_test_records_hook)(HeartOSHeartRecord*, size_t);
#endif

static uint64_t hai_read_telemetry(HeartOSTelemetrySnapshot* snapshot)
{
#ifdef HEARTOS_SHELL_HOST_TEST
    /* Never fall back to int 0x80 on a host; fail closed instead. */
    return heartos_shell_test_telemetry_hook
        ? heartos_shell_test_telemetry_hook(snapshot) : (uint64_t)-1;
#else
    return syscall1(SYS_GET_TELEMETRY, (uint64_t)(uintptr_t)snapshot);
#endif
}

/* One GET_HEART_RECORDS read for the advisory's security evidence. The result
 * is the syscall's RAX as a signed value; the bridge validates everything. */
static int64_t hai_read_records(HeartOSHeartRecord* records)
{
#ifdef HEARTOS_SHELL_HOST_TEST
    /* Never fall back to int 0x80 on a host; fail closed instead. */
    return heartos_shell_test_records_hook
        ? heartos_shell_test_records_hook(records, HEARTOS_HEART_RECORD_CAPACITY)
        : (int64_t)-1;
#else
    return (int64_t)syscall2(
        SYS_GET_HEART_RECORDS, (uint64_t)(uintptr_t)records,
        HEARTOS_HEART_RECORD_CAPACITY);
#endif
}

/* Read-only HeartAI advisory. Uses only GET_TELEMETRY and GET_HEART_RECORDS
 * plus the bridge's own validation and rendering; it changes no Heart state,
 * capability, program, file, or ValveManager decision. A failed or malformed
 * record read only makes the security feature unavailable. */
static void execute_hai(void)
{
    HeartOSTelemetrySnapshot snapshot = {0};
    HeartOSHeartRecord records[HEARTOS_HEART_RECORD_CAPACITY] = {{0}};
    char report[HEARTAI_SHELL_REPORT_CAPACITY];
    size_t length = 0;

    if (hai_read_telemetry(&snapshot) != 0)
    {
        write_text("HeartAI advisory unavailable: HeartTelemetry snapshot could not be read.\r\n");
        return;
    }

    const int64_t records_result = hai_read_records(records);
    const int status = heartai_shell_report_with_records(
        shell_hai_have_baseline ? &shell_hai_baseline : NULL, &snapshot,
        records_result, records, HEARTOS_HEART_RECORD_CAPACITY,
        report, sizeof(report), &length);
    if (status == HEARTAI_SHELL_OK)
    {
        write_bytes(report, length);
        shell_hai_baseline = snapshot;
        shell_hai_have_baseline = 1;
    }
    else if (status == HEARTAI_SHELL_INVALID_CURRENT)
    {
        write_text("HeartAI advisory unavailable: telemetry snapshot failed validation; no features were derived.\r\n");
    }
    else
    {
        shell_hai_have_baseline = 0;
        write_text("HeartAI advisory unavailable: internal check failed; baseline discarded.\r\n");
    }
}

static void execute_command(const char* command, char* current_directory,
                            char* shell_username,
                            HeartOSTelemetrySnapshot* cpu_baseline,
                            int* have_cpu_baseline)
{
    if (command[0] == '\0')
        return;

    if (string_equals(command, "help"))
    {
        write_text("Commands: help, status, Hdesktop, Hmonitor, Hmouse, Hrecords, Hcaps, hai, ticks, mem, echo text, Hwhoami, Hconfig user name|save|load, Hpwd, Hcd path, Hls [path], Htree [path], Hrun path [arguments], Htouch name, Hcreate path/name, Hmkdir path/name, Hrmdir path/name, Hrename old => new, Hcopy source => new, Hrm path/name, write name text, Hcat path, Hwrite path text\r\n");
        write_text("Console: Page Up/Down scrolls recent output; new output returns to the live prompt.\r\n");
    }
    else if (string_equals(command, "Hcaps"))
    {
        const uint64_t capabilities = syscall0(SYS_GET_CAPABILITIES);
        write_text("Kernel-assigned capabilities\r\nLaunch programs: ");
        write_text((capabilities & HEARTOS_CAPABILITY_LAUNCH_PROGRAM)
                       ? "yes\r\n" : "no\r\n");
        write_text("Mutate guarded test disk: ");
        write_text((capabilities & HEARTOS_CAPABILITY_MUTATE_TEST_DISK)
                       ? "yes\r\n" : "no\r\n");
        write_text("ValveManager may still require confirmation or block an action based on system state.\r\n");
        write_text("Hconfig user/save/load manage the displayed name only; they do not authenticate an account or change capabilities.\r\n");
    }
    else if (string_equals(command, "Hwhoami"))
    {
        execute_whoami(shell_username);
    }
    else if (starts_with(command, "Hconfig "))
    {
        execute_config(command + 8, shell_username);
    }
    else if (string_equals(command, "Hpwd"))
    {
        execute_pwd(current_directory);
    }
    else if (starts_with(command, "Hcd "))
    {
        execute_cd(command + 4, current_directory);
    }
    else if (string_equals(command, "ticks"))
    {
        write_text("PIT ticks: ");
        write_hex(syscall0(SYS_GET_TICKS));
        write_text("\r\n");
    }
    else if (string_equals(command, "status"))
    {
        HeartOSTelemetrySnapshot snapshot = {0};
        const uint64_t result = syscall1(
            SYS_GET_TELEMETRY, (uint64_t)(uintptr_t)&snapshot);
        if (result != 0 || !heartos_telemetry_snapshot_valid(&snapshot))
        {
            write_text("HeartTelemetry snapshot unavailable.\r\n");
        }
        else
        {
            write_text("HeartTelemetry snapshot\r\n");
            write_text("PIT ticks: ");
            write_hex(snapshot.pit_ticks);
            write_text(" (uptime seconds at 100 Hz: ");
            write_hex(snapshot.pit_ticks / 100);
            write_text(")\r\nCPU ticks by context: idle=");
            write_hex(snapshot.idle_ticks);
            write_text(" kernel=");
            write_hex(snapshot.kernel_ticks);
            write_text(" process=");
            write_hex(snapshot.process_ticks);
            write_text("\r\n");
            display_cpu_activity(&snapshot, cpu_baseline,
                                 have_cpu_baseline);
            write_text("CPU ticks for this process: ");
            write_hex(snapshot.current_process_ticks);
            write_text("\r\nFree pages below 4 GiB: ");
            write_hex(snapshot.free_pages);
            write_text(" (bytes: ");
            write_hex(snapshot.free_pages * 4096);
            write_text(")\r\nSystem state: ");
            write_telemetry_state(snapshot.system_state);
            write_text("\r\nActive processes: ");
            write_hex(snapshot.active_processes);
            write_text("\r\n");
        }
    }
    else if (string_equals(command, "Hmonitor"))
    {
        execute_monitor();
    }
    else if (string_equals(command, "Hdesktop"))
    {
        heart_desktop_run();
    }
    else if (string_equals(command, "Hmouse"))
    {
        execute_mouse_test();
    }
    else if (string_equals(command, "Hrecords"))
    {
        execute_heart_records();
    }
    else if (string_equals(command, "hai"))
    {
        execute_hai();
    }
    else if (starts_with(command, "hai "))
    {
        write_text("Usage: hai (read-only advisory; takes no arguments)\r\n");
    }
    else if (string_equals(command, "mem"))
    {
        const uint64_t pages = syscall0(SYS_GET_FREE_PAGES);
        write_text("Free pages below 4 GiB: ");
        write_hex(pages);
        write_text(" (bytes: ");
        write_hex(pages * 4096);
        write_text(")\r\n");
    }
    else if (starts_with(command, "echo "))
    {
        write_text(command + 5);
        write_text("\r\n");
    }
    else if (starts_with(command, "Htouch "))
    {
        execute_touch(command + 7);
    }
    else if (starts_with(command, "write "))
    {
        execute_write(command + 6);
    }
    else if (starts_with(command, "Hwrite "))
    {
        execute_hwrite(command + 7, current_directory);
    }
    else if (starts_with(command, "Hcreate "))
    {
        execute_hcreate(command + 8, current_directory);
    }
    else if (starts_with(command, "Hrm "))
    {
        execute_hrm(command + 4, current_directory);
    }
    else if (starts_with(command, "Hmkdir "))
    {
        execute_hmkdir(command + 7, current_directory);
    }
    else if (starts_with(command, "Hrmdir "))
    {
        execute_hrmdir(command + 7, current_directory);
    }
    else if (starts_with(command, "Hrename "))
    {
        execute_hrename(command + 8, current_directory);
    }
    else if (starts_with(command, "Hcopy "))
    {
        execute_hcopy(command + 6, current_directory);
    }
    else if (starts_with(command, "Hrun "))
    {
        execute_program(command + 5, current_directory);
    }
    else if (starts_with(command, "Hcat "))
    {
        execute_cat(command + 5, current_directory);
    }
    else if (starts_with(command, "Hls "))
    {
        execute_list(command + 4, current_directory);
    }
    else if (starts_with(command, "Htree "))
    {
        execute_tree(command + 6, current_directory);
    }
    else if (string_equals(command, "Htree"))
    {
        execute_tree(current_directory, current_directory);
    }
    else if (string_equals(command, "Hls"))
    {
        execute_list(current_directory, current_directory);
    }
    else
    {
        write_text("Unknown command. Type help for commands.\r\n");
    }
}

size_t heart_shell_gui_execute(const char* command, char* output,
                               size_t output_capacity)
{
    if (!command || !output || output_capacity == 0)
        return 0;

    output[0] = '\0';
    shell_capture_output = output;
    shell_capture_capacity = output_capacity;
    shell_capture_length = 0;

    if (string_equals(command, "Hdesktop") ||
        string_equals(command, "Hmonitor") ||
        string_equals(command, "Hmouse"))
    {
        write_text("This command is unavailable inside the desktop terminal.\r\n");
    }
    else
    {
        execute_command(command, shell_current_directory,
                        shell_session_username, &shell_cpu_baseline,
                        &shell_have_cpu_baseline);
    }

    shell_capture_output = NULL;
    shell_capture_capacity = 0;
    return shell_capture_length;
}

size_t heart_shell_gui_prompt(char* output, size_t output_capacity)
{
    if (!output || output_capacity == 0)
        return 0;

    size_t length = 0;
    const char* parts[] = {"HeartOS ", shell_session_username, ":",
                           shell_current_directory, "> "};
    for (size_t part = 0; part < sizeof(parts) / sizeof(parts[0]); ++part)
    {
        for (size_t index = 0; parts[part][index] != '\0'; ++index)
        {
            if (length + 1 >= output_capacity)
            {
                output[length] = '\0';
                return length;
            }
            output[length++] = parts[part][index];
        }
    }
    output[length] = '\0';
    return length;
}

__attribute__((noreturn, section(".text.entry"), used)) void _start(void)
{
    char line[LINE_CAPACITY];
    char history[HISTORY_COUNT][HISTORY_LINE_CAPACITY] = {};
    size_t length = 0;
    size_t cursor = 0;
    size_t displayed_length = 0;
    size_t history_count = 0;
    size_t history_position = 0;
    write_text(file_syscall_self_test()
        ? "[INFO] User file syscall self-test passed.\r\n"
        : "[ERROR] User file syscall self-test failed.\r\n");
    write_text(heart_records_syscall_self_test()
        ? "[INFO] User Heart record syscall self-test passed.\r\n"
        : "[ERROR] User Heart record syscall self-test failed.\r\n");
    write_text(load_shell_config(shell_session_username)
        ? "[INFO] Display name loaded from /HSHELL.CFG (not authenticated).\r\n"
        : "[INFO] No valid /HSHELL.CFG; using guest.\r\n");
    write_text("HeartOS user shell ready.\r\n");

    for (;;)
    {
        write_prompt(shell_current_directory, shell_session_username);
        history_position = history_count;
        cursor = 0;
        displayed_length = 0;
        for (;;)
        {
            const uint64_t result = syscall0(SYS_WAIT_CHAR);
            if (result == HEARTOS_KEY_PAGE_UP ||
                result == HEARTOS_KEY_PAGE_DOWN)
            {
                const int64_t delta = result == HEARTOS_KEY_PAGE_UP ? 12 : -12;
                (void)syscall1(HEARTOS_SYSCALL_GUI_SCROLL_CONSOLE,
                               (uint64_t)delta);
                continue;
            }
            if (result == HEARTOS_KEY_UP || result == HEARTOS_KEY_DOWN)
            {
                if (history_count == 0)
                    continue;
                if (result == HEARTOS_KEY_UP)
                {
                    if (history_position == 0 ||
                        history_position >= history_count)
                        history_position = history_count - 1;
                    else
                        --history_position;
                }
                else if (history_position < history_count - 1)
                    ++history_position;
                else
                    history_position = history_count;

                if (history_position == history_count)
                {
                    length = 0;
                }
                else
                {
                    length = string_length(history[history_position]);
                }
                for (size_t index = 0; index < length; ++index)
                    line[index] = history[history_position][index];
                line[length] = '\0';
                cursor = length;
                redraw_input_line(shell_current_directory,
                                  shell_session_username, line,
                                  length, cursor, displayed_length);
                displayed_length = length;
                continue;
            }
            if (result == HEARTOS_KEY_LEFT)
            {
                if (cursor != 0)
                {
                    --cursor;
                    write_text("\b");
                }
                continue;
            }
            if (result == HEARTOS_KEY_RIGHT)
            {
                if (cursor < length)
                {
                    write_bytes(&line[cursor], 1);
                    ++cursor;
                }
                continue;
            }
            if (result > 0xFF)
                continue;

            const char character = (char)result;
            if (character == '\n')
            {
                write_text("\r\n");
                line[length] = '\0';
                if (length != 0 && length < HISTORY_LINE_CAPACITY &&
                    (history_count == 0 ||
                     string_length(history[history_count - 1]) != length ||
                     !strings_equal_n(history[history_count - 1], line,
                                      length)))
                {
                    if (history_count == HISTORY_COUNT)
                    {
                        for (size_t entry = 1; entry < HISTORY_COUNT; ++entry)
                        {
                            for (size_t index = 0;
                                 index < HISTORY_LINE_CAPACITY; ++index)
                                history[entry - 1][index] = history[entry][index];
                        }
                        --history_count;
                    }
                    for (size_t index = 0; index <= length; ++index)
                        history[history_count][index] = line[index];
                    ++history_count;
                }
                execute_command(line, shell_current_directory,
                                shell_session_username, &shell_cpu_baseline,
                                &shell_have_cpu_baseline);
                length = 0;
                cursor = 0;
                displayed_length = 0;
                break;
            }
            if (character == '\b')
            {
                if (cursor != 0)
                {
                    for (size_t index = cursor; index < length; ++index)
                        line[index - 1] = line[index];
                    --length;
                    --cursor;
                    line[length] = '\0';
                    if (cursor == length)
                        write_text("\b \b");
                    else
                        redraw_input_line(shell_current_directory,
                                          shell_session_username,
                                          line, length, cursor,
                                          displayed_length);
                    displayed_length = length;
                }
                continue;
            }
            if (character >= 0x20 && character <= 0x7E &&
                length < LINE_CAPACITY - 1)
            {
                for (size_t index = length; index > cursor; --index)
                    line[index] = line[index - 1];
                line[cursor++] = character;
                ++length;
                line[length] = '\0';
                if (cursor == length)
                    write_bytes(&character, 1);
                else
                    redraw_input_line(shell_current_directory,
                                      shell_session_username, line,
                                      length, cursor, displayed_length);
                displayed_length = length;
            }
        }
    }
}
