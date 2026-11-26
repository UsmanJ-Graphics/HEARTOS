#include <stddef.h>
#include <stdint.h>
#include "../../include/heartos_ipc.h"
#include "../../include/heartos_syscall.h"

enum
{
    SYS_GET_TICKS = HEARTOS_SYSCALL_GET_TICKS,
    SYS_WRITE = HEARTOS_SYSCALL_WRITE,
    SYS_READ_CHAR = HEARTOS_SYSCALL_READ_CHAR,
    SYS_GET_FREE_PAGES = HEARTOS_SYSCALL_GET_FREE_PAGES,
    SYS_SEND_MESSAGE = HEARTOS_SYSCALL_SEND_MESSAGE,
    SYS_RECEIVE_MESSAGE = HEARTOS_SYSCALL_RECEIVE_MESSAGE,
    LINE_CAPACITY = 128
};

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

static void write_bytes(const char* text, size_t length)
{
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

static void write_text(const char* text)
{
    write_bytes(text, string_length(text));
}

static int string_equals(const char* left, const char* right)
{
    while (*left != '\0' && *right != '\0' && *left == *right)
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
        if (*text != *prefix)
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

static void execute_command(const char* command)
{
    if (command[0] == '\0')
        return;

    if (string_equals(command, "help"))
    {
        write_text("Commands: help, ticks, mem, echo text\r\n");
    }
    else if (string_equals(command, "ticks"))
    {
        write_text("PIT ticks: ");
        write_hex(syscall0(SYS_GET_TICKS));
        write_text("\r\n");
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
    else
    {
        write_text("Unknown command. Type help for commands.\r\n");
    }
}

__attribute__((noreturn, section(".text.entry"), used)) void _start(void)
{
    char line[LINE_CAPACITY];
    size_t length = 0;
    write_text("HeartOS user shell ready.\r\n");

    for (;;)
    {
        write_text("HeartOS> ");
        for (;;)
        {
            const uint64_t result = syscall0(SYS_READ_CHAR);
            if (result == (uint64_t)-11)
            {
                __asm__ __volatile__("pause");
                continue;
            }
            if (result > 0xFF)
                continue;

            const char character = (char)result;
            if (character == '\n')
            {
                write_text("\r\n");
                line[length] = '\0';
                execute_command(line);
                length = 0;
                break;
            }
            if (character == '\b')
            {
                if (length != 0)
                {
                    --length;
                    write_text("\b \b");
                }
                continue;
            }
            if (character >= 0x20 && character <= 0x7E &&
                length < LINE_CAPACITY - 1)
            {
                line[length++] = character;
                write_bytes(&character, 1);
            }
        }
    }
}
