#pragma once

/*
 * HeartShell non-secret configuration record (freestanding, header-only).
 *
 * The record holds ONLY the shell display name. It is not an account, a
 * credential, or proof of identity, and it grants no capabilities. Parsing is
 * strict so a corrupt or hand-edited file is rejected and defaults are used.
 *
 * Format (exactly, LF line endings, no trailing data):
 *   HSHELL1\n
 *   name=<1..15 of [A-Za-z0-9_-]>\n
 */

#include <stddef.h>

#define HEART_SHELL_CONFIG_PATH "/HSHELL.CFG"
#define HEART_SHELL_CONFIG_NAME_CAPACITY 16
#define HEART_SHELL_CONFIG_MAX_SIZE 64

static inline size_t heart_shell_config_length(const char* text)
{
    size_t length = 0;
    while (text[length] != '\0')
        ++length;
    return length;
}

static inline int heart_shell_config_name_valid(const char* name)
{
    if (!name)
        return 0;
    size_t length = 0;
    for (; name[length] != '\0'; ++length)
    {
        if (length >= HEART_SHELL_CONFIG_NAME_CAPACITY - 1)
            return 0;
        const char c = name[length];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return length != 0;
}

/* Returns bytes written (no NUL counted), or 0 on invalid name/small buffer. */
static inline size_t heart_shell_config_serialize(const char* name, char* out,
                                                  size_t capacity)
{
    static const char header[] = "HSHELL1\nname=";
    if (!out || !heart_shell_config_name_valid(name))
        return 0;
    const size_t header_length = sizeof(header) - 1;
    const size_t name_length = heart_shell_config_length(name);
    const size_t total = header_length + name_length + 1;
    if (capacity < total)
        return 0;
    size_t at = 0;
    for (size_t i = 0; i < header_length; ++i)
        out[at++] = header[i];
    for (size_t i = 0; i < name_length; ++i)
        out[at++] = name[i];
    out[at++] = '\n';
    return at;
}

/* Returns 1 and fills name_out (>= NAME_CAPACITY bytes) only for a valid record. */
static inline int heart_shell_config_parse(const char* data, size_t length,
                                           char* name_out)
{
    static const char header[] = "HSHELL1\nname=";
    const size_t header_length = sizeof(header) - 1;
    if (!data || !name_out || length > HEART_SHELL_CONFIG_MAX_SIZE ||
        length < header_length + 2)
        return 0;
    for (size_t i = 0; i < header_length; ++i)
        if (data[i] != header[i])
            return 0;
    if (data[length - 1] != '\n')
        return 0;
    const size_t name_length = length - header_length - 1;
    if (name_length == 0 || name_length >= HEART_SHELL_CONFIG_NAME_CAPACITY)
        return 0;
    char candidate[HEART_SHELL_CONFIG_NAME_CAPACITY];
    for (size_t i = 0; i < name_length; ++i)
    {
        if (data[header_length + i] == '\0')
            return 0; /* embedded NUL would truncate validation */
        candidate[i] = data[header_length + i];
    }
    candidate[name_length] = '\0';
    if (!heart_shell_config_name_valid(candidate))
        return 0;
    for (size_t i = 0; i <= name_length; ++i)
        name_out[i] = candidate[i];
    return 1;
}
