#include <stdio.h>
#include <string.h>

#define _start heartos_shell_entry
#include "../user/shell/main.c"
#undef _start

static int expect_path(const char* input, const char* current_directory,
                       const char* expected)
{
    char actual[PATH_CAPACITY];
    if (!make_path(input, string_length(input), current_directory, actual) ||
        strcmp(actual, expected) != 0)
    {
        fprintf(stderr, "FAIL: path '%s' did not resolve to '%s'\n",
                input, expected);
        return 0;
    }
    return 1;
}

int main(void)
{
    char current_directory[PATH_CAPACITY] = "/";
    if (!expect_path("DOCS", current_directory, "/DOCS") ||
        !expect_path("/DOCS", current_directory, "/DOCS"))
        return 1;

    strcpy(current_directory, "/DOCS");
    if (!expect_path("Long Notes File.txt", current_directory,
                     "/DOCS/Long Notes File.txt") ||
        !expect_path("../README.TXT", current_directory, "/README.TXT") ||
        !expect_path("nested/../README.TXT", current_directory,
                     "/DOCS/README.TXT") ||
        !expect_path("/DOCS/../HELLO.TXT", current_directory,
                     "/HELLO.TXT") ||
        !expect_path("./README.TXT", current_directory,
                     "/DOCS/README.TXT"))
        return 1;

    strcpy(current_directory, "/123456789012345678901234567890");
    char too_long[PATH_CAPACITY];
    if (make_path("X", 1, current_directory, too_long))
    {
        fputs("FAIL: accepted a path beyond the shell limit\n", stderr);
        return 1;
    }

    puts("PASS: shell current-directory and relative-path normalization");
    return 0;
}
