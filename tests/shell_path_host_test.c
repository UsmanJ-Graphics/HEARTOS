#include <stdio.h>
#include <string.h>

#define _start heartos_shell_entry
#include "../user/shell/main.c"
#undef _start

/* The path tests include the shell translation unit, but do not link the
 * interactive GUI applications. These entry points are only exercised by
 * shell commands that are outside this host test's scope. */
void heart_monitor_run(void) {}
void heart_desktop_run(void) {}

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
    char diagnostic[256] = {};
    shell_capture_output = diagnostic;
    shell_capture_capacity = sizeof(diagnostic);
    shell_capture_length = 0;
    if (!file_self_test_result("seek", 0, 0) || diagnostic[0] ||
        file_self_test_result("null read", (uint64_t)-9, (uint64_t)-14) ||
        strcmp(diagnostic, "[ERROR] File self-test null read: "
               "actual=0xFFFFFFFFFFFFFFF7 expected=0xFFFFFFFFFFFFFFF2\r\n"))
        return 1;
    shell_capture_output = NULL;
    shell_capture_capacity = 0;
    shell_capture_length = 0;

    char username[USERNAME_CAPACITY] = "guest";
    if (!set_shell_username(username, "usman") ||
        strcmp(username, "usman") != 0 ||
        set_shell_username(username, "bad name") ||
        strcmp(username, "usman") != 0 ||
        set_shell_username(username, "0123456789abcdef") ||
        strcmp(username, "usman") != 0 ||
        !set_shell_username(username, "guest") ||
        strcmp(username, "guest") != 0)
    {
        fputs("FAIL: shell identity validation or update\n", stderr);
        return 1;
    }

    char current_directory[PATH_CAPACITY] = "/";
    char program_path[PATH_CAPACITY];
    char program_arguments[PROGRAM_ARGUMENT_CAPACITY];
    if (!prepare_program_invocation(
            "HELLO.ELF alpha \"two words\"", current_directory,
            program_path, program_arguments) ||
        strcmp(program_path, "/HELLO.ELF") != 0 ||
        strcmp(program_arguments, "alpha \"two words\"") != 0 ||
        !prepare_program_invocation(
            "\"DOCS/My App.ELF\" alpha", current_directory,
            program_path, program_arguments) ||
        strcmp(program_path, "/DOCS/My App.ELF") != 0 ||
        strcmp(program_arguments, "alpha") != 0 ||
        prepare_program_invocation("\"unterminated.ELF", current_directory,
                                  program_path, program_arguments))
    {
        fputs("FAIL: Hrun path/argument parsing\n", stderr);
        return 1;
    }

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

    char tree_path[PATH_CAPACITY];
    int is_directory = 0;
    if (!make_tree_entry_path("/", "DOCS/", tree_path, &is_directory) ||
        strcmp(tree_path, "/DOCS") != 0 || !is_directory ||
        !make_tree_entry_path("/DOCS", "Long Notes File.txt", tree_path,
                              &is_directory) ||
        strcmp(tree_path, "/DOCS/Long Notes File.txt") != 0 ||
        is_directory ||
        !make_tree_entry_path("/DOCS", "NESTED/", tree_path,
                              &is_directory) ||
        strcmp(tree_path, "/DOCS/NESTED") != 0 || !is_directory)
    {
        fputs("FAIL: Htree entry path or directory handling\n", stderr);
        return 1;
    }
    if (make_tree_entry_path("/DOCS", "a name much longer than the path limit/",
                             tree_path, &is_directory))
    {
        fputs("FAIL: Htree accepted an oversized child path\n", stderr);
        return 1;
    }

    strcpy(current_directory, "/123456789012345678901234567890");
    char too_long[PATH_CAPACITY];
    if (make_path("X", 1, current_directory, too_long))
    {
        fputs("FAIL: accepted a path beyond the shell limit\n", stderr);
        return 1;
    }

    puts("PASS: shell identity, Hrun argument parsing, path normalization, and Htree validation");
    return 0;
}
