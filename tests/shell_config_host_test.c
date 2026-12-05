#include <stdio.h>
#include <string.h>
#include "shell_config.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

int main(void)
{
    char buf[HEART_SHELL_CONFIG_MAX_SIZE], name[HEART_SHELL_CONFIG_NAME_CAPACITY];

    CHECK(heart_shell_config_name_valid("guest"));
    CHECK(heart_shell_config_name_valid("A_b-9"));
    CHECK(heart_shell_config_name_valid("123456789012345"));      /* 15 */
    CHECK(!heart_shell_config_name_valid("1234567890123456"));    /* 16 */
    CHECK(!heart_shell_config_name_valid(""));
    CHECK(!heart_shell_config_name_valid("a b"));
    CHECK(!heart_shell_config_name_valid("a\nb"));
    CHECK(!heart_shell_config_name_valid("a=b"));
    CHECK(!heart_shell_config_name_valid(NULL));

    size_t n = heart_shell_config_serialize("alice", buf, sizeof(buf));
    CHECK(n == strlen("HSHELL1\nname=alice\n"));
    CHECK(memcmp(buf, "HSHELL1\nname=alice\n", n) == 0);
    CHECK(heart_shell_config_parse(buf, n, name) && strcmp(name, "alice") == 0);

    CHECK(heart_shell_config_serialize("bad name", buf, sizeof(buf)) == 0);
    CHECK(heart_shell_config_serialize("alice", buf, 5) == 0);
    CHECK(heart_shell_config_serialize("alice", buf, n - 1) == 0);
    CHECK(heart_shell_config_serialize("alice", buf, n) == n);

    /* longest name round-trips */
    n = heart_shell_config_serialize("123456789012345", buf, sizeof(buf));
    CHECK(n != 0 && n <= HEART_SHELL_CONFIG_MAX_SIZE);
    CHECK(heart_shell_config_parse(buf, n, name) && strcmp(name, "123456789012345") == 0);

    /* strict rejection; output untouched on failure */
    strcpy(name, "keep");
    #define REJECT(s) CHECK(!heart_shell_config_parse(s, sizeof(s) - 1, name) && strcmp(name, "keep") == 0)
    REJECT("");
    REJECT("HSHELL1\nname=\n");
    REJECT("HSHELL1\nname=alice");              /* no trailing LF */
    REJECT("HSHELL1\nname=alice\n\n");          /* extra data */
    REJECT("HSHELL1\nname=alice\nx=1\n");
    REJECT("HSHELL1\r\nname=alice\r\n");
    REJECT("HSHELL2\nname=alice\n");
    REJECT("hshell1\nname=alice\n");
    REJECT("HSHELL1\nname=a b\n");
    REJECT("HSHELL1\nname=1234567890123456\n");
    REJECT("HSHELL1\nuser=alice\n");
    REJECT("HSHELL1\nname=al\0ce\n");
    CHECK(!heart_shell_config_parse(NULL, 5, name));
    CHECK(!heart_shell_config_parse("x", 1, NULL));
    {   /* oversized input */
        char big[HEART_SHELL_CONFIG_MAX_SIZE + 8];
        memset(big, 'a', sizeof(big));
        CHECK(!heart_shell_config_parse(big, sizeof(big), name));
    }
    /* must not contain secrets/credential fields */
    n = heart_shell_config_serialize("alice", buf, sizeof(buf));
    buf[n] = 0;
    CHECK(!strstr(buf, "pass") && !strstr(buf, "hash") && !strstr(buf, "cap"));

    printf(failures ? "shell_config tests FAILED (%d)\n" : "shell_config tests passed\n", failures);
    return failures != 0;
}
