#include <stdio.h>
#include <string.h>

#define _start heartos_shell_entry
#include "../user/shell/main.c"
#undef _start

/* Like the other shell host tests, this includes the shell translation unit
 * without linking the interactive GUI applications. */
void heart_monitor_run(void) {}
void heart_desktop_run(void) {}

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

static HeartOSTelemetrySnapshot script[8];
static uint64_t script_result[8];
static unsigned script_count, script_next, hook_calls;

static uint64_t scripted_hook(HeartOSTelemetrySnapshot* out)
{
    ++hook_calls;
    if (script_next >= script_count)
        return (uint64_t)-1;
    const unsigned i = script_next++;
    if (script_result[i] == 0)
        *out = script[i];
    return script_result[i];
}

static HeartOSTelemetrySnapshot snap(uint64_t pit, uint64_t idle, uint64_t kernel,
                                     uint64_t process, uint64_t free_pages,
                                     uint64_t total, uint64_t procs,
                                     uint32_t state)
{
    HeartOSTelemetrySnapshot s;
    memset(&s, 0, sizeof(s));
    s.version = HEARTOS_TELEMETRY_VERSION;
    s.size = sizeof(s);
    s.pit_ticks = pit; s.idle_ticks = idle; s.kernel_ticks = kernel;
    s.process_ticks = process; s.free_pages = free_pages;
    s.total_pages = total; s.active_processes = procs; s.system_state = state;
    return s;
}

static void reset(void)
{
    script_count = script_next = hook_calls = 0;
    shell_hai_have_baseline = 0;
    memset(&shell_hai_baseline, 0, sizeof(shell_hai_baseline));
}

static void push(HeartOSTelemetrySnapshot s, uint64_t result)
{
    script[script_count] = s;
    script_result[script_count++] = result;
}

static char out[4096];
static size_t run(const char* command)
{
    return heart_shell_gui_execute(command, out, sizeof(out));
}

static int has(const char* text) { return strstr(out, text) != NULL; }

/* No class label may ever follow "classification: " for live telemetry. */
static int never_classified(void)
{
    return !has("classification: NORMAL") && !has("classification: HIGH_LOAD") &&
           !has("classification: MEMORY_PRESSURE") &&
           !has("classification: ANOMALY") && !has("classification: CRITICAL") &&
           !has("probability") && !has("confidence");
}

int main(void)
{
    heartos_shell_test_telemetry_hook = scripted_hook;

    /* First call: derived memory/process values, CPU honestly unavailable. */
    reset();
    push(snap(100, 50, 10, 40, 800, 1000, 2, HEARTOS_STATE_NORMAL), 0);
    CHECK(run("hai") > 0);
    CHECK(hook_calls == 1);
    CHECK(has("HeartAI advisory") && has("NOT validated") && has("read-only"));
    CHECK(has("cpu_load: unavailable (no baseline"));
    CHECK(has("memory_pressure: 200/1000"));
    CHECK(has("process_load: 250/1000"));
    CHECK(has("io_load: unavailable") && has("temperature_pressure: unavailable") &&
          has("security_threat: unavailable"));
    CHECK(has("classification: unavailable") && has("none were guessed"));
    CHECK(has("Advisory only") && never_classified());
    CHECK(strlen(out) < HEARTAI_SHELL_REPORT_CAPACITY);
    CHECK(shell_hai_have_baseline == 1);

    /* Second call uses the hai baseline; still no classification. */
    push(snap(200, 100, 30, 70, 250, 1000, 4, HEARTOS_STATE_NORMAL), 0);
    CHECK(run("hai") > 0);
    CHECK(has("cpu_load: 500/1000") && has("memory_pressure: 750/1000"));
    CHECK(has("process_load: 500/1000"));
    CHECK(has("classification: unavailable") && never_classified());

    /* Counter reset: CPU unavailable, then the new baseline is used. */
    push(snap(50, 10, 1, 1, 800, 1000, 1, HEARTOS_STATE_NORMAL), 0);
    CHECK(run("hai") > 0 && has("cpu_load: unavailable (counters reset"));
    push(snap(150, 60, 21, 31, 800, 1000, 1, HEARTOS_STATE_NORMAL), 0);
    CHECK(run("hai") > 0 && has("cpu_load: 500/1000"));   /* (20+30)/(50+20+30) */

    /* PROTECT is shown as context only and never becomes an input. */
    push(snap(250, 110, 31, 71, 800, 1000, 1, HEARTOS_STATE_PROTECT), 0);
    CHECK(run("hai") > 0 && has("PROTECT") && has("context only"));
    CHECK(has("security_threat: unavailable") && never_classified());

    /* hai must not touch status' baseline state. */
    CHECK(shell_have_cpu_baseline == 0);

    /* Invalid snapshot: no features, baseline unchanged. */
    reset();
    HeartOSTelemetrySnapshot bad = snap(100, 50, 10, 40, 800, 1000, 2, HEARTOS_STATE_NORMAL);
    bad.version = HEARTOS_TELEMETRY_VERSION + 1;
    push(bad, 0);
    CHECK(run("hai") > 0 && has("failed validation") && has("no features were derived"));
    CHECK(!has("memory_pressure") && !has("cpu_load") && !has("classification"));
    CHECK(shell_hai_have_baseline == 0);
    bad = snap(100, 50, 10, 40, 1001, 1000, 2, HEARTOS_STATE_NORMAL);   /* free > total */
    push(bad, 0);
    CHECK(run("hai") > 0 && has("failed validation") && shell_hai_have_baseline == 0);

    /* A rejected snapshot after a good one leaves the good baseline intact. */
    push(snap(100, 50, 10, 40, 800, 1000, 2, HEARTOS_STATE_NORMAL), 0);
    CHECK(run("hai") > 0 && shell_hai_have_baseline == 1);
    push(bad, 0);
    run("hai");
    CHECK(shell_hai_baseline.pit_ticks == 100);
    push(snap(200, 100, 30, 70, 250, 1000, 4, HEARTOS_STATE_NORMAL), 0);
    CHECK(run("hai") > 0 && has("cpu_load: 500/1000"));

    /* Syscall failure: nothing is reported or invented. */
    reset();
    push(snap(100, 50, 10, 40, 800, 1000, 2, HEARTOS_STATE_NORMAL), (uint64_t)-14);
    CHECK(run("hai") > 0 && has("could not be read"));
    CHECK(!has("memory_pressure") && !has("classification: ") && shell_hai_have_baseline == 0);

    /* Arguments are rejected before any telemetry read. */
    reset();
    CHECK(run("hai now") > 0 && has("Usage: hai") && hook_calls == 0);
    CHECK(run("hai ") > 0 && has("Usage: hai") && hook_calls == 0);

    /* Unhooked host build fails closed rather than executing int 0x80. */
    reset();
    heartos_shell_test_telemetry_hook = NULL;
    CHECK(run("hai") > 0 && has("could not be read"));
    heartos_shell_test_telemetry_hook = scripted_hook;

    /* help advertises the command; other commands are unaffected. */
    CHECK(run("help") > 0 && has(", hai,"));
    CHECK(run("Hpwd") > 0 && has("/"));
    CHECK(run("echo hello") > 0 && has("hello"));

    /* A small capture buffer is truncated safely and stays NUL-terminated. */
    reset();
    push(snap(100, 50, 10, 40, 800, 1000, 2, HEARTOS_STATE_NORMAL), 0);
    char tiny[64];
    memset(tiny, 'x', sizeof(tiny));
    const size_t n = heart_shell_gui_execute("hai", tiny, sizeof(tiny));
    CHECK(n < sizeof(tiny) && tiny[n] == '\0' && strstr(tiny, "HeartAI advisory"));

    if (failures) { printf("shell_hai tests FAILED (%d)\n", failures); return 1; }
    puts("PASS: shell hai command (read-only, advisory, fails closed)");
    return 0;
}
