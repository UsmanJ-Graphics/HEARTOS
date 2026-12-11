/* Host test for user/shell/cpu_sample.h (standard library only).
 * Tests the pure snapshot-delta/percentage helper. It does not run the shell,
 * the kernel accounting, or the GET_TELEMETRY syscall. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../user/shell/cpu_sample.h"

static int failures;
#define CHECK(condition) \
    do { if (!(condition)) { \
        printf("FAIL (line %d): %s\n", __LINE__, #condition); ++failures; } } while (0)

static HeartOSTelemetrySnapshot make(uint64_t pit, uint64_t idle,
                                     uint64_t kernel, uint64_t process)
{
    HeartOSTelemetrySnapshot s;
    memset(&s, 0, sizeof(s));
    s.version = HEARTOS_TELEMETRY_VERSION;
    s.size = sizeof(s);
    s.pit_ticks = pit;
    s.idle_ticks = idle;
    s.kernel_ticks = kernel;
    s.process_ticks = process;
    s.free_pages = 100;
    s.total_pages = 200;
    s.active_processes = 1;
    s.system_state = HEARTOS_STATE_NORMAL;
    return s;
}

static HeartOSCpuSampleStatus run(const HeartOSTelemetrySnapshot* previous,
                                  const HeartOSTelemetrySnapshot* current,
                                  HeartOSCpuSample* sample)
{
    memset(sample, 0xAB, sizeof(*sample));
    return heartos_cpu_sample_compute(previous, current, sample);
}

static unsigned __int128 mul_ref(uint64_t a, uint64_t b)
{
    return (unsigned __int128)a * b;
}

int main(void)
{
    HeartOSCpuSample sample;
    const HeartOSTelemetrySnapshot base = make(1000, 500, 100, 200);

    /* No baseline. */
    HeartOSTelemetrySnapshot now = make(1100, 560, 110, 230);
    CHECK(run(NULL, &now, &sample) == HEARTOS_CPU_SAMPLE_NO_BASELINE);

    /* Valid sample: deltas idle=60 kernel=10 process=30 -> 60/10/30. */
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.elapsed_ticks == 100);
    CHECK(sample.idle_percent == 60 && sample.kernel_percent == 10 &&
          sample.process_percent == 30);

    /* Pure-idle, pure-kernel, pure-process samples. */
    now = make(1100, 600, 100, 200);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.idle_percent == 100 && sample.kernel_percent == 0 &&
          sample.process_percent == 0);
    now = make(1100, 500, 200, 200);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.kernel_percent == 100 && sample.idle_percent == 0);
    now = make(1100, 500, 100, 300);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.process_percent == 100);

    /* Documented rounding: floor, so 1/3 each is 33/33/33 (sum 99). */
    now = make(1003, 501, 101, 201);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.idle_percent == 33 && sample.kernel_percent == 33 &&
          sample.process_percent == 33);
    /* 2 of 4 is exactly 50; 1 of 4 is exactly 25. */
    now = make(1003, 502, 101, 201);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.idle_percent == 50 && sample.kernel_percent == 25 &&
          sample.process_percent == 25);
    /* 2 of 3 is 66, never rounded up to 67. */
    now = make(1003, 501, 102, 200);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.idle_percent == 33 && sample.kernel_percent == 66 &&
          sample.process_percent == 0);
    now = make(1003, 502, 100, 201);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.idle_percent == 66 && sample.process_percent == 33);

    /* No new samples: zero PIT delta, or zero context delta. */
    now = base;
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES);
    now = make(1100, 500, 100, 200);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES);
    now = make(1000, 510, 100, 200);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES);

    /* Counter reset: any one counter going backwards. */
    now = make(999, 600, 200, 300);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_COUNTER_RESET);
    now = make(2000, 499, 200, 300);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_COUNTER_RESET);
    now = make(2000, 600, 99, 300);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_COUNTER_RESET);
    now = make(2000, 600, 200, 199);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_COUNTER_RESET);
    now = make(5, 1, 1, 1);
    CHECK(run(&base, &now, &sample) == HEARTOS_CPU_SAMPLE_COUNTER_RESET);

    /* Malformed current snapshots: no percentages, sample untouched. */
    HeartOSTelemetrySnapshot bad;
    for (int variant = 0; variant < 9; ++variant)
    {
        bad = make(1100, 560, 110, 230);
        switch (variant)
        {
        case 0: bad.version = HEARTOS_TELEMETRY_VERSION - 1; break;
        case 1: bad.version = HEARTOS_TELEMETRY_VERSION + 1; break;
        case 2: bad.size = sizeof(bad) - 8; break;
        case 3: bad.size = sizeof(bad) + 8; break;
        case 4: bad.system_state = HEARTOS_STATE_RECOVERY + 1; break;
        case 5: bad.system_state = 0xFFFFFFFFu; break;
        case 6: bad.free_pages = bad.total_pages + 1; break;
        case 7: bad.total_pages = UINT64_MAX / 4096u + 1;
                bad.free_pages = 0; break;
        case 8: bad.free_pages = UINT64_MAX; bad.total_pages = UINT64_MAX; break;
        }
        CHECK(!heartos_telemetry_snapshot_valid(&bad));
        CHECK(run(&base, &bad, &sample) == HEARTOS_CPU_SAMPLE_MALFORMED);
        CHECK(sample.idle_percent == 0xAB && sample.elapsed_ticks ==
              0xABABABABABABABABull);
        /* Malformed wins even without a baseline or on a reset. */
        CHECK(run(NULL, &bad, &sample) == HEARTOS_CPU_SAMPLE_MALFORMED);
    }
    CHECK(heartos_cpu_sample_compute(&base, NULL, &sample) ==
          HEARTOS_CPU_SAMPLE_MALFORMED);
    CHECK(!heartos_telemetry_snapshot_valid(NULL));

    /* Valid boundaries: all four states, free == total, largest page count. */
    for (uint32_t state = 0; state <= HEARTOS_STATE_RECOVERY; ++state)
    {
        HeartOSTelemetrySnapshot ok = make(1, 0, 0, 0);
        ok.system_state = state;
        CHECK(heartos_telemetry_snapshot_valid(&ok));
    }
    now = make(1, 0, 0, 0);
    now.free_pages = now.total_pages = UINT64_MAX / 4096u;
    CHECK(heartos_telemetry_snapshot_valid(&now));
    now.free_pages = now.total_pages = 0;
    CHECK(heartos_telemetry_snapshot_valid(&now));

    /* An invalid stored baseline is treated as no baseline. */
    bad = base;
    bad.version = 0;
    now = make(1100, 560, 110, 230);
    CHECK(run(&bad, &now, &sample) == HEARTOS_CPU_SAMPLE_NO_BASELINE);

    /* Full-width counters: deltas whose sum exceeds 2^64 stay exact. */
    HeartOSTelemetrySnapshot zero = make(0, 0, 0, 0);
    now = make(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX);
    CHECK(run(&zero, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.elapsed_ticks == UINT64_MAX);
    CHECK(sample.idle_percent == 33 && sample.kernel_percent == 33 &&
          sample.process_percent == 33);
    now = make(UINT64_MAX, UINT64_MAX, 0, 0);
    CHECK(run(&zero, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.idle_percent == 100 && sample.kernel_percent == 0);
    now = make(UINT64_MAX, 0, 0, 1);
    CHECK(run(&zero, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.process_percent == 100);
    /* Near-max baseline with a small real delta must not wrap. */
    const HeartOSTelemetrySnapshot high =
        make(UINT64_MAX - 10, UINT64_MAX - 9, UINT64_MAX - 8, UINT64_MAX - 7);
    now = make(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX);
    CHECK(run(&high, &now, &sample) == HEARTOS_CPU_SAMPLE_VALID);
    CHECK(sample.elapsed_ticks == 10);
    CHECK(sample.idle_percent == 9 * 100 / 24 &&
          sample.kernel_percent == 8 * 100 / 24 &&
          sample.process_percent == 7 * 100 / 24);
    /* Near-max counters moving backwards by one are a reset, not a wrap. */
    now = make(UINT64_MAX - 11, UINT64_MAX, UINT64_MAX, UINT64_MAX);
    CHECK(run(&high, &now, &sample) == HEARTOS_CPU_SAMPLE_COUNTER_RESET);

    /* 128-bit primitive and exactness against a 128-bit reference. */
    const uint64_t edge[] = {0, 1, 2, 99, 100, 101, 0xFFFFFFFFull,
                             0x100000000ull, 0x1FFFFFFFFull,
                             UINT64_MAX / 100, UINT64_MAX / 100 + 1,
                             UINT64_MAX / 3, UINT64_MAX - 1, UINT64_MAX};
    const size_t edges = sizeof(edge) / sizeof(edge[0]);
    for (size_t i = 0; i < edges; ++i)
        for (size_t j = 0; j < edges; ++j)
        {
            const HeartOSCpuU128 product = heartos_cpu_mul64(edge[i], edge[j]);
            const unsigned __int128 reference = mul_ref(edge[i], edge[j]);
            CHECK(product.low == (uint64_t)reference &&
                  product.high == (uint64_t)(reference >> 64));
        }

    uint64_t seed = 0x1234567890ABCDEFull;
#define NEXT() (seed = seed * 6364136223846793005ull + 1442695040888963407ull)
    for (int round = 0; round < 20000; ++round)
    {
        uint64_t d[3];
        for (int k = 0; k < 3; ++k)
        {
            const uint64_t r = NEXT();
            const unsigned shift = (unsigned)((NEXT() >> 58) & 63);
            d[k] = (round % 7 == 0) ? edge[(r >> 20) % edges] : (r >> shift);
        }
        HeartOSTelemetrySnapshot p = make(10, 5, 5, 5), c;
        c = make(p.pit_ticks + 1 + (NEXT() & 0xFFFF), p.idle_ticks + d[0],
                 p.kernel_ticks + d[1], p.process_ticks + d[2]);
        if (c.idle_ticks < p.idle_ticks || c.kernel_ticks < p.kernel_ticks ||
            c.process_ticks < p.process_ticks)
            continue; /* the addition wrapped: not a valid pair for this check */
        const unsigned __int128 total = (unsigned __int128)d[0] + d[1] + d[2];
        const HeartOSCpuSampleStatus st = run(&p, &c, &sample);
        if (total == 0)
        {
            CHECK(st == HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES);
            continue;
        }
        CHECK(st == HEARTOS_CPU_SAMPLE_VALID);
        /* Reference floor(100*x/total) using 128-bit integers. */
        const unsigned __int128 hundred_idle = (unsigned __int128)d[0] * 100;
        const unsigned __int128 hundred_kernel = (unsigned __int128)d[1] * 100;
        const unsigned __int128 hundred_process = (unsigned __int128)d[2] * 100;
        CHECK(sample.idle_percent == (uint8_t)(hundred_idle / total));
        CHECK(sample.kernel_percent == (uint8_t)(hundred_kernel / total));
        CHECK(sample.process_percent == (uint8_t)(hundred_process / total));
        CHECK(sample.idle_percent + sample.kernel_percent +
              sample.process_percent <= 100);
        CHECK(sample.idle_percent + sample.kernel_percent +
              sample.process_percent >= 98);
    }

    if (failures)
    {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("PASS: CPU sample helper (host test; does not run the shell or kernel)\n");
    return 0;
}
