#pragma once

/* Pure helpers for the shell's `status` CPU sample estimate.
 *
 * Header-only and freestanding: stdint only, no libc, no 128-bit compiler
 * types (those would need libgcc helpers the user image does not link).
 *
 * The counters are coarse 100 Hz PIT scheduler-context samples, NOT precise
 * CPU utilization. Each percentage is floor(100 * component / sampled), where
 * sampled = idle + kernel + process deltas. Rounding therefore always goes
 * down and the three percentages add up to 98-100, not necessarily 100.
 * The percentage maths is exact for every 64-bit delta (no overflow, no
 * scaling loss), so no arithmetic-range error result exists.
 *
 * No relation between the PIT delta and the context deltas is enforced: the
 * accounting code increments one context counter per recorded tick, but the
 * snapshot does not guarantee both counters started or reset together.
 */

#include <stdint.h>
#include "../../include/heartos_telemetry.h"

typedef enum
{
    HEARTOS_CPU_SAMPLE_NO_BASELINE = 0,   /* nothing to compare against yet */
    HEARTOS_CPU_SAMPLE_VALID,             /* percentages in the output */
    HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES,    /* zero PIT delta or zero context delta */
    HEARTOS_CPU_SAMPLE_COUNTER_RESET,     /* a counter went backwards */
    HEARTOS_CPU_SAMPLE_MALFORMED          /* current snapshot failed validation */
} HeartOSCpuSampleStatus;

typedef struct
{
    uint64_t elapsed_ticks;
    uint8_t idle_percent;
    uint8_t kernel_percent;
    uint8_t process_percent;
} HeartOSCpuSample;

/* Version, exact size, known state, and page-count sanity. Reserved is not
 * checked. free_pages and total_pages are bounded so that pages * 4096 (as
 * printed by `status`) cannot overflow. */
static inline int heartos_telemetry_snapshot_valid(
    const HeartOSTelemetrySnapshot* snapshot)
{
    if (!snapshot || snapshot->version != HEARTOS_TELEMETRY_VERSION ||
        snapshot->size != sizeof(*snapshot) ||
        snapshot->system_state > HEARTOS_STATE_RECOVERY)
        return 0;
    return snapshot->total_pages <= UINT64_MAX / 4096u &&
           snapshot->free_pages <= snapshot->total_pages;
}

typedef struct
{
    uint64_t high;
    uint64_t low;
} HeartOSCpuU128;

static inline HeartOSCpuU128 heartos_cpu_mul64(uint64_t a, uint64_t b)
{
    const uint64_t a_low = a & 0xFFFFFFFFu, a_high = a >> 32;
    const uint64_t b_low = b & 0xFFFFFFFFu, b_high = b >> 32;
    const uint64_t low_low = a_low * b_low;
    const uint64_t cross_1 = a_high * b_low + (low_low >> 32);
    const uint64_t cross_2 = a_low * b_high + (cross_1 & 0xFFFFFFFFu);
    HeartOSCpuU128 result;
    result.low = (cross_2 << 32) | (low_low & 0xFFFFFFFFu);
    result.high = a_high * b_high + (cross_1 >> 32) + (cross_2 >> 32);
    return result;
}

static inline HeartOSCpuU128 heartos_cpu_add64(HeartOSCpuU128 value,
                                              uint64_t addend)
{
    value.low += addend;
    if (value.low < addend)
        ++value.high;
    return value;
}

/* value * multiplier for a value below 2^66 and multiplier <= 100. */
static inline HeartOSCpuU128 heartos_cpu_mul_small(HeartOSCpuU128 value,
                                                  uint64_t multiplier)
{
    HeartOSCpuU128 result = heartos_cpu_mul64(value.low, multiplier);
    result.high += value.high * multiplier;
    return result;
}

static inline int heartos_cpu_le(HeartOSCpuU128 a, HeartOSCpuU128 b)
{
    return a.high < b.high || (a.high == b.high && a.low <= b.low);
}

/* floor(100 * part / total_sum) for part <= total_sum, total_sum > 0. */
static inline uint8_t heartos_cpu_percent(uint64_t part,
                                          HeartOSCpuU128 total_sum)
{
    const HeartOSCpuU128 scaled = heartos_cpu_mul64(part, 100u);
    unsigned int low = 0, high = 100;
    while (low < high)
    {
        const unsigned int middle = (low + high + 1u) / 2u;
        if (heartos_cpu_le(heartos_cpu_mul_small(total_sum, middle), scaled))
            low = middle;
        else
            high = middle - 1u;
    }
    return (uint8_t)low;
}

/* Compare two snapshots. `previous` may be NULL (no baseline). A malformed
 * `current` yields MALFORMED and `*sample` is untouched; callers must not
 * keep such a snapshot as the next baseline. An invalid `previous` is treated
 * as no baseline. For COUNTER_RESET the caller should adopt `current` as the
 * new baseline. `*sample` is written only for VALID. */
static inline HeartOSCpuSampleStatus heartos_cpu_sample_compute(
    const HeartOSTelemetrySnapshot* previous,
    const HeartOSTelemetrySnapshot* current, HeartOSCpuSample* sample)
{
    if (!heartos_telemetry_snapshot_valid(current))
        return HEARTOS_CPU_SAMPLE_MALFORMED;
    if (!previous || !heartos_telemetry_snapshot_valid(previous))
        return HEARTOS_CPU_SAMPLE_NO_BASELINE;
    if (current->pit_ticks < previous->pit_ticks ||
        current->idle_ticks < previous->idle_ticks ||
        current->kernel_ticks < previous->kernel_ticks ||
        current->process_ticks < previous->process_ticks)
        return HEARTOS_CPU_SAMPLE_COUNTER_RESET;

    const uint64_t elapsed = current->pit_ticks - previous->pit_ticks;
    const uint64_t idle = current->idle_ticks - previous->idle_ticks;
    const uint64_t kernel = current->kernel_ticks - previous->kernel_ticks;
    const uint64_t process = current->process_ticks - previous->process_ticks;

    HeartOSCpuU128 sampled = {0, 0};
    sampled = heartos_cpu_add64(sampled, idle);
    sampled = heartos_cpu_add64(sampled, kernel);
    sampled = heartos_cpu_add64(sampled, process);
    if (elapsed == 0 || (sampled.high == 0 && sampled.low == 0))
        return HEARTOS_CPU_SAMPLE_NO_NEW_SAMPLES;

    if (sample)
    {
        sample->elapsed_ticks = elapsed;
        sample->idle_percent = heartos_cpu_percent(idle, sampled);
        sample->kernel_percent = heartos_cpu_percent(kernel, sampled);
        sample->process_percent = heartos_cpu_percent(process, sampled);
    }
    return HEARTOS_CPU_SAMPLE_VALID;
}
