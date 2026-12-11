#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../../include/heartos_heart.h"
#include "../../include/heartos_telemetry.h"

/*
 * C-callable, read-only entry point for the HeartShell `hai` command.
 *
 * It only calls the bridge's own validation (derive_from_telemetry), advice
 * (advise) and rendering (render_report) functions on snapshots the caller
 * already read. It performs no syscalls and has no way to change Heart state,
 * capabilities, program launch, files, or ValveManager policy.
 */
#define HEARTAI_SHELL_REPORT_CAPACITY 1280u

enum
{
    HEARTAI_SHELL_OK = 0,
    HEARTAI_SHELL_INVALID_ARGUMENT = 1,
    HEARTAI_SHELL_INVALID_CURRENT = 2,   /* current snapshot rejected */
    HEARTAI_SHELL_INVALID_PREVIOUS = 3,  /* baseline snapshot rejected */
    HEARTAI_SHELL_BUFFER_TOO_SMALL = 4,
    HEARTAI_SHELL_INTERNAL_ERROR = 5
};

#ifdef __cplusplus
extern "C" {
#endif

/* previous may be NULL (no baseline). On HEARTAI_SHELL_OK the NUL-terminated
 * advisory report is in out and *length is its length. On any other status
 * out holds an empty string and no feature values are reported. Heart records
 * are treated as not read, so security_threat is reported unavailable. */
int heartai_shell_report(const HeartOSTelemetrySnapshot* previous,
                         const HeartOSTelemetrySnapshot* current,
                         char* out, size_t capacity, size_t* length);

/* As heartai_shell_report, plus the result of ONE GET_HEART_RECORDS call that
 * requested HEARTOS_HEART_RECORD_CAPACITY entries (records_result is the
 * syscall's RAX as a signed value; records is the buffer it filled).
 *
 * Telemetry validity is independent of record validity: a failed read or
 * malformed/misordered records only make security_threat unavailable with the
 * reason shown; valid CPU/memory/process values are still reported. An invalid
 * telemetry snapshot still rejects the whole report. I/O and temperature stay
 * unavailable, so no classification is ever produced. Read-only: this
 * function makes no syscall and has no write path. */
int heartai_shell_report_with_records(
    const HeartOSTelemetrySnapshot* previous,
    const HeartOSTelemetrySnapshot* current,
    int64_t records_result, const HeartOSHeartRecord* records,
    size_t record_capacity,
    char* out, size_t capacity, size_t* length);

#ifdef __cplusplus
}
#endif
