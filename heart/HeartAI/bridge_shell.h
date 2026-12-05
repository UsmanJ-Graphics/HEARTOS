#pragma once

#include <stddef.h>
#include <stdint.h>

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
 * out holds an empty string and no feature values are reported. */
int heartai_shell_report(const HeartOSTelemetrySnapshot* previous,
                         const HeartOSTelemetrySnapshot* current,
                         char* out, size_t capacity, size_t* length);

#ifdef __cplusplus
}
#endif
