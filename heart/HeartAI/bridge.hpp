#pragma once

#include <stddef.h>
#include <stdint.h>

#include "classifier.hpp"
#include "../../include/heartos_heart.h"
#include "../../include/heartos_telemetry.h"

/*
 * HeartAI telemetry bridge (Phase 9, read-only/advisory).
 *
 * Pure functions with no syscalls, I/O, allocation, or global state: the
 * caller reads GET_TELEMETRY snapshots and passes them in. Nothing here can
 * change Heart state, capabilities, launches, files, or ValveManager policy.
 *
 * Only features that live telemetry can honestly supply are derived (CPU
 * load, memory pressure, process load). I/O load and temperature pressure
 * have NO live source today; they are never defaulted or estimated, so the
 * bridge never yields a classification.
 *
 * security_threat is an OPTIONAL feature with exactly one source: validated
 * kernel-generated GET_HEART_RECORDS results (assess_heart_records below). It
 * is never inferred from the Heart state (NORMAL/ALERT/PROTECT/RECOVERY),
 * from other features, or from user-provided values. See "Security evidence
 * semantics" in heart/HeartAI/README.md.
 */
namespace HeartAI
{
namespace Bridge
{
    constexpr uint8_t FEATURE_CPU = 1u << 0;
    constexpr uint8_t FEATURE_MEMORY = 1u << 1;
    constexpr uint8_t FEATURE_PROCESS = 1u << 2;
    constexpr uint8_t FEATURE_IO = 1u << 3;
    constexpr uint8_t FEATURE_TEMPERATURE = 1u << 4;
    constexpr uint8_t FEATURE_SECURITY = 1u << 5;
    constexpr uint8_t FEATURE_ALL = 0x3Fu;
    /* Features GET_TELEMETRY v5 can supply. */
    constexpr uint8_t FEATURE_LIVE_SUPPORTED =
        FEATURE_CPU | FEATURE_MEMORY | FEATURE_PROCESS;
    /* Features no kernel source exists for yet. */
    constexpr uint8_t FEATURE_NO_SOURCE = FEATURE_IO | FEATURE_TEMPERATURE;

    /* Policy constant, not calibrated: active processes mapping to 1000. */
    constexpr uint64_t PROCESS_LOAD_REFERENCE = 8;

    enum class TelemetryStatus : uint8_t
    {
        Ok,
        InvalidArgument,
        InvalidCurrent,   /* wrong version/size or inconsistent values */
        InvalidPrevious
    };

    enum class CpuStatus : uint8_t
    {
        Available,
        NoBaseline,
        CountersReset,
        NoNewSamples,
        OutOfRange
    };

    /* Outcome of validating a GET_HEART_RECORDS read. The zero value is
     * deliberately "NotRead" so a cleared structure fails closed. */
    enum class SecurityEvidenceStatus : uint8_t
    {
        NotRead,                 /* no record read attempted: unavailable */
        BreachRecorded,          /* valid: SECURITY_BREACH record retained */
        NoBreachCompleteHistory, /* valid: sequences 1..count (count < 32), none */
        AmbiguousFullHistory,    /* unavailable: 32 records, none a breach;
                                  * older records may have been overwritten */
        ReadFailed,              /* unavailable: syscall returned an error */
        MalformedRecords,        /* unavailable: validation failed */
        InvalidArgument          /* unavailable: bad caller arguments */
    };

    struct SecurityEvidence
    {
        SecurityEvidenceStatus status;
        uint32_t record_count;            /* validated records examined */
        uint32_t breach_records;          /* SECURITY_BREACH records among them */
        uint64_t latest_breach_sequence;  /* 0 if none */
    };

    /* Features with per-feature validity. Values of invalid features are
     * meaningless and are never read by advise(). */
    struct Sample
    {
        Features features;
        uint8_t valid_mask;
        CpuStatus cpu_status;
        uint32_t heart_state;   /* context only; not a model input */
        SecurityEvidence security;  /* why security_threat is (un)available */
    };

    enum class AdviceStatus : uint8_t
    {
        Classified,
        InsufficientInputs,
        InvalidInput
    };

    struct Advice
    {
        AdviceStatus status;
        uint8_t missing_mask;       /* required features not valid */
        Result result;              /* meaningful only if Classified */
        bool advisory_only;         /* always true */
        bool model_validated;       /* always false: no validation record */
    };

    /* previous may be null (no baseline). Clears *out first. */
    TelemetryStatus derive_from_telemetry(
        const HeartOSTelemetrySnapshot* previous,
        const HeartOSTelemetrySnapshot* current, Sample* out);

    /* Validates the result of one GET_HEART_RECORDS call that requested
     * exactly HEARTOS_HEART_RECORD_CAPACITY entries.
     *
     *   read_result  the syscall's RAX as a signed value: entries copied
     *                (0..capacity) or a negative errno-style error.
     *   records      the buffer the kernel filled, oldest to newest.
     *   capacity     entries requested; must equal
     *                HEARTOS_HEART_RECORD_CAPACITY, so "count == capacity"
     *                reliably means the retained history is full.
     *
     * Every returned record must have the expected version and size, known
     * states and signal, a zero reserved field, and a nonzero sequence that is
     * strictly greater than its predecessor's. Any violation anywhere in the
     * window yields MalformedRecords, even if a breach record was seen first.
     * A window of fewer than capacity records with no breach is reported as
     * complete history only if it is exactly sequences 1..count (the only
     * shape the kernel returns before anything is overwritten); any other
     * short window is MalformedRecords. Gaps remain accepted where they were:
     * around a breach record, and in a full (32-record) window.
     * Clears *out first; the return value equals out->status. Read-only and
     * pure: it performs no syscall and writes nothing but *out. */
    SecurityEvidenceStatus assess_heart_records(
        int64_t read_result, const HeartOSHeartRecord* records,
        size_t capacity, SecurityEvidence* out);

    /* Folds validated evidence into a Sample. Sets FEATURE_SECURITY (1000 for
     * BreachRecorded, 0 for NoBreachCompleteHistory) only for those two
     * statuses; for every other status the feature stays invalid with value 0.
     * Touches no other feature. */
    void apply_security_evidence(Sample* sample,
                                 const SecurityEvidence* evidence);

    /* Classifies only when all six features are valid. */
    bool advise(const Sample* sample, Advice* out);

    const char* classification_name(Classification classification);

    /* Writes a NUL-terminated advisory report; returns length (excluding
     * NUL), or 0 if capacity is too small or arguments are invalid. */
    size_t render_report(const Sample* sample, const Advice* advice,
                         char* out, size_t capacity);
}
}
