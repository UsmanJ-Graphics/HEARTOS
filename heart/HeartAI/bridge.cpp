#include "bridge.hpp"

namespace
{
    using namespace HeartAI;
    using namespace HeartAI::Bridge;

    constexpr uint64_t MAX_SCALABLE = UINT64_MAX / 1000u;

    bool format_ok(const HeartOSTelemetrySnapshot* s)
    {
        return s->version == HEARTOS_TELEMETRY_VERSION &&
               s->size == sizeof(HeartOSTelemetrySnapshot);
    }

    bool values_ok(const HeartOSTelemetrySnapshot* s)
    {
        return s->total_pages != 0 && s->free_pages <= s->total_pages &&
               s->total_pages <= MAX_SCALABLE &&
               s->system_state <= HEARTOS_STATE_RECOVERY;
    }

    struct Writer
    {
        char* out;
        size_t capacity;
        size_t length;
        bool failed;

        void put(const char* text)
        {
            while (*text)
            {
                if (length + 1 >= capacity) { failed = true; return; }
                out[length++] = *text++;
            }
        }
        void number(int64_t value)
        {
            char digits[24];
            size_t count = 0;
            uint64_t magnitude = value < 0
                ? static_cast<uint64_t>(-(value + 1)) + 1u
                : static_cast<uint64_t>(value);
            if (value < 0) put("-");
            do { digits[count++] = static_cast<char>('0' + magnitude % 10u);
                 magnitude /= 10u; } while (magnitude);
            while (count) { char c[2] = {digits[--count], 0}; put(c); }
        }
    };

    bool record_ok(const HeartOSHeartRecord* r)
    {
        return r->version == HEARTOS_HEART_RECORD_VERSION &&
               r->size == sizeof(HeartOSHeartRecord) &&
               r->previous_state <= HEARTOS_STATE_RECOVERY &&
               r->next_state <= HEARTOS_STATE_RECOVERY &&
               r->signal <= HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE &&
               r->reserved == 0 && r->sequence != 0;
    }

    const char* cpu_reason(CpuStatus status)
    {
        switch (status)
        {
        case CpuStatus::Available: return "available";
        case CpuStatus::NoBaseline: return "no baseline sample yet";
        case CpuStatus::CountersReset: return "counters reset";
        case CpuStatus::NoNewSamples: return "no new scheduler samples";
        default: return "counter delta out of range";
        }
    }

    const char* state_name(uint32_t state)
    {
        switch (state)
        {
        case HEARTOS_STATE_NORMAL: return "NORMAL";
        case HEARTOS_STATE_ALERT: return "ALERT";
        case HEARTOS_STATE_PROTECT: return "PROTECT";
        case HEARTOS_STATE_RECOVERY: return "RECOVERY";
        default: return "UNKNOWN";
        }
    }

    void security_line(Writer& w, const Sample* sample)
    {
        w.put("security_threat: ");
        const SecurityEvidence& e = sample->security;
        if (sample->valid_mask & FEATURE_SECURITY)
        {
            w.number(sample->features.security_threat);
            if (e.status == SecurityEvidenceStatus::BreachRecorded)
            {
                w.put("/1000 (recorded security-breach evidence in retained Heart history, latest #");
                w.number(static_cast<int64_t>(e.latest_breach_sequence));
                w.put("; not a claim that a threat is active now)\r\n");
            }
            else
            {
                w.put("/1000 (no breach record in the complete since-boot Heart history; "
                      "not proof that no threat exists)\r\n");
            }
            return;
        }
        w.put("unavailable (");
        switch (e.status)
        {
        case SecurityEvidenceStatus::AmbiguousFullHistory:
            w.put("Heart history is full with no breach record; older records may be overwritten");
            break;
        case SecurityEvidenceStatus::ReadFailed:
            w.put("Heart records could not be read");
            break;
        case SecurityEvidenceStatus::MalformedRecords:
            w.put("Heart records failed validation");
            break;
        case SecurityEvidenceStatus::InvalidArgument:
            w.put("invalid record-read arguments");
            break;
        default:
            w.put("Heart records not read");
            break;
        }
        w.put(")\r\n");
    }

    void feature_line(Writer& w, const char* name, uint8_t mask,
                      uint8_t bit, uint16_t value, const char* note)
    {
        w.put(name);
        if (mask & bit)
        {
            w.put(": "); w.number(value); w.put("/1000 ("); w.put(note);
            w.put(")\r\n");
        }
        else
        {
            w.put(": unavailable ("); w.put(note); w.put(")\r\n");
        }
    }
}

namespace HeartAI
{
namespace Bridge
{
    TelemetryStatus derive_from_telemetry(
        const HeartOSTelemetrySnapshot* previous,
        const HeartOSTelemetrySnapshot* current, Sample* out)
    {
        if (!out)
            return TelemetryStatus::InvalidArgument;
        *out = Sample{};
        out->cpu_status = CpuStatus::NoBaseline;
        if (!current)
            return TelemetryStatus::InvalidArgument;
        if (!format_ok(current) || !values_ok(current))
            return TelemetryStatus::InvalidCurrent;
        /* The baseline must satisfy the same structural and value invariants
         * as the current snapshot before any of its counters are used. */
        if (previous && (!format_ok(previous) || !values_ok(previous)))
            return TelemetryStatus::InvalidPrevious;

        out->heart_state = current->system_state;

        /* Memory: used fraction of allocator-managed pages below 4 GiB. */
        out->features.memory_pressure = static_cast<uint16_t>(
            (current->total_pages - current->free_pages) * 1000u /
            current->total_pages);
        out->valid_mask |= FEATURE_MEMORY;

        /* Process load: live process count against a policy reference. */
        const uint64_t procs = current->active_processes;
        out->features.process_load = static_cast<uint16_t>(
            procs >= PROCESS_LOAD_REFERENCE
                ? FEATURE_MAX : procs * 1000u / PROCESS_LOAD_REFERENCE);
        out->valid_mask |= FEATURE_PROCESS;

        /* CPU: non-idle share of scheduler ticks between two snapshots. */
        if (previous)
        {
            if (current->pit_ticks < previous->pit_ticks ||
                current->idle_ticks < previous->idle_ticks ||
                current->kernel_ticks < previous->kernel_ticks ||
                current->process_ticks < previous->process_ticks)
            {
                out->cpu_status = CpuStatus::CountersReset;
            }
            else
            {
                const uint64_t idle = current->idle_ticks - previous->idle_ticks;
                const uint64_t kernel = current->kernel_ticks - previous->kernel_ticks;
                const uint64_t process = current->process_ticks - previous->process_ticks;
                if (idle > MAX_SCALABLE || kernel > MAX_SCALABLE ||
                    process > MAX_SCALABLE ||
                    idle + kernel + process > MAX_SCALABLE)
                    out->cpu_status = CpuStatus::OutOfRange;
                else if (idle + kernel + process == 0 ||
                         current->pit_ticks == previous->pit_ticks)
                    out->cpu_status = CpuStatus::NoNewSamples;
                else
                {
                    out->features.cpu_load = static_cast<uint16_t>(
                        (kernel + process) * 1000u /
                        (idle + kernel + process));
                    out->valid_mask |= FEATURE_CPU;
                    out->cpu_status = CpuStatus::Available;
                }
            }
        }
        return TelemetryStatus::Ok;
    }

    SecurityEvidenceStatus assess_heart_records(
        int64_t read_result, const HeartOSHeartRecord* records,
        size_t capacity, SecurityEvidence* out)
    {
        if (!out)
            return SecurityEvidenceStatus::InvalidArgument;
        *out = SecurityEvidence{};
        if (capacity != HEARTOS_HEART_RECORD_CAPACITY)
        {
            out->status = SecurityEvidenceStatus::InvalidArgument;
            return out->status;
        }
        if (read_result < 0)
        {
            out->status = SecurityEvidenceStatus::ReadFailed;
            return out->status;
        }
        if (static_cast<uint64_t>(read_result) > capacity ||
            (read_result > 0 && !records))
        {
            out->status = SecurityEvidenceStatus::MalformedRecords;
            return out->status;
        }

        const size_t count = static_cast<size_t>(read_result);
        uint32_t breaches = 0;
        uint64_t latest_breach = 0;
        uint64_t previous_sequence = 0;
        /* True while the window is exactly sequences 1, 2, 3, ... */
        bool from_first_sequence = true;
        for (size_t index = 0; index < count; ++index)
        {
            const HeartOSHeartRecord* record = &records[index];
            if (!record_ok(record) || record->sequence <= previous_sequence)
            {
                *out = SecurityEvidence{};
                out->status = SecurityEvidenceStatus::MalformedRecords;
                return out->status;
            }
            previous_sequence = record->sequence;
            if (record->sequence != static_cast<uint64_t>(index) + 1u)
                from_first_sequence = false;
            if (record->signal == HEARTOS_HEART_SIGNAL_SECURITY_BREACH)
            {
                ++breaches;
                latest_breach = record->sequence;
            }
        }

        out->record_count = static_cast<uint32_t>(count);
        out->breach_records = breaches;
        out->latest_breach_sequence = latest_breach;
        if (breaches != 0)
            out->status = SecurityEvidenceStatus::BreachRecorded;
        else if (count == capacity)
            /* Full: an older breach record may have been overwritten. */
            out->status = SecurityEvidenceStatus::AmbiguousFullHistory;
        else if (!from_first_sequence)
        {
            /* Fewer than capacity entries means fewer events than the
             * retention limit have occurred since boot, so the kernel returns
             * exactly sequences 1..count. A short window that starts later or
             * has a gap shows that earlier records are missing, which
             * contradicts "complete since-boot history": fail closed. */
            *out = SecurityEvidence{};
            out->status = SecurityEvidenceStatus::MalformedRecords;
        }
        else
            /* Sequences 1..count: nothing was overwritten, history is
             * complete. */
            out->status = SecurityEvidenceStatus::NoBreachCompleteHistory;
        return out->status;
    }

    void apply_security_evidence(Sample* sample,
                                 const SecurityEvidence* evidence)
    {
        if (!sample)
            return;
        sample->valid_mask = static_cast<uint8_t>(
            sample->valid_mask & ~FEATURE_SECURITY);
        sample->features.security_threat = 0;
        sample->security = SecurityEvidence{};
        if (!evidence)
            return;
        sample->security = *evidence;
        if (evidence->status == SecurityEvidenceStatus::BreachRecorded)
        {
            sample->features.security_threat = FEATURE_MAX;
            sample->valid_mask |= FEATURE_SECURITY;
        }
        else if (evidence->status ==
                 SecurityEvidenceStatus::NoBreachCompleteHistory)
        {
            sample->features.security_threat = 0;
            sample->valid_mask |= FEATURE_SECURITY;
        }
    }

    bool advise(const Sample* sample, Advice* out)
    {
        if (!out)
            return false;
        *out = Advice{};
        out->advisory_only = true;
        out->model_validated = false;
        if (!sample)
        {
            out->status = AdviceStatus::InvalidInput;
            out->missing_mask = FEATURE_ALL;
            return false;
        }
        out->missing_mask = static_cast<uint8_t>(
            FEATURE_ALL & ~sample->valid_mask);
        if (sample->valid_mask & ~FEATURE_ALL)
        {
            out->status = AdviceStatus::InvalidInput;
            return false;
        }
        if (out->missing_mask != 0)
        {
            out->status = AdviceStatus::InsufficientInputs;
            return true;
        }
        if (!classify(&sample->features, &out->result))
        {
            out->status = AdviceStatus::InvalidInput;
            return false;
        }
        out->status = AdviceStatus::Classified;
        return true;
    }

    const char* classification_name(Classification classification)
    {
        switch (classification)
        {
        case Classification::Normal: return "NORMAL";
        case Classification::HighLoad: return "HIGH_LOAD";
        case Classification::MemoryPressure: return "MEMORY_PRESSURE";
        case Classification::Anomaly: return "ANOMALY";
        case Classification::Critical: return "CRITICAL";
        }
        return "UNKNOWN";
    }

    size_t render_report(const Sample* sample, const Advice* advice,
                         char* out, size_t capacity)
    {
        if (!sample || !advice || !out || capacity == 0)
            return 0;
        Writer w = {out, capacity, 0, false};
        const uint8_t m = sample->valid_mask;
        w.put("HeartAI advisory (read-only; hand-authored starter model, NOT validated)\r\n");
        w.put("Heart state (context only): "); w.put(state_name(sample->heart_state));
        w.put("\r\n");
        feature_line(w, "cpu_load", m, FEATURE_CPU, sample->features.cpu_load,
                     (m & FEATURE_CPU) ? "non-idle scheduler ticks since previous sample"
                                       : cpu_reason(sample->cpu_status));
        feature_line(w, "memory_pressure", m, FEATURE_MEMORY,
                     sample->features.memory_pressure,
                     "used share of allocator pages below 4 GiB");
        feature_line(w, "process_load", m, FEATURE_PROCESS,
                     sample->features.process_load,
                     "process count vs policy reference of 8, uncalibrated");
        feature_line(w, "io_load", m, FEATURE_IO, sample->features.io_load,
                     "no kernel I/O sensor");
        feature_line(w, "temperature_pressure", m, FEATURE_TEMPERATURE,
                     sample->features.temperature_pressure,
                     "no kernel temperature sensor");
        security_line(w, sample);
        if (advice->status == AdviceStatus::Classified)
        {
            w.put("classification: "); w.put(classification_name(advice->result.classification));
            w.put(" (raw score "); w.number(advice->result.score);
            w.put(", uncalibrated, not a probability)\r\n");
        }
        else if (advice->status == AdviceStatus::InsufficientInputs)
            w.put("classification: unavailable - required inputs missing; none were guessed\r\n");
        else
            w.put("classification: unavailable - invalid input\r\n");
        w.put("Advisory only: no state, capability, launch, file or ValveManager action is taken.\r\n");
        if (w.failed)
        {
            out[0] = '\0';
            return 0;
        }
        out[w.length] = '\0';
        return w.length;
    }
}
}
