#include "bridge_shell.h"

#include "bridge.hpp"

namespace
{
    int build_report(const HeartOSTelemetrySnapshot* previous,
                     const HeartOSTelemetrySnapshot* current,
                     bool records_read, int64_t records_result,
                     const HeartOSHeartRecord* records, size_t record_capacity,
                     char* out, size_t capacity, size_t* length);
}

extern "C" int heartai_shell_report(
    const HeartOSTelemetrySnapshot* previous,
    const HeartOSTelemetrySnapshot* current,
    char* out, size_t capacity, size_t* length)
{
    return build_report(previous, current, false, 0, nullptr, 0,
                        out, capacity, length);
}

extern "C" int heartai_shell_report_with_records(
    const HeartOSTelemetrySnapshot* previous,
    const HeartOSTelemetrySnapshot* current,
    int64_t records_result, const HeartOSHeartRecord* records,
    size_t record_capacity,
    char* out, size_t capacity, size_t* length)
{
    return build_report(previous, current, true, records_result, records,
                        record_capacity, out, capacity, length);
}

namespace
{
int build_report(const HeartOSTelemetrySnapshot* previous,
                 const HeartOSTelemetrySnapshot* current,
                 bool records_read, int64_t records_result,
                 const HeartOSHeartRecord* records, size_t record_capacity,
                 char* out, size_t capacity, size_t* length)
{
    using namespace HeartAI::Bridge;

    if (!out || capacity == 0 || !length || !current)
        return HEARTAI_SHELL_INVALID_ARGUMENT;
    out[0] = '\0';
    *length = 0;

    Sample sample{};
    switch (derive_from_telemetry(previous, current, &sample))
    {
    case TelemetryStatus::Ok:
        break;
    case TelemetryStatus::InvalidCurrent:
        return HEARTAI_SHELL_INVALID_CURRENT;
    case TelemetryStatus::InvalidPrevious:
        return HEARTAI_SHELL_INVALID_PREVIOUS;
    default:
        return HEARTAI_SHELL_INVALID_ARGUMENT;
    }

    /* Security evidence comes only from validated kernel records; telemetry
     * features above are unaffected by whatever the record read returned. */
    if (records_read)
    {
        SecurityEvidence evidence{};
        assess_heart_records(records_result, records, record_capacity,
                             &evidence);
        apply_security_evidence(&sample, &evidence);
    }

    Advice advice{};
    if (!advise(&sample, &advice))
        return HEARTAI_SHELL_INTERNAL_ERROR;

    const size_t written = render_report(&sample, &advice, out, capacity);
    if (written == 0)
    {
        out[0] = '\0';
        return HEARTAI_SHELL_BUFFER_TOO_SMALL;
    }
    *length = written;
    return HEARTAI_SHELL_OK;
}
}
