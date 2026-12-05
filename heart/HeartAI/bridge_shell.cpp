#include "bridge_shell.h"

#include "bridge.hpp"

extern "C" int heartai_shell_report(
    const HeartOSTelemetrySnapshot* previous,
    const HeartOSTelemetrySnapshot* current,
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
