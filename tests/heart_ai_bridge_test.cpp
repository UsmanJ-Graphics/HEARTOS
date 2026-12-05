#include "../heart/HeartAI/bridge.hpp"

#include <stdio.h>
#include <string.h>

using namespace HeartAI;
using namespace HeartAI::Bridge;

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

static HeartOSTelemetrySnapshot snap(uint64_t pit, uint64_t idle, uint64_t kernel,
                                     uint64_t process, uint64_t free_pages,
                                     uint64_t total, uint64_t procs,
                                     uint32_t state = HEARTOS_STATE_NORMAL)
{
    HeartOSTelemetrySnapshot s{};
    s.version = HEARTOS_TELEMETRY_VERSION;
    s.size = sizeof(s);
    s.pit_ticks = pit; s.idle_ticks = idle; s.kernel_ticks = kernel;
    s.process_ticks = process; s.free_pages = free_pages;
    s.total_pages = total; s.active_processes = procs; s.system_state = state;
    return s;
}

int main()
{
    /* Live telemetry derives exactly three features. */
    auto a = snap(100, 50, 10, 40, 800, 1000, 2);
    auto b = snap(200, 100, 30, 70, 250, 1000, 4);
    Sample s{};
    CHECK(derive_from_telemetry(&a, &b, &s) == TelemetryStatus::Ok);
    CHECK(s.valid_mask == FEATURE_LIVE_SUPPORTED);
    CHECK(s.features.cpu_load == 500);        /* (20+30)/(50+20+30) */
    CHECK(s.features.memory_pressure == 750);
    CHECK(s.features.process_load == 500);    /* 4/8 */
    CHECK(s.cpu_status == CpuStatus::Available);

    /* Live telemetry never yields a classification; missing inputs named. */
    Advice adv{};
    CHECK(advise(&s, &adv));
    CHECK(adv.status == AdviceStatus::InsufficientInputs);
    CHECK(adv.missing_mask == (FEATURE_IO | FEATURE_TEMPERATURE | FEATURE_SECURITY));
    CHECK(adv.advisory_only && !adv.model_validated);

    char text[1024];
    size_t n = render_report(&s, &adv, text, sizeof(text));
    CHECK(n > 0 && n == strlen(text));
    CHECK(strstr(text, "NOT validated"));
    CHECK(strstr(text, "io_load: unavailable"));
    CHECK(strstr(text, "temperature_pressure: unavailable"));
    CHECK(strstr(text, "security_threat: unavailable"));
    CHECK(strstr(text, "classification: unavailable"));
    CHECK(!strstr(text, "classification: NORMAL") && !strstr(text, "HIGH_LOAD)"));
    CHECK(strstr(text, "Advisory only"));
    CHECK(render_report(&s, &adv, text, 16) == 0);

    /* No baseline: CPU unavailable, other derived features still valid. */
    CHECK(derive_from_telemetry(nullptr, &b, &s) == TelemetryStatus::Ok);
    CHECK(s.valid_mask == (FEATURE_MEMORY | FEATURE_PROCESS));
    CHECK(s.cpu_status == CpuStatus::NoBaseline);
    advise(&s, &adv);
    CHECK(adv.missing_mask & FEATURE_CPU);
    render_report(&s, &adv, text, sizeof(text));
    CHECK(strstr(text, "cpu_load: unavailable (no baseline"));

    /* Counter reset and no-new-sample cases do not invent CPU load. */
    auto reset = snap(50, 10, 1, 1, 800, 1000, 1);
    derive_from_telemetry(&b, &reset, &s);
    CHECK(!(s.valid_mask & FEATURE_CPU) && s.cpu_status == CpuStatus::CountersReset);
    derive_from_telemetry(&b, &b, &s);
    CHECK(!(s.valid_mask & FEATURE_CPU) && s.cpu_status == CpuStatus::NoNewSamples);

    /* Malformed telemetry is rejected with no usable features. */
    auto bad = b; bad.version = HEARTOS_TELEMETRY_VERSION + 1;
    CHECK(derive_from_telemetry(&a, &bad, &s) == TelemetryStatus::InvalidCurrent);
    CHECK(s.valid_mask == 0);
    bad = b; bad.size = 1;
    CHECK(derive_from_telemetry(&a, &bad, &s) == TelemetryStatus::InvalidCurrent);
    bad = b; bad.total_pages = 0;
    CHECK(derive_from_telemetry(&a, &bad, &s) == TelemetryStatus::InvalidCurrent);
    bad = b; bad.free_pages = bad.total_pages + 1;
    CHECK(derive_from_telemetry(&a, &bad, &s) == TelemetryStatus::InvalidCurrent);
    bad = b; bad.system_state = 9;
    CHECK(derive_from_telemetry(&a, &bad, &s) == TelemetryStatus::InvalidCurrent);
    bad = a; bad.version = 0;
    CHECK(derive_from_telemetry(&bad, &b, &s) == TelemetryStatus::InvalidPrevious);
    CHECK(derive_from_telemetry(&a, nullptr, &s) == TelemetryStatus::InvalidArgument);
    CHECK(derive_from_telemetry(&a, &b, nullptr) == TelemetryStatus::InvalidArgument);

    /* Saturation and overflow guards. */
    auto many = snap(300, 100, 30, 70, 0, 1000, 99);
    derive_from_telemetry(&b, &many, &s);
    CHECK(s.features.process_load == FEATURE_MAX && s.features.memory_pressure == 1000);
    auto huge = snap(300, UINT64_MAX / 2, 30, 70, 10, 1000, 1);
    derive_from_telemetry(&b, &huge, &s);
    CHECK(s.cpu_status == CpuStatus::OutOfRange && !(s.valid_mask & FEATURE_CPU));

    /* Heart state is context only: PROTECT alone adds no feature. */
    auto prot = snap(200, 100, 30, 70, 250, 1000, 4, HEARTOS_STATE_PROTECT);
    derive_from_telemetry(&a, &prot, &s);
    CHECK(s.valid_mask == FEATURE_LIVE_SUPPORTED && s.heart_state == HEARTOS_STATE_PROTECT);
    advise(&s, &adv);
    CHECK(adv.status == AdviceStatus::InsufficientInputs);

    /* Classification path requires all six validity bits (synthetic test
     * data only; the live adapter can never set the other three). */
    Sample full{};
    full.features = {100, 100, 100, 100, 100, 1000};
    full.valid_mask = FEATURE_ALL;
    CHECK(advise(&full, &adv) && adv.status == AdviceStatus::Classified);
    CHECK(adv.result.classification == Classification::Anomaly);
    render_report(&full, &adv, text, sizeof(text));
    CHECK(strstr(text, "classification: ANOMALY") && strstr(text, "not a probability"));
    full.valid_mask = FEATURE_ALL & ~FEATURE_SECURITY;
    CHECK(advise(&full, &adv) && adv.status == AdviceStatus::InsufficientInputs);
    full.valid_mask = FEATURE_ALL; full.features.io_load = 1001;
    CHECK(!advise(&full, &adv) && adv.status == AdviceStatus::InvalidInput);
    full.features.io_load = 0; full.valid_mask = 0xFF;
    CHECK(!advise(&full, &adv) && adv.status == AdviceStatus::InvalidInput);
    CHECK(!advise(nullptr, &adv) && adv.status == AdviceStatus::InvalidInput);
    CHECK(!advise(&full, nullptr));

    if (failures) { printf("%d failure(s)\n", failures); return 1; }
    printf("heart_ai_bridge_test: OK\n");
    return 0;
}
