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

static HeartOSHeartRecord rec(uint64_t sequence, uint32_t signal,
                              uint32_t previous = HEARTOS_STATE_NORMAL,
                              uint32_t next = HEARTOS_STATE_NORMAL)
{
    HeartOSHeartRecord r{};
    r.version = HEARTOS_HEART_RECORD_VERSION;
    r.size = sizeof(r);
    r.sequence = sequence;
    r.previous_state = previous;
    r.signal = signal;
    r.next_state = next;
    return r;
}

/* Fill n records with sequences first, first+1, ... using `signal`. */
static void fill(HeartOSHeartRecord* records, size_t n, uint64_t first,
                 uint32_t signal)
{
    for (size_t i = 0; i < n; ++i)
        records[i] = rec(first + i, signal);
}

static void security_tests()
{
    constexpr size_t CAP = HEARTOS_HEART_RECORD_CAPACITY;
    HeartOSHeartRecord records[CAP] = {};
    SecurityEvidence ev{};
    Sample s{};
    Advice adv{};
    char text[1280];   /* HEARTAI_SHELL_REPORT_CAPACITY */
    auto a = snap(100, 50, 10, 40, 800, 1000, 2);
    auto b = snap(200, 100, 30, 70, 250, 1000, 4);

    /* A cleared structure fails closed: the zero status is NotRead. */
    CHECK(SecurityEvidence{}.status == SecurityEvidenceStatus::NotRead);
    derive_from_telemetry(nullptr, &b, &s);
    CHECK(s.security.status == SecurityEvidenceStatus::NotRead);

    /* Direct breach record in a partial history: recorded evidence. */
    fill(records, 3, 10, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[1] = rec(11, HEARTOS_HEART_SIGNAL_SECURITY_BREACH,
                     HEARTOS_STATE_NORMAL, HEARTOS_STATE_PROTECT);
    CHECK(assess_heart_records(3, records, CAP, &ev) ==
          SecurityEvidenceStatus::BreachRecorded);
    CHECK(ev.record_count == 3 && ev.breach_records == 1 &&
          ev.latest_breach_sequence == 11);
    derive_from_telemetry(nullptr, &b, &s);
    apply_security_evidence(&s, &ev);
    CHECK((s.valid_mask & FEATURE_SECURITY) && s.features.security_threat == 1000);
    CHECK(s.valid_mask == (FEATURE_MEMORY | FEATURE_PROCESS | FEATURE_SECURITY));
    advise(&s, &adv);
    /* I/O and temperature stay unavailable: still no classification. */
    CHECK(adv.status == AdviceStatus::InsufficientInputs);
    CHECK(adv.missing_mask & FEATURE_IO && adv.missing_mask & FEATURE_TEMPERATURE);
    CHECK(!(adv.missing_mask & FEATURE_SECURITY));
    CHECK(render_report(&s, &adv, text, sizeof(text)) > 0);
    CHECK(strstr(text, "security_threat: 1000/1000") && strstr(text, "latest #11"));
    CHECK(strstr(text, "not a claim that a threat is active now"));
    CHECK(strstr(text, "io_load: unavailable") &&
          strstr(text, "temperature_pressure: unavailable"));
    CHECK(strstr(text, "classification: unavailable") && strlen(text) < 1280);

    /* A breach record in a FULL window is still evidence (newest and oldest). */
    fill(records, CAP, 100, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[0] = rec(100, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    CHECK(assess_heart_records(CAP, records, CAP, &ev) ==
          SecurityEvidenceStatus::BreachRecorded && ev.record_count == CAP);
    fill(records, CAP, 100, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[CAP - 1] = rec(100 + CAP - 1, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    CHECK(assess_heart_records(CAP, records, CAP, &ev) ==
          SecurityEvidenceStatus::BreachRecorded &&
          ev.latest_breach_sequence == 100 + CAP - 1);

    /* No breach, history not full: complete since-boot history, zero. */
    fill(records, 5, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    CHECK(assess_heart_records(5, records, CAP, &ev) ==
          SecurityEvidenceStatus::NoBreachCompleteHistory);
    derive_from_telemetry(nullptr, &b, &s);
    apply_security_evidence(&s, &ev);
    CHECK((s.valid_mask & FEATURE_SECURITY) && s.features.security_threat == 0);
    advise(&s, &adv);
    render_report(&s, &adv, text, sizeof(text));
    CHECK(strstr(text, "security_threat: 0/1000") &&
          strstr(text, "complete since-boot Heart history") &&
          strstr(text, "not proof that no threat exists"));
    CHECK(adv.status == AdviceStatus::InsufficientInputs);
    /* Empty history is complete too (kernel returns zero when empty). */
    CHECK(assess_heart_records(0, records, CAP, &ev) ==
          SecurityEvidenceStatus::NoBreachCompleteHistory && ev.record_count == 0);
    CHECK(assess_heart_records(0, nullptr, CAP, &ev) ==
          SecurityEvidenceStatus::NoBreachCompleteHistory);
    /* Capacity - 1 records is still not full. */
    fill(records, CAP - 1, 1, HEARTOS_HEART_SIGNAL_ALERT_CLEARED);
    CHECK(assess_heart_records(CAP - 1, records, CAP, &ev) ==
          SecurityEvidenceStatus::NoBreachCompleteHistory);

    /* Full history without a breach is ambiguous: unavailable, never zero. */
    fill(records, CAP, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    CHECK(assess_heart_records(CAP, records, CAP, &ev) ==
          SecurityEvidenceStatus::AmbiguousFullHistory);
    derive_from_telemetry(nullptr, &b, &s);
    apply_security_evidence(&s, &ev);
    CHECK(!(s.valid_mask & FEATURE_SECURITY) && s.features.security_threat == 0);
    CHECK(s.valid_mask == (FEATURE_MEMORY | FEATURE_PROCESS));
    advise(&s, &adv);
    render_report(&s, &adv, text, sizeof(text));
    CHECK(strstr(text, "security_threat: unavailable (Heart history is full") &&
          strstr(text, "may be overwritten"));

    /* Syscall failure: unavailable, other features preserved. */
    const int64_t errors[] = {-1, -14, -22, INT64_MIN};
    for (int64_t err : errors)
    {
        memset(records, 0, sizeof(records));
        CHECK(assess_heart_records(err, records, CAP, &ev) ==
              SecurityEvidenceStatus::ReadFailed);
        CHECK(ev.record_count == 0 && ev.breach_records == 0);
        derive_from_telemetry(nullptr, &b, &s);
        apply_security_evidence(&s, &ev);
        CHECK(s.valid_mask == (FEATURE_MEMORY | FEATURE_PROCESS) &&
              s.features.security_threat == 0 &&
              s.features.memory_pressure == 750);
    }
    derive_from_telemetry(nullptr, &b, &s);
    assess_heart_records(-14, records, CAP, &ev);
    apply_security_evidence(&s, &ev);
    advise(&s, &adv);
    render_report(&s, &adv, text, sizeof(text));
    CHECK(strstr(text, "security_threat: unavailable (Heart records could not be read)"));

    /* Counts outside 0..capacity are malformed, not errors and not usable. */
    fill(records, CAP, 1, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    CHECK(assess_heart_records(CAP + 1, records, CAP, &ev) ==
          SecurityEvidenceStatus::MalformedRecords && ev.breach_records == 0);
    CHECK(assess_heart_records(3, nullptr, CAP, &ev) ==
          SecurityEvidenceStatus::MalformedRecords);

    /* Malformed records anywhere in the window fail closed, even after (or
     * before) a valid breach record; the evidence is cleared. */
    auto expect_malformed = [&](HeartOSHeartRecord* r, size_t n, int line)
    {
        memset(&ev, 0xA5, sizeof(ev));
        const SecurityEvidenceStatus st =
            assess_heart_records((int64_t)n, r, CAP, &ev);
        if (st != SecurityEvidenceStatus::MalformedRecords ||
            ev.status != st || ev.record_count != 0 ||
            ev.breach_records != 0 || ev.latest_breach_sequence != 0)
        {
            printf("FAIL line %d: records not rejected cleanly\n", line);
            ++failures;
        }
        derive_from_telemetry(nullptr, &b, &s);
        apply_security_evidence(&s, &ev);
        if ((s.valid_mask & FEATURE_SECURITY) || s.features.security_threat != 0)
        {
            printf("FAIL line %d: malformed records produced a value\n", line);
            ++failures;
        }
    };
    for (int where = 0; where < 2; ++where)
    {
        const size_t n = 4;
        const size_t bad = where == 0 ? 0 : 3;   /* before / after the breach */
        auto fresh = [&]()
        {
            fill(records, n, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
            records[where == 0 ? 2 : 1] =
                rec(where == 0 ? 3 : 2, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
        };
        fresh(); records[bad].version = HEARTOS_HEART_RECORD_VERSION + 1;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].version = 0;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].size = sizeof(HeartOSHeartRecord) - 1;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].size = sizeof(HeartOSHeartRecord) + 1;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].previous_state = HEARTOS_STATE_RECOVERY + 1;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].next_state = 99;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].signal = HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE + 1;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].signal = 0xFFFFFFFFu;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].reserved = 1;
        expect_malformed(records, n, __LINE__);
        fresh(); records[bad].sequence = 0;
        expect_malformed(records, n, __LINE__);
    }

    /* Ordering: sequences must be strictly increasing and nonzero. */
    fill(records, 4, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[3] = rec(3, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);   /* duplicate */
    expect_malformed(records, 4, __LINE__);
    fill(records, 4, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[3] = rec(2, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);   /* decreasing */
    expect_malformed(records, 4, __LINE__);
    fill(records, 4, 10, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    records[0].sequence = 11; records[1].sequence = 10;           /* swapped */
    expect_malformed(records, 4, __LINE__);
    fill(records, 3, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[0].sequence = UINT64_MAX; records[1].sequence = 1;    /* wraparound */
    expect_malformed(records, 3, __LINE__);
    /* A gap (events dropped by retention) is fine; only order matters. */
    records[0] = rec(5, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[1] = rec(9, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    records[2] = rec(UINT64_MAX, HEARTOS_HEART_SIGNAL_ALERT_CLEARED);
    CHECK(assess_heart_records(3, records, CAP, &ev) ==
          SecurityEvidenceStatus::BreachRecorded && ev.latest_breach_sequence == 9);
    /* Malformed records after a good breach must not leave a stale value. */
    derive_from_telemetry(nullptr, &b, &s);
    apply_security_evidence(&s, &ev);
    CHECK(s.valid_mask & FEATURE_SECURITY);
    fill(records, 3, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[2].reserved = 7;
    assess_heart_records(3, records, CAP, &ev);
    apply_security_evidence(&s, &ev);
    CHECK(!(s.valid_mask & FEATURE_SECURITY) && s.features.security_threat == 0);
    advise(&s, &adv);
    render_report(&s, &adv, text, sizeof(text));
    CHECK(strstr(text, "security_threat: unavailable (Heart records failed validation)"));

    /* Argument errors. */
    CHECK(assess_heart_records(0, records, CAP, nullptr) ==
          SecurityEvidenceStatus::InvalidArgument);
    CHECK(assess_heart_records(0, records, CAP - 1, &ev) ==
          SecurityEvidenceStatus::InvalidArgument);
    CHECK(assess_heart_records(0, records, CAP + 1, &ev) ==
          SecurityEvidenceStatus::InvalidArgument &&
          ev.status == SecurityEvidenceStatus::InvalidArgument);
    apply_security_evidence(&s, &ev);
    CHECK(!(s.valid_mask & FEATURE_SECURITY));
    apply_security_evidence(nullptr, &ev);   /* must not crash */
    apply_security_evidence(&s, nullptr);
    CHECK(!(s.valid_mask & FEATURE_SECURITY));

    /* General Heart state alone never sets the feature, in any state and in
     * combination with the strongest telemetry. */
    const uint32_t states[] = {HEARTOS_STATE_NORMAL, HEARTOS_STATE_ALERT,
                               HEARTOS_STATE_PROTECT, HEARTOS_STATE_RECOVERY};
    for (uint32_t state : states)
    {
        auto st = snap(200, 100, 30, 70, 0, 1000, 99, state);
        derive_from_telemetry(&b, &st, &s);
        CHECK(!(s.valid_mask & FEATURE_SECURITY) &&
              s.features.security_threat == 0 && s.heart_state == state);
        /* Records that only mention state transitions (no breach signal)
         * in a partial history give zero, never a breach. */
        fill(records, 2, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
        records[1] = rec(2, HEARTOS_HEART_SIGNAL_HIGH_LOAD, HEARTOS_STATE_NORMAL, state);
        assess_heart_records(2, records, CAP, &ev);
        apply_security_evidence(&s, &ev);
        CHECK(ev.status == SecurityEvidenceStatus::NoBreachCompleteHistory &&
              ev.breach_records == 0 && s.features.security_threat == 0);
        /* Every non-breach signal, including the severe ones, is not breach. */
        for (uint32_t signal = 0; signal <= HEARTOS_HEART_SIGNAL_RECOVERY_COMPLETE; ++signal)
        {
            if (signal == HEARTOS_HEART_SIGNAL_SECURITY_BREACH)
                continue;
            records[0] = rec(1, signal, HEARTOS_STATE_NORMAL, HEARTOS_STATE_PROTECT);
            CHECK(assess_heart_records(1, records, CAP, &ev) ==
                  SecurityEvidenceStatus::NoBreachCompleteHistory);
        }
    }

    /* apply never touches the other five features or their validity. */
    derive_from_telemetry(&a, &b, &s);
    const Features before = s.features;
    const uint8_t mask_before = s.valid_mask;
    records[0] = rec(1, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    assess_heart_records(1, records, CAP, &ev);
    apply_security_evidence(&s, &ev);
    CHECK(s.features.cpu_load == before.cpu_load &&
          s.features.memory_pressure == before.memory_pressure &&
          s.features.process_load == before.process_load &&
          s.features.io_load == 0 && s.features.temperature_pressure == 0);
    CHECK((s.valid_mask & ~FEATURE_SECURITY) == (mask_before & ~FEATURE_SECURITY));

    /* Even a recorded breach plus valid CPU/memory/process cannot classify
     * while I/O and temperature have no source. */
    advise(&s, &adv);
    CHECK(adv.status == AdviceStatus::InsufficientInputs &&
          adv.missing_mask == FEATURE_NO_SOURCE);
}

/* What GET_HEART_RECORDS (capacity 32) returns after `total` accepted
 * signals: the newest min(total, 32) records, consecutive, oldest to newest
 * (kernel/syscall/syscall.cpp). `breach` is the sequence of a SECURITY_BREACH
 * record (0 = none); it appears only if that sequence is still retained. */
static size_t kernel_window(HeartOSHeartRecord* out, uint64_t total,
                            uint64_t breach)
{
    constexpr size_t CAP = HEARTOS_HEART_RECORD_CAPACITY;
    const size_t count = total < CAP ? static_cast<size_t>(total) : CAP;
    const uint64_t first = total - count + 1;
    for (size_t i = 0; i < count; ++i)
    {
        const uint64_t sequence = first + i;
        out[i] = rec(sequence, sequence == breach
                                   ? HEARTOS_HEART_SIGNAL_SECURITY_BREACH
                                   : HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    }
    return count;
}

/* Conclusions at every retention boundary, for windows shaped exactly like
 * the kernel's: empty, partial, exactly full, capacity plus one, and several
 * wraps. Sequence numbers are 64-bit, so a window may sit at any height. */
static void history_boundary_tests()
{
    constexpr size_t CAP = HEARTOS_HEART_RECORD_CAPACITY;
    HeartOSHeartRecord records[CAP] = {};
    SecurityEvidence ev{};
    Sample s{};
    auto b = snap(200, 100, 30, 70, 250, 1000, 4);
    const uint64_t totals[] = {0, 1, 2, 30, 31, 32, 33, 34, 63, 64, 65, 96, 97,
                               200, (1ULL << 32) + 5, UINT64_MAX};

    for (uint64_t total : totals)
    {
        const uint64_t lo = total > CAP ? total - CAP + 1 : 1;
        const size_t count = kernel_window(records, total, 0);
        derive_from_telemetry(nullptr, &b, &s);

        /* No breach retained: complete history only while nothing has been
         * overwritten (fewer than 32 events); a full window is ambiguous. */
        const SecurityEvidenceStatus quiet =
            assess_heart_records(static_cast<int64_t>(count), records, CAP, &ev);
        if (total < CAP)
        {
            CHECK(quiet == SecurityEvidenceStatus::NoBreachCompleteHistory &&
                  ev.record_count == count && ev.breach_records == 0);
            apply_security_evidence(&s, &ev);
            CHECK((s.valid_mask & FEATURE_SECURITY) &&
                  s.features.security_threat == 0);
        }
        else
        {
            CHECK(quiet == SecurityEvidenceStatus::AmbiguousFullHistory &&
                  ev.record_count == CAP && ev.breach_records == 0);
            apply_security_evidence(&s, &ev);
            CHECK(!(s.valid_mask & FEATURE_SECURITY) &&
                  s.features.security_threat == 0);
        }

        if (total == 0)
            continue;

        /* A breach record anywhere in the retained window is evidence. */
        const uint64_t retained[] = {lo, lo + (total - lo) / 2, total};
        for (uint64_t breach : retained)
        {
            kernel_window(records, total, breach);
            CHECK(assess_heart_records(static_cast<int64_t>(count), records,
                                       CAP, &ev) ==
                      SecurityEvidenceStatus::BreachRecorded &&
                  ev.breach_records == 1 && ev.latest_breach_sequence == breach &&
                  ev.record_count == count);
            apply_security_evidence(&s, &ev);
            CHECK((s.valid_mask & FEATURE_SECURITY) &&
                  s.features.security_threat == 1000);
        }

        /* A breach that was just overwritten is gone from the window. The
         * bridge must not report it, and must not call the history complete. */
        if (lo > 1)
        {
            kernel_window(records, total, lo - 1);
            CHECK(assess_heart_records(static_cast<int64_t>(count), records,
                                       CAP, &ev) ==
                      SecurityEvidenceStatus::AmbiguousFullHistory &&
                  ev.breach_records == 0 && ev.latest_breach_sequence == 0);
        }
    }

    /* "Complete since-boot history" is a claim that sequences 1..count were
     * all returned. A short, breach-free window that does not start at 1, or
     * has a gap, contradicts that claim and fails closed instead. */
    auto expect_unclaimed = [&](size_t n, int line)
    {
        const SecurityEvidenceStatus st = assess_heart_records(
            static_cast<int64_t>(n), records, CAP, &ev);
        if (st != SecurityEvidenceStatus::MalformedRecords ||
            ev.status != st || ev.record_count != 0 ||
            ev.breach_records != 0 || ev.latest_breach_sequence != 0)
            printf("FAIL line %d: short window not anchored at 1 was accepted\n",
                   line), ++failures;
        derive_from_telemetry(nullptr, &b, &s);
        apply_security_evidence(&s, &ev);
        CHECK(!(s.valid_mask & FEATURE_SECURITY) &&
              s.features.security_threat == 0);
    };
    fill(records, 2, 5, HEARTOS_HEART_SIGNAL_HIGH_LOAD);          /* 5, 6 */
    expect_unclaimed(2, __LINE__);
    fill(records, 1, 2, HEARTOS_HEART_SIGNAL_HIGH_LOAD);          /* 2 */
    expect_unclaimed(1, __LINE__);
    fill(records, 3, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[2] = rec(4, HEARTOS_HEART_SIGNAL_HIGH_LOAD);          /* 1, 2, 4 */
    expect_unclaimed(3, __LINE__);
    fill(records, 2, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[1] = rec(3, HEARTOS_HEART_SIGNAL_HIGH_LOAD);          /* 1, 3 */
    expect_unclaimed(2, __LINE__);
    fill(records, CAP - 1, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[CAP - 2] = rec(CAP, HEARTOS_HEART_SIGNAL_HIGH_LOAD);  /* 1..30, 32 */
    expect_unclaimed(CAP - 1, __LINE__);

    /* Controls: an anchored consecutive window is still complete; a breach
     * record is evidence even in a gapped window (documented behavior); a
     * full window stays ambiguous, gap or not. */
    fill(records, 3, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    CHECK(assess_heart_records(3, records, CAP, &ev) ==
          SecurityEvidenceStatus::NoBreachCompleteHistory);
    records[0] = rec(5, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[1] = rec(9, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    records[2] = rec(20, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    CHECK(assess_heart_records(3, records, CAP, &ev) ==
              SecurityEvidenceStatus::BreachRecorded &&
          ev.latest_breach_sequence == 9);
    fill(records, CAP, 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    records[CAP - 1] = rec(CAP + 1, HEARTOS_HEART_SIGNAL_HIGH_LOAD);
    CHECK(assess_heart_records(CAP, records, CAP, &ev) ==
          SecurityEvidenceStatus::AmbiguousFullHistory);

    /* Several breach records in one wrapped window: all are counted and the
     * latest one (highest sequence) is reported. */
    const size_t wrapped = kernel_window(records, 40, 0);   /* sequences 9..40 */
    records[2] = rec(11, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    records[20] = rec(29, HEARTOS_HEART_SIGNAL_SECURITY_BREACH);
    CHECK(assess_heart_records(static_cast<int64_t>(wrapped), records, CAP,
                               &ev) == SecurityEvidenceStatus::BreachRecorded &&
          ev.breach_records == 2 && ev.latest_breach_sequence == 29 &&
          ev.record_count == CAP);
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

    /* A malformed previous snapshot is rejected with InvalidPrevious and no
     * derived features, even when its counters alone would give a valid CPU
     * delta. The output is poisoned first to prove it is cleared. */
    auto expect_invalid_previous = [&](const HeartOSTelemetrySnapshot& prev,
                                       int line)
    {
        memset(&s, 0xA5, sizeof(s));
        const TelemetryStatus status = derive_from_telemetry(&prev, &b, &s);
        const Features zero{};
        if (status != TelemetryStatus::InvalidPrevious ||
            s.valid_mask != 0 || memcmp(&s.features, &zero, sizeof(zero)) != 0 ||
            s.heart_state != 0 || s.cpu_status == CpuStatus::Available)
        {
            printf("FAIL line %d: previous snapshot not cleanly rejected\n", line);
            ++failures;
        }
    };
    bad = a; bad.version = HEARTOS_TELEMETRY_VERSION + 1;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.version = 0;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.size = 0;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.size = sizeof(bad) - 1;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.size = sizeof(bad) + 1;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.total_pages = 0; bad.free_pages = 0;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.free_pages = bad.total_pages + 1;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.free_pages = UINT64_MAX;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.system_state = HEARTOS_STATE_RECOVERY + 1;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.system_state = UINT32_MAX;
    expect_invalid_previous(bad, __LINE__);
    /* total_pages above UINT64_MAX / 1000 cannot be scaled safely. */
    const uint64_t max_scalable = UINT64_MAX / 1000u;
    bad = a; bad.total_pages = max_scalable + 1; bad.free_pages = 0;
    expect_invalid_previous(bad, __LINE__);
    bad = a; bad.total_pages = UINT64_MAX; bad.free_pages = UINT64_MAX;
    expect_invalid_previous(bad, __LINE__);
    /* Invalid current still takes precedence over an invalid previous. */
    bad = a; bad.free_pages = bad.total_pages + 1;
    auto bad_current = b; bad_current.system_state = 9;
    CHECK(derive_from_telemetry(&bad, &bad_current, &s) ==
          TelemetryStatus::InvalidCurrent);
    CHECK(s.valid_mask == 0);

    /* Boundary values that are valid stay valid and still derive CPU load. */
    auto edge = a; edge.free_pages = edge.total_pages;          /* free == total */
    edge.system_state = HEARTOS_STATE_RECOVERY;                 /* highest state */
    CHECK(derive_from_telemetry(&edge, &b, &s) == TelemetryStatus::Ok);
    CHECK(s.valid_mask == FEATURE_LIVE_SUPPORTED && s.features.cpu_load == 500);
    edge = a; edge.total_pages = max_scalable; edge.free_pages = 0;
    CHECK(derive_from_telemetry(&edge, &b, &s) == TelemetryStatus::Ok);
    CHECK(s.valid_mask == FEATURE_LIVE_SUPPORTED && s.cpu_status == CpuStatus::Available);

    /* Reset and no-new-sample remain CpuStatus values, not malformed input. */
    CHECK(derive_from_telemetry(&b, &a, &s) == TelemetryStatus::Ok);
    CHECK(s.cpu_status == CpuStatus::CountersReset && !(s.valid_mask & FEATURE_CPU));
    CHECK(derive_from_telemetry(&a, &a, &s) == TelemetryStatus::Ok);
    CHECK(s.cpu_status == CpuStatus::NoNewSamples && !(s.valid_mask & FEATURE_CPU));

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

    security_tests();
    history_boundary_tests();

    if (failures) { printf("%d failure(s)\n", failures); return 1; }
    printf("heart_ai_bridge_test: OK\n");
    return 0;
}
