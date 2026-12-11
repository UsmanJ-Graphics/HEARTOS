#include "../heart/HeartAI/classifier.hpp"

#include <initializer_list>

namespace
{
    bool expect(HeartAI::Features features,
                HeartAI::Classification expected)
    {
        HeartAI::Result result{};
        return HeartAI::classify(&features, &result) &&
               result.classification == expected &&
               result.model_version == HeartAI::MODEL_VERSION;
    }
}

/* Weight-specific expectations hold for the checked-in starter model only. */
#if !__has_include("../heart/HeartAI/trained_model.hpp")
#define HEARTAI_STARTER_MODEL 1
#endif

int main()
{
#ifdef HEARTAI_STARTER_MODEL
    if (!expect({100, 100, 100, 100, 100, 0},
                HeartAI::Classification::Normal) ||
        !expect({950, 100, 800, 800, 100, 0},
                HeartAI::Classification::HighLoad) ||
        !expect({100, 950, 100, 100, 100, 0},
                HeartAI::Classification::MemoryPressure) ||
        !expect({100, 100, 100, 100, 100, 1000},
                HeartAI::Classification::Anomaly) ||
        !expect({100, 1000, 100, 100, 1000, 0},
                HeartAI::Classification::Critical))
        return 1;
#endif

    HeartAI::Result result{};
    HeartAI::Features invalid = {1001, 0, 0, 0, 0, 0};
    if (HeartAI::classify(&invalid, &result) ||
        HeartAI::classify(nullptr, &result) ||
        HeartAI::classify(&invalid, nullptr))
        return 2;

    /* Rejection never writes a partial result, for any single bad feature. */
    const HeartAI::Result sentinel = {HeartAI::Classification::Critical,
                                      -777, 0xDEADBEEFu};
    for (int field = 0; field < 6; ++field)
    {
        for (uint16_t bad : {static_cast<uint16_t>(1001),
                             static_cast<uint16_t>(65535)})
        {
            uint16_t values[6] = {0, 0, 0, 0, 0, 0};
            values[field] = bad;
            HeartAI::Features features = {values[0], values[1], values[2],
                                          values[3], values[4], values[5]};
            HeartAI::Result untouched = sentinel;
            if (HeartAI::classify(&features, &untouched) ||
                untouched.classification != sentinel.classification ||
                untouched.score != sentinel.score ||
                untouched.model_version != sentinel.model_version)
                return 3;
        }
    }
    {
        HeartAI::Features valid = {10, 10, 10, 10, 10, 10};
        HeartAI::Result untouched = sentinel;
        if (HeartAI::classify(nullptr, &untouched) ||
            HeartAI::classify(&valid, nullptr) ||
            untouched.score != sentinel.score)
            return 4;
    }

    /* Boundaries: each feature alone at 0 and at 1000, and every all-0/1000
       combination. Model-independent: the call succeeds, the label is valid,
       the score is within the documented bound, and repeating it gives the
       identical result. */
    for (unsigned mask = 0; mask < 64; ++mask)
    {
        uint16_t v[6];
        for (int field = 0; field < 6; ++field)
            v[field] = (mask >> field) & 1 ? HeartAI::FEATURE_MAX : 0;
        HeartAI::Features features = {v[0], v[1], v[2], v[3], v[4], v[5]};
        HeartAI::Result first{}, second{};
        if (!HeartAI::classify(&features, &first) ||
            !HeartAI::classify(&features, &second) ||
            first.classification != second.classification ||
            first.score != second.score ||
            first.model_version != HeartAI::MODEL_VERSION ||
            first.score > HeartAI::SCORE_ABS_BOUND ||
            first.score < -HeartAI::SCORE_ABS_BOUND ||
            static_cast<int>(first.classification) >
                static_cast<int>(HeartAI::Classification::Critical))
            return 5;
    }

#ifdef HEARTAI_STARTER_MODEL
    /* Starter-model fixed-point details. All inputs zero: only the output
       biases remain, so Normal wins with its bias as the raw score. */
    {
        HeartAI::Features zero = {0, 0, 0, 0, 0, 0};
        HeartAI::Result r{};
        if (!HeartAI::classify(&zero, &r) ||
            r.classification != HeartAI::Classification::Normal ||
            r.score != 1000)
            return 6;
    }
    /* Tie contract: at cpu_load 900 HighLoad and Normal both score 600, and
       the earlier label (Normal) wins; one step higher HighLoad leads. */
    {
        HeartAI::Features tie = {900, 0, 0, 0, 0, 0};
        HeartAI::Result r{};
        if (!HeartAI::classify(&tie, &r) ||
            r.classification != HeartAI::Classification::Normal ||
            r.score != 600)
            return 7;
        HeartAI::Features above = {901, 0, 0, 0, 0, 0};
        if (!HeartAI::classify(&above, &r) ||
            r.classification != HeartAI::Classification::HighLoad ||
            r.score != 603)
            return 8;
    }
    /* Truncation: cpu 700 with process load 3 gives a hidden sum of 1500/1000,
       truncated to 1, so Normal scores 1000 - 2*1 = 998 (not rounded up). */
    {
        HeartAI::Features partial = {700, 0, 3, 0, 0, 0};
        HeartAI::Result r{};
        if (!HeartAI::classify(&partial, &r) ||
            r.classification != HeartAI::Classification::Normal ||
            r.score != 998)
            return 9;
    }
#endif

    return 0;
}
