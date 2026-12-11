#pragma once

#include <stdint.h>

namespace HeartAI
{
    constexpr uint32_t MODEL_VERSION = 1;
    constexpr uint16_t FEATURE_MAX = 1000;

    /* Supported model envelope. Every weight and bias is a fixed-point value
       scaled by 1000 and must satisfy |value| <= MODEL_PARAMETER_LIMIT (the
       range tools/train_heart_ai.py can export, i.e. +/-8.0). classifier.cpp
       refuses to compile a model outside it or with other dimensions. For any
       such model and any valid features, the hidden activations are at most
       56000 and Result::score lies within +/-SCORE_ABS_BOUND (derived in
       classifier.cpp), so int32 arithmetic cannot wrap. */
    constexpr int32_t MODEL_PARAMETER_LIMIT = 8000;
    constexpr int32_t SCORE_ABS_BOUND = 2248000;

    enum class Classification : uint8_t
    {
        Normal,
        HighLoad,
        MemoryPressure,
        Anomaly,
        Critical
    };

    /* Inputs are normalized to 0..1000 by the caller. */
    struct Features
    {
        uint16_t cpu_load;
        uint16_t memory_pressure;
        uint16_t process_load;
        uint16_t io_load;
        uint16_t temperature_pressure;
        uint16_t security_threat;
    };

    /* `score` is the winning output's raw fixed-point score: not a
       probability and not a calibrated confidence. */
    struct Result
    {
        Classification classification;
        int32_t score;
        uint32_t model_version;
    };

    /* Advisory only: this prototype must never authorize or execute actions.

       Returns false, leaving *result untouched, if either pointer is null or
       any feature exceeds FEATURE_MAX; no partial result is ever written.

       Arithmetic (all deterministic integer math): a hidden activation is
       (bias*1000 + sum(feature*weight)) / 1000, truncated toward zero, then
       ReLU-clamped at 0. Each output term hidden*weight/1000 is truncated
       toward zero individually before it is added to the output bias. The
       highest score wins; a tie goes to the earliest label in enum order
       (Normal, HighLoad, MemoryPressure, Anomaly, Critical). */
    bool classify(const Features* features, Result* result);
}
