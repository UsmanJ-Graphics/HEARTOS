#pragma once

#include <stdint.h>

namespace HeartAI
{
    constexpr uint32_t MODEL_VERSION = 1;
    constexpr uint16_t FEATURE_MAX = 1000;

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

    struct Result
    {
        Classification classification;
        int32_t score;
        uint32_t model_version;
    };

    /* Advisory only: this prototype must never authorize or execute actions. */
    bool classify(const Features* features, Result* result);
}
