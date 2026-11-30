#include "classifier.hpp"

#include <stddef.h>

namespace
{
    constexpr int32_t WEIGHT_SCALE = 1000;
    constexpr size_t INPUT_COUNT = 5;
    constexpr size_t HIDDEN_COUNT = 5;
    constexpr size_t CLASS_COUNT = 5;

    /* Hand-authored starter weights; this is not a trained model. */
    constexpr int16_t hidden_weights[HIDDEN_COUNT][INPUT_COUNT] = {
        {1000, 0, 500, 500, 0},
        {0, 1000, 0, 0, 0},
        {0, 0, 0, 0, 1000},
        {0, 500, 0, 0, 500},
        {-500, 0, 0, 0, 1000}
    };
    constexpr int32_t hidden_bias[HIDDEN_COUNT] = {
        -700, -650, -650, -800, -600
    };
    constexpr int16_t output_weights[CLASS_COUNT][HIDDEN_COUNT] = {
        {-2, -2, -2, -2, -2},
        {3, 0, 0, 0, 0},
        {0, 3, 0, 0, 0},
        {0, 0, 0, 0, 3},
        {0, 0, 2, 4, 0}
    };
    constexpr int32_t output_bias[CLASS_COUNT] = {
        1000, 0, 0, 0, 0
    };
    constexpr HeartAI::Classification classes[CLASS_COUNT] = {
        HeartAI::Classification::Normal,
        HeartAI::Classification::HighLoad,
        HeartAI::Classification::MemoryPressure,
        HeartAI::Classification::Anomaly,
        HeartAI::Classification::Critical
    };

    uint16_t feature_at(const HeartAI::Features& features, size_t index)
    {
        switch (index)
        {
        case 0: return features.cpu_load;
        case 1: return features.memory_pressure;
        case 2: return features.process_load;
        case 3: return features.io_load;
        default: return features.temperature_pressure;
        }
    }
}

namespace HeartAI
{
    bool classify(const Features* features, Result* result)
    {
        if (!features || !result)
            return false;

        for (size_t input = 0; input < INPUT_COUNT; ++input)
        {
            if (feature_at(*features, input) > FEATURE_MAX)
                return false;
        }

        int32_t hidden[HIDDEN_COUNT] = {};
        for (size_t neuron = 0; neuron < HIDDEN_COUNT; ++neuron)
        {
            int64_t sum = static_cast<int64_t>(hidden_bias[neuron]) *
                          WEIGHT_SCALE;
            for (size_t input = 0; input < INPUT_COUNT; ++input)
            {
                sum += static_cast<int64_t>(feature_at(*features, input)) *
                       hidden_weights[neuron][input];
            }
            const int64_t activation = sum / WEIGHT_SCALE;
            hidden[neuron] = activation > 0
                ? static_cast<int32_t>(activation) : 0;
        }

        int32_t best_score = INT32_MIN;
        Classification best_class = Classification::Normal;
        for (size_t output = 0; output < CLASS_COUNT; ++output)
        {
            int64_t score = output_bias[output];
            for (size_t neuron = 0; neuron < HIDDEN_COUNT; ++neuron)
            {
                score += static_cast<int64_t>(hidden[neuron]) *
                         output_weights[output][neuron];
            }
            if (score > best_score)
            {
                best_score = static_cast<int32_t>(score);
                best_class = classes[output];
            }
        }

        result->classification = best_class;
        result->score = best_score;
        result->model_version = MODEL_VERSION;
        return true;
    }
}
