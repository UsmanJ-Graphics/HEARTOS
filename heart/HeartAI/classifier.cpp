#include "classifier.hpp"

#include <stddef.h>

#if __has_include("trained_model.hpp")
#include "trained_model.hpp"
#else
#include "starter_model.hpp"
#endif

namespace
{
    constexpr int32_t WEIGHT_SCALE = 1000;
    constexpr size_t INPUT_COUNT = 6;
    constexpr size_t HIDDEN_COUNT = 5;
    constexpr size_t CLASS_COUNT = 5;

    using HeartAIModel::hidden_bias;
    using HeartAIModel::hidden_weights;
    using HeartAIModel::output_bias;
    using HeartAIModel::output_weights;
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
        case 4: return features.temperature_pressure;
        default: return features.security_threat;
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
                         output_weights[output][neuron] / WEIGHT_SCALE;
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
