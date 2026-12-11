#include "classifier.hpp"

#include <stddef.h>

#if defined(HEARTAI_TEST_MODEL_HEADER)
/* Host tests only: substitute boundary-case models. Never defined by the
   kernel or user-space builds. */
#include HEARTAI_TEST_MODEL_HEADER
#elif __has_include("trained_model.hpp")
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

    /* Model contract, enforced at compile time so an unsupported model can
       never be linked into a build. */
    static_assert(sizeof(hidden_weights) / sizeof(hidden_weights[0]) ==
                      HIDDEN_COUNT &&
                  sizeof(hidden_weights[0]) / sizeof(hidden_weights[0][0]) ==
                      INPUT_COUNT &&
                  sizeof(hidden_bias) / sizeof(hidden_bias[0]) ==
                      HIDDEN_COUNT &&
                  sizeof(output_weights) / sizeof(output_weights[0]) ==
                      CLASS_COUNT &&
                  sizeof(output_weights[0]) / sizeof(output_weights[0][0]) ==
                      HIDDEN_COUNT &&
                  sizeof(output_bias) / sizeof(output_bias[0]) == CLASS_COUNT,
                  "HeartAI model dimensions must be 6 inputs, 5 hidden, 5 classes");

    template <typename T, size_t Count>
    constexpr bool within_limit(const T (&values)[Count])
    {
        for (size_t index = 0; index < Count; ++index)
        {
            const int64_t value = values[index];
            if (value < -HeartAI::MODEL_PARAMETER_LIMIT ||
                value > HeartAI::MODEL_PARAMETER_LIMIT)
                return false;
        }
        return true;
    }

    template <typename T, size_t Rows, size_t Columns>
    constexpr bool within_limit(const T (&values)[Rows][Columns])
    {
        for (size_t row = 0; row < Rows; ++row)
        {
            if (!within_limit(values[row]))
                return false;
        }
        return true;
    }

    static_assert(within_limit(hidden_weights) && within_limit(hidden_bias) &&
                  within_limit(output_weights) && within_limit(output_bias),
                  "HeartAI model parameter is outside the supported +/-8000 "
                  "fixed-point range");

    /* Worst case over valid inputs: hidden <= (L*1000 + 6*1000*L) / 1000 and
       |score| <= L + 5 * (hidden * L / 1000). */
    constexpr int64_t HIDDEN_ABS_MAX =
        (static_cast<int64_t>(HeartAI::MODEL_PARAMETER_LIMIT) * WEIGHT_SCALE +
         static_cast<int64_t>(INPUT_COUNT) * HeartAI::FEATURE_MAX *
             HeartAI::MODEL_PARAMETER_LIMIT) / WEIGHT_SCALE;
    constexpr int64_t SCORE_ABS_MAX =
        HeartAI::MODEL_PARAMETER_LIMIT +
        static_cast<int64_t>(HIDDEN_COUNT) *
            (HIDDEN_ABS_MAX * HeartAI::MODEL_PARAMETER_LIMIT / WEIGHT_SCALE);
    static_assert(HIDDEN_ABS_MAX <= INT32_MAX &&
                  SCORE_ABS_MAX == HeartAI::SCORE_ABS_BOUND &&
                  SCORE_ABS_MAX <= INT32_MAX,
                  "HeartAI score bound must fit int32");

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
