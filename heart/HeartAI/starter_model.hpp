#pragma once

#include <stdint.h>

namespace HeartAIModel
{
    constexpr int16_t hidden_weights[5][6] = {
        {1000, 0, 500, 500, 0, 0},
        {0, 1000, 0, 0, 0, 0},
        {0, 0, 0, 0, 1000, 0},
        {0, 500, 0, 0, 500, 0},
        {0, 0, 0, 0, 0, 1000}
    };
    constexpr int32_t hidden_bias[5] = {-700, -650, -650, -800, -600};
    constexpr int16_t output_weights[5][5] = {
        {-2000, -2000, -2000, -2000, -2000},
        {3000, 0, 0, 0, 0},
        {0, 3000, 0, 0, 0},
        {0, 0, 0, 0, 3000},
        {0, 0, 2000, 4000, 0}
    };
    constexpr int32_t output_bias[5] = {1000, 0, 0, 0, 0};
}
