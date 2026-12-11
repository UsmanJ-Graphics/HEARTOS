#pragma once

#include <stdint.h>

/* One hidden weight beyond the +/-8000 envelope; must fail to compile.
   Host-test fixture only; not a trained or deployable model. */
namespace HeartAIModel
{
    constexpr int16_t hidden_weights[5][6] = {
        {8001, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0}
    };
    constexpr int32_t hidden_bias[5] = {0, 0, 0, 0, 0};
    constexpr int16_t output_weights[5][5] = {
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0}
    };
    constexpr int32_t output_bias[5] = {0, 0, 0, 0, 0};
}
