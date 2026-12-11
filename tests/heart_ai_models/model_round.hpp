#pragma once

#include <stdint.h>

/* Rounding probe: hidden[0]=1 and output term 1*-1/1000 must truncate toward zero (0), not floor (-1).
   Host-test fixture only; not a trained or deployable model. */
namespace HeartAIModel
{
    constexpr int16_t hidden_weights[5][6] = {
        {1000, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0}
    };
    constexpr int32_t hidden_bias[5] = {0, 0, 0, 0, 0};
    constexpr int16_t output_weights[5][5] = {
        {-1, 0, 0, 0, 0},
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0}
    };
    constexpr int32_t output_bias[5] = {0, 0, 0, 0, 0};
}
