#pragma once

#include <stdint.h>

/* Largest supported score: every parameter at +8000, all features 1000.
   Host-test fixture only; not a trained or deployable model. */
namespace HeartAIModel
{
    constexpr int16_t hidden_weights[5][6] = {
        {8000, 8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000, 8000}
    };
    constexpr int32_t hidden_bias[5] = {8000, 8000, 8000, 8000, 8000};
    constexpr int16_t output_weights[5][5] = {
        {8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000},
        {8000, 8000, 8000, 8000, 8000}
    };
    constexpr int32_t output_bias[5] = {8000, 8000, 8000, 8000, 8000};
}
