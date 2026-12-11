/* Boundary-model test for HeartAI::classify (host only, standard library only).
 * classifier.cpp is compiled with a fixture model (see the Makefile target
 * test-heart-ai-model-bounds) and this program checks one exact result. It
 * exercises the inference arithmetic at the supported weight limits; it does
 * not train, validate, or deploy a model. */
#include "../heart/HeartAI/classifier.hpp"

#include <cstdio>

#ifndef FEATURES
#error "define FEATURES, e.g. -DFEATURES={1000,1000,1000,1000,1000,1000}"
#endif
#ifndef EXPECT_SCORE
#error "define EXPECT_SCORE"
#endif

int main()
{
    HeartAI::Features features = FEATURES;
    HeartAI::Result result{HeartAI::Classification::Critical, 12345, 0};
    if (!HeartAI::classify(&features, &result))
    {
        std::printf("FAIL: classify rejected valid features\n");
        return 1;
    }
    /* Every output ties in the fixture models, so the earliest label wins. */
    if (result.classification != HeartAI::Classification::Normal ||
        result.score != EXPECT_SCORE ||
        result.model_version != HeartAI::MODEL_VERSION ||
        result.score > HeartAI::SCORE_ABS_BOUND ||
        result.score < -HeartAI::SCORE_ABS_BOUND)
    {
        std::printf("FAIL: score %d (expected %d), class %d\n",
                    static_cast<int>(result.score),
                    static_cast<int>(EXPECT_SCORE),
                    static_cast<int>(result.classification));
        return 1;
    }
    std::printf("PASS: score %d\n", static_cast<int>(result.score));
    return 0;
}
