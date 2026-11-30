#include "../heart/HeartAI/classifier.hpp"

namespace
{
    bool expect(HeartAI::Features features,
                HeartAI::Classification expected)
    {
        HeartAI::Result result{};
        return HeartAI::classify(&features, &result) &&
               result.classification == expected &&
               result.model_version == HeartAI::MODEL_VERSION;
    }
}

int main()
{
    if (!expect({100, 100, 100, 100, 100, 0},
                HeartAI::Classification::Normal) ||
        !expect({950, 100, 800, 800, 100, 0},
                HeartAI::Classification::HighLoad) ||
        !expect({100, 950, 100, 100, 100, 0},
                HeartAI::Classification::MemoryPressure) ||
        !expect({100, 100, 100, 100, 100, 1000},
                HeartAI::Classification::Anomaly) ||
        !expect({100, 1000, 100, 100, 1000, 0},
                HeartAI::Classification::Critical))
        return 1;

    HeartAI::Result result{};
    HeartAI::Features invalid = {1001, 0, 0, 0, 0, 0};
    if (HeartAI::classify(&invalid, &result) ||
        HeartAI::classify(nullptr, &result) ||
        HeartAI::classify(&invalid, nullptr))
        return 2;

    return 0;
}
