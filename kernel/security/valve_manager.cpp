#include "valve_manager.hpp"

namespace
{
    bool valid_state(ValveManager::SystemState state)
    {
        return state == ValveManager::SystemState::Normal ||
               state == ValveManager::SystemState::Alert ||
               state == ValveManager::SystemState::Protect ||
               state == ValveManager::SystemState::Recovery;
    }

    ValveManager::Decision confirmation_decision(bool confirmed)
    {
        return confirmed ? ValveManager::Decision::Safe
                         : ValveManager::Decision::Confirm;
    }
}

namespace ValveManager
{
    Decision evaluate(Action action, SystemState state, bool confirmed)
    {
        if (!valid_state(state))
            return Decision::Block;

        switch (action)
        {
        case Action::ReadTelemetry:
        case Action::ReadFile:
            return Decision::Safe;

        case Action::LaunchProgram:
            if (state == SystemState::Protect ||
                state == SystemState::Recovery)
            {
                return Decision::Block;
            }
            return confirmation_decision(confirmed);

        case Action::WriteTestDisk:
        case Action::DeleteData:
            if (state == SystemState::Protect ||
                state == SystemState::Recovery)
            {
                return Decision::Block;
            }
            return confirmation_decision(confirmed);

        case Action::RawHardwareAccess:
        case Action::ModifyKernel:
        case Action::Invalid:
            return Decision::Block;
        }

        return Decision::Block;
    }

    bool self_test()
    {
        return evaluate(Action::ReadTelemetry, SystemState::Normal, false) ==
                   Decision::Safe &&
               evaluate(Action::ReadFile, SystemState::Protect, false) ==
                   Decision::Safe &&
               evaluate(Action::LaunchProgram, SystemState::Normal, false) ==
                   Decision::Confirm &&
               evaluate(Action::LaunchProgram, SystemState::Normal, true) ==
                   Decision::Safe &&
               evaluate(Action::WriteTestDisk, SystemState::Alert, false) ==
                   Decision::Confirm &&
               evaluate(Action::DeleteData, SystemState::Normal, true) ==
                   Decision::Safe &&
               evaluate(Action::WriteTestDisk, SystemState::Protect, true) ==
                   Decision::Block &&
               evaluate(Action::LaunchProgram, SystemState::Recovery, true) ==
                   Decision::Block &&
               evaluate(Action::RawHardwareAccess, SystemState::Normal, true) ==
                   Decision::Block &&
               evaluate(Action::ModifyKernel, SystemState::Normal, true) ==
                   Decision::Block &&
               evaluate(Action::Invalid, SystemState::Normal, true) ==
                   Decision::Block &&
               evaluate(Action::ReadFile,
                        static_cast<SystemState>(0xFF), false) ==
                   Decision::Block;
    }
}
