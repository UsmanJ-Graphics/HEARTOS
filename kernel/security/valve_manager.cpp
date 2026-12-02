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

    bool has_required_capability(ValveManager::Action action,
                                 Security::CapabilitySet capabilities)
    {
        switch (action)
        {
        case ValveManager::Action::ReadTelemetry:
        case ValveManager::Action::ReadFile:
            return true;
        case ValveManager::Action::LaunchProgram:
            return Security::has_capability(
                capabilities, Security::Capability::LaunchProgram);
        case ValveManager::Action::WriteTestDisk:
        case ValveManager::Action::DeleteData:
            return Security::has_capability(
                capabilities, Security::Capability::MutateTestDisk);
        case ValveManager::Action::RawHardwareAccess:
        case ValveManager::Action::ModifyKernel:
        case ValveManager::Action::Invalid:
            return false;
        }
        return false;
    }
}

namespace ValveManager
{
    Decision evaluate(Action action, Security::CapabilitySet capabilities,
                      SystemState state, bool confirmed)
    {
        if (!valid_state(state) ||
            !has_required_capability(action, capabilities))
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
        return evaluate(Action::ReadTelemetry, Security::NO_CAPABILITIES,
                        SystemState::Normal, false) ==
                   Decision::Safe &&
               evaluate(Action::ReadFile, Security::NO_CAPABILITIES,
                        SystemState::Protect, false) ==
                   Decision::Safe &&
               evaluate(Action::LaunchProgram,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Normal, false) ==
                   Decision::Confirm &&
               evaluate(Action::LaunchProgram,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Normal, true) ==
                   Decision::Safe &&
               evaluate(Action::WriteTestDisk,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Alert, false) ==
                   Decision::Confirm &&
               evaluate(Action::DeleteData,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Normal, true) ==
                   Decision::Safe &&
               evaluate(Action::WriteTestDisk,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Protect, true) ==
                   Decision::Block &&
               evaluate(Action::LaunchProgram,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Recovery, true) ==
                   Decision::Block &&
               evaluate(Action::RawHardwareAccess,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Normal, true) ==
                   Decision::Block &&
               evaluate(Action::ModifyKernel,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Normal, true) ==
                   Decision::Block &&
               evaluate(Action::Invalid,
                        Security::INTERACTIVE_SHELL_CAPABILITIES,
                        SystemState::Normal, true) ==
                   Decision::Block &&
               evaluate(Action::ReadFile, Security::NO_CAPABILITIES,
                        static_cast<SystemState>(0xFF), false) ==
                   Decision::Block &&
               evaluate(Action::LaunchProgram, Security::NO_CAPABILITIES,
                        SystemState::Normal, true) == Decision::Block &&
               evaluate(Action::DeleteData, Security::NO_CAPABILITIES,
                        SystemState::Normal, true) == Decision::Block;
    }
}
