#include "../kernel/heart/instincts.hpp"
#include "../kernel/heart/state_machine.hpp"
#include "../kernel/security/valve_manager.hpp"

int main()
{
    using Heart::Instincts::Observation;
    using Heart::Instincts::Response;
    using Heart::State;

    if (!Heart::Instincts::self_test() ||
        !Heart::Instincts::unsupported_syscall_self_test() ||
        !Heart::Instincts::memory_pressure_self_test() ||
        !Heart::Instincts::run_queue_self_test())
        return 1;

    Heart::initialize();
    Heart::Instincts::initialize();
    if (Heart::Instincts::observe_free_pages(
            Heart::Instincts::MEMORY_PRESSURE_LIMIT_PAGES + 1) !=
            Response::NoChange ||
        Heart::Instincts::observe_free_pages(
            Heart::Instincts::MEMORY_PRESSURE_LIMIT_PAGES) !=
            Response::Protect ||
        Heart::current_state() != State::Protect ||
        ValveManager::evaluate(ValveManager::Action::LaunchProgram,
                               Security::INTERACTIVE_SHELL_CAPABILITIES,
                               Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::ReadTelemetry,
                               Security::NO_CAPABILITIES,
                               Heart::current_state(), false) !=
            ValveManager::Decision::Safe)
        return 5;

    Heart::initialize();
    Heart::Instincts::initialize();
    for (uint8_t index = 0;
         index < Heart::Instincts::UNSUPPORTED_SYSCALL_LIMIT - 1; ++index)
    {
        if (Heart::Instincts::observe_unsupported_syscall(50) != Response::NoChange)
            return 2;
    }
    if (Heart::Instincts::observe_unsupported_syscall(50) != Response::Protect ||
        ValveManager::evaluate(ValveManager::Action::LaunchProgram,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::WriteTestDisk,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::ReadTelemetry,
                              Security::NO_CAPABILITIES,
                              Heart::current_state(), false) !=
            ValveManager::Decision::Safe)
        return 3;

    Heart::initialize();
    Heart::Instincts::initialize();
    if (Heart::Instincts::observe(Observation::SecurityBreach) !=
            Response::Protect ||
        Heart::current_state() != State::Protect ||
        ValveManager::evaluate(ValveManager::Action::LaunchProgram,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::WriteTestDisk,
                              Security::INTERACTIVE_SHELL_CAPABILITIES,
                              Heart::current_state(), true) !=
            ValveManager::Decision::Block ||
        ValveManager::evaluate(ValveManager::Action::ReadTelemetry,
                              Security::NO_CAPABILITIES,
                              Heart::current_state(), false) !=
            ValveManager::Decision::Safe)
        return 4;

    return 0;
}
