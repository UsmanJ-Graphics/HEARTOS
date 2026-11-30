#include "../kernel/heart/state_machine.hpp"

int main()
{
    using Heart::Signal;
    using Heart::State;

    if (!Heart::self_test())
        return 1;

    Heart::initialize();
    if (Heart::current_state() != State::Normal ||
        !Heart::report(Signal::HighLoad) ||
        Heart::current_state() != State::Alert ||
        !Heart::report(Signal::SevereMemoryPressure) ||
        Heart::current_state() != State::Protect ||
        !Heart::report(Signal::RecoveryStarted) ||
        Heart::current_state() != State::Recovery ||
        !Heart::report(Signal::RecoveryComplete) ||
        Heart::current_state() != State::Normal ||
        Heart::report(static_cast<Signal>(0xFF)))
        return 2;

    return 0;
}
