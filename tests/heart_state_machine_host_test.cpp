#include "../kernel/heart/state_machine.hpp"

int main()
{
    using Heart::Signal;
    using Heart::State;

    if (!Heart::self_test() || !Heart::record_self_test())
        return 1;

    Heart::initialize();
    if (Heart::current_state() != State::Normal ||
        !Heart::report(Signal::HighLoad) ||
        Heart::current_state() != State::Alert ||
        !Heart::report(Signal::SecurityBreach) ||
        Heart::current_state() != State::Protect ||
        !Heart::report(Signal::RecoveryStarted) ||
        Heart::current_state() != State::Recovery ||
        !Heart::report(Signal::RecoveryComplete) ||
        Heart::current_state() != State::Normal ||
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

    if (Heart::record_count() != 8)
        return 3;

    Heart::Record breach{};
    if (!Heart::read_record(2, &breach) || breach.sequence != 2 ||
        breach.previous_state != State::Alert ||
        breach.signal != Signal::SecurityBreach ||
        breach.next_state != State::Protect ||
        Heart::read_record(0, &breach) ||
        Heart::read_record(9, &breach) ||
        Heart::read_record(2, nullptr))
        return 4;

    Heart::initialize();
    for (uint64_t index = 0; index < Heart::RECORD_CAPACITY + 3; ++index)
    {
        if (!Heart::report(Signal::HighLoad))
            return 5;
    }

    Heart::Record oldest{};
    Heart::Record newest{};
    if (Heart::record_count() != Heart::RECORD_CAPACITY + 3 ||
        Heart::read_record(1, &oldest) ||
        !Heart::read_record(4, &oldest) ||
        !Heart::read_record(Heart::RECORD_CAPACITY + 3, &newest) ||
        oldest.sequence != 4 || newest.sequence != Heart::RECORD_CAPACITY + 3 ||
        newest.signal != Signal::HighLoad || newest.previous_state != State::Alert ||
        newest.next_state != State::Alert)
        return 6;

    return 0;
}
