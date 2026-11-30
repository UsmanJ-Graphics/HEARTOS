#include "kernel/security/valve_manager.hpp"

#include <iostream>

int main()
{
    if (!ValveManager::self_test())
    {
        std::cerr << "FAIL: ValveManager safety policy decisions\n";
        return 1;
    }

    std::cout << "PASS: ValveManager SAFE/CONFIRM/BLOCK policy decisions\n";
    return 0;
}
