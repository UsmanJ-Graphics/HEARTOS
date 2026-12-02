#include "authorization.hpp"

#include "../heart/state_machine.hpp"

#include "../drivers/keyboard.hpp"
#include "../drivers/serial.hpp"
#include "../drivers/vga.hpp"
#include "../process/scheduler.hpp"
#include "../process/process.hpp"

namespace
{
    bool keyboard_queue_empty()
    {
        return !Keyboard::has_key();
    }

    void write_both(const char* text)
    {
        VGA::write(text);
        Serial::write(text);
    }

    bool read_confirmation_key()
    {
        for (;;)
        {
            uint16_t key = 0;
            while (!Keyboard::read_key(&key))
            {
                if (Scheduler::block_current_if(keyboard_queue_empty))
                    continue;
                __asm__ __volatile__("sti; hlt; cli" ::: "memory");
            }

            if (key == 'y' || key == 'Y')
                return true;
            if (key == 'n' || key == 'N' || key == 0x1B)
                return false;
        }
    }
}

namespace ValveManager
{
    bool authorize(Action action, const char* description)
    {
        const SystemState state = Heart::current_state();
        const Security::CapabilitySet capabilities =
            Process::current_capabilities();
        const Decision initial = evaluate(action, capabilities, state, false);
        if (initial == Decision::Safe)
            return true;
        if (initial == Decision::Block)
        {
            write_both("\r\n[VALVE] Action blocked by HeartOS policy.\r\n");
            return false;
        }

        write_both("\r\n[VALVE] Confirm action: ");
        write_both(description ? description : "unnamed operation");
        write_both(". Press Y to approve or N to cancel: ");
        const bool confirmed = read_confirmation_key();
        write_both(confirmed ? "approved\r\n" : "cancelled\r\n");
        return evaluate(action, capabilities, Heart::current_state(), confirmed) ==
               Decision::Safe;
    }
}
