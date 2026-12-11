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

    /* Discard keys that were already queued when the prompt appeared, so type-
       ahead cannot answer a question the operator has not seen. Uses only the
       existing has_key/read_key API; stops if the two ever disagree. */
    void discard_queued_keys()
    {
        uint16_t discarded = 0;
        while (Keyboard::has_key())
        {
            if (!Keyboard::read_key(&discarded))
                break;
        }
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
        discard_queued_keys();
        const bool confirmed = read_confirmation_key();
        write_both(confirmed ? "approved\r\n" : "cancelled\r\n");
        if (evaluate(action, capabilities, Heart::current_state(), confirmed) ==
            Decision::Safe)
            return true;
        /* Only a Heart state change can turn a confirmed action into a block
           here (the capability set is unchanged), so say so instead of leaving
           "approved" on screen with no explanation. */
        if (confirmed)
            write_both("[VALVE] Approval withdrawn: Heart state changed while "
                       "confirmation was pending. Action blocked.\r\n");
        return false;
    }
}
