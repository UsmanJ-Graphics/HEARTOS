/*
 * Host test for the REAL ValveManager::authorize (kernel/security/authorization.cpp),
 * linked together with the real valve_manager.cpp and heart/state_machine.cpp.
 *
 * Only hardware, input, scheduler and process boundaries are stubbed below:
 *   Keyboard::read_key / has_key, VGA::write, Serial::write,
 *   Scheduler::block_current_if, Process::current_capabilities.
 * Policy and authorization logic are NOT modelled; they run as shipped.
 *
 * No privileged instruction is executed. authorization.cpp contains
 * "sti; hlt; cli" on its blocking path, which is reached only when
 * Keyboard::read_key returns false AND Scheduler::block_current_if returns
 * false. The fake keyboard below returns true on EVERY read (when its script is
 * exhausted it delivers ESC and records an overrun), and the scheduler stub is
 * a terminating guard that never returns, so that path is unreachable here.
 *
 * What this proves: the sequence of capability check, state check, prompt,
 * key read, re-read of Heart state, and second evaluation in the actual C++
 * source. What it does NOT prove: PS/2 hardware or keyboard-queue timing,
 * scheduler blocking/wakeup, console rendering, or the system as a whole.
 * Only a kernel boot (QEMU) exercises those.
 */
#include "kernel/security/authorization.hpp"

#include "kernel/heart/state_machine.hpp"
#include "kernel/security/capabilities.hpp"
#include "kernel/security/valve_manager.hpp"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace
{
    constexpr size_t MAX_KEYS = 16;
    constexpr size_t TEXT_CAPACITY = 2048;

    struct Harness
    {
        uint16_t keys[MAX_KEYS];
        size_t key_count;
        size_t next_key;
        size_t stale_count;              /* leading keys typed before the prompt appeared */
        size_t read_key_calls;
        size_t has_key_calls;
        size_t overruns;                 /* reads requested beyond the script */
        char vga[TEXT_CAPACITY];
        char serial[TEXT_CAPACITY];
        Security::CapabilitySet capabilities;
        void (*after_key)();             /* runs inside read_key, after a key is chosen */
        const char* output_trigger;      /* substring of a VGA write that fires on_output */
        void (*on_output)();
        bool output_fired;
        bool after_key_fired;
    };

    Harness h;

    void append(char* buffer, const char* text)
    {
        const size_t used = strlen(buffer);
        const size_t room = TEXT_CAPACITY - 1 - used;
        strncpy(buffer + used, text, room);
        buffer[used + (strlen(text) < room ? strlen(text) : room)] = '\0';
    }

    size_t count_substring(const char* text, const char* needle)
    {
        size_t count = 0;
        for (const char* p = strstr(text, needle); p; p = strstr(p + 1, needle))
            ++count;
        return count;
    }

    void reset(Security::CapabilitySet capabilities,
               const uint16_t* keys = nullptr, size_t key_count = 0,
               size_t stale_count = 0)
    {
        memset(&h, 0, sizeof(h));
        h.capabilities = capabilities;
        for (size_t i = 0; i < key_count && i < MAX_KEYS; ++i)
            h.keys[i] = keys[i];
        h.key_count = key_count;
        h.stale_count = stale_count;
        Heart::initialize();             /* real state machine: NORMAL, no records */
    }

    /* State changes injected at precise points of the real authorize flow. */
    void breach() { Heart::report(Heart::Signal::SecurityBreach); }   /* -> PROTECT  */
    void critical() { Heart::report(Heart::Signal::CriticalFailure); } /* -> RECOVERY */
    void high_load() { Heart::report(Heart::Signal::HighLoad); }       /* NORMAL -> ALERT */

    int failures;
    void check(bool condition, int line, const char* text)
    {
        if (!condition)
        {
            printf("FAIL line %d: %s\n", line, text);
            ++failures;
        }
    }
#define CHECK(c) check((c), __LINE__, #c)

    bool no_input_requested()
    {
        return h.read_key_calls == 0 && h.has_key_calls == 0 &&
               h.next_key == 0 && h.overruns == 0 &&
               count_substring(h.vga, "Confirm action:") == 0;
    }

    size_t prompts() { return count_substring(h.vga, "Confirm action:"); }
}

/* ------------------------- boundary stubs (harness only) ------------------ */

namespace Keyboard
{
    /* True while keys typed before the prompt are still queued. The operator's
       answer (the rest of the script) only exists after the prompt is shown. */
    bool has_key()
    {
        ++h.has_key_calls;
        return h.next_key < h.stale_count;
    }

    /* Synchronous: always delivers a key, so the blocking path is never entered. */
    bool read_key(uint16_t* key)
    {
        ++h.read_key_calls;
        if (h.next_key < h.key_count)
        {
            *key = h.keys[h.next_key++];
        }
        else
        {
            ++h.overruns;
            *key = 0x1B;                 /* cancel, so the real loop still terminates */
        }
        if (h.after_key && !h.after_key_fired)
        {
            h.after_key_fired = true;
            h.after_key();
        }
        return true;
    }
}

namespace Serial
{
    void write(const char* text) { append(h.serial, text); }
}

namespace VGA
{
    void write(const char* text)
    {
        append(h.vga, text);
        if (h.on_output && !h.output_fired && strstr(text, h.output_trigger))
        {
            h.output_fired = true;
            h.on_output();
        }
    }
}

namespace Scheduler
{
    /* Terminating guard: reaching it means the fake keyboard failed to deliver,
       and the privileged sti/hlt/cli that follows it in authorization.cpp must
       never run on the host. */
    bool block_current_if(bool (*)())
    {
        static const char message[] =
            "FATAL: authorize entered its blocking path; fake keyboard must deliver a key\n";
        (void)!write(2, message, sizeof(message) - 1);
        _exit(3);
    }
}

namespace Process
{
    Security::CapabilitySet current_capabilities() { return h.capabilities; }
}

/* ------------------------------- tests ------------------------------------ */

using ValveManager::Action;
using ValveManager::authorize;

constexpr Security::CapabilitySet FULL = Security::INTERACTIVE_SHELL_CAPABILITIES;
constexpr Security::CapabilitySet LAUNCH_ONLY =
    static_cast<Security::CapabilitySet>(Security::Capability::LaunchProgram);
constexpr Security::CapabilitySet MUTATE_ONLY =
    static_cast<Security::CapabilitySet>(Security::Capability::MutateTestDisk);

static const Action ELIGIBLE[] = {Action::LaunchProgram, Action::WriteTestDisk,
                                  Action::DeleteData};

static void test_y_authorizes_one_action()
{
    for (Action action : ELIGIBLE)
    {
        const uint16_t keys[] = {'Y'};
        reset(FULL, keys, 1);
        CHECK(authorize(action, "test action"));
        CHECK(h.read_key_calls == 1 && h.next_key == 1 && h.overruns == 0);
        CHECK(prompts() == 1 && strstr(h.vga, "test action") && strstr(h.vga, "approved"));
        CHECK(strstr(h.serial, "approved"));                    /* mirrored to serial */
        CHECK(Heart::current_state() == Heart::State::Normal);
    }

    /* Lowercase y, a null description, and ignored keys before the answer. */
    const uint16_t lower[] = {'y'};
    reset(FULL, lower, 1);
    CHECK(authorize(Action::LaunchProgram, nullptr));
    CHECK(strstr(h.vga, "unnamed operation"));

    const uint16_t noisy[] = {'x', 0x100 /* arrow */, ' ', 'y'};
    reset(FULL, noisy, 4);
    CHECK(authorize(Action::WriteTestDisk, "noisy"));
    CHECK(h.read_key_calls == 4 && prompts() == 1 && h.overruns == 0);

    /* ALERT is still eligible for confirmation. */
    const uint16_t y[] = {'Y'};
    reset(FULL, y, 1);
    high_load();
    CHECK(Heart::current_state() == Heart::State::Alert);
    CHECK(authorize(Action::LaunchProgram, "in alert"));
    CHECK(h.read_key_calls == 1);
}

static void test_n_cancels()
{
    const uint16_t answers[][1] = {{'N'}, {'n'}, {0x1B}};
    for (const auto& answer : answers)
        for (Action action : ELIGIBLE)
        {
            reset(FULL, answer, 1);
            CHECK(!authorize(action, "cancel me"));
            CHECK(h.read_key_calls == 1 && prompts() == 1 && h.overruns == 0);
            CHECK(strstr(h.vga, "cancelled") && !strstr(h.vga, "approved"));
            CHECK(!strstr(h.vga, "Approval withdrawn"));
        }
}

static void test_missing_capability_blocks_before_any_input()
{
    const uint16_t y[] = {'Y'};

    reset(Security::NO_CAPABILITIES, y, 1);
    for (Action action : ELIGIBLE)
        CHECK(!authorize(action, "no caps"));
    CHECK(no_input_requested());                  /* nothing read, nothing prompted */
    CHECK(count_substring(h.vga, "[VALVE] Action blocked by HeartOS policy.") == 3);

    /* Each capability covers only its own actions. */
    reset(LAUNCH_ONLY, y, 1);
    CHECK(!authorize(Action::WriteTestDisk, "w") && !authorize(Action::DeleteData, "d"));
    CHECK(no_input_requested());
    CHECK(authorize(Action::LaunchProgram, "launch"));      /* and this one prompts */
    CHECK(h.read_key_calls == 1);

    reset(MUTATE_ONLY, y, 1);
    CHECK(!authorize(Action::LaunchProgram, "l"));
    CHECK(no_input_requested());
    CHECK(authorize(Action::DeleteData, "delete"));
    CHECK(h.read_key_calls == 1);

    /* Never-permitted actions are blocked without input even with all caps. */
    reset(FULL, y, 1);
    CHECK(!authorize(Action::RawHardwareAccess, "raw"));
    CHECK(!authorize(Action::ModifyKernel, "kernel"));
    CHECK(!authorize(Action::Invalid, "invalid"));
    CHECK(no_input_requested());

    /* Safe actions need no capability and no prompt, even when protected. */
    reset(Security::NO_CAPABILITIES, y, 1);
    critical();
    CHECK(authorize(Action::ReadTelemetry, "telemetry") && authorize(Action::ReadFile, "file"));
    CHECK(no_input_requested());
}

static void test_blocked_states_block_before_prompt()
{
    const uint16_t y[] = {'Y', 'Y', 'Y'};
    void (*to_state[])() = {breach, critical};
    const Heart::State expected[] = {Heart::State::Protect, Heart::State::Recovery};

    for (size_t i = 0; i < 2; ++i)
    {
        reset(FULL, y, 3);
        to_state[i]();
        CHECK(Heart::current_state() == expected[i]);
        for (Action action : ELIGIBLE)
            CHECK(!authorize(action, "blocked"));
        CHECK(no_input_requested());              /* queued Y keys were never consumed */
        CHECK(count_substring(h.vga, "[VALVE] Action blocked by HeartOS policy.") == 3);
        CHECK(!strstr(h.vga, "Approval withdrawn"));
    }

    /* ALERT escalating to PROTECT before the call also blocks first. */
    reset(FULL, y, 1);
    high_load();
    breach();
    CHECK(Heart::current_state() == Heart::State::Protect);
    CHECK(!authorize(Action::LaunchProgram, "after escalation"));
    CHECK(no_input_requested());
}

static void test_state_change_during_pending_confirmation()
{
    const uint16_t y[] = {'Y'};
    const struct { void (*change)(); Heart::State state; const char* name; } changes[] = {
        {breach, Heart::State::Protect, "PROTECT"},
        {critical, Heart::State::Recovery, "RECOVERY"},
    };

    for (const auto& c : changes)
        for (Action action : ELIGIBLE)
        {
            /* (a) Exact window: after the Y was read and accepted (the
               "approved" line is printed only then) and before the final
               evaluation. */
            reset(FULL, y, 1);
            h.output_trigger = "approved";
            h.on_output = c.change;
            CHECK(!authorize(action, "race after key"));
            CHECK(h.output_fired && h.read_key_calls == 1 && h.overruns == 0);
            CHECK(prompts() == 1 && Heart::current_state() == c.state);
            CHECK(count_substring(h.vga, "Approval withdrawn") == 1 &&
                  count_substring(h.serial, "Approval withdrawn") == 1);

            /* (b) While the prompt is pending, as the key is returned. */
            reset(FULL, y, 1);
            h.after_key = c.change;
            CHECK(!authorize(action, "race during read"));
            CHECK(h.after_key_fired && h.read_key_calls == 1 && prompts() == 1);
            CHECK(count_substring(h.vga, "Approval withdrawn") == 1);
            CHECK(Heart::current_state() == c.state);
        }

    /* From ALERT as well. */
    reset(FULL, y, 1);
    high_load();
    h.output_trigger = "approved";
    h.on_output = breach;
    CHECK(!authorize(Action::DeleteData, "alert then protect"));
    CHECK(h.output_fired && Heart::current_state() == Heart::State::Protect);

    /* Control: a change to a state that is still eligible does not deny, so the
       result above reflects the state evaluated, not merely "something changed". */
    reset(FULL, y, 1);
    h.output_trigger = "approved";
    h.on_output = high_load;
    CHECK(authorize(Action::LaunchProgram, "normal to alert"));
    CHECK(h.output_fired && Heart::current_state() == Heart::State::Alert);
    CHECK(!strstr(h.vga, "Approval withdrawn"));       /* nothing was withdrawn */

    /* The accepted Y does not outlive the denial: while protected the next
       request is blocked before any input is read. */
    reset(FULL, y, 1);
    h.output_trigger = "approved";
    h.on_output = breach;
    CHECK(!authorize(Action::LaunchProgram, "first"));
    const size_t reads = h.read_key_calls;
    CHECK(!authorize(Action::LaunchProgram, "second while protected"));
    CHECK(h.read_key_calls == reads && prompts() == 1 && h.overruns == 0);

    /* ...and after recovery to NORMAL a fresh Y/N is required again. */
    Heart::report(Heart::Signal::RecoveryStarted);
    Heart::report(Heart::Signal::RecoveryComplete);
    CHECK(Heart::current_state() == Heart::State::Normal);
    h.output_trigger = nullptr;
    h.on_output = nullptr;
    CHECK(!authorize(Action::LaunchProgram, "after recovery, no new Y"));
    CHECK(h.overruns == 1 && prompts() == 2);       /* it asked again; no old Y reused */
}

static void test_confirmation_is_not_persistent()
{
    /* Two requests, two Y answers. */
    const uint16_t yy[] = {'Y', 'Y'};
    reset(FULL, yy, 2);
    CHECK(authorize(Action::LaunchProgram, "first"));
    CHECK(authorize(Action::LaunchProgram, "second"));
    CHECK(h.read_key_calls == 2 && prompts() == 2 && h.overruns == 0);

    /* A single Y does not carry over to the same action, or to a different one. */
    const uint16_t one[] = {'Y'};
    reset(FULL, one, 1);
    CHECK(authorize(Action::LaunchProgram, "first"));
    CHECK(!authorize(Action::LaunchProgram, "same action again"));
    CHECK(h.overruns == 1 && prompts() == 2);

    reset(FULL, one, 1);
    CHECK(authorize(Action::WriteTestDisk, "write"));
    CHECK(!authorize(Action::DeleteData, "delete"));
    CHECK(h.overruns == 1 && prompts() == 2);

    /* An N answer is not remembered either. */
    const uint16_t ny[] = {'N', 'Y'};
    reset(FULL, ny, 2);
    CHECK(!authorize(Action::LaunchProgram, "declined"));
    CHECK(authorize(Action::LaunchProgram, "retry"));
    CHECK(h.read_key_calls == 2 && h.overruns == 0);
}

static size_t consumed_when_prompt_finished;
static void note_consumed() { consumed_when_prompt_finished = h.next_key; }

static void test_keys_typed_before_the_prompt_are_not_an_answer()
{
    /* A Y typed before the prompt appeared must not approve; the operator's
       own N, typed after, decides. */
    const uint16_t stale_y_then_n[] = {'Y', 'N'};
    for (Action action : ELIGIBLE)
    {
        reset(FULL, stale_y_then_n, 2, 1);
        CHECK(!authorize(action, "stale Y"));
        CHECK(h.next_key == 2 && h.overruns == 0);       /* Y discarded, N answered */
        CHECK(strstr(h.vga, "cancelled") && !strstr(h.vga, "approved"));
    }

    /* A stale Y with no real answer approves nothing: the prompt still waits. */
    const uint16_t only_stale_y[] = {'Y'};
    reset(FULL, only_stale_y, 1, 1);
    CHECK(!authorize(Action::LaunchProgram, "stale Y only"));
    CHECK(h.overruns == 1 && prompts() == 1 && !strstr(h.vga, "approved"));

    /* Stale keys of every kind are discarded; a real Y still approves. */
    const uint16_t many[] = {'y', 'Y', 'n', 0x1B, 0x100, 'Y'};
    reset(FULL, many, 6, 5);
    CHECK(authorize(Action::WriteTestDisk, "many stale"));
    CHECK(h.next_key == 6 && h.overruns == 0 && prompts() == 1);

    const uint16_t stale_n_then_y[] = {'N', 'Y'};
    reset(FULL, stale_n_then_y, 2, 1);
    CHECK(authorize(Action::DeleteData, "stale N"));
    CHECK(h.next_key == 2 && h.overruns == 0);

    /* The queue is only cleared after the prompt is on screen, so a key can
       never be discarded before the operator could have seen the prompt. */
    reset(FULL, stale_y_then_n, 2, 1);
    consumed_when_prompt_finished = 99;
    h.output_trigger = "Press Y";
    h.on_output = note_consumed;
    authorize(Action::LaunchProgram, "ordering");
    CHECK(h.output_fired && consumed_when_prompt_finished == 0);

    /* Denials that never prompt leave the keyboard queue alone. */
    reset(Security::NO_CAPABILITIES, stale_y_then_n, 2, 1);
    CHECK(!authorize(Action::LaunchProgram, "no caps"));
    CHECK(no_input_requested());
}

int main()
{
    test_y_authorizes_one_action();
    test_n_cancels();
    test_missing_capability_blocks_before_any_input();
    test_blocked_states_block_before_prompt();
    test_state_change_during_pending_confirmation();
    test_confirmation_is_not_persistent();
    test_keys_typed_before_the_prompt_are_not_an_answer();

    Heart::initialize();
    if (failures)
    {
        printf("valve_authorization_test: %d FAILURE(S)\n", failures);
        return 1;
    }
    puts("valve_authorization_test: OK (real ValveManager::authorize, boundary stubs only)");
    return 0;
}
