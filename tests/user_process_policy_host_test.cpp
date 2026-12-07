#include "../kernel/process/user_process_policy.hpp"

#include <stdint.h>
#include <stdio.h>

namespace
{
    int failures = 0;

    void check(bool condition, const char* name)
    {
        if (!condition)
        {
            printf("FAIL: %s\n", name);
            ++failures;
        }
    }
}

int main()
{
    using namespace Process;
    using Security::Capability;

    const UserProcessKind shell = UserProcessKind::InteractiveShell;
    const UserProcessKind app = UserProcessKind::Application;
    const UserProcessKind selftest = UserProcessKind::FaultSelfTest;

    /* Existing kind values are unchanged; the new kind is appended. */
    check(static_cast<uint8_t>(shell) == 0, "shell kind value");
    check(static_cast<uint8_t>(app) == 1, "application kind value");
    check(static_cast<uint8_t>(selftest) == 2, "self-test kind value");

    /* Unknown kinds fail closed. */
    check(user_process_kind_valid(shell) && user_process_kind_valid(app) &&
              user_process_kind_valid(selftest),
          "known kinds are valid");
    check(!user_process_kind_valid(static_cast<UserProcessKind>(3)),
          "kind 3 rejected");
    check(!user_process_kind_valid(static_cast<UserProcessKind>(255)),
          "kind 255 rejected");
    check(user_process_kind_untrusted(static_cast<UserProcessKind>(3)),
          "unknown kind is untrusted");
    check(user_process_kind_capabilities(static_cast<UserProcessKind>(3)) ==
              Security::NO_CAPABILITIES,
          "unknown kind has no capabilities");
    check(!user_process_kind_expects_fault(static_cast<UserProcessKind>(3)),
          "unknown kind does not expect a fault");

    /* The self-test marker adds no authority and removes no restriction. */
    check(user_process_kind_capabilities(shell) ==
              Security::INTERACTIVE_SHELL_CAPABILITIES,
          "shell capabilities unchanged");
    check(user_process_kind_capabilities(app) == Security::NO_CAPABILITIES,
          "application has no capabilities");
    check(user_process_kind_capabilities(selftest) == Security::NO_CAPABILITIES,
          "self-test has no capabilities");
    check(!Security::has_capability(user_process_kind_capabilities(selftest),
                                    Capability::LaunchProgram),
          "self-test cannot launch programs");
    check(!Security::has_capability(user_process_kind_capabilities(selftest),
                                    Capability::MutateTestDisk),
          "self-test cannot mutate the test disk");
    check(!user_process_kind_untrusted(shell), "shell is not untrusted");
    check(user_process_kind_untrusted(app), "application is untrusted");
    check(user_process_kind_untrusted(selftest),
          "self-test stays untrusted (PROTECT can still terminate it)");

    /* Only the self-test kind expects a fault. */
    check(!user_process_kind_expects_fault(shell), "shell expects no fault");
    check(!user_process_kind_expects_fault(app), "application expects no fault");
    check(user_process_kind_expects_fault(selftest), "self-test expects fault");

    /* Exit diagnostics. */
    check(classify_user_exit(HEARTOS_EXIT_USER_FAULT, true) ==
              ExitDiagnostic::ExpectedSelfTestFault,
          "expected self-test fault is informational");
    check(classify_user_exit(HEARTOS_EXIT_USER_FAULT, false) ==
              ExitDiagnostic::UserFaultWarning,
          "ordinary application fault is a warning");
    check(classify_user_exit(HEARTOS_EXIT_PROTECT_TERMINATED, false) ==
              ExitDiagnostic::ProtectTerminationWarning,
          "PROTECT termination is a warning");
    check(classify_user_exit(HEARTOS_EXIT_PROTECT_TERMINATED, true) ==
              ExitDiagnostic::ProtectTerminationWarning,
          "PROTECT termination of a self-test is still a warning");

    /* Other exits produce no diagnostic regardless of the marker. */
    const int32_t others[] = {0, 1, -1, 0xBEEF, -124, -127, INT32_MIN,
                              INT32_MAX};
    for (int32_t code : others)
    {
        check(classify_user_exit(code, false) == ExitDiagnostic::None,
              "ordinary exit: no diagnostic");
        check(classify_user_exit(code, true) == ExitDiagnostic::None,
              "self-test normal exit: no diagnostic");
    }

    /* The expectation is tied to the process marker, not to the exit value:
       the same exit code is a warning without it. */
    check(HEARTOS_EXIT_USER_FAULT != HEARTOS_EXIT_PROTECT_TERMINATED,
          "fault and PROTECT exit codes are distinct");

    if (failures)
    {
        printf("%d user process policy check(s) failed\n", failures);
        return 1;
    }
    printf("User process policy host test passed.\n");
    return 0;
}
