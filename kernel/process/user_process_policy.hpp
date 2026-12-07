#pragma once

#include <stdint.h>
#include "../../include/heartos_syscall.h"
#include "../security/capabilities.hpp"

/*
 * Header-only policy for ring-3 process kinds and how their exits are
 * reported, so it can be checked on the host. The kind is chosen by the kernel
 * code that creates a process; user code cannot select or change it.
 *
 * FaultSelfTest marks a kernel-created startup self-test program that is
 * expected to fault in ring 3. It is only a diagnostics marker: it receives
 * the same (empty) capability set and the same untrusted-application
 * treatment, including PROTECT termination, as an ordinary Application.
 */
namespace Process
{
    enum class UserProcessKind : uint8_t
    {
        InteractiveShell,
        Application,
        FaultSelfTest
    };

    /* Any value other than the listed kinds is rejected at creation. */
    constexpr bool user_process_kind_valid(UserProcessKind kind)
    {
        return kind == UserProcessKind::InteractiveShell ||
               kind == UserProcessKind::Application ||
               kind == UserProcessKind::FaultSelfTest;
    }

    /* Fails closed: everything except the interactive shell is untrusted. */
    constexpr bool user_process_kind_untrusted(UserProcessKind kind)
    {
        return kind != UserProcessKind::InteractiveShell;
    }

    /* Only the interactive shell is granted capabilities. */
    constexpr Security::CapabilitySet user_process_kind_capabilities(
        UserProcessKind kind)
    {
        return kind == UserProcessKind::InteractiveShell
            ? Security::INTERACTIVE_SHELL_CAPABILITIES
            : Security::NO_CAPABILITIES;
    }

    /* True only for kernel startup self-tests that intentionally fault. */
    constexpr bool user_process_kind_expects_fault(UserProcessKind kind)
    {
        return kind == UserProcessKind::FaultSelfTest;
    }

    enum class ExitDiagnostic : uint8_t
    {
        None,
        ProtectTerminationWarning,
        UserFaultWarning,
        ExpectedSelfTestFault   /* logged as info; not a warning */
    };

    /* PROTECT termination is always a warning, even for a self-test process.
       A CPU-fault exit is informational only when the process was created as
       an expected-fault self-test; otherwise it is a warning. */
    constexpr ExitDiagnostic classify_user_exit(int32_t exit_code,
                                                bool expected_fault_self_test)
    {
        return exit_code == HEARTOS_EXIT_PROTECT_TERMINATED
            ? ExitDiagnostic::ProtectTerminationWarning
            : exit_code == HEARTOS_EXIT_USER_FAULT
                ? (expected_fault_self_test
                       ? ExitDiagnostic::ExpectedSelfTestFault
                       : ExitDiagnostic::UserFaultWarning)
                : ExitDiagnostic::None;
    }
}
