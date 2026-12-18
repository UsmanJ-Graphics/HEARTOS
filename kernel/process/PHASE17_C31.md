# Phase 17 C3 acceptance and C3.1 cooked stdin

C3 user QEMU evidence: boot errors/warnings zero, CINTEST printed
`Win64 CRT raw console input and pushback passed.` and exited zero twice
when supplied lowercase ab and Enter. Two runs with deliberately different
keys returned exit 1, as the fixture expects. COUTTEST printed both success
lines and exited zero. The supplied host log shows all requested regressions,
full launcher/disk reproducibility and native Win64 input tests passed.

C3.1 adds the MSVCRT.dll `char *fgets(char *buffer, int count, FILE *stream)`
stdin-only subset at RX extension +0x700. `count` must be 1..256, buffer
must be writable for count bytes, and stream must be the exact private
stdin FILE slot. With count=1, write a NUL without consuming input. Otherwise
return the buffer pointer after copying at most count-1 bytes and a NUL;
include LF if reached. One completed line is retained in the current process
control block until drained, including across smaller reads. The current
raw `_read` drains an already entered line before returning to its original
raw keyboard behavior; `getc` continues to call `_read`. `fgets` honors the
existing private `ungetc` byte, including LF, without consuming it on failure
or a count=1 call. No process-global/shared line state is introduced. The
state is cleared when the process slot is cleared/reused. Existing W^X,
fixed stub offsets and syscall numbers remain unchanged.

New syscall 84, CRT_CONSOLE_FGETS: RCX=user buffer, RDX=capacity, R8=encoded
pushback byte+1 (0 for none). Return copied character count excluding NUL,
or negative errno. Preflight the complete destination before keyboard
consumption; copy_to_user revalidates the write. A completed line is retained
if the final copy fails. The stub returns NULL and records errno/DOS errno
on failure, sets stdin's error bit on a read failure, and leaves Win32
last-error unchanged. Errors: -22 invalid size/pushback, -14 invalid buffer,
-9 invalid stream/process, -5 unavailable blocking provider (host mock).
Production uses the established keyboard queue/scheduler waiting pattern.
The kernel only returns the current user process's pending line state.
The raw path and the cooked path still share the existing keyboard queue;
foreground shell waits for the child. No new input routing or privileges.

Cooked lines echo printable ASCII (including spaces), block until Enter,
normalize CR/LF to LF, and support backspace (echo BS/space/BS). Extended keys,
other control bytes and non-ASCII keys are ignored. At most 254 printable
characters are accepted per line; further characters are ignored without echo
until Enter or backspace frees room. This is a bounded console policy, not
full Windows console editing. VGA backspace uses the existing console driver;
visual erasure across wrapped display rows is not guaranteed. No history,
Unicode, tab expansion, Ctrl-Z EOF, scanf, file streams or general console
mode switching. Existing raw reads remain raw when no cooked line is pending;
this does not automatically make target C++ std::cin line-buffered.

LINETEST.EXE is a separate 3072-byte deterministic fixture. It asks for a
nonempty name (up to 62 chars), decimal age (0..999, up to 14 chars), and
nonempty sentence (up to 126 chars). Each line must include LF, not a truncated
prefix. It checks a bad pointer before input and preservation of Win32
last-error, parses the number in the fixture, then prints the three values.
Numeric parsing is fixture logic, not a new scanf/strtol export. The disk
includes LINETEST after CINTEST and the boot root-list expectations are updated.
Host tests: cooked editing, echo, partial lines, raw pending drain, independent
line states, pushback, invalid buffers, bound/overflow, copy failure/retry,
export and stub layout, and native Win64 calls with mock syscall all pass.
Focused host regressions (CRT, RTC, PE, memory, atoms, VFS and disk) pass;
29 Python inspection tests pass. Four changed freestanding kernel objects
compile with UTC enabled (the existing `heartos_bios_boot_info` extern-
initialization compiler warning remains). LINETEST regenerates byte-identically;
the full launcher/disk reproducibility test passes.

QEMU acceptance passed in the supplied guest log: boot errors/warnings were
zero; `hrun linetest.exe` accepted name `usman`, age `21`, and sentence
`heart os working good good good`, echoed each completed line, printed
`Win64 CRT cooked console lines passed.`, and exited with code 0. The log also
shows the AHCI MSI completion ISR self-test passed. The log did not exercise
typo/backspace editing; host coverage checks the backspace behavior. C3 raw
input had separate earlier QEMU verification.
The C3 inventory of the supplied target has no fgets import; coverage remains
92/145 with clock enabled (53 unresolved); no target execution on host.
Phase 17 remains open. Next: file-backed CRT streams and descriptor support.
This note avoids the user's previously conflicting documentation files.
