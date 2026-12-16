# Phase 17 C1 acceptance and C2 formatted output increment

C1 QEMU acceptance (user serial log): boot errors/warnings zero;
`hrun couttest.exe` printed `CRT output: ABCD!` and
`Win64 CRT unbuffered console output passed.`, exit 0. The local application
excluded three conflicting documentation files; this standalone progress note
avoids overwriting those files. Phase 17 remains open.

C2 adds MSVCRT.dll `printf(const char*, ...)`, `fprintf(FILE*, const char*, ...)`,
`vfprintf(FILE*, const char*, va_list)` and `sprintf(char*, const char*, ...)`.
Only standard stdout/stderr streams from C1 are accepted by the FILE functions.
The Win64 variadic wrappers home register arguments in the caller's shadow
space and use the contiguous 8-byte argument slots, including stack arguments.
The new code occupies RX extension +0x400 through +0x547; old code is unchanged.

The narrow C-locale subset handles literal bytes, `%%`, `%d`, `%i`, `%u`, `%o`,
`%x`, `%X`, `%c`, `%s`, `%p` (16 uppercase hexadecimal digits), fixed width and
left/zero padding (zero padding only numeric), `l` (32-bit Windows long), `ll`
and `I64` (64-bit integers). No floating point, precision, dynamic width,
wide-character conversions, `%n`, `+`, space, `#` or other flags. Format and
output lengths are bounded to 256 source bytes, maximum 32 argument slots;
strings must be readable and NUL terminated within the bound. No host locale
or host CRT format evaluation. `sprintf` requires caller-provided storage for
output plus NUL, as with the real unbounded API; only mapped writable user
pages can be written and no object-size knowledge is assumed. No input or
file-backed streams in this increment.

Syscall 82 uses RCX=fd or destination, RDX=format, R8=Win64 va_list pointer,
R9=mode (0 console, 1 string). Validates guest address arithmetic and copies
through current-user memory only. Formats completely before emitting/copying.
Returns source characters (excluding NUL and CRLF expansion), or negative
errno (-9 bad descriptor, -22 unsupported syntax/overflow, -14 unreadable
argument/format/string or unwritable destination, including exhausted bounded
input reads). The existing C1 failure routine maps these to -1 and private
errno/DOS errno; successful calls preserve them and Win32 last-error remains
unchanged. No new capability, W^X exception or shared guest state.

Host checks: formatter bounds, signed minimum, padding, error atomicity,
resolution and thunk layout; native synthetic Win64 variadic register/stack
arguments using a mock syscall; existing C1, startup, clock, PE parser/loader,
WinAPI, VirtualQuery/Protect, VFS seek and disk integration pass. Python PE
inspection 29 tests pass. Freestanding syscall/WinAPI objects compile both
with and without QEMU UTC clock. Updated COUTTEST is still 3072 bytes and
independently regenerates identically; full fixture reproducibility passed.
Static target inspection: 89/145 entries match with UTC enabled,
56 unresolved; first unresolved KERNEL32.dll!GetThreadContext. Target not run.

The supplied QEMU log confirms a clean boot with zero errors/warnings,
`hrun couttest.exe` after Valve approval, the C1 success output, then
`Format: OK -0007 2A 9`, `42`, `43`, `Win64 CRT bounded formatting passed.`,
and exit code zero. This verifies the bounded formatter fixture, not the target
application. Remaining: console input, fuller formatting, file-backed streams,
CRT shutdown, Windows threads, exception/unwind and actual target acceptance.
