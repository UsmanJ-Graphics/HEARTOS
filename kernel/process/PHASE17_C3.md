# Phase 17 C2 acceptance and C3 raw stdin increment

C2 user QEMU serial log: boot errors/warnings zero; `hrun couttest.exe`
printed the C1 success line, `Format: OK -0007 2A 9`, `42`, `43`, and
`Win64 CRT bounded formatting passed.`, exit 0. User host log confirms
all requested host tests, native Win64 variadic execution, and full
launcher/disk byte-reproducibility. Phase 17 remains open. This standalone
progress note avoids conflicts with the locally edited PROGRESS/ROADMAP/README.

C3 implements MSVCRT.dll `_read(int,void*,unsigned)`, `getc(FILE*)`,
`ungetc(int,FILE*)` for standard input only. The new RX extension occupies
+0x580 through +0x6a7; existing code pages and stub offsets are unchanged.
`_read` accepts fd 0, count <=256; zero count returns zero without touching
memory, positive counts require a writable guest range before consuming any
keys. Wait for the first nonzero narrow byte, then drain immediately available
bytes up to count or LF; extended keys are ignored. Enter is LF from the
existing PS/2 driver. Short reads are legitimate; no fake EOF on an empty
queue. No NUL terminator is appended. The input source is the existing shared
keyboard queue, as for WAIT_CHAR; the foreground shell waits for its child.
No new input routing or privileges are introduced.

Syscall 83: RCX=fd, RDX=destination, R8=count. Kernel validates user range
and uses current-address-space copy_to_user, which checks permissions again
at commit. It uses the existing scheduler-block/interrupt wait pattern for
the first key. Return byte count or negative errno (-9 bad fd, -22 count
out of bounds, -14 invalid destination/copy failure). A host/mock provider
that cannot produce its first byte returns -5; production waits. Existing
CRT failure path maps negative values to -1/private errno and DOS errno;
success preserves these values and Win32 last-error remains unchanged.
If a final copy fails after input is collected the consumed keys are not
reinserted into the shared queue. No other Windows threads are supported.

`getc` checks exact stdin FILE address and returns unsigned byte or EOF
(-1); on a read error sets the stream's _IOERR bit. `ungetc` accepts one
byte of pushback per process (at RW state +0xb00, encoded byte+1), rejects EOF
or a second pending byte, and clears the stream's _IOEOF bit on success.
Pushback is consumed by getc, not by direct descriptor _read. The slot is
zeroed with the rest of the private state page. Invalid streams return -1
and EBADF. No host CRT usage, shared pushback or W^X changes.

This is a raw narrow input subset, not Windows cooked line input: no echo,
line editing, Ctrl-Z EOF, Unicode, input redirection, file streams, fread,
getwc/ungetwc, scanf or multithreaded stream locking. The console queue
is not a new per-process input channel. General Windows input remains open.

CINTEST.EXE is a separate 3072-byte deterministic fixture, keeping COUTTEST
noninteractive. Root directory fixture allocation extends the FAT chain by
one cluster, with prior root listing order preserved. Host tests exercise
read bounds, preflight before queue consumption, special keys, short reads,
newline, copy failure, stub/export layout and native Win64 calls with a
mock syscall, including private pushback across two runtime instances.
Focused host tests and FAT32/VFS integration pass; Python inspection 29/29;
freestanding syscall, WinAPI, and boot objects compile (default and UTC UEFI).
The existing kernel_main extern-initialization compiler warning remains.
Old stub page and old RX extension bytes unchanged; 173 previously zero
bytes in the new RX range now contain code. Actual target import list was
read as PE data and resolved against the new shim: 92/145 matches with UTC
enabled, 53 unresolved. First unresolved KERNEL32.dll!GetThreadContext.
Target not executed.

Guest acceptance pending: build QEMU_UTC_RTC=1 in a fresh BUILD directory,
`hrun cintest.exe`, approve Valve. When prompted, type lowercase ab and
press Enter in QEMU's keyboard window (no echo). Expect
`Win64 CRT raw console input and pushback passed.` and exit zero. Repeat
CINTEST, COUTTEST and other regressions. Remaining: cooked console input,
file-backed streams and descriptor/file operations, wider CRT semantics,
CRT shutdown, thread contexts and creation, SEH/unwind and target execution.

Local full `tests/reproducible_fixture_test.py` rerun also passed (including
all launcher fixtures and the GPT/FAT32 image).
