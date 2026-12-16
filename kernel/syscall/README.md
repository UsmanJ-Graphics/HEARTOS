# Initial syscall ABI

HeartOS currently uses the DPL3 `int 0x80` gate for its first x86-64 syscall
interface. User code puts the syscall number in `RAX`; arguments use `RDI`,
`RSI`, `RDX`, `R10`, `R8`, and `R9`; the result is returned in `RAX`.

`GET_TICKS` (number `0`) returns the monotonic PIT tick count at 100 Hz.
`WRITE` (number `1`)
writes up to 256 bytes from a validated user-readable buffer to the GOP text
console and serial console; its pointer is in `RDI`, byte count in `RSI`, and
result in `RAX`.
`READ_CHAR` (number `3`) reads one character from the PS/2 keyboard queue and
returns its byte value in `RAX`. It is nonblocking and returns `-11`
(`EAGAIN`) while the queue is empty.
`WAIT_CHAR` (number `12`) waits for keyboard input and returns a character byte
in `RAX`. It also returns `HEARTOS_KEY_UP`, `HEARTOS_KEY_DOWN`,
`HEARTOS_KEY_LEFT`, or `HEARTOS_KEY_RIGHT` for the corresponding arrow keys.
It also returns `HEARTOS_KEY_PAGE_UP` and `HEARTOS_KEY_PAGE_DOWN` for GOP
console scrollback navigation.
It blocks the calling thread when another thread can run, or halts until an
interrupt when it cannot; use it for interactive input instead of repeatedly
polling `READ_CHAR`.
`WAIT_KEY_OR_TICK` (number `32`) returns a queued key using the same 16-bit key
codes, or returns zero after the next interrupt when no key is queued. The PIT
provides the regular wakeup, so user-space monitors can refresh on a bounded
cadence without spinning. This is suitable for lightweight GUI event loops;
`WAIT_CHAR` remains the blocking choice for shells.
`READ_MOUSE_EVENT` (number `33`) returns zero when the PS/2 mouse event queue is
empty. Otherwise bit 63 marks a valid event, bits 0-15 and 16-31 contain signed
16-bit X/Y movement deltas, and bits 32-34 contain left/right/middle button
states. The bounded queue drops new events when full. `Hmouse` prints these
events as a device-input diagnostic; HeartMonitor consumes them for its
pointer and sidebar-click behavior.
`LIST_FILES` (number `13`) lists root entries for compatibility. The new
`LIST_DIRECTORY` syscall (number `14`) takes an absolute path, writable output
buffer, and capacity in `RDI`, `RSI`, and `RDX`. It returns a packed sequence of
NUL-terminated entry names; directory names end in `/`.
`RUN_PROGRAM` (number `22`) takes an absolute executable path, a NUL-terminated
argument string, and a writable 32-bit exit-code pointer in `RDI`, `RSI`, and
`RDX`. It builds the initial `argc`/`argv` stack, loads a static ELF64 image,
runs a child process, waits for it, stores the exit status, and returns zero on
success. The argument string is limited to 256 bytes total and supports up to
seven arguments, with double quotes for spaces. Missing, invalid, or
unsupported files return `-8` (`ENOEXEC`).
Program launch passes through the ValveManager and asks for a kernel keyboard
Y/N confirmation. A declined action returns `-13` (`EACCES`). Guarded FAT32
mutation syscalls use the same confirmation gate before changing the test disk.
The GUI display calls (`GUI_GET_DISPLAY_SIZE`, `GUI_FILL_RECT`,
`GUI_DRAW_TEXT`, and `GUI_DRAW_LINE`, numbers `26` through `29`) provide bounded
framebuffer primitives for user-space applications. `GUI_BLIT_ROW` (number
`35`) copies a user-readable row of 1 to 512 packed `0x00RRGGBB` pixels from
`RDX` to framebuffer position `(x, y)`, with `x` in the low half of `RDI`, `y`
in the high half, and pixel count in `RSI`. The kernel validates and copies the
row before drawing it; the toolkit splits longer rows into bounded calls.
This is a transfer primitive for future user-space surfaces, not yet a window
surface manager or compositor. `GUI_SET_POINTER` (number
`34`) positions a kernel-composited pointer and sets its button-state appearance;
the pointer remains visible above subsequent GUI drawing calls and is hidden
when the console is restored. Rectangle fills are capped at 32,768 pixels per
call; lines are capped at 32,768 pixels. `GUI_RESTORE_CONSOLE`
(number `30`) redraws the retained GOP text history after a full-screen app,
and `GUI_SCROLL_CONSOLE` (number `31`) scrolls that text history by the signed
line count in `RDI`.
`GUI_SET_VIEWPORT` (number `36`) sets a kernel-managed drawing viewport using
packed `(x, y)` in `RDI` and `(width, height)` in `RSI`. GUI coordinates and
display-size queries are relative to that clipped region until the call is
made with all-zero arguments to restore the full framebuffer. This supports
the desktop monitor window; it is not a general multi-window compositor.
`GET_FREE_PAGES` (number `4`) returns the number of free physical pages below
4 GiB in `RAX`.
The Win64 compatibility bridge uses `GET_BUILTIN_MODULE_HANDLE` (76) with a
bounded UTF-16 name pointer in `RDI` and `GET_BUILTIN_PROC_ADDRESS` (77) with
module handle, ANSI export-name pointer, and the caller's stub-page base in
`RCX`, `RDX`, and `R8`. Names are copied into fixed-size kernel buffers with
validated user-copy helpers before lookup. Module handles are process-specific
opaque identifiers for four built-in shim families; they do not refer to
loaded PE DLL images. Proc-address lookup returns only an address from the
existing fixed stub table. Ordinal lookup is deliberately rejected until a
stable ordinal map exists. The syscall results are NULL on lookup failure, with
thread-local last-error values set by the WinAPI boundary.
`GET_TELEMETRY` (number `23`) copies a versioned `HeartOSTelemetrySnapshot`
to the writable user buffer in `RDI`. Version 5 contains PIT ticks, scheduler
ticks by idle/kernel/process context, current-process scheduler ticks, free and
total allocator-managed physical pages below 4 GiB, live process count, and the
current system state. It returns zero on success and `-14` for an invalid
output buffer. PIT ticks are configured at 100 Hz, so uptime seconds derived
from ticks are an estimate.
The state values are NORMAL (`0`), ALERT (`1`), PROTECT (`2`), and RECOVERY
(`3`).
`GET_HEART_RECORDS` (number `24`) copies up to 32 of the newest versioned
`HeartOSHeartRecord` entries (ABI version 1, 32 bytes each) to the writable user
buffer in `RDI`; `RSI` is the entry capacity (1 through 32). The result is the
newest `min(history length, capacity)` records, oldest-to-newest, with
consecutive sequence numbers (numbering starts at 1 after boot); each carries
the sequence, accepted signal, and prior/next Heart states. `RAX` returns the
number copied; `0` when history is empty (checked before the output pointer, so
the pointer is not validated in that case); `-22` for capacity 0 or above 32;
`-14` when history is nonempty and the buffer is not writable; or `-11`
(`EAGAIN`) if a new record overwrote part of the window while it was being
read. Records are staged in kernel memory and copied to the user buffer in one
step only after every read succeeded, so a read that fails with `-11` writes
nothing. At exactly 32 events nothing has been overwritten yet; at 33 sequence 1
is no longer returned. History is volatile: it exists only in memory, resets at
boot, and has no persistence. Keeping it across reboots awaits a safe writable
storage design (normal FAT32 VFS access is read-only). The `Hrecords` shell
command displays this read-only history.
`GET_CAPABILITIES` (number `25`) returns the calling process's kernel-assigned
capability bitmask in `RAX`. `HEARTOS_CAPABILITY_LAUNCH_PROGRAM` and
`HEARTOS_CAPABILITY_MUTATE_TEST_DISK` identify the launch and guarded-disk
permissions. The read-only `Hcaps` shell command displays these bits. The
interactive shell receives both; ELF-launched applications receive neither.
`Hconfig user` changes only the shell's displayed name. `Hconfig save` and
`Hconfig load` store or read that non-secret label in `/HSHELL.CFG`; save uses
the existing guarded test-disk overwrite syscall and its capability,
ValveManager confirmation, and disposable-disk restrictions. These commands do
not authenticate a user or change capabilities, and no syscall for account
identity was added.
`GUARDED_FAT32_OVERWRITE` validates its path and checks that the whole data
buffer is readable in the caller's address space (`user_range_readable`) before
the ValveManager confirmation prompt, so a malformed pointer returns `-14`
(`EFAULT`) without asking the operator to approve anything. The bytes are still
copied, and re-validated, after approval. Other user-pointer syscalls already
validated or copied their buffers before side effects.
The disposable `BADWRITE.ELF` fixture (`make test-overwrite-pointer-probe`,
disk file `/BADWRITE.ELF`) calls `GUARDED_FAT32_OVERWRITE` (number `15`) with a
valid path, a valid nonzero length, and a canonical but unmapped user data
pointer, and exits `0` only when the result is exactly `-14`. It exits `2` if
the call returns `-13` (the buffer check did not run first) and `1` for any
other result. Host tests parse the generated ELF, emulate its instructions with
fake syscall results, and check the arguments and exit codes; they do not run
ring-3 code or `heartos_syscall_dispatch`, so only QEMU
(`hrun BADWRITE.ELF`, approving the normal program-launch prompt) exercises the
real dispatcher. An `hrun`-launched ELF has no capabilities, so it can never
receive an overwrite confirmation prompt: the probe shows that an invalid buffer
returns `-14` rather than reaching authorization (`-13`) and that the kernel
survives it. It cannot show the order relative to the operator prompt, which
would need a caller holding `MUTATE_TEST_DISK`.
The disposable `BADPTR.ELF` fixture (`make test-syscall-buffer-probe`, disk file
`/BADPTR.ELF`) passes a canonical, unmapped address inside the user window to
three syscalls and expects exactly `-14` from each: `WRITE` (`RDI` = input
pointer, `RSI` = 16), `GET_TELEMETRY` (`RDI` = output pointer), and
`GET_HEART_RECORDS` (`RDI` = output pointer, `RSI` = capacity 4). It prints one
line per safe result and exits `0`; for `GET_HEART_RECORDS` it reports either
`-EFAULT` when records exist or `0` when history is empty. The empty-history
path returns before touching the output pointer, as documented. Any other
result prints an error and exits immediately with `1` (WRITE), `2`
(GET_TELEMETRY) or `3` (GET_HEART_RECORDS). Host tests parse the generated ELF,
emulate its instructions against fake or modelled return values, and check the
registers, exit codes, and FAT32 placement; they do not run ring-3 code or
`heartos_syscall_dispatch`, so only QEMU (`hrun BADPTR.ELF`, approving the
normal program-launch prompt) exercises the real dispatcher.
`GET_HEART_RECORDS` returns `0` for empty history *before* it looks at the
output pointer, so a `0` from `BADPTR.ELF` is the documented empty-history
result and is not evidence of pointer rejection. Startup restores an empty
history, so `hrun BADPTR.ELF` at the shell normally prints the empty-history
line and does not exercise that check. The pointer check with a nonempty history
is instead covered by the kernel's boot ring-3 syscall self-test
(`Cpu::scheduled_ring3_syscall_self_test`, `kernel/cpu/user_mode.cpp`), which
drives the real `heartos_syscall_dispatch`: `Heart::ScopedSelfTestHistory`
(`kernel/heart/self_test_history.hpp`) first adds one state-neutral
`AlertCleared` record when history is clean (NORMAL stays NORMAL; no
ALERT/PROTECT/RECOVERY, no Instinct monitor or breach path), then the ring-3
test code calls syscall `24` with capacity `4` and a canonical, unmapped,
never-dereferenced address, and the existing private completion call requires
exactly `-14` plus a dispatcher-side flag showing that the call saw nonempty
history. The helper then restores the clean baseline; if history was already
nonempty it adds nothing and only verifies that nothing moved. A passing boot
logs `Heart records nonempty-history invalid-pointer self-test passed (-EFAULT).`
No syscall number, ABI, or user-reachable test hook was added.
What each check proves: `make test-ring3-selftest-code` statically checks the
test code's bytes, the result register, and the handler's frame-slot checks;
`make test-heart-self-test-history` checks the seed/restore policy against the
real state machine; `make test-syscall-buffer-probe` checks the `BADPTR.ELF`
bytes against modelled results. None of them executes the dispatcher; only a
kernel boot does.
`OPEN_FILE` (number `7`) takes a NUL-terminated absolute path in `RDI` and open
flags in `RSI`, returning a process-local descriptor in `RAX`. The flags are
`HEARTOS_FILE_OPEN_READ`, `HEARTOS_FILE_OPEN_WRITE`,
`HEARTOS_FILE_OPEN_CREATE`, and `HEARTOS_FILE_OPEN_TRUNCATE` from
`heartos_syscall.h`.
`READ_FILE` (number `8`) takes descriptor, writable buffer, and length in
`RDI`, `RSI`, and `RDX`. `WRITE_FILE` (number `9`) uses the same registers with
a readable buffer. `SEEK_FILE` (number `10`) retains its original ABI: descriptor
and absolute offset in `RDI` and `RSI`, returning zero on success.
`SEEK_FILE_EX` (number `40`) takes descriptor, displacement, and origin in
`RDI`, `RSI`, and `RDX`. The legacy mode requires a signed 32-bit displacement.
The Win64 `SetFilePointerEx` mode is tagged in `R8`, safely reads a signed
64-bit displacement from the user pointer in `RSI`, and optionally safely
writes the resulting position to the pointer in `RBX`. Its origins are zero
(`FILE_BEGIN`), one (`FILE_CURRENT`), and two (`FILE_END`). The current VFS
cursor remains bounded to 32 bits; seeking past EOF is allowed and reads there
return zero bytes.
`CLOSE_FILE` (number `11`) takes the descriptor in
`RDI`. File reads and writes are limited to 256 bytes per call. EOF returns
zero, and errors use negative errno-style results.
Local event syscalls are `CREATE_EVENT` (54; manual-reset and initial-state
booleans in `RDI`/`RSI`), `SET_EVENT` (55), `RESET_EVENT` (56), and
`WAIT_SINGLE_OBJECT` (57; handle and timeout milliseconds in `RDI`/`RSI`).
They operate on the current process's bounded synchronization-object table.
Handles `0x100` to `0x10F` are private object handles; file descriptors retain
their existing low values. Wait returns `0` when signaled, `258` on timeout,
or a negative errno for invalid handles. `0xFFFFFFFF` waits indefinitely. This
API currently has no user-thread wait queue or cross-process sharing. An
infinite wait on an unsignaled object can therefore block its caller
indefinitely.
The event table is also used for unnamed local mutexes and semaphores:
`CREATE_MUTEX` (58), `RELEASE_MUTEX` (59), `CREATE_SEMAPHORE` (60), and
`RELEASE_SEMAPHORE` (61). `WAIT_SINGLE_OBJECT` (57) dispatches by explicit
object type. Mutex ownership is tied to the scheduler thread ID and recursion
is thread-local; semaphores enforce initial/max counts and bounded increments.
Abandoned-mutex recovery, cross-process handles, and user-mode thread creation
are not implemented.
`WAIT_MULTIPLE_OBJECTS` (62) takes `nCount` in `RDI`, a pointer to `nCount`
64-bit handles in `RSI`, `bWaitAll` in `RDX`, and timeout milliseconds in
`RBX`. The count must be 1–16; the kernel safely copies the full array and
rejects invalid handles and duplicates before modifying any object. Wait-any
returns the lowest ready array index and consumes only that object. Wait-all
returns `0` only after every object is ready and all state changes can be
committed atomically; an unsuccessful attempt consumes nothing. Success
returns `WAIT_OBJECT_0 + index` for wait-any or `WAIT_OBJECT_0` for wait-all;
timeout returns `258`, and negative errno results are translated by the Win64
stub to `WAIT_FAILED` with last-error set. Zero, finite, and `INFINITE` waits
use the same 100 Hz PIT timeout behavior as `WAIT_SINGLE_OBJECT`. Duplicate
handles fail with `EINVAL`; abandoned mutexes, user-mode thread creation, and
cross-process handle sharing remain unsupported.
`TLS_ALLOC` (63) allocates the next free index in the current untrusted
process's 64-slot TLS bitmap and returns the index, or `-ENOMEM` when full.
`TLS_GET_VALUE` (64) takes an index in `RDI` and returns the opaque 64-bit
value for the current scheduler thread; a new thread starts with zero values.
Every valid read sets thread-local last-error to zero, including a stored null.
An unallocated/out-of-range index returns null and sets error 87.
`TLS_SET_VALUE` (65) takes the index and opaque value in `RDI`/`RSI`, does not
dereference that value, and returns one on success or zero with error 87 for an
invalid index. The index bitmap is process-private and reclaimed at process
teardown; values are kept in and cleared with each scheduler TCB. The
interrupt-disabled metadata protection is single-CPU only. `TlsFree`, PE
static-TLS directories/callbacks, user-mode thread creation, cross-process
sharing, and SMP safety are not provided.
Critical-section syscalls `INITIALIZE_CRITICAL_SECTION` through
`SET_CRITICAL_SECTION_SPIN_COUNT` use IDs 66–71. Each takes the user structure
pointer in `RDI`; the spin-count call also takes the 32-bit count in `RSI`.
The kernel checks alignment and writable user range, copies the 40-byte Win64
layout safely, and returns zero/one or a negative errno-style result. Spin
counts are recorded but are not used to spin. These operations are process
private only because the structure resides in the calling address space; they
do not allocate kernel metadata or add user-mode threads. The Win64 void
wrappers terminate the current process on a negative result because this
syscall ABI has no SEH/exception return path. This containment behavior is not
equivalent to Windows exception semantics; contention from another user thread
cannot be supported until user-mode thread creation and wait queues exist.
The metadata protection is interrupt-disabled and single-CPU only.
`GET_PATH_KIND` (number `41`) takes a bounded NUL-terminated absolute VFS path
in `RDI` and returns `1` for an existing file or `2` for an existing
directory. Missing or invalid paths return a negative errno-style result.
`GET_FILE_TYPE` (number `42`) takes a process file descriptor in `RDI` and
returns `1` for an open disk file or `2` for HeartOS's current console handle.
Invalid descriptors return a negative errno-style result.
`GET_PROCESS_ID` (number `43`) returns the current process ID as a 32-bit
Windows-compatible value in `RAX`.
`GET_THREAD_ID` (number `44`) returns the current scheduler thread ID as a
32-bit Windows-compatible value in `RAX`.
`SLEEP_TICKS` (number `45`) takes a PIT tick count in `RDI`, waits until those
ticks have elapsed, and yields to another runnable thread for a zero count.
`GET_FILE_SIZE_LOW` (number `46`) takes a descriptor in `RDI` and an optional
user pointer to a high 32-bit size word in `RSI`. It safely stores the high
word when requested and returns the low word in `RAX`; errors are negative
errno-style results.
`GET_LAST_ERROR` (number `47`) returns the current thread's Win32 last-error
value. `SET_LAST_ERROR` (number `48`) sets it from the low 32 bits of `RDI`.
`QUERY_PERFORMANCE` (number `49`) takes a writable `LARGE_INTEGER*` in `RDI`
and a selector in `RSI`: zero safely stores the current 100 Hz PIT tick count,
and one stores the timer frequency in ticks per second. It returns zero on
success or a negative errno-style error for an invalid selector or pointer.
`USER_MEMORY_ALLOCATE` (number `37`) reserves a zero-filled private RW/NX range
for the requested byte count in `RDI` (recording both page count and exact
requested byte size in the process's allocation table) and returns its virtual
base or `0` on failure. `USER_MEMORY_FREE` (number `38`) releases a reservation
owned by the current process by exact base address (`RDI`) and returns `1` or
`0`. `USER_MEMORY_REALLOCATE` (number `50`) accepts a currently owned `base` in
`RDI` and nonzero `new_size` in `RSI`, validates ownership under the per-process
memory lock, reserves a new range, copies `min(old_requested_size, new_size)`
bytes across mapped pages via kernel physical aliases, and frees the old
allocation only on success; on any error (foreign, interior, stale, invalid
size, or allocation failure) it returns `0` and leaves the old allocation
and contents intact.
`ADD_ATOM` (`51`), `FIND_ATOM` (`52`), and `GET_ATOM_NAME` (`53`) manage a
fixed-capacity per-process local string atom table (`Process::MAX_LOCAL_ATOMS` =
32 entries, `Process::MAX_LOCAL_ATOM_NAME_LENGTH` = 255 bytes, atom IDs
`0xC000..0xC01F`) cleared automatically when a process exits. `ADD_ATOM` and
`FIND_ATOM` copy up to 255 non-NUL bytes from the user string in `RDI` via
`copy_from_user` and perform ASCII case-insensitive matching while preserving the
first-added casing; duplicate additions return the existing atom even when all
32 slots are occupied, while new entries past 32 return `-12` (`ENOMEM`). `NULL`,
empty, or >255-byte names return `-22` (`EINVAL`), unmapped strings return
`-14` (`EFAULT`), and missing names in `FIND_ATOM` return `-2` (`ENOENT`).
`GET_ATOM_NAME` copies up to `nSize - 1` characters plus NUL into the validated
writable user buffer (`RSI`, byte length `nSize` in `RDX`) and returns the
character count copied (`0` for `nSize == 1`), returning `-9` (`EBADF`) for
invalid or foreign atom IDs, `-22` (`EINVAL`) for `nSize <= 0` or `NULL`
buffers, and `-14` (`EFAULT`) for unwritable output spans without modifying
user memory. Integer atoms (`MAKEINTATOM`), `DeleteAtom`, and global atom tables
are unsupported.
`GET_HANDLE_INFORMATION` (72) accepts a supported handle in `RDI` and a
writable `DWORD*` in `RSI`; it returns Win32 `BOOL` and reports zero implemented
flags. `DUPLICATE_LOCAL_SYNC_HANDLE` (73) accepts source process, source handle,
target process, output `HANDLE*`, and packed options in `RDI`, `RSI`, `RDX`,
`RBX`, and `R8`. Both process handles must be `(HANDLE)-1`; the packed high
DWORD (`bInheritHandle`) must be zero and low DWORD (`dwOptions`) must be
`DUPLICATE_SAME_ACCESS` (2). The output is validated before allocating an alias.
Only live process-private synchronization handles can be duplicated; aliases
share object state and keep it alive until the last alias closes. Both APIs
return Win32 `BOOL` and set the current thread's last-error on failure.
Inheritance, `DUPLICATE_CLOSE_SOURCE`, files, console/heap handles, and
cross-process duplication are unsupported.
Unknown numbers return `-38` (`ENOSYS`). Eight unsupported user syscall numbers
within one PIT second are additionally treated as a security probe: the kernel
records a Heart security-breach event and enters PROTECT. The disposable QEMU
test disk contains `PROBE.ELF`, which makes eight such calls; after approving
`Hrun PROBE.ELF`, use `status` and `Hrecords` to verify the transition. The
fixture then spins so the PIT can terminate it through the marked-application
containment path; the parent reports the protected exit status. This threshold
is a narrow heuristic and does not identify general malicious code.
Invalid buffers return `-14`
(`EFAULT`) and oversized writes return `-22` (`EINVAL`). The ring-3 boot
self-test also uses a private completion number to leave its test routine;
that number is not part of the user ABI.

Process exit is available through syscall 2. File paths can read root or nested
read-only FAT32 files through the VFS using an 8.3 alias or validated
printable-ASCII long name. File creation remains root-only and RAM-backed; the
kernel does not write to disk. A filesystem-based program loader is not
implemented yet.


**80 — GET_SYSTEM_FILETIME (bounded QEMU UTC RTC):** RCX points to an
8-byte writable user FILETIME. RAX=0 on success, -14 for invalid output
range, -38 for unavailable/invalid clock. Checks the complete current-user
range before reading time and copies through the validated user-copy path.
Does not change last-error or mutate the RTC. The default kernel performs
no RTC access; use a fresh QEMU-only `QEMU_UTC_RTC=1` build, with RTC base
explicitly UTC. See the process README for clock and void-stub limitations.

**81 — CRT_CONSOLE_WRITE (bounded standard text output):** RCX is descriptor
(1 or 2), RDX is user buffer, R8 is byte count, R9 is mode (0=explicit count,
1=NUL-terminated string with count=0). At most 256 source bytes are accepted;
mode 1 also validates the terminating NUL. The kernel copies all input to a
bounded stack buffer before output and checks user-range overflow. LF is
expanded to CRLF on the VGA/serial console. RAX is the number of source
bytes, or -9 (bad descriptor), -22 (invalid mode/length), -14 (invalid
buffer). No output on validation failure, no new file capability, no
cross-process handle or last-error mutation. CRT guest stubs translate
negative errors into process-private errno/DOS errno. Only the existing
console is supported; this syscall does not provide file output or stdin.

**82 — CRT_FORMAT (bounded narrow CRT formatting):** RCX is descriptor (1/2)
for mode 0 or writable destination for mode 1; RDX is format string, R8 is
Win64 va_list pointer, R9 is mode. Complete result is staged before console
output or NUL-terminated user copy. Limit 256 input/output bytes and 32
argument slots. Returns source count or negative errno; no floating point,
%n, file output or input. See `../process/PHASE17_C2.md` for exact subset,
error mappings and acceptance status.
