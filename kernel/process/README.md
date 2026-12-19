# Process and scheduler foundation

The process subsystem defines a kernel thread control block and a fixed-capacity
FIFO ready queue. The queue accepts only `Ready` threads, rejects duplicate
entries, and clears queue links when a thread is removed. A startup self-test
checks empty behavior, FIFO ordering, capacity, duplicate rejection, and
re-queueing.

Kernel threads can be created with heap-backed stacks and cooperatively yield
through an x86_64 context switch. A boot-time test runs two threads and checks
their alternating execution order and stack cleanup. The same test exercises a
cooperative mutex, including contention, recursive-lock rejection, and
wrong-thread unlock rejection.

While the scheduler is running, IRQ0 requests a round-robin switch after three
PIT ticks. The scheduler protects its queue updates by disabling interrupts on
the current CPU. On UEFI, the command shell now runs as a kernel thread; BIOS
still runs the shell directly. The scheduler accepts a prepared thread batch
before starting. A running kernel thread can create another kernel thread;
completed detached thread stacks are reclaimed on a later creation request.
Joinable threads return an ID, retain an exit code, and can be waited on once by
another kernel thread; they keep their TCB until joined, while detached threads
are reclaimed automatically. A keyboard interrupt only wakes general-purpose
waiters, not a thread blocked on a join. Threads can block and be woken by an
interrupt; the shell uses this to sleep while its keyboard queue is empty.
Threads can also be created with an existing address-space root; the scheduler
activates the next thread's root and points TSS.RSP0 at its separate privilege
stack before switching contexts. Each thread keeps a normal kernel execution
stack as well, so a ring-3 interrupt cannot overwrite suspended kernel frames.
A startup test switches between two cloned roots and checks both the active
root and TSS stack. Startup tests cover context
switching, address-space/TSS switching, blocking, runtime creation/reaping,
join, and timer preemption on the UEFI path, which provides the heap for thread
stacks. The UEFI startup checks run ring-3 syscall tests and a minimal user
process in its own address space. Callers must map code and stack pages
themselves; an ELF loader is not provided. SMP scheduling and ISR mutex use
remain unsupported. The mutex waits by
yielding, so its owner must remain runnable and eventually unlock.

`process.hpp` and `process.cpp` provide a fixed process table. Kernel processes
have one joinable kernel thread, a PID, a parent PID, an address-space root,
state, and exit code. The initial user-process API accepts an address space
with caller-mapped ring-3 entry and stack pages, transfers ownership on
successful creation, and reclaims page tables after the parent waits. User code
can poll the keyboard through syscall 3 (`READ_CHAR`), write through syscall 1
(`WRITE`), and exit through syscall 2 (`EXIT`); its status becomes the process
wait result. The startup self-test checks the empty keyboard result, prints a
greeting, validates the returned write length, then exits.
Children can be waited on only by their recorded parent. Generic kernel threads
belong to the system process (PID 0).

This is an early user-process foundation, not an ELF loader: user program images
are embedded in the kernel and mapped by the startup launcher. Each process
has eight private file descriptors backed by the RAM VFS, and open descriptors
are closed on process exit. The UEFI shell runs in ring 3 and uses syscalls for
keyboard input, output, ticks, free memory, and file operations. Multiple user
processes can coexist and exchange messages; SMP remains unsupported.

The static x86-64 `ET_EXEC` inspection API accepts bounded, page-aligned,
non-overlapping `PT_LOAD` segments in the initial user-image window. It rejects
dynamic linking, interpreters, TLS, writable/executable segments, and entry
points outside executable segments. The launcher maps a bounded VFS file into
a child address space, starts it in ring 3, waits for exit, and reclaims its
image and stack pages. The initial stack contains `argc`, `argv`, and an empty
environment list; the ELF launcher supports up to seven command-line arguments,
each up to 256 bytes. ELF executables are limited to 4096 bytes and dynamic
linking is unsupported.

ELF-launched processes are marked as untrusted applications. In Heart
`PROTECT` or `RECOVERY`, a PIT interrupt exits a running marked application
through its normal process return path. The parent then reaps the thread and
address space through `wait_for_process`; the built-in HeartShell is not marked
as an application and remains available for status, records, and recovery.
`Hrun` reports `Program stopped by Heart protection.` for this exit status.

A CPU exception taken in ring 3 no longer halts the machine. The exception stub
passes the frame to `exception_dispatch`; when `FaultPolicy` says the fault came
from ring 3 on a vector that belongs to the program (not NMI, double fault, or
machine check) and the current thread belongs to a process, the kernel records
exit status `-126` (`HEARTOS_EXIT_USER_FAULT`), logs the vector, error code, RIP
and CR2 to serial, and returns through `heartos_user_mode_returned`, the same
path used by `EXIT` and PROTECT termination. The parent reaps it with
`wait_for_process`. Faults in ring 0, on kernel threads without a process, and
the excluded vectors still print a diagnostic and halt. The startup self-test
runs three faulting programs (`ud2`, a null store, and ring-3 `cli`) and checks
the exit status, reaping, active root, and page counts. `Hrun` and the shell do
print `Program stopped after a CPU fault. See the serial log for details.` for
status `-126`. The three startup fault programs are created with
`UserProcessKind::FaultSelfTest`, an explicit per-process marker that is set
only by the kernel's self-test code. The marker only changes diagnostics: those
processes keep no capabilities and stay untrusted, so PROTECT can still
terminate them. For a marked process the serial record reads `[USER FAULT]
expected kernel self-test fault; terminating test process` and the exit is
logged as info, so these expected events do not add to the runtime warning
count. A fault in any other process still logs the original `[USER FAULT]` line
and a warning, and PROTECT termination is always a warning. The policy lives in
`user_process_policy.hpp` and is checked by `make test-user-process-policy`.
This is a single-CPU change: it does not add SMP safety, orphan reparenting, or release of a mutex
held by an exiting thread.

The PE32+ loader validates bounded AMD64 executable headers, up to 32 sections
(`MAX_SECTIONS`), up to 256 imports (`MAX_IMPORTS`), and DIR64 relocations; it
maps supported images into a ring-3 process (permitting `image_base` in either
the safe low window `[0x400000, 0x40000000)` when
`Memory::Physical::is_low_user_range_safe` confirms no kernel, boot, firmware,
framebuffer, or non-conventional memory collision, or `[0x100000000,
0x8000000000)` above 4 GiB, always enforcing `W^X` page permissions and keeping
`< 0x400000` and `[0x40000000, 0x100000000)` closed to ring 3), builds a
Windows-style entry stack, and waits for process exit. Raising `MAX_IMPORTS`
to 256 grows only the static `.bss` `ImagePlan` by ~16.5 KiB and adds zero stack
allocations: each resolved import patches an 8-byte IAT slot inside the PE
image's own writable section while sharing one fixed 4 KiB WinAPI stub page
(`WinAPI::STUB_PAGE_SIZE`, stub offsets `0x100`..`0xFA0`), and `parse_imports`
rejects malformed tables including empty thunk arrays and overlapping IAT RVAs
while returning `Error::TooManyImports` above 256 imports or 8 modules; during
launch preflight and IAT binding, `pe_loader.cpp` fails closed on unresolved or
non-writable imports and emits a bounded, printable-ASCII diagnostic (`<DLL>!<func>`
or `<DLL>#<ordinal>`) through `launch_error`. Non-relocatable images
(such as `0x400000` binaries without valid `.reloc` DIR64 fixups) run only at
their preferred base when safe and free; relocatable images try at most 64
64 KiB-aligned candidates inside the safe low window before falling back to
`>= 4 GiB`, so a large reserved hole cannot exhaust the search inside `< 1 GiB`.
Instead of pinning a multi-megabyte static PE
buffer in kernel `.bss`, `PE64::launch` streams disk-backed PE files via
`VFS::load_file_stream` / `FAT32::stream_file_result` into transient 4 KiB
physical pages up to a 4 MiB cap (`PE_MAX_FILE_SIZE`, 1024 pages, preserving a
64-page free-frame safety reserve), inspects and copies sections across
noncontiguous pages through `PE64::FileView`, and releases all transient file
pages before entering ring 3 as well as on every partial allocation, read,
inspection, mapping, or launch failure. The RAM VFS's own cached files remain
limited to 4096 bytes. Host tests (`make test-pe64`, `make test-pe-loader`,
`make test-virtual-memory`, `make test-elf64-disk`) cover noncontiguous
`>256 KiB` / 17-section PE loading, non-relocatable `0x400000` image placement,
low-window collision and `>8 MiB` reserved-hole fallback, `2 MiB`/`1 GiB`
large-page splitting, and rollback on simulated RAM; `scripts/build_lowbase_pe64.py`
stages a non-relocatable `0x500000` `LOWBASE.EXE` fixture on
`prepare-ahci-launcher-disk`, and boot self-tests in `process.cpp` /
`kernel_main.cpp` exercise low-address (`0x400000`) ring-3 execution,
protected kernel, split-sibling, and `PML4[510]` direct-map read `#PF`
termination at `RIP ~ 0x400000`. The `/LOWBASE.EXE` launch check runs only
when the full low image span at `0x500000` is conventional, unreserved`nphysical memory;
otherwise it reports a warning and skips because the kernel uses an identity
map and the process must not shadow kernel or firmware pages. Real OVMF
paging, ring-3 privilege separation, and AHCI hardware reads still require UEFI
QEMU execution, and larger targets such as `baap programming.exe` or general
desktop Windows applications remain blocked by unsupported Win32/CRT APIs among
its 145 imports, missing
dynamic DLLs, CRT/thread/TLS-runtime/SEH gaps, and missing OS subsystems (even
though 145 total imports now fit inside `MAX_IMPORTS = 256`); the bounded TLS
API subset below does not provide static PE TLS or thread creation.

The current shim resolves its supported exports from `KERNEL32.dll`,
`KERNELBASE.dll`, and `api-ms-win-core-*` API-set contracts (plus minimal
`MSVCRT.dll`, `UCRTBASE.dll`, and `api-ms-win-crt-*` memory/string/heap
primitives). This is module
name compatibility only: every imported function must still be in the explicit
supported-export list below. `MultiByteToWideChar` and `WideCharToMultiByte`
are intentionally restricted to `KERNEL32.dll` and do not resolve through
`KERNELBASE.dll` or API-set names. It supports `ExitProcess`, `GetStdHandle`,
`WriteFile`, `WriteConsoleA`, `GetStartupInfoA`, `GetLastError`,
`VirtualAlloc`, `VirtualFree`,
`GetProcessHeap`, `HeapAlloc`, `HeapFree`, `CreateFileA`, `ReadFile`,
`SetFilePointer`, `SetFilePointerEx`, `GetFileSizeEx`, `GetFileAttributesA`,
`GetFileAttributesW`, `GetCommandLineA`, `GetCommandLineW`, `GetModuleHandleA`,
`GetModuleHandleW`, `GetModuleFileNameA`, `GetModuleFileNameW`,
`GetTickCount64`, `GetTickCount`, `QueryPerformanceCounter`,
`QueryPerformanceFrequency`, `GetFileType`, `GetCurrentProcessId`,
`GetCurrentProcess`, `GetCurrentThreadId`, `GetCurrentThread`,
`GetThreadPriority`, `GetProcessAffinityMask`, `SetProcessAffinityMask`,
`IsDBCSLeadByteEx`,
`MultiByteToWideChar`, `WideCharToMultiByte`,
`Sleep`, `GetFileSize`,
`SetLastError`, `CloseHandle`, `AddAtomA`, `FindAtomA`, `GetAtomNameA`,
`TlsAlloc`, `TlsGetValue`, `TlsSetValue`, and CRT primitives `memcpy`,
`memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `strcpy`, `malloc`,
`calloc`, `realloc`, `free`, `memchr`, `strncmp`, `_strnicmp`, and `wcslen`.
`GetProcAddress` is resolved only from `KERNEL32.dll`. `GetModuleHandleW(NULL)`
returns the current executable image base; a non-NULL name is safely copied as
at most 63 ASCII UTF-16 code units and matches only the built-in
`KERNEL32.dll`, `KERNELBASE.dll`, `MSVCRT.dll`, and `UCRTBASE.dll` modules.
These built-in modules use opaque process-specific pseudo-handles; they are not
loaded DLL images and do not provide DLL mapping or initialization. A
`GetProcAddress` name is copied with a 63-byte bound and resolves only to a
pre-existing HeartOS stub that belongs to that module family. CRT exports are
limited to the listed memory/string functions under MSVCRT/UCRTBASE; kernel
exports are limited to the existing KERNEL32/KERNELBASE subset. Ordinal
lookups return NULL and set `ERROR_PROC_NOT_FOUND`, because there is no stable
ordinal table. Invalid guest pointers fail through bounded kernel copies and
set `ERROR_NOACCESS`; unknown module names set `ERROR_MOD_NOT_FOUND`.
`GetModuleHandleA` continues to support only its NULL/current-image form.
This lookup subset does not implement `LoadLibrary`, DLL loading, API-set
module handles, or arbitrary exports, and does not make
`baap programming.exe` or general Windows applications runnable.
The deterministic `MODULETEST.EXE` fixture exercises the NULL/current-image
form, a named `KERNEL32.dll` lookup, successful resolution of the already
supported `GetTickCount64` stub with last-error preservation, and failures for
an unknown module, export name, and ordinal. It is exactly 4096 bytes and is
included in the reproducible AHCI launcher image. `tests/test_memtest_fixture.py`
executes it with the real generated stubs under Unicorn; the disk host test
checks VFS loading, PE inspection, and import binding. These host checks do
not establish boot-level execution by themselves. A QEMU run confirmed the
fixture's success message and zero exit code, with no boot errors or warnings.
The bounded CRT `calloc(count, size)` stub rejects zero count/size and
unsigned multiplication overflow before calling the existing per-process
user-memory allocator; `malloc` and `calloc` record exact requested byte sizes
in each process's `user_allocations` table, and all returned pages start cleared
via physical-page zeroing. The bounded CRT `realloc(ptr, new_size)` stub
returns `NULL` for `realloc(NULL, 0)`, delegates `realloc(NULL, new_size)` to
`USER_MEMORY_ALLOCATE` (same as `malloc`), delegates `realloc(ptr, 0)` to
`USER_MEMORY_FREE` and returns `NULL` (rejecting foreign/interior/stale
pointers without touching user memory), and forwards nonzero resizes to
`USER_MEMORY_REALLOCATE` (syscall `50`). `Process::reallocate_user_memory` is
protected per process by `user_memory_lock`, validates exact base ownership,
allocates and maps a replacement region for present pages, copies
`min(old_requested_size, new_size)` bytes through kernel physical aliases
(without dereferencing arbitrary user pointers), releases the old allocation
only after copying succeeds, and leaves the old allocation untouched on failure.
The deterministic 4096-byte `REALLOC.EXE` fixture (`make REALLOC.EXE` /
`build_memory_api_pe64.py --realloc-suite`) exercises `calloc`, grow across pages,
shrink + zero tail, failure preservation, `realloc(NULL, ...)`, `realloc(..., 0)`,
and invalid-pointer rejection; `make test-user-realloc` runs real `process.cpp`
exact-size tracking and OOM/isolation checks on simulated RAM. This remains a
narrow compatibility slice: `baap programming.exe` and general desktop Windows
applications remain blocked by many other unsupported imports and runtime gaps.
The CRT `memchr`, `strncmp`, and `wcslen` exports are generated Win64 stubs
resolved only for the supported CRT module family. They compare bytes as
unsigned values, `strncmp` returns the first differing-byte result and does not
read either pointer when count is zero, and `wcslen` counts 16-bit Windows
`WCHAR` code units. They require no kernel syscall; invalid pointers remain
subject to the existing ring-3 process-fault path and cannot fault the kernel.
This does not provide a complete CRT, exception handling, thread APIs, or the
other imports/runtime dependencies required by `baap programming.exe`.
`_strnicmp` is resolved only for the existing supported CRT module family. It
folds ASCII `A`–`Z` to lowercase, compares all other bytes as unsigned, stops
at NUL, and does not read either pointer when the byte count is zero.
Locale- and code-page-sensitive behavior is unsupported. A bad pointer with a
nonzero count follows the ring-3 fault path and cannot fault the kernel. This
increment does not make `baap programming.exe` or general Windows applications
runnable.
`IsDBCSLeadByteEx` is resolved only as a `KERNEL32.dll` export. The bounded
query supports CP932 (`0x81-0x9F`, `0xE0-0xFC`) and CP936, CP949, and CP950
(`0x81-0xFE`). It uses the low 32 bits of the code-page argument and low byte
of `TestChar`, preserving last-error for supported-page results. Unsupported
pages, including CP 0 because HeartOS does not define an ANSI code page, return
FALSE and set `ERROR_INVALID_PARAMETER`. This predicate does not provide
character conversion, locale configuration, Unicode path support, or general
multibyte-string handling, and does not make `baap programming.exe` runnable.
`STRTEST.EXE` already fills the VFS file limit, so `DBCSTEST.EXE` is a separate
deterministic 4096-byte fixture. Host binding, reproducibility, and optional
Unicorn checks do not establish QEMU execution. On Linux, run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun DBCSTEST.EXE` in the
HeartOS shell and approve the Valve prompt. Confirm
`Win64 DBCS lead-byte query subset passed.` and exit code zero; QEMU execution
remains unverified until observed.
`MultiByteToWideChar` and `WideCharToMultiByte` are resolved only as
`KERNEL32.dll` exports. The bounded shim supports `CP_UTF8` (65001) and
`CP1252` (1252); other code pages return `ERROR_INVALID_PARAMETER` (87).
`MultiByteToWideChar` accepts flags `0` or `MB_ERR_INVALID_CHARS` (8) for
UTF-8 and only `0` for CP1252. `WideCharToMultiByte` accepts `0` or
`WC_ERR_INVALID_CHARS` (128) for UTF-8 and `0` or `WC_NO_BEST_FIT_CHARS`
(1024) for CP1252; unsupported flags return `ERROR_INVALID_FLAGS` (1004).
UTF-8 decoding rejects overlong forms, surrogates, values above `U+10FFFF`,
truncated sequences, and bad continuations with
`ERROR_NO_UNICODE_TRANSLATION` (1113) when the strict flag is set; otherwise
each offending byte becomes `U+FFFD`. UTF-16 surrogate pairs are combined on
output, and unpaired surrogates become `U+FFFD` unless
`WC_ERR_INVALID_CHARS` is set. CP1252 maps the Windows `0x80-0x9F` table,
including its five undefined bytes to their matching C1 controls.
`WideCharToMultiByte` replaces unmappable CP1252 characters with
`lpDefaultChar` or `?`, writes `*lpUsedDefaultChar` only after a successful
conversion, and does not use best-fit mappings.
`-1` lengths scan for a terminating NUL within 4096 input bytes/units; zero
lengths, invalid pointers, and overlong explicit lengths return 87;
unreadable guest memory returns `ERROR_NOACCESS` (998). A zero output capacity
is a required-size query; an insufficient nonzero buffer returns zero and
`ERROR_INSUFFICIENT_BUFFER` (122). Explicit input is capped at 4096 bytes or
units, and successful calls preserve the previous last-error value. The
deterministic 4096-byte `WIDETEST.EXE` fixture exercises UTF-8 and CP1252
round-trips, query and insufficient-buffer paths, strict and non-strict
invalid input, invalid flags/code pages, and used-default reporting. Host and
optional Unicorn checks do not establish QEMU execution; on Linux run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun WIDETEST.EXE` and
confirm `Win64 UTF-8 and CP1252 codepage subset passed.` and exit code zero.
The separate deterministic `STRTEST.EXE` fixture is exactly 4096 bytes and is
wired into the launcher's final root slot. It exercises these generated PE
stubs, including zero-count, first/last/no-match, unsigned-byte ordering,
equal/differing strings, count-limited comparison, UTF-16 code-unit length,
and `_strnicmp` case folding, NUL termination, unsigned-byte ordering, and
bound handling. The updated fixture also checks fixed-C-locale `isspace`
classification and last-error preservation.
Updated fixture generation, import binding, root listing and STRTEST-only
reproducibility are host-tested; the full image reproducibility repeat and
QEMU execution of the updated fixture remain pending. On Linux, run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then at the HeartOS shell run
`hrun STRTEST.EXE` and approve the Valve prompt. Confirm
`Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.` and exit code
zero; QEMU execution
remains pending until both are observed.
`GetStartupInfoA` is supported only as a KERNEL32 import. Its Win64
`STARTUPINFOA` output is exactly 104 bytes (`cb = 104`); the remaining fields
are zero except `hStdInput`, `hStdOutput`, and `hStdError`, each set to handle
1, matching the current `GetStdHandle` stub, which maps standard handles to
the same console-output handle. No desktop/window station/title or arbitrary
process-startup behavior is provided. The stub writes from ring 3, so a bad
output pointer follows the existing user-process fault path rather than
faulting the kernel. `STRTEST.EXE` now imports and exercises this API too; the
fixture remains 4096 bytes, and host import binding, structure/stub checks,
Unicorn behavior, and reproducibility remain distinct from QEMU execution.
Other startup and CRT imports, thread APIs, exception handling, DLL loading,
arbitrary Win32 file writes (the supported `WriteFile` path is console-only),
and the target application's remaining requirements remain unsupported.
For Linux/QEMU verification, run `make BUILD=/tmp/heartos-sync-check run-uefi`,
then `hrun STRTEST.EXE` at the HeartOS shell and approve the Valve prompt.
Confirm `Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.` and exit
code zero; QEMU
execution remains pending until observed.
`SetFilePointer` supports
`FILE_BEGIN`, `FILE_CURRENT`, and `FILE_END` with signed 32-bit displacements
and a null high-offset pointer. The resulting cursor must fit in 32 bits;
seeking beyond EOF is allowed, and reads there return zero bytes. Underflow,
overflow, unknown origins, and non-null high-offset pointers are rejected.
`SetFilePointer` uses the separate `SEEK_FILE_EX` syscall 40, leaving the
legacy absolute `SEEK_FILE` syscall 10 unchanged.
`SetFilePointerEx` accepts a pointer to a signed 64-bit displacement and an
optional result pointer. Syscall 40 copies both values through the user-memory
helpers, so invalid pointers return `FALSE` without faulting in the Win64 stub.
The current VFS cursor is still bounded to 32 bits, so larger resulting
positions fail; this adds the API contract without claiming large-file support.
`GetFileSizeEx`
bridges to syscall 39 (`GET_FILE_SIZE`), which reads the size from the
current process's descriptor and its VFS handle without moving the file
position. The kernel validates `lpFileSize` with `user_range_writable` and
stores the signed 64-bit `LARGE_INTEGER` with `copy_to_user`; invalid or
closed handles, `INVALID_HANDLE_VALUE`, handles above 32 bits, and null,
unmapped, or read-only output pointers return `FALSE` and write nothing.
`GetFileSize` bridges to syscall 46 (`GET_FILE_SIZE_LOW`). It returns the low
DWORD and, when `lpFileSizeHigh` is non-null, safely writes the high DWORD.
Invalid handles or invalid optional output pointers return
`INVALID_FILE_SIZE`; a null high-word pointer is accepted. `GetFileSize` and
`GetFileSizeEx` map `EBADF`, `EFAULT`, and `EINVAL` to
`ERROR_INVALID_HANDLE` (6), `ERROR_NOACCESS` (998), and
`ERROR_INVALID_PARAMETER` (87) in the current thread's last-error slot;
other errors map to `ERROR_GEN_FAILURE` (31). Successful calls preserve the
previous last-error value.
`GetFileAttributesA` bridges to syscall 41 (`GET_PATH_KIND`). It returns
`FILE_ATTRIBUTE_NORMAL` for an existing file, `FILE_ATTRIBUTE_DIRECTORY` for
an existing directory, and `INVALID_FILE_ATTRIBUTES` for an invalid or
missing path. The current VFS interface only exposes root-relative paths and
does not report timestamps, hidden/system flags, or other Windows attributes.
`GetFileAttributesW` accepts null-terminated UTF-16 paths containing ASCII
characters, converts them into a bounded stack buffer, and uses the same VFS
path rules and attribute values. It returns `INVALID_FILE_ATTRIBUTES` for null,
non-ASCII, overlong, or missing paths; Unicode path conversion is not provided.
`GetCommandLineA/W` return stable pointers to an immutable command-line string
in ASCII or UTF-16 form. The executable path is quoted when it contains spaces,
then followed by the argument text passed to `hrun`; path separators are
converted to Windows form.
Arguments are limited to 256 printable ASCII bytes and the complete command
line to 320 characters. Full Windows argument escaping and Unicode are not
implemented. The launcher maps the command line in its own read-only page.
`MEMTEST.EXE` asserts the exact A/W content for the default path, a quoted path
with spaces, single and multiple arguments, and the 320-character limit; an
expected-content mismatch exits 52. Host C++ tests also check rejection of
overlong input; the Unicorn suite checks stable A/W pointers and the read-only
page mapping.
`GetTickCount64` bridges to syscall 0 (`GET_TICKS`) and converts the 100 Hz
PIT counter to milliseconds. The value is monotonic since boot but has 10 ms
source resolution. `GetTickCount` uses the same source and returns the low
32 bits of elapsed milliseconds, matching the Windows wraparound behavior.
`QueryPerformanceCounter` returns the current PIT tick count as a 64-bit
counter; `QueryPerformanceFrequency` reports the configured PIT rate (100 Hz
in the current boot configuration). Both validate their output pointers in
the kernel before copying the 64-bit value. The counter is monotonic but has
10 ms resolution, so it is not suitable for fine-grained profiling.
`GetFileType` returns `FILE_TYPE_DISK` for an open VFS file, `FILE_TYPE_CHAR`
for HeartOS's current standard console handle, and `FILE_TYPE_UNKNOWN` for
invalid handles. It does not classify pipes or devices.
`GetCurrentProcessId` returns the current scheduler process ID as a Windows
`DWORD`; the ID is nonzero for launched applications and remains stable for
the lifetime of that process.
`GetCurrentProcess` returns the standard `(HANDLE)-1` pseudo-handle for the
running application; it does not allocate a handle or require a syscall.
`GetCurrentThreadId` returns the scheduler's current thread ID as a Windows
`DWORD`. Thread IDs are nonzero and remain stable for the lifetime of the
thread.
`GetCurrentThread` returns the documented `(HANDLE)-2` pseudo-handle.
`GetThreadPriority` accepts only that pseudo-handle and returns the documented
normal priority (`0`); other handles return `THREAD_PRIORITY_ERROR_RETURN`
(`0x7FFFFFFF`) and set `ERROR_INVALID_HANDLE` (`6`). This does not change
scheduler priority and does not provide user-mode thread creation or control.
`GetProcessAffinityMask` accepts only `(HANDLE)-1` for the current process and
writes `1` to both masks, representing HeartOS's only active processor (CPU 0).
Invalid handles fail with `ERROR_INVALID_HANDLE` (`6`); null output pointers
fail with `ERROR_INVALID_PARAMETER` (`87`) before either output is written.
Successful calls preserve last-error. A non-null invalid output pointer follows
the existing ring-3 user-fault path and cannot fault the kernel. AP startup,
SMP, multi-CPU affinity, other process handles, and user-mode thread creation
remain unsupported; these query APIs do not imply general thread support.
`SetProcessAffinityMask` is resolved only from `KERNEL32.dll` and accepts only
the current-process pseudo-handle with mask `1`, matching the single active
CPU. Other masks fail with `ERROR_INVALID_PARAMETER` (`87`); unsupported
process handles fail with `ERROR_INVALID_HANDLE` (`6`). Success preserves
last-error. This validates the current single-CPU configuration only: it does
not schedule CPU affinity or provide SMP support. The updated 4096-byte
`STRTEST.EXE` calls the valid current-process/mask-1 case and checks
last-error preservation. Unicorn tests cover zero and unsupported masks,
invalid handles, dirty upper argument bits, and failure last-error values.
`TlsAlloc`, `TlsGetValue`, and `TlsSetValue` provide 64 bounded indexes per
untrusted process. Index allocation is process-private; values are stored in
the current scheduler thread's TCB, start at zero for each new/reused thread,
and are cleared on thread exit. Indexes are cleared when the process slot is
reaped. `TlsGetValue` clears the current thread's last-error value on every
valid read, including a stored null; invalid indexes return null/false with
`ERROR_INVALID_PARAMETER` (`87`), and allocation exhaustion maps to
`ERROR_NOT_ENOUGH_MEMORY` (`8`). Values are opaque and are never dereferenced.
`TlsFree`, PE static-TLS directory processing, TLS callbacks, user-mode thread
creation, cross-process TLS sharing, and SMP synchronization are not
implemented. This is per-scheduler-thread storage, not a production-grade
multithreading runtime.
The Win64 shim also exposes `InitializeCriticalSection`,
`DeleteCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`,
`TryEnterCriticalSection`, and `SetCriticalSectionSpinCount` as a bounded
single-user-thread subset. The kernel validates and copies the documented
40-byte x64 structure through user-memory helpers; its state is in the caller's
process-private address space, not in a separate kernel metadata table.
Initialization is idempotent for a valid initialized structure, spin counts
are stored and returned but do not cause busy-waiting, recursive ownership uses
the current scheduler thread ID, and `TryEnterCriticalSection` fails without
changing state when another owner is recorded. Since user-mode thread creation
and blocking user-thread waits are absent, this does not provide production
thread synchronization. An invalid structure, non-owner leave, owned deletion,
or contended `EnterCriticalSection` is contained by terminating the current
process through the user-fault exit path; this is not Windows SEH behavior.
User code can also overwrite the in-band structure, and interrupt-disabled
metadata protection is single-CPU only.
The deterministic `CRITSECT.EXE` fixture is a separate 4096-byte PE wired into
the launcher disk. It exercises initialization/reinitialization, recursive
enter/try-enter/leave, spin-count round trips, deletion, and generated import
stubs. Host and optional Unicorn tests plus import-binding/reproducibility
checks do not establish QEMU execution; on Linux, rebuild with
`make BUILD=/tmp/heartos-sync-check run-uefi`, then run `hrun CRITSECT.EXE` in
the HeartOS shell and confirm the success line and exit code zero.
`AddAtomA`, `FindAtomA`, and `GetAtomNameA` bridge to syscalls 51-53 (`ADD_ATOM`,
`FIND_ATOM`, `GET_ATOM_NAME`) backed by each user process's private 32-entry
local string atom table (`0xC000..0xC01F`, max 255-byte names, cleared on
process teardown in `clear_process`). Matching is ASCII case-insensitive while
preserving first-added casing; `GetAtomNameA` safely NUL-terminates truncated
buffers (`nSize > 0`) and returns `EBADF` (`ERROR_INVALID_HANDLE`) for unknown
or foreign atoms, while exhausted tables set `ENOMEM` (`ERROR_NOT_ENOUGH_MEMORY`)
and preserve duplicates of existing entries. Integer atoms (`MAKEINTATOM`),
`DeleteAtom`, and global atom tables (`Global*Atom`) remain unsupported; the
deterministic 4096-byte `ATOMTEST.EXE` fixture (`make ATOMTEST.EXE` /
`build_memory_api_pe64.py --atom-suite`) and `make test-local-atom` cover
these local atom semantics and the event/mutex/semaphore behaviors below
without claiming broader Win32 compatibility. The fixture checks unnamed
mutex validation, initially-owned recursive acquire/release, semaphore initial
and maximum counts, wait consumption/timeouts, previous-count output,
over-release rejection, and one-object `WaitForMultipleObjects`, then prints
`Win32 local atoms/events/mutexes/semaphores/multiple waits passed.` Host and
Unicorn success does not verify execution in QEMU; the QEMU run remains pending.
The Win64 shim also implements a deliberately small unnamed event subset:
`CreateEventA`, `SetEvent`, `ResetEvent`, `WaitForSingleObject`, and event
`CloseHandle`. Handles use a fixed 16-slot process-private table that maps to a
bounded synchronization-object table; named events and non-null security
attributes are rejected.
Manual-reset and auto-reset state, initial signaling, close, and cleanup on
process teardown are implemented. `WaitForSingleObject` supports zero,
finite, and `INFINITE` timeouts; finite waits use the 100 Hz PIT (rounded up to
10 ms). An infinite wait on an unsignaled event blocks indefinitely, as the
Win32 contract implies. Because HeartOS does not yet provide user-mode thread
creation or cross-process handle sharing, this is not a general synchronization
implementation and cannot wake the same process from another user thread.
The same 16-slot table now has explicit mutex and semaphore object types:
`CreateMutexA`, `ReleaseMutex`, `CreateSemaphoreA`, and `ReleaseSemaphore`
with `WaitForSingleObject` dispatching to events, mutexes, and semaphores.
These APIs accept only unnamed objects and null security attributes. Mutexes
use the scheduler thread ID, support recursive acquisition by the owner, and
reject release by another thread. Semaphores validate initial and maximum
counts and reject releases that would exceed the maximum or overflow. Optional
`lpPreviousCount` output is validated and copied safely. Abandoned mutex
recovery is not implemented. Waits remain bounded by the 100 Hz PIT timeout
behavior; cross-process handles and user-mode thread creation remain unsupported.
`WaitForMultipleObjects` accepts 1–16 handles referring to distinct objects
from this same private table. Repeated handles and aliases to the same object
are rejected with `ERROR_INVALID_PARAMETER`. Wait-any selects the lowest-index
ready object and consumes only it; wait-all checks and acquires all objects
atomically, leaving every object unchanged on timeout.
The Win64 handle array is safely copied from user memory before waiting.
Zero, finite, and `INFINITE` timeouts use the same 100 Hz PIT polling behavior
as `WaitForSingleObject`; no object-table lock is held while yielding or
halting. Abandoned-mutex behavior remains unsupported. These APIs cannot
provide production-grade multithreading without user-mode thread creation and
cross-process handle sharing.
`GetHandleInformation` accepts the supported console handle, open VFS file
descriptors, and live synchronization handles, and reports zero flags because
inheritance flags are not implemented. `DuplicateHandle` accepts only
`(HANDLE)-1` for both process arguments, requires `DUPLICATE_SAME_ACCESS` and
`bInheritHandle = FALSE`, and duplicates only a live process-private event,
mutex, or semaphore. `dwDesiredAccess` is ignored as required by
`DUPLICATE_SAME_ACCESS`. Each duplicate consumes one of the same 16 handle
slots, aliases the same object state, and keeps that object alive until its last
handle closes. Handle-table exhaustion returns `ERROR_NOT_ENOUGH_MEMORY`.
File, console, heap, cross-process, inheritable, and `DUPLICATE_CLOSE_SOURCE`
duplication are unsupported; pseudo-handles are not duplicable. These APIs do
not add general handle inheritance or cross-process sharing.
The console handle and fixed process-heap shim both use numeric value 1, so
`GetHandleInformation(1)` necessarily reports the supported console mapping;
the numeric value cannot distinguish a heap reference from that console
handle.
The deterministic 4096-byte `STRTEST.EXE` fixture imports both APIs through
their generated Win64 stubs. It checks zero handle flags for supported console,
file, and synchronization handles, invalid handles and output pointers,
same-object state and lifetime across duplicates, close behavior, handle-table
exhaustion/reuse, and last-error results; it prints
`Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.` Host and optional Unicorn
tests do not establish QEMU execution. On Linux, run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun STRTEST.EXE` at the
HeartOS shell and approve the Valve prompt. Confirm that line and exit code
zero before treating QEMU verification as complete.
The deterministic `TLSTEST.EXE` fixture is a separate 4096-byte PE because
`ATOMTEST.EXE` already fills the VFS file limit. It imports the three TLS
exports through generated Win64 stubs and checks allocation, opaque value
round-trips, successful-null last-error clearing, invalid-index errors, and
index exhaustion. Host and Unicorn checks do not prove QEMU execution; run
`hrun TLSTEST.EXE` on the Linux/QEMU test disk to verify it at runtime.
`make test-local-atom` exercises the real process synchronization table and
process/thread TLS separation on simulated RAM. `tests/test_memtest_fixture.py`
executes the generated stubs under Unicorn when that optional dependency is
available; `make test-winapi-compat`, `make test-elf64-disk`, and
`make test-reproducible-fixtures` check stub layout, PE import binding, and
fixture reproducibility. These host checks do not run the syscall dispatcher
or prove QEMU behavior.
`Sleep` rounds requested milliseconds up to the next 100 Hz PIT tick and
sleeps in the kernel until that interval elapses. The timer resolution is
10 ms; `Sleep(0)` yields to another runnable thread without waiting. The
MEMTEST fixture checks that `Sleep(1)` advances `GetTickCount64` by at least
one tick. `GetLastError` and `SetLastError` read and write the current
thread's 32-bit last-error slot; it starts at zero and survives scheduling.
All supported synchronous memory and file APIs (`CreateFileA`, `ReadFile`,
`CloseHandle`, `SetFilePointer`, `SetFilePointerEx`, `GetFileAttributesA/W`,
`VirtualAlloc`, `VirtualFree`, `HeapAlloc`, `HeapFree`, `GetFileSize`, and
`GetFileSizeEx`) now preserve the previous last-error value on success and set
a mapped Win32 error code on failure within the limits of HeartOS's syscall ABI:
- `set_last_error_from_errno` translates kernel/VFS errnos `ENOENT` (-2) to
  `ERROR_FILE_NOT_FOUND` (2), `EBADF` (-9) to `ERROR_INVALID_HANDLE` (6),
  `ENOMEM` (-12) to `ERROR_NOT_ENOUGH_MEMORY` (8), `EACCES` (-13) to
  `ERROR_ACCESS_DENIED` (5), `EFAULT` (-14) to
  `ERROR_NOACCESS` (998), `EINVAL` (-22) to `ERROR_INVALID_PARAMETER` (87),
  `EMFILE` (-24) to `ERROR_TOO_MANY_OPEN_FILES` (4), and any other errno to
  `ERROR_GEN_FAILURE` (31).
- Stub-level parameter checks (`NULL` path pointers in `CreateFileA` and
  `GetFileAttributesA/W`, unsupported flags/access/disposition/origin, zero
  allocation size, non-`1` heap handles, non-null `lpOverlapped` in
  `ReadFile`, non-null `lpDistanceToMoveHigh` in `SetFilePointer`, `NULL`
  displacement in `SetFilePointerEx`, and non-ASCII or overlong UTF-16 paths in
  `GetFileAttributesW`) set `ERROR_INVALID_PARAMETER` (87).
- `VirtualAlloc` and `HeapAlloc` map nonzero-size `USER_MEMORY_ALLOCATE`
  failures (`rax == 0`) to `ERROR_NOT_ENOUGH_MEMORY` (8); `VirtualFree` and
  `HeapFree` map `USER_MEMORY_FREE` failures (`rax == 0`) to
  `ERROR_INVALID_PARAMETER` (87).
- `VirtualQuery(lpAddress, lpBuffer, dwLength)` is syscall `78` and is resolved
  only as a `KERNEL32.dll` export. It reports only regions HeartOS tracks for
  the current process from actual page-table permissions: PE image pages split
  where permissions differ, the command-line page, the WinAPI stub page, and
  the process stack. It reports `MEM_COMMIT` state, the observed `PAGE_*`
  protection, and `MEM_IMAGE` or `MEM_PRIVATE` type; address classes HeartOS
  cannot establish (demand-zero heap pages not yet faulted in, shared kernel
  mappings, alias regions) are not described and return
  `ERROR_INVALID_PARAMETER` (87) with zero bytes written. Non-zero flags, a
  null output buffer, a `dwLength` below `sizeof(MEMORY_BASIC_INFORMATION)`
  (48 bytes on x86-64), or an unwritable output buffer fail closed and set an
  appropriate Win32 error; successful queries preserve the prior last-error and
  return the structure size. `MEMORY_BASIC_INFORMATION` uses the documented
  x86-64 layout (BaseAddress 0, AllocationBase 8, AllocationProtect 16,
  PartitionId 20, RegionSize 24, State 32, Protect 36, Type 40) and its size
  and field offsets are static-asserted.
- `VIRTUALQUERY.EXE` is a deterministic 4096-byte fixture on the generated
  launcher disk. Its Unicorn test runs the real generated WinAPI stub and checks
  executable-image and stack queries, success last-error preservation, and the
  unknown-address error. The initial QEMU attempt returned exit code 1 because
  the fixture passed incorrect arguments and checked incorrect structure offsets;
  those fixture issues were corrected. A QEMU run of the rebuilt image is still
  required to verify kernel integration.
- `VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect)` is syscall
  `79` and is resolved only as a `KERNEL32.dll` export. It rounds the requested
  byte range to page boundaries (with arithmetic-overflow checks) and applies
  the change to every page in that aligned range for the current, active
  process. Only protections the page-table model can represent are accepted:
  `PAGE_READONLY`, `PAGE_READWRITE`, and `PAGE_EXECUTE_READ`. `PAGE_NOACCESS`,
  `PAGE_WRITECOPY`, `PAGE_EXECUTE_READWRITE` (W+X), and unknown values fail with
  `ERROR_INVALID_PARAMETER` (87). Every page in the range must be mapped and
  tracked, and the tracked-region table must have room for the whole-page
  split/merge; otherwise the call fails before any page-table change. The
  previous protection of the first affected page is written through
  `copy_to_user`; if that write faults, or the metadata rebuild cannot fit, all
  page permissions already changed are restored and the tracked regions are left
  unchanged. Success returns `1` and preserves last-error; failures return `0`
  and set `ERROR_INVALID_PARAMETER` (87) or `ERROR_NOACCESS` (998). The Win64
  stub passes `flNewProtect` in the low 32 bits of R8 and `lpflOldProtect` in R9
  with no argument shuffle; the operation targets only the caller's active
  address space. `VPROTECT.EXE` is a deterministic 4096-byte fixture included
  on the generated launcher disk; host tests verify fixture discovery and stub
  binding, while QEMU execution (`hrun VPROTECT.EXE`) remains pending.
- Known syscall ABI ambiguities: `USER_MEMORY_ALLOCATE` collapses the 16 MiB
  size cap, 64-allocation table limit, and address-space exhaustion into `0`;
  `USER_MEMORY_FREE` collapses null, unowned, and double-free failures into
  `0`; file syscalls reject handles above `UINT32_MAX` (including `(HANDLE)-1`)
  with `-EINVAL` (`ERROR_INVALID_PARAMETER`, 87) rather than `-EBADF` (6);
  `copy_user_path` collapses unmapped pointers, empty strings, and >31-byte
  paths into `-EFAULT` (`ERROR_NOACCESS`, 998); and non-null invalid
  `lpNumberOfBytesRead` (`ReadFile`) or unmapped non-null `lpFileName`
  (`GetFileAttributesW`) fault in ring 3 and are contained by `FaultPolicy`
  (`-126`) rather than faulting the kernel.
File access is limited to opening existing VFS-rooted paths for existing files with
`GENERIC_READ`, synchronous reads of up to the kernel's 256-byte syscall limit,
bounded seeks, size queries, and closing the process-private descriptor. File creation, writes,
wide-character paths, overlapped I/O, and directory enumeration are unsupported. The memory bridge supports only
read/write committed allocations, a single process heap handle, up to 16 MiB
per allocation, page-granularity heap blocks, and release of whole allocations
by their original base address. Allocation pages are zeroed and reclaimed on
process exit. The deterministic `MEMTEST.EXE` fixture checks allocation,
zero-fill, memory access, freeing, opening `HELLO.TXT`, checking its exact
64-bit size with `GetFileSizeEx`, checking its low/high words with
`GetFileSize`, seeking/reading it, closing the file, last-error preservation
across successful calls, representative failure last-error codes (exit codes
56-62), console output, and process exit. It also checks that `GetFileAttributesA`
reports `HELLO.TXT` as a normal file. Its failure exit codes are 1-9 for the
earlier checks, 10 when `GetFileSizeEx` returns `FALSE`, 11 when the size
differs, 12 when attributes differ, 13 if the tick count moves backwards,
14 if the opened file is not reported as a disk file, 15 if the process ID is
zero, 16 if it changes between calls, 17 if `GetCurrentProcess` returns an
incorrect pseudo-handle, 18 if the thread ID is zero, 19 if it changes
between calls, 20 if `Sleep(1)` does not wait at least one timer tick, 21 if
`GetFileSize` returns the wrong low DWORD, 22 if its high DWORD is wrong, 23
if `GetLastError` does not return the set value, 24 if clearing the slot does
not return zero, 25-28 if failed `GetFileSize`/`GetFileSizeEx` behavior or error
mapping differs, 29 if `GetTickCount` does not advance after the timed sleep, 30
if the performance-frequency call fails, 31 if it reports the wrong frequency,
32 or 34 if a performance-counter call fails, 33 if the counter does not advance
after the timed sleep, 55 if `SetFilePointerEx` fails or returns the wrong
position, 56-57 if successful calls overwrite the seeded last-error value, and
58-62 if representative `HeapAlloc`, `GetFileAttributesA`, `ReadFile`, or
`SetFilePointerEx` failures return an unexpected result or last-error value.
The fixture uses the same `LARGE_INTEGER` for the input and output to remain
within the FAT32 VFS file-size limit, and `scripts/build_memory_api_pe64.py --error-suite`
builds a split 4096-byte Unicorn fixture covering success preservation and
failure last-error codes across all 13 in-scope APIs (including `VirtualAlloc`,
`VirtualFree`, `SetFilePointer`, `CreateFileA`, `CloseHandle`, and
`GetFileAttributesW`). The main fixture reports
`Win64 CRT/time/file/seek APIs passed.` on success.
The expected size is baked in at
build time from `DEFAULT_HELLO_TXT`
in `scripts/build_memory_api_pe64.py`, or from the real file via
`--hello-file PATH`, which the build should pass so the fixture always
matches the `HELLO.TXT` on the disk image. `tests/test_memtest_fixture.py`
runs the real stub bytes and fixture under Unicorn (`pip install unicorn`),
verifying Win64 ABI nonvolatile register preservation (`RBX`, `RBP`, `RSI`, `RDI`,
`R12`–`R15`), `RSP` balance, internal `CALL` 16-byte stack alignment and 32-byte
shadow space (including the `GetModuleFileNameA` and shared
`set_last_error_from_errno` tail-thunk call sites), 32-bit `DWORD` argument/return
handling, and `ReturnToExit`; it is a host-side check, not a substitute for booting in QEMU. This is a
narrow compatibility slice: DLL loading, CRT imports,
threads, file APIs, GUI APIs, graphics, and most Win32 behavior remain
unsupported, so this does not imply broad Windows application compatibility.

Untrusted applications can reserve, resize, and release bounded anonymous memory
through the `USER_MEMORY_ALLOCATE` (`37`), `USER_MEMORY_REALLOCATE` (`50`), and
`USER_MEMORY_FREE` (`38`) syscalls. Allocation records a non-overlapping range
with both page count and exact requested byte size in the process's private
allocation table without eagerly consuming physical pages. A non-present ring-3 read or write fault inside that
range commits one zero-filled, writable, non-executable page and retries the
instruction. Protection faults, instruction-fetch faults, reserved-bit faults,
and accesses outside a reserved range continue through the user-fault path.
Free and process reaping unmap and release resident pages; untouched pages need
no physical cleanup. This remains a bounded anonymous memory manager rather
than complete general-purpose VM: file mappings, swapping, copy-on-write, page
sharing, stack growth, and TLB shootdown are not implemented.

### Bounded KERNEL32 TerminateProcess

`TerminateProcess` is resolved only from `KERNEL32.dll`. The Win64 stub accepts
only `hProcess == GetCurrentProcess()` (the existing `-1` pseudo-handle) and
forwards `uExitCode` to the existing `ExitProcess`/HeartOS EXIT path; successful
termination does not return. Any other handle returns `FALSE` and uses the
shared errno-to-last-error tail (`-EBADF` becomes `ERROR_INVALID_HANDLE`, 6).
No process handles, cross-process termination, or new syscall are provided.
Because HeartOS reserves process exit statuses for internal outcomes (including
user-fault/protection exits), caller-supplied exit values that collide with
those reserved values may be interpreted as those HeartOS outcomes.

`TERMTEST.EXE` is a deterministic PE32+ fixture (maximum 4096 bytes) added to
the generated launcher disk. It checks invalid-handle failure and last-error 6,
prints `TerminateProcess invalid-handle check passed.`, then terminates the
current process with exit code zero. Host tests verify import resolution,
module rejection, stub branches, fixture bytes, FAT32 binding and reproducible
generation. QEMU execution remains pending. This narrow API increment does not
make `baap programming.exe` runnable; its other unresolved CRT, stdio, SEH,
thread, locale and file-writing imports remain unsupported.

### Phase 17 target runtime inventory (host inspection only)

`python3 scripts/pe_import_report.py --runtime --json "baap programming.exe"`
adds an opt-in, read-only inventory of PE headers, section flags, data
directories, TLS template/index/callback addresses, and AMD64 runtime-function
and unwind-header counts. It does not execute callbacks, validate unwind
opcodes or handler data, resolve imports, or establish runtime compatibility.
The original import-only output is unchanged without `--runtime`.
`python3 tests/test_pe_runtime_report.py` covers bounded parsing and malformed
metadata using in-memory variants of the existing TERMTEST builder; no new
launcher-disk fixture is introduced.

The supplied target has 145 import entries (59 KERNEL32, 86 MSVCRT), including
59 entries matching the bounded baseline resolver and 86 unresolved entries.
It has a 96-byte static TLS template, three TLS callback VAs, and 2,479 AMD64
runtime-function records. No base relocation directory is present. It fits the
4 MiB disk-backed PE stream cap, but must use its preferred base. Static TLS,
SEH/unwind, CRT startup/stdio/locale, and Windows user-thread support are still
pending; an import name match is not proof that the target's call patterns
fit the bounded implementation. The partial handoff lacks kernel headers and
fixture builders needed to rerun kernel/PE/VFS tests or QEMU. No kernel ABI or
stub behavior changed in this audit increment.


### Phase 17 — bounded MSVCRT character classification

`MSVCRT.dll!isspace(int c)` is a Win64 leaf stub at offset `0x9A0`, resolved
by name (and built-in export lookup) only for MSVCRT, not UCRTBASE, KERNEL32,
KERNELBASE or CRT API-sets. It uses the low 32 bits of RCX, returns `_SPACE`
(8) for ASCII 9–13 and 32 and zero for every other byte and EOF (-1). Other
out-of-domain integers also return zero as a defensive HeartOS extension;
non-C locales, `setlocale`, wide classification and locale-dependent data
exports remain unsupported. It takes no pointers, touches no guest data,
performs no syscall, and leaves Win32 last-error unchanged. No old stub offset
or kernel syscall ABI changes. The target now has 60 matching import entries
and 85 unresolved entries (static name coverage only); `GetSystemTimeAsFileTime`
still needs a verified UTC clock source, not the monotonic PIT counter.

`STRTEST.EXE` remains exactly 4096 bytes; its failure paths share a common
exit call while preserving exit codes. Its existing disk/root integration is
unchanged. Host layout, PE binding and disk checks passed, as did two identical
STRTEST builds and the complete STRTEST import/call contract. On Linux x86-64,
optional native execution of the generated pointer-free leaf (not any PE
file) passed for all 256 bytes, dirty upper DWORDs, EOF and invalid integers:

```
g++ -std=c++17 -O2 -Wall -Wextra -I. tests/isspace_native_host_test.cpp \
    kernel/process/winapi_compat.cpp -o /tmp/isspace_native_host_test
/tmp/isspace_native_host_test
```

The supplied Ubuntu log subsequently confirms full fixture reproducibility,
native synthetic `isspace` execution, QEMU boot with zero recorded boot
errors/warnings and `hrun STRTEST.EXE` with Valve approval, the exact success
line `Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.`
and exit code zero. Optional Unicorn execution remains unverified. This is
fixture acceptance, not target application acceptance.


### Phase 17 — fail-closed static TLS preflight

The kernel PE32+ subset now explicitly rejects any declared nonempty data
directory 9 (IMAGE_DIRECTORY_ENTRY_TLS), before import preflight or child
address-space creation. This prevents images requiring loader-managed static
TLS from entering ring 3 with uninitialized TLS. A missing directory or zero
RVA and zero size remains accepted subject to all other loader checks. A
nonempty directory must have nonzero RVA, size at least 40 bytes, an
in-image range without overflow, and the entire range file-backed in a
single section or the headers. Invalid envelopes produce
`PE image has an invalid static TLS directory.`; envelopes passing these
checks produce `PE static TLS initialization is unsupported.`. The latter
is NOT full validation of the directory contents: no embedded VA, template,
index or callback is dereferenced. All declared static TLS remains unsupported.
Existing dynamic TLS APIs are unchanged; they are not static TLS initialization.
No new syscall, process state, WinAPI export or stub offset was introduced.

`TLSREJ.EXE` is a deterministic 1536-byte negative fixture (8-byte TLS
initialization template, 8-byte zero fill, writable index, one harmless
callback and a terminator). It is added after TERMTEST in the launcher disk;
old positional arguments and boot root-listing alternatives are preserved.
Host parser tests cover contiguous/paged input, both absent forms, malformed
RVA/size and range overflow, file-backed range bounds, and rejection without
process creation, region registration or leaked transient pages. FAT32/VFS
loading and rejection of TLSREJ pass, along with PE64, PE-loader and WinAPI
host regression tests. The complete fixture and GPT/FAT32 image
reproducibility suite passed. The real target was inspected as bytes only with the
kernel parser and rejected as `UnsupportedStaticTls` before import binding.
Its static name coverage is unchanged (60/145 matches, 85 unresolved).

QEMU negative acceptance is pending. Build a fresh UEFI image and run
`hrun tlsrej.exe` with Valve approval. Expected serial diagnostic:
`[ERROR] PE static TLS initialization is unsupported.` Expected shell message:
`Hrun failed: file is missing, invalid, or could not be launched.` No guest
exit code or CPU fault is expected. The error is intentional after the boot
summary. Next run `hrun tlstest.exe` and `hrun strtest.exe` to confirm existing
dynamic TLS and CRT fixtures still exit zero. This does not initialize TLS or
run the target. Future work must validate inner TLS metadata, implement
process-private TLS template/zero-fill and index/vector, install per-thread
Win64 TLS context, and call validated callbacks in order under ring-3 isolation.


### Phase 17 — consolidated CRT and static TLS metadata increment

The preceding TLSREJ checkpoint is now guest-verified by the supplied serial
log: the explicit unsupported-static-TLS diagnostic was followed by shell
recovery. TLSTEST, STRTEST, TERMTEST, VPROTECT and VIRTUALQUERY exited zero;
boot recorded zero errors/warnings. The following changes are a new increment
with host evidence only.

Named imports and built-in export lookup support these additional functions
only from `MSVCRT.dll` (not UCRTBASE, Kernel32, KernelBase or API sets):

| Export / Win64 signature | Supported semantics | Stub offset |
| --- | --- | --- |
| `int strcoll(const char*, const char*)` | Fixed C locale, unsigned byte lexical comparison (same existing strcmp stub) | `0x940` |
| `int wcscoll(const uint16_t*, const uint16_t*)` | Fixed C locale, unsigned 16-bit code-unit lexical comparison | `0x894` |
| `size_t strxfrm(char*, const char*, size_t)` | Return source length excluding NUL; copy including NUL only if count > length | `0x298` |
| `size_t wcsxfrm(uint16_t*, const uint16_t*, size_t)` | Same in 16-bit code units | `0xA12` |
| `uint16_t towlower(uint16_t)` | ASCII A–Z only; other units including WEOF unchanged | `0x0C0` |
| `uint16_t towupper(uint16_t)` | ASCII a–z only; other units including WEOF unchanged | `0x728` |
| `void _initterm(void (**first)(), void (**last)())` | Invoke nonnull entries in order over half-open pointer range; empty/reversed range no-op | `0xBDD` |

Collation returns negative/zero/positive. Transform capacity zero permits a
null destination; insufficient capacity leaves destination untouched (bounded
choice for otherwise unspecified output). Valid terminated source strings and
nonoverlapping valid destination buffers are required. No locale switching,
Unicode linguistic collation, locale data exports, `errno` or invalid-parameter
handler support. These are ring-3 routines, not privileged user-copy syscalls;
invalid memory access follows existing guest fault termination/isolation, not
kernel dereference. The fixed-C-locale routines never modify last-error.
`_initterm` itself does not change last-error but called guest routines may.
It requires a valid pointer array and Win64-ABI callbacks; it uses 32-byte
shadow space and correct nested-call alignment, preserves nonvolatile RSI/RDI,
skips null entries and provides no exception unwinding. It does not implement
`__getmainargs`, onexit lists, CRT data imports, or loader-managed TLS callbacks.
Existing stub bytes outside the six newly occupied slots remain unchanged.

Static TLS preflight now also reads the 40-byte directory from the bounded
file view. Preferred-image VAs are converted to RVAs without dereferencing guest
addresses. Nonempty template must be in a readable, file-backed section;
zero-fill plus template is bounded to 32 MiB. The 4-byte aligned TLS index must
be in a writable mapped section (including BSS). The optional 8-byte aligned
callback vector must be file-backed, terminate with NUL within 64 callbacks,
and reference executable file-backed bytes inside the image. Reserved TLS
characteristics bits and reserved alignment value are rejected. This is a
bounded policy, not support for arbitrary PE TLS layouts. Invalid or out-of-
subset metadata is rejected as InvalidStaticTlsDirectory. Valid metadata still
returns UnsupportedStaticTls before creating a child process; no template
allocation, GS base, TEB, index write or callback invocation is enabled.
The supplied target still returns UnsupportedStaticTls on read-only inspection.

LOCTEST.EXE is a deterministic 4096-byte synthetic fixture. Its guest code tests
C-locale case mapping, collation, transform capacity and termination, last-error
preservation, and `_initterm` order, null entries, callback alignment and shadow
space. It is appended to the existing FAT32 launcher disk; older positional
fixture arguments remain accepted. The expected QEMU success line is
`Win64 CRT C-locale and _initterm subset passed.` followed by exit code zero.
Host native synthetic stubs (not PE files) pass 65,536 code-unit case checks,
collation/transform checks and initializer callback-order tests. Host PE parser,
loader, import binding, VFS/disk checks and freestanding object compilation
pass. The supplied Ubuntu log confirms full fixture reproducibility, native
CRT behavior, and QEMU LOCTEST acceptance (exit zero, boot errors/warnings
zero), with successful dynamic TLS, STRTEST, TERMTEST, VIRTUALQUERY and
VPROTECT regression runs and intentional TLSREJ rejection. A host-only
wrong-DLL test copied a 32-character name plus NUL into a 32-byte import
field; the corrected test passes with fortified libc checks, with Ubuntu
repeat pending. Optional Unicorn execution remains pending. Target resolver
matches 67/145 entries (78 unresolved); the target executable was never run.


### Phase 17 — fixed-base initial-thread static TLS startup (Patch A)

This supersedes the earlier rejection-only runtime policy. PE64::inspect
retains its conservative default; the PE launcher explicitly opts in. A
validated fixed-base image with no relocation directory may initialize up to
4096 bytes of template plus zero-fill, with alignment no greater than 4096
and up to 64 file-backed executable callbacks. Unsupported sizes, alignment
and relocation directories fail closed. The prior malformed-metadata checks
remain in force. Imports are still preflighted before image mapping.

Three child-owned pages follow the existing stack: RW/NX template, RW/NX
minimal TEB/vector, and RX startup trampoline. The zeroed allocation supplies
zero-fill. The writable image index receives uint32_t zero. TEB offsets 0x08
(StackBase), 0x10 (StackLimit), 0x30 (Self) and 0x58 (ThreadLocalStoragePointer)
are initialized; vector slot 0 points to the template. Other TEB fields are
not implemented, including PEB, native last-error and dynamic TLS slots.
The bounded dynamic TLS API namespace stays independent.

The scheduler stores a fixed user GS base in each TCB before enqueue, clears
it on TCB reuse, and restores IA32_GS_BASE on every context switch (zero
when there is no TEB). The single-core kernel does not dereference GS. No
new syscall or WinAPI export, no change to existing stub offsets, and no
new guest-controlled privileged pointer. create_user_process validates the
optional aligned user-writable TEB address; loader regions are copied before
queuing the thread to avoid a startup/region-registration race. The generated
trampoline runs only at ring 3, calls callbacks in directory order with
(RCX=image base, EDX=DLL_PROCESS_ATTACH, R8=NULL), reserves Win64 32-byte
shadow space and correct call alignment, then restores the original stack
and tail-jumps to the PE entry. Callback faults remain guest faults. The
loader's existing ownership model frees the three pages on rollback or reap.

No relocated TLS, arbitrary DLL loading, PEB, additional Windows threads,
thread/process detach callbacks, unwind handling, guest GS-base mutation
semantics, or SMP support is claimed. This is not a complete Windows TEB.

TLSINIT.EXE is a new deterministic 4096-byte synthetic guest-only fixture.
Its two callbacks check attach arguments, ABI alignment, shadow space,
index, GS TLS vector, template and zero-fill, mutate their private state,
and verify state again after Sleep(50). Entry verifies both callbacks ran
in order and prints `Win64 static TLS initial-thread callbacks passed.`
then exits zero. Repeated launch should begin with fresh state. TLSREJ.EXE
now has an oversized template+zero-fill (4104 bytes) and must still reject
with the unsupported-static-TLS diagnostic. The launcher disk includes both.
Host tests verify actual mapped bytes, permission runs, RX thunk targets,
pre-enqueue region copying, invalid TEB rejection and rollback. They do not
execute the guest thunk or WRMSR. PE64, PE loader, WinAPI (including fortified
libc), VirtualQuery/Protect, user realloc, local atom, disk integration, VFS
seek, and 29 Python inspection tests pass. Both changed TLS fixtures are
byte-reproducible; full disk reproducibility repeat was interrupted by the
execution limit. Changed kernel objects compile with freestanding flags;
full UEFI link/boot and TLSINIT guest acceptance are pending (no QEMU/NASM
in the patch-generation environment).

Read-only opt-in parsing of the supplied target accepts 96 template bytes,
zero zero-fill, three callbacks and 145 imports. The first unresolved
import is KERNEL32.dll!GetSystemTimeAsFileTime; coverage remains 67/145.
The target was never executed.


### Phase 17 — Patch A guest evidence; Patch B1 opt-in UTC clock

The supplied TLSINIT serial log confirms the positive fixture returned zero
with no recorded boot warnings/errors. Repeat launch and oversized TLSREJ
acceptance on the new build are still pending.

`KERNEL32.dll!GetSystemTimeAsFileTime(FILETIME*)` (also the existing bounded
KERNELBASE alias) is available in freestanding builds only with
`QEMU_UTC_RTC=1`. This is an explicitly opted-in single-CPU QEMU q35 platform
contract, **not** general physical RTC support. QEMU run targets specify
`-rtc base=utc,clock=host`. The kernel reads the emulated calendar per call;
no PIT uptime conversion or fixed timestamp. RTC CMOS index writes select
registers with bit 7 zero (the QEMU platform contract leaves NMI unmasked);
no CMOS data, alarm, mode or read-to-clear status-C accesses are made. The
RTC must supply a valid 2000–2099 UTC calendar, an explicit century at 0x32,
running divider and valid battery/status. BCD/binary and 12/24-hour modes
are supported, SET/frozen or DST-adjusted mode rejected. Two matching
snapshots outside UIP are required, at most 512 attempts. Time is returned
in 100 ns units since 1601-01-01 UTC, at one-second source resolution; no
subsecond precision, leap seconds, timezone inference, physical-machine RTC,
or independent wall-clock synchronization is claimed. Host-clock jumps can
also be reflected. Do not enable on physical hardware or a non-UTC VM.

Syscall 80 takes RCX=guest FILETIME pointer, returns 0 / -EFAULT / -ENOSYS,
validates the full writable eight-byte range and uses checked user-copy.
On success last-error is unchanged. The void Win64 bridge at 0x246 preserves
nonvolatile registers, and on failure executes UD2 in the calling guest
(no fabricated output, no kernel fault, no exact Windows SEH semantics).
The default kernel leaves this import unresolved and the syscall performs no
RTC I/O; hosted resolver tests expose the potential opt-in export. The 12-byte
stub fits a formerly zero region; existing stub bytes and syscall IDs unchanged.

`make BUILD=build-linux-clock test-rtc-utc` exercises conversion, snapshot
retries, mode/date errors, null/overflow/copy failures and import layout.
`CLOCKTST.EXE` is a deterministic 2048-byte fixture that checks date range,
second granularity, advance across Sleep(2100) and unchanged last-error;
it prints `Win64 UTC FILETIME clock passed. Sample=0x...` with exit zero.
For real acceptance use a fresh `make BUILD=build-linux-clock QEMU_UTC_RTC=1
run-uefi`, approve Valve for `hrun clocktst.exe`, and compare the printed
FILETIME (subtract 116444736000000000 then divide by 10000000 to get Unix
seconds) with `date -u` on the QEMU host. Host tests cannot establish actual
RTC hardware behavior. QEMU acceptance is pending. This only addresses one
of the remaining target imports; CRT startup, PEB, exception and thread
support remain incomplete. Target never executed.

### Phase 17 — Patch B2: bounded MSVCRT startup state

The supplied CLOCKTST log records exit zero and FILETIME 0x01DD8D14E4E41C80
(2026-12-16 04:21:17 UTC), zero recorded boot errors/warnings and a full
fixture reproducibility pass for B1. A simultaneous independent host UTC
comparison remains pending; no new physical RTC support is claimed.

Only MSVCRT.dll exports the following initial-thread CRT subset (static IAT
and bounded built-in procedure lookup). Existing 4 KiB shim offsets, the
immutable command-line page and stack layout are preserved. An extra RW
state page at stub base + 0x6000 and separate RX extension at +0x7000 are
loader-owned and tracked before scheduling; TLS pages, if present, follow
these two pages. They are destroyed with the address space on failure/exit.
The extension uses only guest instructions and RIP-relative references to
this process's own state. No kernel dereferencing of CRT pointers, no new
syscall, no kernel-global guest state. Ordinary invalid non-null guest
pointers can fault the guest; this is not Windows structured exception
handling. Success preserves Win32 last-error.

- `int* _errno(void)` and `unsigned long* __doserrno(void)` return distinct
  writable, zero-initialized 32-bit storage in the initial thread's private
  runtime page. No automatic errno translation for existing APIs or general
  Windows thread support. DOS errno is a Win64 32-bit unsigned long.
- `int __getmainargs(int*, char***, char***, int, _startupinfo*)` publishes
  argc, argv and the empty environment vector; returns 0 for wildcard=0 and
  newmode=0. Null parameters, nonzero wildcard or nonzero newmode return -1,
  set errno=22 and do not write outputs. No wildcard expansion, wide argv,
  environment mutation, locale change, allocation retry or CRT shutdown.
  The loader's existing ASCII command line (max 320 bytes) is parsed before
  entry: executable token uses quote grouping and literal backslashes;
  subsequent tokens use spaces, quotes, doubled quotes and backslash/quote
  parity. argv is writable, has at most 161 pointers plus NULL, and keeps
  empty quoted arguments. No host environment is inherited.
- `_acmdln` is a writable `char*` variable pointing to a private copy of the
  full original command line. `__initenv` is a writable `char**` variable
  initialized to the empty env vector. `_fmode` is a writable 32-bit int
  initialized to `_O_TEXT` (0x4000); no CRT file APIs are implied.
  `__mb_cur_max` is a writable 32-bit int initialized to 1 for the C locale.
  These are data exports: their IAT entries point to RW variables, not code.
  Runtime mutation is confined to the guest; the kernel does not consult them.

`make BUILD=build-linux-crt-startup test-crt-startup` checks argument rules,
bounds, data/function binding and extension displacements without executing
machine code. On Linux x86-64 the optional synthetic native repeat is:
`g++ -std=c++17 -O2 -Wall -Wextra -D_FORTIFY_SOURCE=2 -DHEARTOS_NATIVE_CRT_TEST -I. tests/crt_startup_host_test.cpp kernel/process/winapi_compat.cpp -o /tmp/crt_startup_native && /tmp/crt_startup_native`.
The PE loader host test checks private RW/RX pages, IAT data and code binding,
initial state and rollback; FAT32/VFS binds all 15 CRTTEST imports.
`CRTTEST.EXE` (3072 bytes) must be launched with exactly the test arguments:
`hrun crttest.exe alpha "two words" ""`. It checks argc/argv, data exports,
errno persistence across Sleep, rejected wildcard expansion and unchanged
last-error, then prints `Win64 CRT startup argv and process-local state passed.`
and exits zero. The supplied QEMU output confirms one successful CRTTEST run;
repeat launch for process-initialization evidence remains pending. Re-run
TLSINIT and TLSREJ because the extra pages move the TLS layout. The full
reproducibility repeat remains pending. Target has 75/145
potential matching imports with clock enabled (74/145 default); this is not
application execution. CRT I/O, remaining startup and shutdown, PEB, threads,
SEH/unwind and target acceptance remain incomplete.

### Phase 17 — Patch C1: bounded MSVCRT console output

Only `MSVCRT.dll` exports this initial unbuffered standard-stream subset.
The process-private three-slot FILE-shaped array is for address identity;
it is not a complete FILE implementation. Direct field mutation, stream
locking, buffering and error/EOF flag tracking are unsupported.

- `__iob_func` returns the private three-slot array; `_fileno` recognizes
  only those exact slots and returns 0, 1 or 2.
- `_write` accepts stdout (1) and stderr (2), at most 256 bytes, and emits
  unbuffered text through the existing console. LF becomes CRLF, while the
  return count is the original source-byte count. No disk writes or binary
  mode are provided.
- `fputc`/`putc`, `fputs`, and `fwrite` are bounded to those output streams.
  `fwrite` rejects multiplication overflow and requests above 256 bytes
  before output; no partial elements are reported. `fflush` succeeds for
  stdout/stderr and NULL because the streams are unbuffered; it is not a disk
  flush.
- Syscall 81 copies and validates the complete input before emitting any
  bytes. It rejects invalid/overflowing pointers, lengths and descriptors;
  success and failure preserve Win32 last-error. The CRT subset updates the
  process-private errno/DOS-errno pair on failures.

`COUTTEST.EXE` (3072 bytes) verifies the supported calls, bounds, errors,
and output. `make test-crt-console` covers the host contract and stub layout;
disk binding and reproducibility tests cover fixture integration. The supplied
QEMU log confirms `hrun couttest.exe` printed `CRT output: ABCD!` and
`Win64 CRT unbuffered console output passed.` and exited zero, after a boot
with zero errors and warnings. This does not implement CRT input, formatted
I/O, writable files, general FILE semantics, or make the target application
runnable.

### Phase 17 C12a — fixed C-locale code page

`MSVCRT.dll!___lc_codepage_func(void)` returns unsigned zero for the
fixed C locale. It is a ring-3 leaf in the existing RX CRT extension at
stub base + 0x70e0, with no pointer arguments, writes, syscalls or last-error
changes. Static and built-in dynamic lookup are MSVCRT-only. Non-C locale
selection and other locale data exports remain unsupported. LOCTEST now
checks the return value and preserves its existing last-error check and
4096-byte size. QEMU acceptance is pending.

### Fixed empty CRT environment lookup

MSVCRT `char *getenv(const char *name)` returns NULL for every valid name
because the supported process environment is empty. No environment mutation,
host inheritance or arbitrary environment-vector edits are supported. The leaf
at CRT extension offset 0xf0 does not access memory or change errno or last error.
Static and built-in dynamic resolution are restricted to MSVCRT.dll.

### 17-A.2 fixed C locale queries

MSVCRT `setlocale(int, const char*)` supports categories 0–5, NULL queries
and exact `C` only; returns a nonmodifiable C string or NULL for unsupported
requests. Empty-string and non-C locale selection remain unsupported.
`localeconv(void)` returns the process-local legacy Win64 lconv (ten 64-bit
string pointers and eight char fields): decimal point `.`, other strings
empty, monetary fields 127. The RX entries are 0x7790 and 0x77c0; state
starts at CRT state + 0xb10. No syscall or last-error change. Earlier
unsupported-locale notes describe earlier increments. Other locale exports
remain unsupported.
