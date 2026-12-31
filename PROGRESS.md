# HeartOS Progress Report

**Reviewed:** 2026-12-13

**Current work:** Phase 17 bounded Win64 compatibility continues. The MODULETEST launcher fixture and FAT32/VFS root-listing self-test are QEMU-verified; broad Windows runtime support remains incomplete.

**Latest prior GUI QEMU result:** A fresh UEFI build booted with zero errors and zero
warnings. QEMU interaction confirmed visible-window focus cycling, focused
window borders, minimize behavior, and mouse restore from the dock while other
windows were open. Terminal output remained intact after minimize and restore.
The focused dock marker now pulses for 240 ms using timer ticks and redraws
only the dock band; rapid Tab input still changed focus during the pulse.
The earlier Terminal integration check also confirmed real shell commands,
shared path/name state, command history, Page Up/Down output scrolling, and
Escape navigation. The Terminal integration uncovered an unmapped BSS page in
the embedded shell image; the linker now includes its zero-fill extent and
shell pages are mapped writable for its globals.

The user has confirmed that the 120 ms window-border transitions and HeartMonitor
display work correctly in QEMU. All compact Phase 8 GUI checklist items are now
accepted; no Phase 8 visual check remains open.

After those QEMU checks, Terminal rendering was aligned with the renderer's
12-pixel font cell, and per-key redraw work was reduced. The desktop now has a
session-only Settings page for toggling dock motion and reporting live GOP
display metrics. Opening, minimizing, and closing windows now has a
120 ms tick-driven border transition. The user has confirmed the transitions
and Monitor display work correctly in QEMU.

The transition review found that the border advanced only when the event loop
woke on an idle tick, so held keys could freeze it with a stale border and slow
redraws could stretch it past 120 ms. Timing now lives in `user/gui/transition.h`
and follows elapsed PIT ticks on every wakeup. The clock starts when the first
frame is drawn, a late wakeup skips to the matching phase, and the border
rectangles are clipped to the display. Opening Settings cancels an in-flight
transition, and the existing full redraw at the end erases the border. The new
`make test-gui-transition` host test covers the timing and geometry without
Unicorn or third-party packages. The freestanding `desktop.c` compiles against
stub headers. The user has since confirmed the transitions and Monitor display
in QEMU.

A Phase 8 audit of every open, minimize, and close call site in `desktop.c` found
the timing wiring sound (every site sets a full redraw, the clock starts after
the first drawn frame, and every wakeup advances the helper). It fixed two small
defects. The border was painted after the dock, so the Monitor window's lower
edge, which extends under the dock band, drew a border stripe over the dock; the
border is now painted first and the dock repainted after each phase change.
The small-display Monitor fallback (`heart_monitor_run`) did not cancel an
in-flight transition as Settings does, so a stale border frame could flash on
return; it now cancels first. No change was needed to `transition.h`. The host
test already covers its timing and geometry, and no gap was found. The
freestanding `desktop.c` compiles against stub headers with the repository's
user flags. The user has confirmed the transitions and Monitor display in QEMU;
the compact Phase 8 GUI checklist is complete.

## Windows executable compatibility increment

## Compact roadmap checkpoint: Phases 3–7

The compact roadmap has a different numbering scheme from the comprehensive
milestones below. On the compact roadmap, the Phase 3–6 foundation checklist is
implemented:

- **Phase 3 — Memory:** physical frame allocator, page-frame manager, virtual
  memory manager, kernel heap, and user address spaces are implemented for the
  current single-CPU, UEFI-only scope. NX/W^X is enforced and was confirmed by
  the supplied QEMU UEFI boot log, which shows the current boot self-tests
  passing. A source audit mapped each item to its host tests and boot
  self-tests (see `kernel/memory/README.md`) and found no defects; it added
  host tests for reserved ranges and malformed memory maps. The allocator,
  heap, and page-table code use IRQ-save spinlocks (`IrqSpinLock`: local
  interrupts off, then an atomic lock), which serialize their metadata. The
  kernel is still single-CPU with no application-processor startup and no TLB
  shootdown, so SMP safety is not claimed. The page-table code now has a host
  test seam: `make test-virtual-memory` runs the real `virtual.cpp` routines
  (map, unmap, translate, NX gating, address-space clone/activate/destroy,
  user-page permissions and W^X, rollback on allocation failure) on simulated
  RAM, with CR3, `invlpg`, CPUID, and EFER replaced by host-test hooks. Still
  verified only by hardware/QEMU boot tests: real CR3 and TLB behavior, CPU
  enforcement of NX and user bits, page faults, and successful
  `copy_to_user`/`copy_from_user`. Still future work: SMP locking across CPUs
  and TLB shootdown, per-frame reference counts, demand paging, `mmap`,
  swapping, copy-on-write, and other general-purpose virtual-memory policy.
- **Phase 4 — Processes:** process/thread structures, context switching,
  scheduling, synchronization primitives, process wait/reap, and ring-3 fault
  isolation are present. The user's QEMU log confirms #UD, #PF, and #GP from
  ring 3 terminate only the offending process and the kernel continues. This
  remains a single-CPU design; SMP scheduling, orphan reparenting, and robust
  owner-death mutex recovery are not claimed.
- **Phase 5 — Drivers:** serial logging, PS/2 keyboard, PCI enumeration, AHCI
  storage, GOP framebuffer, and PIT timer support are present. The user's QEMU
  boot output reports these devices and the timer/scheduler checks passing.
- **Phase 6 — Storage and syscalls:** VFS, FAT32/GPT access, process-private
  file descriptors, the `int 0x80` syscall ABI, bounded user-memory copies,
  and ring-3/kernel isolation are implemented. The boot output confirms GPT,
  FAT32, VFS, and user syscall checks. Normal disk mounts remain read-only;
  guarded mutations are restricted to disposable test-disk flows, RAM files
  are volatile, and there is no write journal or general-purpose persistent
  storage policy.
- **Phase 7 — User space:** HeartShell, basic utilities, restricted static
  ELF64 launching with arguments, and session display-name configuration are
  implemented. An optional non-secret `/HSHELL.CFG` label can be saved only
  through the guarded disposable-test-disk path and loaded through read-only
  VFS access. The user-provided QEMU serial log confirms the saved label loaded
  after restarting with the same disk image; startup displayed `alic`, the
  root-listing self-test passed, and boot errors were zero. Accounts and
  authentication are intentionally not implemented: secure entropy, password
  hashing, protected persistent credentials, and kernel-bound session identity
  are absent.

These phase labels mean the compact roadmap's listed foundations are complete;
they do not mean the broader HeartOS vision or every future extension is done.

`Hrun` now routes `.exe` paths to a bounded PE32+ x86-64 loader. It maps an
image into a separate ring-3 address space at its preferred base when that
range is free, otherwise tries a bounded set of free 64 KiB-aligned placements
and applies validated DIR64 base relocations. It creates a Win64 entry stack,
binds supported `KERNEL32.dll` imports, waits for process exit, and reclaims
the image pages. The first compatibility bridge supports `GetStdHandle`,
`WriteFile`/`WriteConsoleA`, `GetLastError`, and `ExitProcess`; returning from
the PE entry point is treated as process exit. Ring-3 startup registers are
cleared so kernel setup values are not exposed to the application.

The deterministic `HELLO.EXE` fixture writes one line through the console
bridge and exits. Host tests mounted the generated FAT32 image, loaded the
multi-cluster EXE, validated its PE imports, and confirmed they bind to the
expected Win64 stubs. The user ran the PE, WinAPI shim, disk-fixture, and
reproducibility tests successfully. A QEMU run then verified a clean boot and
successful `hrun hello.exe`, including the expected console text and exit code
zero. During that work, a KERNEL32 stub overlap was found and fixed: the
`WriteFile` thunk had overlapped `GetLastError` and changed its `int 0x80`
instruction. Host tests now check the syscall bytes remain intact.

A syscall user-pointer audit found one ordering defect: `GUARDED_FAT32_OVERWRITE`
asked for ValveManager confirmation before it checked the data buffer, so a bad
pointer could still produce a prompt. It now checks the buffer first through a
new validation-only `Memory::Virtual::user_range_readable`, which the real
`virtual.cpp` host test covers. The changed kernel compiled and booted in QEMU
with zero recorded boot errors, and the existing scheduled syscall/IPC
fault-injection self-test passed. That boot did not invoke
`GUARDED_FAT32_OVERWRITE` with an invalid ring-3 buffer, so the confirmation-order
behavior still needs a targeted QEMU probe. Host tests do not execute the
syscall dispatcher.

The relocation-aware runtime path compiles and the PE host test validates
DIR64 fixups, but a QEMU fixture with a nonpreferred load base has not yet
exercised that runtime branch.

This is an initial compatibility slice, not general Windows application
support. The source now passes `hrun` arguments to immutable, read-only
`GetCommandLineA/W` strings (executable path quoted when it contains spaces,
plus up to 256 printable ASCII argument bytes; total 320 characters), and
rejects unsupported imports.
`MEMTEST.EXE` now asserts the exact ASCII and UTF-16 command-line content for
the default path, a quoted path with spaces, single and multiple arguments, and
the 320-character limit; a mismatch exits 52. Host C++ checks cover rejection of
257 argument bytes and 321 total characters, and the full Unicorn fixture suite
passes. A fresh Linux build and QEMU run are still needed to confirm
the rebuilt fixture. The owner's earlier `hrun memtest.exe marker-123` run
confirmed the argument-bearing launch path; the new fixture also checks the
marker and exact content.
The 256 KiB disk-backed PE file limit still needs a kernel build and QEMU
verification; the RAM VFS still stores files up to 4096 bytes. The runtime
provides no Win32 GUI, dynamic DLL loader, or broad runtime. Office, browsers,
VLC, Steam, games, OpenGL, and Vulkan applications are not expected to run yet.

`SetFilePointerEx` is now bound to a Win64 stub and syscall 40. The kernel
copies its signed 64-bit displacement and optional result pointer safely and
checks the output buffer before changing the file cursor. `MEMTEST.EXE` now
exercises a negative `FILE_END` seek and checks the returned QWORD position
(failure exit 55). The fixture shares its `LARGE_INTEGER` input/output storage
to remain within the 4096-byte VFS limit. Host C++ checks and fixture generation
pass; this fixture path still needs the Linux build and QEMU run.

Running the full Unicorn suite also exposed a pre-existing one-byte jump-target
bug in the `GetFileAttributesA` stub: the negative and non-file/non-directory
branches landed inside the `INVALID_FILE_ATTRIBUTES` return instruction. The
displacements now target the correct block, and the missing-path regression test
passes. Unicorn 2.1.4 is available on the Windows host, so these tests now run
rather than skip.

Consistent per-thread last-error semantics are now implemented across all 13
in-scope synchronous memory and file APIs (`CreateFileA`, `ReadFile`,
`CloseHandle`, `SetFilePointer`, `SetFilePointerEx`, `GetFileAttributesA/W`,
`VirtualAlloc`, `VirtualFree`, `HeapAlloc`, `HeapFree`, `GetFileSize`, and
`GetFileSizeEx`). A complete source audit and `objdump` / Unicorn check repaired
a fall-through bug in `set_last_error_from_errno` (where unmapped errnos fell
into `ERROR_FILE_NOT_FOUND` instead of `ERROR_GEN_FAILURE`), an off-by-one call
displacement in `CloseHandle`, Win64 nonvolatile `RDI`/`RSI` clobbering in
`CreateFileA` and the memory stubs, `mov al, 1` vs full `EAX=1` in
`SetFilePointerEx`, broken jump offsets in `GetFileAttributesW` and `HeapAlloc`,
and missing last-error handling in `ReadFile`, `SetFilePointer`, `CreateFileA`
parameter validation, and `GetFileAttributesA/W`. Cross-slot calls and jumps now
use a shared `patch_rel32_branch` helper, `set_last_error_from_errno` uses a
compact lookup table (`ENOENT`, `EBADF`, `EACCES`, `EFAULT`, `EINVAL`, `EMFILE`,
default `ERROR_GEN_FAILURE`), and all stub slots have strict ascending
compile-time bounds assertions within the 4 KiB stub page. `MEMTEST.EXE` stays
at 4096 bytes and now asserts last-error preservation and representative failure
codes; a split `--error-suite` 4096-byte PE fixture and direct Unicorn stub
tests cover success preservation and failure codes across all 13 APIs. A
follow-up Win64 ABI audit of every generated stub and `ReturnToExit` also fixed
internal call stack alignment and 32-byte shadow-space reservation across
`GetModuleFileNameA` and all `set_last_error_from_errno` callers (via three
shared tail thunks inside the `SetLastError` slot), 32-bit length masking (`r8d`)
in `WriteFile`/`WriteConsoleA`, and the NUL-slot capacity boundary check in
`GetModuleFileNameW`; updated Unicorn tests verify all Win64 nonvolatile
registers, `RSP` restoration, internal `CALL` alignment/shadow space, and
early-validation behavior across every supported export family. Host C++
checks, freestanding compilation of `winapi_compat.cpp`, `test-elf64-disk`,
fixture reproducibility, and all 55 Unicorn tests pass on the Windows host. The
user supplied a subsequent QEMU UEFI boot log with zero boot errors/warnings
and `hrun memtest.exe marker-123` exiting 0. This verifies boot and the default
fixture path; the exhaustive per-stub ABI checks remain host/Unicorn coverage.

Stage 1 PE32+ loader capacity work replaced the 256 KiB static `.bss`
`pe_file_buffer` in `kernel/process/pe_loader.cpp` with streamed sector reads
(`VFS::load_file_stream` / `FAT32::stream_file_result`) backed by transient
4 KiB physical pages up to a bounded 4 MiB limit (1024 pages, retaining a
64-page free-memory reserve), raised `PE64::MAX_SECTIONS` from 16 to 32, and
added noncontiguous page-safe bounds checking via `PE64::FileView` so
temporary file storage is freed before ring-3 entry and rolled back on every
error path.

The `< 4 GiB` (`0x400000`) PE32+ increment and its isolation audit add supervisor-only high physical
direct-map access via `PML4[510]` (`PHYS_DIRECT_MAP_BASE =
0xFFFFFF0000000000ULL`, with rollback if `Virtual::initialize()` direct-map
self-translation fails), `Memory::Physical::is_low_user_range_safe` (enforcing
the `[0, 0x400000)` guard, `EfiConventionalMemory`, and zero overlap with
kernel, boot stack, boot info, memory map, RSDP, framebuffer, or overlapping
non-conventional UEFI descriptors), `Memory::Physical::is_low_user_range_reserved`
enforced inside `Virtual::map_user_page` for `< 1 GiB`, private `pdpt[0]` cloning
with `2 MiB`/`1 GiB` large-page splitting/reclaim and active-CR3
`invlpg(virtual_address)` invalidation in `Memory::Virtual`, and capped low-window
placement search (`MAX_LOW_WINDOW_CANDIDATES = 64`) in `pe_loader.cpp` so
relocatable images fall back to `>= 4 GiB` past `>8 MiB` low reserved holes.
`PE64::inspect`, `apply_relocations`, and `PE64::launch` accept `[0x400000,
0x40000000)` alongside `[0x100000000, 0x8000000000)` and refuse to relocate
images lacking valid `DIR64` `.reloc` entries. Boot self-tests in
`kernel/process/process.cpp` and `kernel/core/kernel_main.cpp` exercise
low-address (`0x400000`) ring-3 execution/syscall exit, ring-3 protected-memory
read fault isolation at `RIP ~ 0x400000` (reading `0x100000` kernel memory,
`0x401000` split-sibling supervisor memory, and `0xFFFFFF0000100000`
`PML4[510]` direct-map memory), and launching a non-relocatable `0x400000` PE32+
disk fixture (`LOWBASE.EXE` via `scripts/build_lowbase_pe64.py` on
`prepare-ahci-launcher-disk`). Host tests (`memory_host_test`,
`virtual_memory_host_test`, `pe64_host_test`, `pe_loader_host_test`,
`elf64_disk_host_test`) verify noncontiguous >256 KiB / 17-section loading,
non-relocatable `0x400000` placement, overlapping non-conventional descriptor
rejection, `PML4[510]`/`PML4[511]` isolation, active-only `invlpg` on `2 MiB`
coalescing, `1 GiB` leaf split/coalesce, `>8 MiB` low-hole fallback, and
OOM/I/O-error reclamation on simulated RAM (single-CPU scope; IRQ-save
spinlocks do not establish SMP safety without AP startup and TLB shootdown).
Real QEMU execution is still required on a Linux/QEMU host, and `baap
programming.exe` / general Windows applications remain blocked despite its 145
imports fitting the 256-import parser limit: DLL loading and unsupported
exports, CRT, thread creation, static-TLS/SEH, and other runtime features are
still missing. The CRT shim now resolves bounded
`calloc` calls (with checked multiplication, null-on-zero/overflow behavior,
and demand-zeroed per-process pages) and bounded per-process `realloc` calls.
`ProcessControlBlock::user_allocations` now records each block's exact requested
byte size alongside its page count, and `USER_MEMORY_REALLOCATE` (`50`) resizes
only allocations owned by the current process (`min(old_requested_size, new_size)`
copied via kernel physical aliases, preserving the old allocation and data on
any allocation or mapping failure, with `realloc(NULL, 0) -> NULL`,
`realloc(NULL, size) -> allocate`, and `realloc(ptr, 0) -> free + NULL`). The
`LOWBASE.EXE` fixture exercises `calloc`, and the separate deterministic
4096-byte `REALLOC.EXE` fixture (`build_memory_api_pe64.py --realloc-suite`)
plus `make test-user-realloc` (real `process.cpp` on simulated RAM) and Unicorn
stub tests cover `realloc` grow/shrink/null/zero/isolation/failure-preservation
and cleanup. Raising `PE64::MAX_IMPORTS` from `64` to `256` (with `Error::TooManyImports`
and overlapping `iat_rva` rejection in `parse_imports`) adds `~16.5 KiB` only to the
static `.bss` `ImagePlan` in `pe_loader.cpp` while keeping all fixed WinAPI stub
offsets inside one shared `4096`-byte stub page (tested on `64`, `65`, `145`,
`256`, `257`, duplicate, and malformed import fixtures, plus stub-page bounds), and
`pe_loader.cpp` now separates layout selection from import preflight so unresolved
or non-writable imports report a bounded sanitized `<DLL>!<func>` or
`<DLL>#<ordinal>` message (and `TooManyImports` reports the 256-import/8-DLL limit)
through `launch_error` while keeping unsupported imports fail-closed;
unsupported imports among `baap programming.exe`'s `145` imports, missing DLL
loading, and missing runtime features still prevent running `baap programming.exe`
and general Windows applications; these CRT stubs remain single-CPU and await QEMU runs on Linux.
Bounded per-process local atom support (`KERNEL32` `AddAtomA`, `FindAtomA`, and
`GetAtomNameA`) now bridges via syscalls `51`–`53` (`ADD_ATOM`, `FIND_ATOM`,
`GET_ATOM_NAME`) to a fixed 32-entry table (`255`-byte max names, atom IDs
`0xC000..0xC01F`, cleared on process exit in `clear_process`), mapping `ENOMEM`
to `ERROR_NOT_ENOUGH_MEMORY` (`8`) while keeping existing fixed stub offsets
unchanged (`0xB80..0xBC0` inside the stub page), keeping integer/global atoms
and `DeleteAtom` unsupported, and verified via `make test-local-atom`,
`test-winapi-compat`, `test-pe64`, `test-pe-loader`, `test-elf64-disk`,
`ATOMTEST.EXE` (`4096` bytes), and Unicorn ABI/semantic tests.
`ATOMTEST.EXE` now imports and exercises mutex/semaphore stubs and a basic
`WaitForMultipleObjects` wait-any call, including initial ownership and
recursive waits/releases, unnamed/security-attribute validation, semaphore
wait/decrement, zero-count timeout, previous-count reporting, and
maximum-count rejection. Its expected success line is
`Win32 local atoms/events/mutexes/semaphores/multiple waits passed.` Fixture
size and reproducibility plus PE import binding are host-checked; Unicorn
executes the generated stub paths. None of these host checks establishes QEMU
execution: the Linux UEFI/QEMU fixture run is still pending.
This Phase 17 increment adds unnamed, process-private Win64 events, mutexes,
semaphores, and `WaitForMultipleObjects` using explicit object types in the
existing 16-slot kernel table and syscall IDs 54–62. Host and Unicorn tests
cover event reset modes, mutex recursive ownership, owner-only release,
semaphore count bounds and overflow, optional previous-count output, process
isolation, cleanup, atomic wait-all, lowest-index wait-any, duplicate
rejection, import resolution, fixed offsets, and branch targets. Named
objects, cross-process sharing, abandoned-mutex recovery, and user-mode thread
creation/wakeups are not implemented. The target application's other missing
imports and runtime features remain unsupported. This small synchronization
subset does not imply that baap programming.exe or general Windows applications
can run. QEMU boot and ring-3 synchronization execution remain pending.

The next Phase 17 increment implements only `TlsAlloc`, `TlsGetValue`, and
`TlsSetValue`, using syscall IDs 63–65, a 64-index process-private allocation
bitmap, and values in each scheduler TCB. Valid `TlsGetValue` calls clear
thread-local last-error, including for stored null values; invalid indexes
report error 87 and allocation exhaustion reports error 8 through the Win64
stub. Thread values are zeroed for new/reused TCBs and cleared at thread exit;
process index bits are cleared during process teardown. The separate
deterministic `TLSTEST.EXE` is 4096 bytes and is wired into the launcher disk;
host/Unicorn coverage checks the generated imports, stubs, index/value
semantics, and failures. `TlsFree`, PE static-TLS directory/callback support,
user-mode thread creation, cross-process sharing, and SMP safety remain
unsupported. This does not make `baap programming.exe` runnable; its other
unsupported imports and runtime dependencies remain. Host tests and fixture
generation are not QEMU execution; running `hrun TLSTEST.EXE` in Linux/QEMU and
observing its success line plus exit code zero remains pending.

The next bounded Win64 subset adds `InitializeCriticalSection`,
`DeleteCriticalSection`, `EnterCriticalSection`, `LeaveCriticalSection`,
`TryEnterCriticalSection`, and `SetCriticalSectionSpinCount` (syscalls 66–71).
The implementation validates and safely copies the 40-byte x64 structure,
uses its process-private user address for state, supports recursive ownership,
and records but does not busy-wait on the spin count. It does not add user
threads, kernel metadata allocation, or SMP locking. Invalid void-API
operations are contained by terminating the current process, not by Windows
SEH; cross-thread blocking is unsupported. The deterministic `CRITSECT.EXE`
is exactly 4096 bytes, is included in the launcher disk, and exercises the
generated stubs. Host process/stub/PE tests, optional Unicorn execution, and
fixture reproducibility pass. The changed kernel translation units compile
with the project's freestanding flags. Full UEFI packaging could not run in
this Windows environment: the top-level submake parses the drive-letter output
path as a target separator, and the direct GNU-EFI recipe requires POSIX shell
commands unavailable to the Windows make shell. Rebuild on Linux with
`make BUILD=/tmp/heartos-sync-check run-uefi`, launch `hrun CRITSECT.EXE`, and
confirm its success line plus exit code zero; QEMU execution remains pending.

This Phase 17 CRT increment adds only the supported-CRT imports `memchr`,
`strncmp`, and `wcslen` as generated Win64 stubs, without adding syscalls or
changing existing stub offsets. The deterministic `STRTEST.EXE` fixture is
4096 bytes, is wired into the final launcher-disk root slot, and checks
zero-count/no-read, first/last/no-match byte searches, unsigned-byte ordering,
equal/differing and count-limited comparisons, and 16-bit UTF-16 code-unit
length. Host import-resolution, stub-layout/branch-target, PE binding, root
listing, fixture, and reproducibility tests are distinct from QEMU execution.
The target application's other missing imports, DLL/runtime dependencies,
thread APIs, and exception handling remain unsupported; this does not imply
that it or general Windows applications can run. On Linux, run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun STRTEST.EXE` at the
HeartOS shell and approve the Valve prompt. QEMU remains pending until the
fixture prints `Win64 CRT string/startup/thread-affinity query APIs passed.`
and exits with code zero.

The current 4b28e01-based Phase 17 increment adds only KERNEL32
`GetStartupInfoA`, without moving an existing import offset. Its ring-3 stub
returns a zero-initialized 104-byte Win64 `STARTUPINFOA`, `cb = 104`, and the
same handle value 1 for all three standard-handle fields, matching the current
`GetStdHandle` console-output shim. A compile-time layout check covers every
field offset and total size. `STRTEST.EXE` now imports the API through its PE
IAT and remains 4096 bytes; host tests check KERNEL32-only resolution, stub
bytes/bounds, structure contents, console-handle values, and invalid-pointer
fault containment, while Unicorn execution remains optional for normal host
tests. This does not add desktop/window startup behavior, other startup/CRT
imports, threads, exception handling, DLL loading, or arbitrary Win32 file
writes. The target application's remaining requirements remain unsupported.
Run `make BUILD=/tmp/heartos-sync-check run-uefi` on Linux, then
`hrun STRTEST.EXE` in the HeartOS shell and approve the Valve prompt. QEMU
remains pending until both the fixture's success line,
`Win64 CRT string/startup/thread-affinity query APIs passed.`, and exit code
zero are observed.

The current 06dc1e7-based Phase 17 increment adds only `GetCurrentThread`,
`GetThreadPriority`, and `GetProcessAffinityMask`, preserving every existing
stub offset. `GetCurrentThread` returns `(HANDLE)-2`; priority queries are
limited to that pseudo-handle and report normal priority; affinity queries are
limited to `(HANDLE)-1` and report bit 0 for HeartOS's single active CPU.
`STRTEST.EXE` remains a deterministic 4096-byte fixture and now imports and
checks these APIs through the PE stubs, including invalid handles, null
outputs, both affinity masks, and last-error preservation/failure values.
Host tests also verify bad non-null output pointers fault only in the guest
and check generated branch targets. User-mode thread creation/control, other
process handles, AP startup, SMP, and multi-CPU affinity remain unsupported.
The target application's other missing imports and runtime requirements also
remain unsupported; this does not imply that it can run.
Passing host/Unicorn tests does not establish QEMU execution. On Linux run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun STRTEST.EXE` at the
HeartOS shell and approve the Valve prompt. QEMU verification remains pending
until `Win64 CRT string/startup/thread-affinity query APIs passed.` and exit
code zero are observed.

The latest Phase 17 increment adds `GetHandleInformation` and a deliberately
limited `DuplicateHandle` for supported process-private synchronization
handles, without changing existing stub offsets. Handle information reports
zero flags only; duplication accepts current-process pseudo-handles,
`DUPLICATE_SAME_ACCESS`, and non-inheritable requests, with shared object state
and lifetime across aliases. Files, console/heap, cross-process, inheritable,
and `DUPLICATE_CLOSE_SOURCE` duplication remain unsupported. The console and
heap shim both use numeric handle 1, so handle information cannot distinguish
those numeric uses.

The deterministic `STRTEST.EXE` remains exactly 4096 bytes and now checks
supported-handle flags, invalid handles/output pointers, duplicate state and
lifetime, close behavior, table exhaustion/reuse, and last-error results. It
prints `Win64 CRT/query and duplicated-handle APIs passed.` The full optional
Unicorn suite passed (73 tests), fixture reproducibility passed, focused
process/WinAPI host tests and generated-disk import/root-listing checks passed,
and the changed process, syscall, and WinAPI translation units compiled with
the project's freestanding flags. The user-provided QEMU log also shows a
zero-error, zero-warning boot followed by that STRTEST success line and exit
code zero for the fixture before `_strnicmp` coverage was added. That earlier
run does not verify the updated fixture. This confirms only the imports and
fixture behavior present in that earlier build; it does not imply broad
Windows application compatibility.

The current Phase 17 increment adds the CRT `_strnicmp` import and extends
`STRTEST.EXE` with bounded, ASCII-only case-insensitive comparison checks.
Only ASCII `A`–`Z` are folded; all other bytes are compared unsigned, and
locale/code-page behavior remains unsupported. The updated deterministic image
remains exactly 4096 bytes. The 74-test MEMTEST/stub suite, PE binding and disk
tests, fixture reproducibility, freestanding WinAPI compilation, and
`git diff --check` passed. The user-provided QEMU log shows a zero-error,
zero-warning boot followed by `Win64 CRT/query/_strnicmp and duplicated-handle
APIs passed.` and exit code zero. This verifies only this fixture's tested API
subset, not general Windows application support.

The latest Phase 17 increment adds only KERNEL32 `SetProcessAffinityMask`.
Its ring-3 stub accepts the current-process pseudo-handle with mask `1`,
preserves last-error on success, and maps invalid masks/handles to the
corresponding errors. It performs no syscall or guest-memory access. This is
single-CPU validation only; it does not schedule affinity or add SMP support.
The updated `STRTEST.EXE` remains exactly 4096 bytes and checks the valid
request and success last-error preservation. The 75-test Unicorn suite checks
zero/unsupported masks, invalid handles, dirty upper argument bits, and
failure last-error results; host import/stub tests, generated-disk binding,
fixture reproducibility, and freestanding compilation also passed. The
user-provided QEMU log shows a zero-error, zero-warning boot followed by
`Win64 CRT/query/_strnicmp/affinity and duplicated-handle APIs passed.` and
exit code zero. This verifies the fixture's bounded tested subset only; the
target application's other imports and runtime requirements remain
unsupported.

The next Phase 17 increment adds KERNEL32 `IsDBCSLeadByteEx` for code pages
932, 936, 949, and 950. Code pages 936/949/950 use the documented 0x81–0xFE
lead-byte range; CP932 uses 0x81–0x9F and 0xE0–0xFC. ACP (code page 0) and all
other pages are rejected because HeartOS has no configured ANSI code page.
The deterministic `DBCSTEST.EXE` covers boundary bytes and unsupported pages.
The 77-test host/Unicorn suite, PE binding and disk tests, fixture
reproducibility, and freestanding compilation passed. The user-provided QEMU
log shows a clean boot followed by `Win64 DBCS lead-byte query subset passed.`
and exit code zero. This query does not provide code-page conversion or general
multibyte string support, and does not make the target Windows application
runnable.

The latest Phase 17 increment adds only KERNEL32 `IsDBCSLeadByteEx`. The
bounded implementation supports CP932 ranges `0x81-0x9F` and `0xE0-0xFC`,
and CP936/949/950 range `0x81-0xFE`; code page 0 is rejected because HeartOS
does not define an ACP. Unsupported pages set `ERROR_INVALID_PARAMETER`;
supported-page TRUE/FALSE results preserve last-error. This is a lead-byte
predicate only, not character conversion or general encoding support. The
existing `STRTEST.EXE` has no `.text` capacity, so a separate deterministic
4096-byte `DBCSTEST.EXE` was added and wired into PE binding, the FAT32 root
listing, and fixture reproducibility checks. Host tests and the optional
Unicorn suite passed; QEMU has not been run for this increment. On Linux, run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun DBCSTEST.EXE` at the
HeartOS shell, approve the Valve prompt, and verify
`Win64 DBCS lead-byte query subset passed.` with exit code zero before claiming
QEMU integration. This does not make `baap programming.exe` or general Windows
applications runnable; its remaining imports and runtime requirements are
unsupported.

The next Phase 17 increment adds bounded KERNEL32 `MultiByteToWideChar` and
`WideCharToMultiByte` for `CP_UTF8` (65001) and `CP1252` (1252). It supports
the documented strict-invalid-character flags, required-size queries,
`-1` NUL-terminated lengths, CP1252 default-character/used-default reporting,
and 4096-byte/unit input caps. UTF-8 decoding rejects overlong forms,
surrogates, out-of-range values, truncated sequences, and bad continuations;
surrogate pairs are combined on output. Unsupported code pages return
`ERROR_INVALID_PARAMETER`, invalid flags return `ERROR_INVALID_FLAGS`,
unreadable guest memory returns `ERROR_NOACCESS`, and insufficient buffers
return `ERROR_INSUFFICIENT_BUFFER`. The 4096-byte `WIDETEST.EXE` fixture is
wired into PE binding, the FAT32 root listing, disk generation, and fixture
reproducibility. Host tests, the 78-test host/Unicorn suite, PE binding and
disk tests, fixture reproducibility, and freestanding compilation passed.
QEMU has not been run for this increment. On Linux, run
`make BUILD=/tmp/heartos-sync-check run-uefi`, then `hrun WIDETEST.EXE` at the
HeartOS shell, approve the Valve prompt, and verify
`Win64 UTF-8 and CP1252 codepage subset passed.` with exit code zero before
claiming QEMU integration. This is a narrow code-page slice, not general
locale, DBCS conversion, or Windows application support.

The latest Phase 17 module-lookup increment adds bounded `GetModuleHandleW`
and `GetProcAddress` behavior. The former accepts only four built-in shim
module names after a bounded guest UTF-16 read and returns opaque,
process-specific module handles. The latter resolves named exports only to
existing fixed stubs and enforces the kernel-versus-CRT module family; ordinal
lookups remain unsupported because no stable ordinal table exists. Invalid
guest pointers are copied through bounded validation rather than dereferenced
in kernel context. The `GetModuleHandleW` and `GetProcAddress` stub offsets
remain fixed and compile-time bounds ensure no neighboring stub or 4 KiB page
overlap. The 81-test host/Unicorn suite and WinAPI compatibility host test
passed, and the syscall and WinAPI objects compiled with the freestanding
kernel flags. QEMU boot verification remains pending. This provides
module-name compatibility only, not DLL loading or broad Windows application
support.

The matching 4096-byte `MODULETEST.EXE` fixture is generated as part of the
launcher disk and reproducibility check. Its Unicorn run checks NULL and named
module lookup, success last-error preservation, supported-export resolution,
and unknown-module/name/ordinal failures. The FAT32/PE host test checks that
the fixture is listed, loaded, inspected, and bound to existing stubs. QEMU
confirmed `FAT32/VFS root listing self-test passed`, zero boot errors and
warnings, and `hrun moduletest.exe` printed its success line and exited with
code zero. The root-listing diagnostic had rejected the newly added filename
 because its accepted-name table stopped at WIDETEST; the table now includes
 MODULETEST. This closes that specific filesystem diagnostic, not general
 write-enabled FAT32 or broad Windows application support.

## VirtualQuery (host verified; QEMU pending)
- Bounded KERNEL32 `VirtualQuery` is syscall 78; syscall 76
  `GET_BUILTIN_MODULE_HANDLE` and 77 `GET_BUILTIN_PROC_ADDRESS` are preserved.
- Tracks current-process regions from actual page-table permissions: PE image
  pages split where protection differs, the command-line page, WinAPI stub page,
  and process stack. Regions are attached before the process can run and cleared
  on teardown; there is no global region table or guessed fixed address.
- `MEMORY_BASIC_INFORMATION` uses the 48-byte x86-64 layout, with size and field
  offsets asserted in `kernel/process/virtual_query.hpp`.
- Reports only regions HeartOS can establish accurately. Unknown addresses fail
  with `ERROR_INVALID_PARAMETER` (87); invalid output buffers fail safely.
  Success preserves last-error and returns 48.
- `VirtualQuery` resolves only from `KERNEL32.dll`. Syscall 78 marshals Win64
  arguments, validates the output range, and copies through `copy_to_user`.
- Host region and layout tests pass. The full Unicorn fixture suite
  (`python tests/test_memtest_fixture.py -v`) passes 82 tests, including the
  generated `VIRTUALQUERY.EXE` and real stub ABI. That fixture initially failed
  in QEMU due to incorrect fixture arguments/layout; those fixture defects are
  corrected, but the rebuilt image still needs a QEMU rerun.
- `VIRTUALQUERY.EXE` is included in the reproducible launcher disk. QEMU
  acceptance remains pending: run `hrun VIRTUALQUERY.EXE` and confirm its
  success line and exit code 0.

## VirtualProtect (host verified; QEMU pending)
- Bounded KERNEL32 `VirtualProtect` is syscall 79, resolved only from
  `KERNEL32.dll`; the Win64 stub raises `int 0x80` with `flNewProtect` in the low
  32 bits of R8 and `lpflOldProtect` in R9 (no argument shuffle).
- The requested byte range is rounded down/up to page boundaries with overflow
  checks, and the same aligned range drives page-mapping validation, permission
  changes, rollback, and tracked-region updates, so a one-byte request changes
  the containing page.
- Only protections the page tables can represent are accepted (`PAGE_READONLY`,
  `PAGE_READWRITE`, `PAGE_EXECUTE_READ`). `PAGE_NOACCESS`, `PAGE_WRITECOPY`,
  `PAGE_EXECUTE_READWRITE` (W+X), and unknown values fail with
  `ERROR_INVALID_PARAMETER` (87).
- Every page must be mapped and tracked, and the tracked-region table must have
  capacity for the whole-page split/merge, before any page-table mutation. The
  old protection of the first affected page is written through `copy_to_user`;
  if the write or capacity check fails, permissions already changed are rolled
  back and region metadata is unchanged. Success preserves last-error and
  returns 1.
- Host tests (`test-virtual-protect`) cover unaligned/partial-page ranges,
  multi-page ranges, split/merge metadata, overflow, unmapped/untracked pages,
  invalid `lpflOldProtect`, unsupported/W^X protections, rollback, capacity, and
  old-protection output. QEMU integration verification remains pending.
- `VPROTECT.EXE` is a deterministic 4096-byte fixture included in the generated
  launcher disk and reproducibility checks. Run `hrun VPROTECT.EXE` in QEMU and
  confirm its success line and exit code 0; this runtime check remains pending.

 ## Progress estimate

- **Full HeartOS vision: about 28%.** This is a scope-weighted estimate, not a
  count of completed checklist lines. Core boot/kernel foundations, bounded
  storage operations, safety/telemetry foundations, and the first ring-3 GUI
application exist. The full desktop, advanced telemetry, Heart/Brain
  integration, networking, voice, and recovery vision remain.
- **HeartOS v0.1 semester target: about 65%.** The bootable x86-64 kernel,
  memory, scheduling, processes, IPC, basic drivers, syscalls, shell, safety
  controls, Heart records, and an early GUI monitor are present. The monitor is
  not yet a live, navigable desktop, and several v0.1 integration goals remain.

These percentages are planning estimates. They do not measure lines of code or
predict time remaining. The project documents contain different roadmap scales:
the [compact roadmap](ROADMAP.md) has 11 phases, while the
[comprehensive roadmap](HeartOS_Complete_File_Structure_and_Phase_by_Phase_Roadmap.pdf)
has milestones numbered 0 through 30 plus an end-to-end scenario. This report
uses the comprehensive roadmap to assess the full vision and calls out the v0.1
target separately.

The comprehensive roadmap places the basic HeartMonitor before the lock-free
telemetry pipeline, advanced renderer, 3D Heart, ECG, and critical HUD. The
supplied [UI/UX specification](<HeartOS UI_UX Architecture & Comprehensive Interface Design Recommendations.pptx>)
proposes Skia/OpenGL, high-rate ECG rendering, and a separate rendering path;
these are future design targets, not current implementation requirements.
The [cognitive architecture](HeartOS_Cognitive_Architecture_Artificial_Heart_to_Artificial_Mind.docx)
also keeps AI in user space and routes privileged actions through
ValveManager, which remains the project's safety boundary.

## Status against the comprehensive roadmap

| Milestones | Status | Evidence and remaining work |
|---|---|---|
| 0 Environment | Complete | Ubuntu/VirtualBox/QEMU workflow is established; the user reports testing UEFI boot on the laptop. |
| 1 HeartBoot | Complete | BIOS and UEFI boot paths reach the x86-64 kernel; UEFI boot has been run on QEMU and laptop hardware per user reports. |
| 2 HeartKernel core | Substantial foundation | Kernel initialization, logging, exceptions, memory, processes, drivers, filesystem, and syscalls exist. Security and telemetry subsystems remain future work. |
| 3 CPU architecture | Partial | GDT/TSS, IDT, exception reporting, PIC/PIT, ring-3 transitions, and syscall entry work. APIC/HPET support, IST exception stacks, and SMP are absent. |
| 4 Memory management | Implemented foundation | Physical-page allocator, heap, page tables, address spaces, user mappings, and reclamation checks are present. IRQ-save spinlocks protect the allocator, heap, and page tables on a single CPU, and `make test-virtual-memory` runs the real page-table code on simulated RAM; SMP startup, TLB shootdown, BIOS memory maps, and general-purpose VM policy remain. |
| 5 Timer and scheduler | Implemented foundation | PIT ticks, round-robin preemption, thread lifecycle, blocking/wakeup, joins, and address-space/TSS switching pass boot self-tests. SMP scheduling remains unsupported. |
| 6 Processes and user space | Partial | Kernel/user processes, the ring-3 HeartOS shell, and the ring-3 HeartMonitor application work. Persistent accounts and a separate HeartAI service are not implemented. |
| 7 IPC | Implemented foundation | Kernel message queues and process IPC tests pass. The later Heart/Brain synchronization bus is not implemented. |
| 8 Drivers and filesystem | Partial | Serial, PS/2 keyboard, GOP console, PCI enumeration, AHCI, GPT, FAT32, VFS, and file operations are present. USB/network drivers, general persistent storage behavior, journaling, and broader device support remain. Normal VFS mounts the test disk read-only; guarded disk mutations are limited to disposable test builds. |
| 9 System calls and HeartOS API | Implemented foundation | Ring-3 syscalls cover console, keyboard and mouse events, memory/ticks, files, IPC, and launching restricted static ELF64 programs with `argc`/`argv`. A complete capability-oriented HeartOS API remains. |
| 10 ValveManager | Limited capability gate | Kernel process profiles give launch and guarded test-disk mutation capabilities to the interactive shell; ELF applications receive neither. Authentication, delegation, and object-level permissions remain. |
| 11 Telemetry | Snapshot and sampled CPU ticks | QEMU status reports PIT ticks, estimated uptime, idle/kernel/process-attributed tick samples, requesting process ticks, free pages, process count, and current state. Precise utilization, cross-process CPU measurements, device health, and tracing remain. |
| 12 Heart state machine | Engine and policy integration implemented | Security-breach and severe-memory signals escalate to PROTECT, and ValveManager blocks launches and guarded disk mutations in PROTECT/RECOVERY. The trusted signals and containment come from the Phase 15 engine (next row). Host tests cover observation, state, and policy; PIT termination of marked apps needs QEMU. PROTECT is latched until reboot because no monitor reports `RecoveryStarted`; broader sensors remain. |
| 13 HeartAI neural network | Inference foundation | Fixed-point six-feature classifier and host scenarios exist, including a security-threat input. Trusted sensor inputs are unavailable. |
| 14 Learning pipeline | Tooling implemented | Labeled CSV validation, deterministic stratified train/validation/test splitting, host-side training and separate metrics, fixed-point export, and a deterministic provenance manifest (dataset SHA-256, counts, options, metrics; provenance only) are available. No real dataset or validated trained weights are provided. |
| 15 Instinct Engine | Three trusted monitors plus marked-app containment | Eight unsupported syscalls within one PIT second trigger a recorded security breach and PROTECT; critically low free memory triggers PROTECT; eight queued threads trigger ALERT, clearing at three through RECOVERY. The PIT terminates marked ELF apps in PROTECT/RECOVERY. Broader sensors and kernel-service containment remain. |
| 16 Cardiac records | Volatile history exposed to shell | The newest 32 accepted Heart signals and resulting state transitions are retained in memory and displayed read-only by `Hrecords`. Persistence awaits a safe writable storage design; richer cardiac records remain. |
| 17 HeartMonitor GUI | Early foundation implemented | A ring-3 monitor reads a versioned kernel telemetry snapshot and draws a 2D dashboard. Earlier QEMU runs confirmed refresh, keyboard page navigation, pointer movement, and sidebar clicks. Current source renders its full pages inside a kernel-clipped Hdesktop window on supported display widths, falls back to full-screen on narrower displays, and compresses Machine-page rows in short windows. The latest overlap correction awaits QEMU confirmation. |
| 18 Telemetry pipeline | Kernel snapshot plus bounded refresh | The monitor reads real PIT/scheduler ticks, free/total managed pages, process count, process ticks, and system state through a syscall; source now requests a fresh snapshot once per second using a tick-wait syscall, avoiding a busy loop. There is no telemetry daemon, streaming/shared ring buffer, or device-health feed. |
| 19 GUI toolkit and rendering | 2D toolkit and early desktop/browser in source | The freestanding C toolkit uses bounded framebuffer syscalls for display size, rectangles, text, lines, pixel-row blits, input, and console restoration. `GUI_BLIT_ROW` copies up to 512 RGB pixels per syscall. A caller-owned surface API and bounded user-space compositor provide clipped fills, alpha composition, z-order, and dirty-rectangle presentation. Hdesktop supports concurrent Files, Monitor, and Terminal windows; pointer movement, monitor-page navigation, keyboard Tab focus cycling, distinct active/inactive borders, hide/restore behavior, and state reset on close. The dock stays above windows and remains clickable to restore minimized apps. Its active-app marker has a 240 ms timer-driven pulse that redraws only the dock band while input remains available. File dragging uses a lightweight outline and commits on release. The Terminal runs real shell commands and shares shell session state. Window focus, dock restoration, and pulse behavior passed QEMU interaction checks. Broader window transitions and a general-purpose compositor remain future work. Skia, OpenGL, and GPU rendering are future targets. |
| 20 3D Heart visualization | Not started | The current ECG-style hero trace and heart mark are static dashboard artwork, not a 3D model or telemetry-driven animation. |
| 21 ECG signal renderer | Not started | There is no sampled ECG/system-activity stream or data-driven multi-trace renderer. The reference design's medical ECG and 500 Hz pipeline are future concepts. |
| 22 Critical-alert HUD | Not started | Heart state appears as a status label; there is no prioritized emergency overlay, alert queue, or independent high-priority rendering path. |
| 23-26 BrainAI, synchronization, LLM, voice | Not started | These depend on the earlier policy/API, telemetry, and user-space foundations. |
| 27-29 Advanced GUI and OS concepts | Early work only | The monitor has basic CPU-share and memory bars. The advanced resource views, recovery/desktop integration, and other proposed concepts remain future work. |
| 30 Testing and end-to-end scenario | Partial | There are host tests, boot self-tests, QEMU validation, and documentation. Fault injection and the planned integrated Heart/Brain/ValveManager scenario remain. |

## What is working now

- BIOS/UEFI boot, long mode, exception reporting, and serial/GOP logging.
- Physical and virtual memory foundations, kernel heap, isolated user address
  spaces, ring-3 syscalls, threads, scheduling, and process wait/exit.
- PCI/AHCI disk discovery, GPT validation, FAT32 reads, nested directories,
  long-name lookup, VFS descriptors, and guarded write operations for the
  disposable test disk.
- HeartOS ring-3 shell with command history and cursor editing, file and
  directory commands, `Hconfig user/save/load`, `Hwhoami`, and `Hrun` for
  restricted static ELF64 files.
- Ring-3 2D HeartMonitor dashboard using a read-only kernel telemetry snapshot
  and user-space framebuffer primitives. Source now refreshes telemetry once
  per second and supports keyboard navigation across five pages. The latest
  QEMU capture exposed a clipped sidebar selection and colliding Machine-page
  values; source now fixes the selection height, separates those rows, and
  keeps the displayed scheduler percentages at 100 in total. This correction
  needs QEMU verification and is not a complete desktop.
- `Hdesktop` opens a movable VFS file-manager window and the full multi-page
  HeartMonitor together. Source now keeps both visible, switches focus with Tab,
  navigates monitor pages with arrows or sidebar clicks, and draws the focused
  app above the other. Monitor title-bar controls hide it; the desktop shortcut
  restores it. File-manager movement uses a lightweight outline while dragging
  and redraws after release. This update still needs a successful build and
  QEMU interaction run.
- PS/2 mouse packet decoding, a bounded event queue, and a read-only ring-3
  event syscall were QEMU-verified through `Hmouse`; the user now confirms the
  HeartMonitor cursor and sidebar click navigation work. A bounded ring-3
  `GUI_BLIT_ROW` syscall copies up to 512 RGB pixels into a framebuffer row.
  `user/gui/surface.c` adds caller-owned pixel surfaces and a bounded
  user-space compositor with alpha blending, z-order, and dirty-rectangle
  presentation. The integrated build/QEMU path is not yet verified. The shell
  itself has no mouse selection or host clipboard support.
- A previous QEMU run verified ELF arguments and quoted-argument counting with
  exit codes `0x2A`, `0x2B`, and `0x2C`.

## Main remaining work

1. **Add restrained motion.** Once window behavior is stable, try short,
   nonblocking focus/open transitions and compare redraw cost in QEMU.
2. **Improve telemetry coverage.** Add measured device health and more precise
   CPU/process accounting before presenting utilization as live system truth.
3. **Integrate HeartAI/BrainAI as user-space services.** Use reviewed data,
   controlled APIs, and ValveManager-gated actions; do not give a model direct
   kernel authority.
4. **Storage and reliability.** Move beyond the disposable FAT32 test volume
   toward general persistent storage, then expand fault injection and
   end-to-end scenarios. NTFS support is not implemented.

## Current milestone: Desktop window focus and hide/restore behavior

Added the first 2D HeartOS monitor as a ring-3 application using the user-space
GUI toolkit and a read-only kernel telemetry snapshot. The monitor renders real
telemetry and supports five pages, periodic refresh, keyboard navigation, and
pointer clicks; earlier QEMU runs confirmed those interactions. Added the
bounded `GUI_BLIT_ROW` syscall and `HeartGui_blit_row` toolkit call, plus
`user/gui/surface.c/.h` with caller-owned ARGB surfaces, clipped fills, alpha
composition, bounded z-order, and dirty-rectangle presentation. `Hdesktop`
provides a real VFS browser, file preview, and HeartMonitor window. The kernel
viewport syscall clips the full Monitor app within the desktop. Monitor and
Files now stay open together; the desktop event loop handles focus, keyboard
page navigation, sidebar clicks, hide/restore, and pointer movement without
blocking inside the monitor. The focused app is drawn above the other. The
Monitor refreshes telemetry periodically. File-manager dragging draws only a
lightweight outline during movement and repaints once after release, avoiding a
full desktop redraw for each mouse event.

The Terminal has its own input editor and bounded history and routes commands
through the interactive shell's existing dispatcher, preserving the shell's
working directory and session display name. Page Up/Down scrolls older command
output; new output returns to the live prompt. The first QEMU interaction
exposed an unmapped BSS page in the embedded shell image; a linker end marker
now keeps the zero-fill range in the image, and its pages are mapped writable
for shell globals. The window manager now cycles focus through visible apps,
highlights the focused window, transfers focus when an app is hidden, preserves
state on minimize, and resets window state on close. The dock is drawn above
app windows and its click handling takes priority over overlapping windows, so
minimized apps remain restorable. A timer-driven dock focus pulse updates only
the dock band and keeps key input responsive. A fresh UEFI build and QEMU
interaction checks passed with zero boot errors and warnings. Broader window
transitions and a general-purpose compositor remain future work.

## ValveManager confirmation gate

The policy evaluator is connected to program launch and guarded FAT32 mutation
syscalls. Kernel-assigned process capabilities now let the interactive shell
request those operations while ELF-launched applications cannot gain those
capabilities by confirming. Heart-state restrictions and read-only records are
also active. This is not authenticated login: user credentials, capability
delegation, persistent consent, and defenses against physical keyboard
injection or kernel bugs remain future work.

`make test-valve-authorization` is a host test that links the actual
`ValveManager::authorize`, `valve_manager.cpp` and `heart/state_machine.cpp`,
stubbing only the keyboard, console, scheduler and process-capability
boundaries. It checks Y and N handling, that a missing capability or a
PROTECT/RECOVERY state denies before any prompt or key read, that a Heart change
to PROTECT/RECOVERY after the Y was read still denies the action, and that
approval is not reused for a later action. It runs no privileged instructions,
does not exercise hardware keyboard timing or scheduler blocking, and is not
QEMU evidence. A follow-up changed `authorization.cpp` in two small ways, both
covered by that host test (which failed on the old code): keys already queued
when the confirmation prompt appears are now discarded instead of being accepted
as the answer, and a denial caused by a Heart state change during the prompt now
prints an explanatory line instead of leaving only "approved" on screen. These
production changes have NOT been run in QEMU yet. Not changed: capabilities are
read once before the prompt. Phase 10 is not complete.

The `CAPTEST.ELF` fixture now also checks that `GET_CAPABILITIES` returns an exactly zero mask before the guarded-create denial check (success exit code is now 0). Host coverage (`make test-capability-probe`) inspects the generated ELF bytes with a small instruction-subset emulator; it does not run ring-3 code. QEMU execution of `hrun CAPTEST.ELF` is still pending, and Phase 10 is not complete.

A second disposable fixture, `BADWRITE.ELF`, probes the `GUARDED_FAT32_OVERWRITE`
validation order: valid path and length, unmapped user data pointer, success
(exit 0) only on exactly `-14`. `make test-overwrite-pointer-probe` checks the
generated ELF bytes with an instruction-subset emulator, the syscall arguments,
return handling, exit codes, and its FAT32 placement on the launcher disk. Host
emulation does not execute the kernel; QEMU (`hrun BADWRITE.ELF`) is still
needed to exercise the real dispatcher and has not been run for this fixture. An
`hrun`-launched app lacks `MUTATE_TEST_DISK`, so this probe cannot show the
order relative to the operator confirmation prompt, only that a bad buffer
returns `-14` before authorization. Phase 10 is not complete.

A third disposable fixture, `BADPTR.ELF`, hands an unmapped user pointer to
`WRITE`, `GET_TELEMETRY` and `GET_HEART_RECORDS` and exits `0` only if each call
returns its documented safe result. `WRITE` and `GET_TELEMETRY` must return
`-14`; `GET_HEART_RECORDS` returns `-14` if records exist, or `0` if history is
empty (in which case the output pointer is unused). Other results exit `1`, `2`
or `3`. `make test-syscall-buffer-probe` checks the generated ELF bytes with an
instruction-subset emulator, the registers and syscall numbers, the return
handling, the exit codes, and its FAT32 placement after `BADWRITE.ELF`. The
kernel startup root-listing check accepts the extra root entry. Host emulation
does not execute the kernel; QEMU (`hrun BADPTR.ELF`) is still required to
exercise the real dispatcher. Phase 10 is not complete.

The `BADPTR.ELF` evidence has a known gap: `GET_HEART_RECORDS` returns `0` for
empty history before it checks the output pointer, and the QEMU `hrun BADPTR.ELF`
line `GET_HEART_RECORDS empty history ok` therefore does not show pointer
rejection (only its `WRITE` and `GET_TELEMETRY` lines exercised the real
dispatcher's pointer checks). Source now closes the gap in the kernel boot
ring-3 syscall self-test: `Heart::ScopedSelfTestHistory` adds one state-neutral
`AlertCleared` record (Heart stays NORMAL) and restores the clean baseline
afterwards, the ring-3 test code calls `GET_HEART_RECORDS` with capacity 4 and
an unmapped pointer, and the completion check requires exactly `-14` plus a
dispatcher-side flag showing nonempty history. Host checks that pass:
`make test-heart-self-test-history` (seed/restore policy against the real
state machine) and `make test-ring3-selftest-code` (static check of the test
code, its result register, and the handler checks); neither executes the
dispatcher. The changed kernel files compile with the kernel's freestanding
flags. A kernel boot has **not** been run for this change, so the startup line
`Heart records nonempty-history invalid-pointer self-test passed (-EFAULT).` is
still unconfirmed. Phase 10 is not complete.

## Earlier milestone: Heart state machine

Added a deterministic four-state transition engine and made ValveManager use
the live state, including rechecking it after a confirmation prompt. The shell
`status` output now includes the state. Host transition tests and changed-source
compilation pass. The user verified the boot self-test and NORMAL status in
QEMU. Sensor signals are not wired yet.

## Heart Instinct Engine response path

Added a kernel-only typed observation API that maps trusted monitor events to
the Heart state machine. Security breach and severe memory pressure enter
PROTECT; the existing ValveManager then denies program launches and guarded
disk mutations, while telemetry and reads remain available. Host tests verify
that behavior. A narrow syscall-probe source reports a breach after eight
unsupported syscall numbers in one PIT second; the disposable test disk's
`PROBE.ELF` exercises it. The PIT also samples free physical memory once per
second and triggers severe-memory protection at 128 pages, clearing its
detector latch after recovery to 256 pages. These are limited trusted signals,
not broad threat detection. The syscall-probe window's boundary, same-tick,
counter-reset, and unsigned-wraparound behavior is now pinned by host tests (an
event exactly 100 ticks after the window start begins a fresh window; one breach
per window; fixed, non-sliding windows can miss a burst split across a boundary).
No detector behavior changed. ELF-launched applications are terminated on a PIT
tick while PROTECT/RECOVERY is active; generic kernel services are not
quarantined. A once-per-second ready-queue sample enters ALERT at eight queued
threads and clears after two low samples at three or fewer. It reports queued
work and does not claim to measure CPU utilization. `make test-heart-protection-flow`
checks, on the host only, that these observations drive the real Heart state
machine and ValveManager decisions: policy in all four states, PROTECT staying
latched when memory or run-queue pressure clears, and the ALERT-to-PROTECT
escalation. It does not run interrupts, the scheduler, PIT termination or reaping
of marked applications, or ring-3 code; those still need QEMU. No monitor reports
`RecoveryStarted` or `CriticalFailure`, so only the run-queue ALERT episode returns
to NORMAL automatically; a PROTECT from a breach or low memory lasts until reboot.

## Heart records

Added a fixed-capacity 32-entry in-memory ring history to the Heart state
machine. Each accepted signal records its sequence number and previous/next
state. A bounded read-only syscall and `Hrecords` expose the entries to ring 3.
Host checks cover every history length from empty through more than six wraps
(retention window, oldest-to-newest order, stale and invalid reads, stale-snapshot
reads failing cleanly). HeartAI treats a short window as complete history only
when it is exactly sequences 1..count. The history is volatile: it resets at
boot and is not persisted; persistence awaits a safe writable storage design.

## HeartAI offline learning pipeline

Added a standard-library Python trainer that requires user-supplied labeled
CSV data, validates each class and feature range, creates deterministic
stratified training, validation, and held-out test partitions, and exports
quantized weights for the fixed-point HeartAI inference code. Validation gates
export; test metrics are reported separately and do not affect training or
export. Host training-tool checks pass. No real dataset is included, so the
starter weights remain in use until reviewed data is trained and evaluated.

Phase 14 provenance: each successful export now also writes a deterministic,
path- and timestamp-free JSON manifest (default `<output>.manifest.json`, or
`--manifest`) recording the SHA-256 of the exact CSV bytes, counts, seed, split
fractions, hyperparameters, validation and test metrics, fixed-point limits,
gate status, and the exported header's SHA-256. The model and manifest are
written as a unit; a failed gate writes neither, and a failed manifest write
rolls the model back. Test metrics stay informational. The manifest does not
validate labels, dataset quality, or model fitness. A real reviewed telemetry
dataset and trained-model validation are still required, and the starter weights
remain hand-authored.

The user verified the HeartAI shell bridge in QEMU. `hai` read the empty
since-boot record history as complete no-breach evidence; after `PROBE.ELF`
triggered PROTECT, it read the real breach record also displayed by `Hrecords`.
The later application launch was blocked by ValveManager. QEMU did not exercise
a full 32-entry history rollover; host and boot self-tests cover ring ordering
and overwrite behavior. Phase 9 remains incomplete because trusted I/O and
temperature sensors, reviewed model data and validation, voice integration,
and BrainAI orchestration are absent.

## Previous milestone: HeartTelemetry snapshot

Added a versioned ring-3 snapshot for PIT ticks, estimated uptime, idle/kernel/
process-attributed tick samples, free physical pages, and live process count,
plus the shell `status` command. Tick categories are coarse 100 Hz scheduler
samples; process-attributed ticks include syscall handling and are not precise
CPU utilization or per-process totals. Device health, event history, and tracing
remain future work.

## Remaining limitations to keep visible

- No general-purpose multiwindow compositor or host clipboard. Files,
  HeartMonitor, and Terminal have early desktop-window support, with limited
  keyboard and mouse controls.
- No USB or network stack/driver; enumerating a controller is not the same as
  supporting its devices.
- No SMP, APIC-based scheduling, or production-grade memory/filesystem
  reliability.
- No persistent user accounts or saved shell identity; the name resets to
  `guest` on boot.
- ELF support is static and bounded; dynamic linking and background jobs are
  unsupported.
- General-purpose persistent disk writes are not enabled in ordinary builds.
git add Makefile PROGRESS.md \
  kernel/core/kernel_main.cpp kernel/cpu/user_mode.cpp \
  kernel/heart/README.md kernel/heart/self_test_history.hpp \
  kernel/security/authorization.cpp kernel/security/README.md \
  kernel/syscall/README.md kernel/syscall/syscall.cpp kernel/syscall/syscall.hpp \
  scripts/build_syscall_buffer_probe_elf.py scripts/create_ahci_test_disk.py \
  tests/elf64_disk_host_test.cpp tests/heart_self_test_history_host_test.cpp \
  tests/reproducible_fixture_test.py tests/ring3_selftest_code_test.py \
  tests/syscall_buffer_probe_fixture_test.py tests/valve_authorization_host_test.cpp

## Phase 17 — bounded KERNEL32 TerminateProcess

Added a narrow `KERNEL32.dll`-only `TerminateProcess` export. It supports only
the existing `GetCurrentProcess()` pseudo-handle (`-1`), forwards the exit code
to the existing `ExitProcess` stub, and returns `FALSE`/`ERROR_INVALID_HANDLE`
(6) for every other handle through the shared errno/last-error tail. No process
handles, cross-process termination, or syscall were added. Caller exit values
that collide with HeartOS-reserved process outcomes can be interpreted as those
internal outcomes.

Added deterministic PE32+ `TERMTEST.EXE` (4096-byte cap), integrated it as the
last optional launcher-disk fixture argument, and updated FAT32 allocation,
root listing, host disk/import checks and reproducibility coverage. The fixture
checks invalid-handle behavior, prints its pass line, then exits the current
process with code zero. Host fixture, PE/VFS binding, and reproducibility checks
passed. The supplied QEMU log confirms `hrun termtest.exe` printed
`TerminateProcess invalid-handle check passed.` and exited with code zero. This does not resolve the target
application's other CRT, stdio/file-writing, SEH/unwind, thread or locale
imports and does not claim that `baap programming.exe` runs.

## Phase 17 — target runtime inventory (host-only increment)

Added optional `--runtime` inspection to the existing read-only PE report.
Nine independent Python tests passed, the original import report was unchanged,
and the existing TERMTEST fixture size/import/determinism test passed. Static
inspection found 145 imports, 59 matching the current bounded resolver and 86
unresolved; three static TLS callbacks and 2,479 AMD64 runtime-function records
remain unsupported runtime dependencies. No guest or kernel API changed.
The subsequent full source handoff restored the missing source dependencies.
The supplied Ubuntu log records a fresh Linux UEFI build and boot with zero
recorded boot errors/warnings, and TERMTEST exited zero. The host regression
suite passed except for a missing PE-loader test double; the corrected harness
now validates memory-region registrations against simulated page tables. The
corrected PE-loader test, WinAPI, PE64, VirtualQuery layout/behavior,
VirtualProtect, ELF/PE disk integration, VFS seek and all 29 Python report tests
passed against the full source archive. The supplied Ubuntu log also records
fixture reproducibility PASS; a repeat in the sandbox was interrupted by the
execution limit. The five process/syscall objects compiled using the repository
freestanding flags. No production kernel code or fixture was changed by this
repair. No new QEMU or Unicorn execution was performed in the sandbox. Phase 17
remains open; the supplied Windows application has not been executed.


## Phase 17 — bounded MSVCRT isspace

The supplied Ubuntu log confirms V2 applied cleanly, the PE loader host test
passed and `git diff --check` was clean. A subsecond shared-folder clock-skew
warning was reported; no guest clock is implied. Added only the fixed C-locale
`MSVCRT.dll!isspace(int)` leaf at stub offset 0x9A0 (no syscall, pointer access,
last-error change or production kernel-global state). Existing stub bytes and
offsets were compared unchanged outside the new 23-byte leaf. The target's
static resolver coverage increases from 59 to 60 of 145 entries; 85 remain
unresolved. UTC time, static TLS, CRT startup and exception/thread support
remain pending. STRTEST stays at 4096 bytes and keeps its original disk slot.
Freestanding winapi_compat.o, WinAPI/PE64/PE-loader/disk host tests, all 29
Python PE report tests, TERMTEST static checks, STRTEST import/call contract
and two byte-identical STRTEST builds passed. Optional native synthetic stub
execution passed for all bytes, dirty upper DWORDs, EOF and invalid integers.
Full reproducibility repeat timed out, Unicorn is unavailable and updated
STRTEST QEMU acceptance is pending; no target executable was run.


## Phase 17 — STRTEST acceptance and static TLS preflight

The supplied Ubuntu log confirms all isspace focused tests, full fixture
reproducibility, synthetic native execution and QEMU STRTEST acceptance:
`Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.`
with exit code zero; boot errors/warnings were zero. Optional Unicorn checks
remain pending.

Added fail-closed static TLS directory-envelope checking to PE64::inspect,
with a specific launch diagnostic before child address-space creation. All
nonempty declared static TLS directories are rejected (malformed envelopes
are separately diagnosed); inner pointers are not interpreted. No new API,
syscall or stub change. TLSREJ.EXE is a separate 1536-byte deterministic
negative fixture integrated into the FAT32 launcher disk and root listing.
Host PE64 contiguous/paged tests, PE-loader process/region/page-cleanup
checks, WinAPI compatibility, FAT32/PE disk integration, all 29 Python PE
report tests, TERMTEST static checks, two byte-identical TLSREJ builds, full
fixture/GPT/FAT32 reproducibility and read-only kernel-parser inspection of
the target passed. Changed pe64.o,
pe_loader.o and kernel_main_uefi.o compiled with repository freestanding flags
(existing kernel_main extern warning only). QEMU negative acceptance and
real static TLS initialization remain pending. Target was not executed;
static resolver matches remain 60/145, with 85 unresolved.


## Phase 17 — consolidated CRT leaves, initializer dispatch and TLS validation

The supplied QEMU log confirms TLSREJ was intentionally rejected with
`PE static TLS initialization is unsupported.` and the shell recovered;
TERMTEST, VPROTECT, VIRTUALQUERY, TLSTEST and STRTEST exited zero after Valve
approval. Boot errors/warnings were zero. This is evidence for the preceding
checkpoint, not for the new changes below.

Added seven MSVCRT-only exports (six fixed-C-locale operations and `_initterm`)
without new syscalls or moving old stub offsets. The existing strcmp code is
reused by strcoll; six new code blocks occupy previously unused bytes. Added
bounded validation of static TLS template, zero-fill, index and callback
metadata from file data; valid static TLS images still reject before process
creation. New LOCTEST.EXE stays within 4096 bytes and is part of the generated
launcher disk. Host resolver, native synthetic CRT leaf/initializer tests,
PE64/PE-loader, VirtualQuery/VirtualProtect, VFS seek, disk integration, Python
PE inspection and changed freestanding objects pass. The full fixture
reproducibility repeat was interrupted by the execution limit; LOCTEST-only
reproducibility passes. QEMU and Unicorn execution of new fixture pending.
Real target parser still rejects static TLS; resolver name matches now
67/145 (78 unresolved). The target was never executed; Phase 17 remains open.


## Phase 17 — consolidated increment acceptance and host test correction

The supplied Ubuntu/QEMU log confirms LOCTEST.EXE printed
`Win64 CRT C-locale and _initterm subset passed.` and exited zero after Valve
approval. Boot errors/warnings were zero; TLSREJ rejected safely on repeated
launches, and VPROTECT, TERMTEST, VIRTUALQUERY, TLSTEST and STRTEST exited zero.
Full fixture/GPT/FAT32 reproducibility, disk integration, PE64, PE loader,
VirtualQuery layout/behavior, VirtualProtect, VFS seek and native CRT tests
passed on Ubuntu. The standalone WinAPI host test aborted under fortified
libc checks: its new wrong-DLL case copied 32 characters plus NUL into the
32-byte ImportModule::name field. Corrected the host-only test to use a
representable API-set name and separately verify rejection of the overlong
name through resolve_export. The entire WinAPI test passes locally with
-O2 -D_FORTIFY_SOURCE=2; Ubuntu repeat of this correction remains pending.
No production code, syscall ABI or fixture changed. Optional Unicorn checks
remain pending. Static TLS execution, UTC clock, broader CRT and target
acceptance remain open. Target import coverage is unchanged (67/145).


## Phase 17 — Patch A: bounded initial-thread static TLS startup

Implemented fixed-base, single-image initial-thread static TLS (template plus
zero-fill <=4096 bytes, <=64 callbacks). Loader maps three owned pages,
initializes the TLS index and minimal GS-based TEB/vector, installs an RX
ring-3 process-attach trampoline, and registers memory regions before
queuing the thread. Scheduler restores the per-thread GS base and clears
it for non-TEB threads. Existing syscall and WinAPI export offsets unchanged.
TLSINIT.EXE (4096 bytes) exercises callback args/order, stack and shadow
space, template, zero-fill and GS after Sleep. TLSREJ.EXE (1536 bytes) now
checks oversized TLS rejection. Host parser/loader, VirtualQuery/Protect,
local atom, realloc, WinAPI (fortified), VFS/disk, VFS seek, 29 Python tests
and changed freestanding objects pass. Both TLS fixtures regenerate
identically; full fixture/disk reproducibility repeat timed out. Guest
acceptance and full UEFI build are pending. No new target import resolves:
67/145; target metadata parses with opt-in, first unsupported import
GetSystemTimeAsFileTime. Target never executed; Phase 17 remains open.


## Phase 17 — Patch A guest acceptance and Patch B1: bounded QEMU UTC clock

The supplied Ubuntu log shows a clean UEFI boot (zero errors/warnings),
TLSINIT.EXE reporting `Win64 static TLS initial-thread callbacks passed.`
and exiting zero after Valve approval. All displayed C++ regression tests
passed; the reproducibility success line is truncated in the pasted log.
Repeat TLSINIT and oversized TLSREJ on this build remain to be recorded.

Patch B1 adds a QEMU-only, opt-in UTC calendar read via the MC146818 RTC,
with stable double snapshots, bounded polling, explicit century/date/mode
validation and Gregorian FILETIME conversion. Syscall 80 copies eight bytes
only to a validated current-user range; the Win64 void stub fails closed in
ring 3 on unavailable clock or invalid pointer. Default freestanding builds
leave the export unresolved and perform no RTC I/O. QEMU run targets set
`-rtc base=utc,clock=host`; use a fresh BUILD with QEMU_UTC_RTC=1. No PIT
uptime-as-calendar fallback. CLOCKTST.EXE (2048 bytes) checks range, granularity,
clock advance across Sleep, last-error preservation and prints a hex sample.

Host RTC tests, fortified test, enabled/disabled freestanding export checks,
existing stub-byte comparison, C++ WinAPI/PE/loader/VirtualQuery/Protect/
realloc/local-atom/VFS/disk regressions, 29 Python inspection tests and
changed freestanding objects pass. CLOCKTST regenerates identically. Full
reproducibility repeat timed out; new UEFI build and QEMU clock acceptance
remain pending. Potential static binding coverage is 68/145 with clock
opt-in (default 67/145); not application support. Remaining CRT startup,
thread/exception handling, PEB and target execution remain open.

## Phase 17 — Patch B1 guest acceptance and Patch B2: bounded CRT startup

The supplied Ubuntu/QEMU log confirms CLOCKTST.EXE exit zero, the exact
`Win64 UTC FILETIME clock passed. Sample=0x01DD8D14E4E41C80` line (decoded
2026-12-16 04:21:17 UTC), boot errors/warnings zero, and all listed host
regressions plus full fixture reproducibility passed. No independent
simultaneous host UTC reading was supplied; physical RTC remains unsupported.

Patch B2 adds initial-thread MSVCRT `_errno`, `__doserrno`, `__getmainargs`
and data exports `_acmdln`, `__initenv`, `_fmode`, `__mb_cur_max`. Every PE
gets a separate private RW state page and RX extension after its original
stack; the earlier stub, command-line and stack addresses are unchanged,
static TLS pages move two pages higher. No syscall additions or old stub
byte changes. The loader parses the bounded ASCII command line into mutable
argv and a null-terminated empty environment before scheduling. Wildcards
and nonzero startup newmode fail with -1/EINVAL; no fake environment or file
I/O support. Storage is for the initial thread only. See process README.

Focused CRT startup host and native synthetic tests, PE64/loader (including
actual code/data IAT and W^X mapping), WinAPI, RTC, VirtualQuery layout/query,
VirtualProtect, realloc, local atoms, VFS seek, FAT32/disk integration, 29
Python inspection tests and three changed freestanding objects pass.
CRTTEST.EXE is 3072 bytes, independently regenerated identically. Full
fixture/disk reproducibility repeat timed out locally. The supplied QEMU
output confirms one `CRTTEST.EXE` run printed
`Win64 CRT startup argv and process-local state passed.` and exited zero.
Repeat-launch acceptance remains pending. Static target inspection with clock enabled matches
75/145 entries (default 74/145), first unresolved KERNEL32!GetThreadContext
(with clock enabled). The target was never executed. Phase 17 remains open.

## Phase 17 — Patch C1: bounded CRT console output

Added a bounded MSVCRT console-output subset for private standard-stream
identity, `_write`, `fputc`/`putc`, `fputs`, `fwrite`, and `fflush`. Writes
are limited to stdout/stderr, unbuffered text mode, and 256 bytes, with
whole-buffer validation before output and LF-to-CRLF translation. This does
not add input, formatted I/O, disk writes, general FILE semantics, or CRT
shutdown. Host stream/layout tests, WinAPI, PE/loader, disk binding and full
fixture reproducibility passed; changed syscall, WinAPI and kernel-main
objects compiled. The supplied QEMU log confirms a clean boot with zero
errors/warnings, `hrun couttest.exe`, output `CRT output: ABCD!`,
`Win64 CRT unbuffered console output passed.`, and exit code zero. This
verifies only COUTTEST's bounded subset; Phase 17 remains open.

## Phase 17 — C10: target import audit and CRT resolver parity

The C9 snapshot target has 145 named import entries (59 KERNEL32, 86
MSVCRT). Direct host calls to the resolver match 97 entries; 48 remain
unresolved, first KERNEL32!GetThreadContext. Dynamic resolution previously
matched 92 entries. Added the eleven existing file-stream names to the
CRT dynamic allowlist, preserving all stub offsets and module restrictions.
Both paths now match 97 target entries. Focused WinAPI and CRT file host
checks passed. No target execution or new runtime semantics; QEMU pending.

## Phase 17 — Runtime foundation increment (17-A, partial)

C12a guest acceptance: supplied serial log shows LOCTEST success and exit zero,
with zero boot errors/warnings. Added MSVCRT-only getenv for the permanently
empty supported process environment; no host environment inheritance or mutation.
CRTTEST now checks PATH absence and retains errno/last-error checks. Host startup,
native startup, locale, WinAPI, disk integration and freestanding shim checks pass.
Supplied QEMU log confirms two CRTTEST and two LOCTEST launches, all exit zero,
with zero boot errors/warnings. Phase 17 remains open.

## Phase 17 — Runtime foundation (17-A.2)

Added MSVCRT-only bounded setlocale (query or exact C, categories 0–5) and
localeconv (legacy Win64 lconv, process-local fixed C data). Non-C and empty
locale selection remain unsupported. Native locale, resolver, startup, disk
integration and freestanding compilation passed. LOCTEST remains 4096 bytes
and independently regenerated bytes match. Static target audit: 101/145
entries resolved, 44 unresolved. QEMU acceptance of this increment pending.

### Phase 17-A.3 — bounded C-locale classification

Added MSVCRT `iswctype` for the fixed ASCII C locale, with 16-bit input and mask semantics. Existing RX offsets are unchanged. Native synthetic tests cover all 65536 input values and representative masks; guest acceptance remains pending. Non-ASCII locale classification is not implemented.

### Phase 17-A.4 — unbuffered stream configuration

MSVCRT `setvbuf` accepts `_IONBF` (4) on standard streams and live process-local file slots. Streams already perform unbuffered I/O; buffer and size are ignored for this mode. Other modes and invalid stream identities return -1 through the existing CRT error path. No buffered I/O, stream ownership changes or new kernel interfaces are introduced. FILETEST exercises the supported mode and rejection of full buffering; native tests cover invalid identities and DLL resolution. Guest acceptance pending.

### Phase 17-A.5: CRT descriptor length

MSVCRT `_filelengthi64` queries the existing process-local GET_FILE_SIZE syscall without moving the cursor; invalid or non-file descriptors return -1 using the existing CRT error mapping. `_fileno` now also recognizes live private FILE slots, preserving standard stream identities and rejecting closed or foreign pointers. No new kernel interface or existing entry offset changes. FILETEST covers the descriptor/length round trip; native tests cover invalid descriptors, closed slots, cursor preservation and a synthetic size above 4 GiB. Actual VFS size limits remain unchanged. Guest acceptance pending.

### Phase 17-A.6 — bounded descriptor seek

MSVCRT `_lseeki64` uses the existing process-local scalar SEEK_FILE_EX syscall. Signed 32-bit displacements and origins 0–2 are supported; wider displacements fail with EINVAL without moving the cursor. The return is signed 64-bit, subject to existing VFS cursor bounds. This is not full 64-bit displacement support. Descriptor seeks do not reset FILE pushback or EOF state. Existing stub entries remain unchanged. FILETEST and native regressions exercise descriptor seeking. Guest acceptance pending.

### Phase 17 A.12 — full-width descriptor seek reconciliation

The supplied pre-A.12 QEMU log shows zero boot errors/warnings, nested FAT32 listing success, FILETEST fdopen and CRTTEST argv exit zero. The new A.12 MSVCRT `_lseeki64` uses SEEK_FILE_EX pointer mode with a signed 64-bit displacement, preserving offset 0x7FA8 and the VFS cursor limit 0xFFFFFFFE. Out-of-range seeks fail without moving the cursor; FILE EOF/pushback state is unchanged. Native CRT, WinAPI, VFS and ELF64 disk tests and freestanding WinAPI/PE compilation passed. FILETEST remains 4096 bytes and two standalone builds match. New guest seek acceptance and full fixture reproducibility remain pending. The target executable was absent from the snapshot; Phase 17 remains open.

### Phase 17-A.13.1 — raw CRT descriptor I/O (partial)

Existing MSVCRT `_read` and `_write` entry points now route ordinary file descriptors to the existing READ_FILE/WRITE_FILE dispatcher paths, retaining the 256-byte request limit, process-local descriptor validation, safe user copies and VFS access checks. Standard console descriptors retain their previous behavior; string-mode writes and typed event handles are rejected for file routing. No new syscall or stub offsets. Route selection, existing CRT console/input/file tests, VFS seek and WinAPI tests passed on the host; freestanding syscall compilation passed. Guest raw descriptor I/O acceptance remains pending. `_open` and `_close` remain unresolved for A.13.2. Phase 17 remains open.

### Phase 17-A.13.2 - bounded raw CRT open/close

MSVCRT `_open` and `_close` bind at CRT code offsets 0x9b6 and 0xc91. New private syscall IDs 86/87 reuse process-local VFS open/close. Explicit binary mode only; read/write/read-write, create, truncate and append supported within existing VFS restrictions. Text/default mode, exclusive creation, inheritance and unsupported flags fail closed; permission bits are not modeled. Standard descriptors and event handles cannot be closed by `_close`. Live FILE slots are checked through a safe guest copy; this is a compatibility guard, not a kernel authorization boundary. External native handle closure remains outside CRT ownership semantics. FILETEST remains 4096 bytes with 32 imports and now exercises raw write/seek/read/close and stream ownership. Native stub tests and disk import binding passed; guest acceptance remains pending. Phase 17 remains open.

### Phase 17-A.14/A.15/A.16 — bounded CRT extension page, lifecycle, and target matrix

Added a third private RX CRT page (`CRT_CODE2_OFFSET = 0x8000`, `PE_CRT_PAGES = 3`) generated from `scripts/crt_ext_stubs.S` via `scripts/generate_crt_ext_pe64.py` into `kernel/process/crt_ext_stubs.hpp` (4096 bytes, zero relocations, strict W^X, all existing stub offsets unchanged). Added process-local RW lifecycle state at `crt_state + 0xE20..0xF3F` (`exit_in_progress`, `app_type`, `onexit_count`, `user_matherr`, 32-entry `onexit_table`). Added 34 bounded MSVCRT-only exports: lifecycle/termination (`_onexit`, `atexit`, `_cexit`, `exit`, `_exit`, `abort`, `_amsg_exit`, `__set_app_type`, `__setusermatherr`, `__lconv_init`), file metadata/descriptor helpers (`_fstat64`, `_eof`, `_telli64`, `_tell`, `_lseek`, `_setmode`), immutable C-locale `strerror`, bounded strings (`strnlen`, `strchr`, `strrchr`, `strncpy`), ASCII C-locale classification/case (`isdigit`, `isalpha`, `isalnum`, `isxdigit`, `toupper`, `tolower`), and Win64-accurate numeric conversion (`strtoull`, `strtoll`, `strtoul`, `strtol`, `atoi`, `atol`, `_atoi64`). Removed stale unbacked `_snprintf`, `_itoa`, and typo `_atexit` from `resolve_export`. Added `.org 0xffc; .long 0` to `scripts/crt_file_stubs.S` for byte-identical ELF64/COFF64 generation. Added `EXTTEST.EXE` (4096 bytes, 25 imports), `tests/crt_ext_host_test.cpp`, cross-platform `#ifdef _WIN32` exec-page support in `tests/crt_file_host_test.cpp` and `tests/crt_locale_native_host_test.cpp`, and wired CRT/RTC test targets into Makefile `test:`. Exact `baap programming.exe` static/dynamic import audit: **116/145** resolved (KERNEL32 46/59, msvcrt 70/86, 0 mismatches), 29 unresolved (Phase 18 threads/SEH, Phase 19 DLL/CRT internals, 6 deferred time/wide-stream CRT APIs). See `docs/PHASE17_COMPLETION_REPORT.md`. Host suites and freestanding object compiles passed on Windows MSYS2; Linux `make test`, UEFI packaging, and QEMU guest acceptance (`FILETEST.EXE`, `EXTTEST.EXE`) remain pending. Phase 17 remains **INCOMPLETE** until QEMU verification completes.

### Phase 18 (A.1–A.12) — bounded Win64 process runtime, threading, PEB/TEB, unwind, and SEH

On branch `phase18-completion` (committed at `f97c12a`), added: verified Win64 ABI headers (`kernel/process/win64_runtime.hpp`, `kernel/process/win64_peb_teb.hpp`), bounded AMD64 `.pdata`/`.xdata` unwind engine (`kernel/process/win64_unwind.hpp`/`.cpp`), generated RX runtime page `stub_base + 0x9000` (`scripts/phase18_stubs.S` -> `scripts/generate_phase18_pe64.py` -> `kernel/process/phase18_stubs.hpp`, 4096 bytes, zero relocations), always-mapped RW PEB64 (`+0xA000`) and main-thread TEB64 (`+0xB000`, `GS_BASE` active for all PE processes, `PE_CRT_PAGES=6`, `PE_TLS_PAGES=2`), syscalls `88..98, 100, 101` (99/`0x63` reserved unassigned for the ring-3 unknown-syscall self-test; `CREATE_USER_THREAD`, `EXIT_USER_THREAD`, `GET_EXIT_CODE_THREAD`, `SUSPEND_THREAD`, `RESUME_THREAD`, `SET_THREAD_PRIORITY`, `GET_THREAD_CONTEXT`, `SET_THREAD_CONTEXT`, `CRT_LOCK`, `CRT_UNLOCK`, `RTL_LOOKUP_FUNCTION_ENTRY`, `RTL_ADD_FUNCTION_TABLE`, `RTL_VIRTUAL_UNWIND`), 24 new exports (`KERNEL32` 16 + `MSVCRT` 8), scheduler suspend/resume/priority/user-reg-snapshot/thread-cleanup support, and deterministic 4096-byte `P18TEST.EXE` (15 imports). All prior Phase 17 offsets remain unchanged. Exact `baap programming.exe` import audit: **137/145 (94.5%)** resolved (`KERNEL32.dll` **59/59**, `msvcrt.dll` **78/86**, 0 mismatches); only 8 non-Phase-18 entries remain (`__dllonexit`, `__pioinfo`, `_ftime`, `strftime`, `wcsftime`, `getwc`, `putwc`, `ungetwc`). See `kernel/process/PHASE18_RUNTIME.md`.

### Phase 19 (A.1–A.12) — dynamic DLL loader, system libraries, remaining target CRT, and runtime foundations

On branch `phase19-completion` (from `f97c12a`), added:
- Generated RX page `stub_base + 0xC000` (`scripts/phase19_stubs.S` -> `scripts/generate_phase19_pe64.py` -> `kernel/process/phase19_stubs.hpp`, exact 4096 bytes, zero relocations) and process-local RW data page `stub_base + 0xD000` (`PE_CRT_PAGES=8`, `PE_TLS_PAGES=2`; all prior Phase 17/18 offsets preserved byte-for-byte).
- Implemented the 8 remaining `baap programming.exe` imports: `__dllonexit`, `__pioinfo` (genuine RW data export), `_ftime` (honest UTC via syscall 80), `strftime`, `wcsftime`, `getwc`, `putwc`, `ungetwc`. Target import audit: **145 / 145 (100.0%, static == dynamic)**.
- Fixed `RaiseException` caller-RIP capture in `scripts/phase18_stubs.S` and regenerated `kernel/process/phase18_stubs.hpp`.
- Extended `pe64.hpp`/`.cpp` with optional DLL inspection and Export Directory (index 0) lookup (named, ordinal, forwarder strings).
- Added `kernel/process/win64_phase19.hpp`/`.cpp`, syscalls `102..118` (99/`0x63` stays unassigned), process-local module manager + `PEB->Ldr` header, dynamic PE32+ DLL loader (`LoadLibrary*`, `FreeLibrary`, `GetModuleHandleEx*`, `DisableThreadLibraryCalls`, `GetProcAddress` fallback + forwarding + API-set mapping, ring-3 `DllMain` & TLS callbacks), bounded RW/RO file mapping (`CreateFileMapping*`, `OpenFileMapping*`, `MapViewOfFile[Ex]`, `UnmapViewOfFile`, `FlushViewOfFile`), truthful sync-only overlapped helpers (`GetOverlappedResult`, `CancelIo[Ex]`), and bounded process-local registry (`RegOpenKeyExA`, `RegCreateKeyExA`, `RegQueryValueExA`, `RegSetValueExA`, `RegDeleteValueA`, `RegCloseKey`, `RegEnumKeyExA`, `RegEnumValueA`).
- Added deterministic 4096-byte `P19TEST.EXE` (18 imports, 3 DLLs) and `tests/phase19_runtime_host_test.cpp`; wired into Makefile, AHCI disk generator, `kernel_main.cpp`, `elf64_disk_host_test.cpp`, and `reproducible_fixture_test.py`.
- **Fixed-base `0x400000` PE layout gap fix (2026-12-21):** Reduced `THREAD_PRIVILEGE_STACK_SIZE` in `kernel/process/scheduler.cpp` from `65536` to `32768` (saves `0xF8000` / 992 KiB `.bss`, moving kernel end from `0x474F04` to `~0x37CF04` below `0x400000` with zero weakening of `is_low_user_range_safe` / W^X / NX; measured max syscall/VFS/FAT32/PE stack frame is ≤ 4.5 KiB). Added exact `VFS::FileLoadResult` (`NotFound`, `Error`, `Empty`) and `choose_image_layout` hex diagnostics in `kernel/process/pe_loader.cpp` to diagnose the 2nd `BAAP.EXE` read failure on the next QEMU run. Note: adding an external file such as `BAAP.EXE` to the FAT32 test disk triggers `[ERROR] FAT32/VFS root listing self-test failed.` because `expected_*_names[]` lists only repo fixtures.
- See `kernel/process/PHASE19_COMPAT.md`. Earlier user-reported QEMU verification confirmed `P19TEST.EXE` passed with exit code `0`, `Boot errors = 0`, and `Boot warnings = 0`. Fixed Linux `test-phase19-runtime` segfault by adding `__attribute__((ms_abi))` to `native_syscall_hook` and all native stub function-pointer typedefs in `tests/phase19_runtime_host_test.cpp` (and copying the `RegEnumValueA` stack bundle inside the hook while the frame is live). Also reduced `process.o` `.bss` by ~770 KiB (transient DLL pages, lazy `dll_meta_pages[3]`, direct user-memory Export Directory reads) and added explicit `jmp p19_cancel_io_ex` in `scripts/phase19_stubs.S`.
- **`BAAP.EXE` (`baap programming.exe`, console CUI subsystem 3) progress (2026-12-21, uncommitted on `phase19-completion`):**
  - Implemented bounded process-local named mutexes for `CreateMutexA` (`lpName` ≤ 127 chars, refcounted aliasing, `ERROR_ALREADY_EXISTS = 183`; non-`NULL` `lpMutexAttributes` still rejected), updated `ATOMTEST.EXE` (still `4096` bytes) + host/Python tests.
  - Added safe low-window eager RW+NX heap (`0x04000000..0x18000000`) for `< 4 GiB` PE32+ images to support 2014 TDM-GCC `winpthreads` `get_ptr_from_atom` (32-bit shift pointer truncation); passed `image_base` into `Process::create_user_process` to avoid a metadata race before `set_process_exception_metadata`.
  - Added read-only `AHCI::FailureInfo` / `PE stream fail` diagnostics and fixed intermittent single-sector AHCI DMA poll timeout (`stage 0x7`, `ci=1`, `is=0`, `tfd=0x50` at LBA `0x2A41`) by bounding `issue_dma_command` with wall-clock PIT ticks (`DMA_WAIT_TICKS = 500`, `DMA_WAIT_SPIN_LIMIT = 200000000ULL`, `POLL_LIMIT = 50000000U`).
  - **Latest user-provided QEMU run (with `DuplicateHandle(-2)` / syscall `119` fix, 2026-12-21):** **`BAAP.EXE` PASSED Level 5 functional execution in QEMU!** It loaded from FAT32 with zero AHCI errors, passed TLS/CRT/`winpthreads`/`std::ios_base::InitC1Ev`, printed **`PRESS S TO START E TO EXIT:`**, accepted keyboard input (`S`, `44`, `E`), rendered all **44 rows** of the inverted `*` triangle, looped back to `PRESS S TO START E TO EXIT:`, and exited cleanly with **`0x0000000000000000`**. Boot summary on that modified disk: `Boot errors = 0x1` (`FAT32/VFS root listing self-test failed.` — expected solely because external `BAAP.EXE` was added to the test disk image), `Boot warnings = 0x0`, **`PIT timer interrupt self-test passed.` (`0x8` ticks)**.
  - **Cleanup applied:** removed the temporary `Exit(3)` backtrace diagnostic from `kernel/syscall/syscall.cpp`.
  - **Windows MSYS2 verification (prior to diagnostic removal):** `make BUILD=/tmp/heartos-win-p19 -k test` exited **`0` (53/53 targets passed)**.
  - **Latest user-provided clean-disk QEMU run (post-cleanup, 2026-12-21):** **`FAT32/VFS root listing self-test passed.`**, **`Low-base (0x500000) PE32+ launch self-test passed.`**, **`PIT timer interrupt self-test passed.` (`0x7` ticks)**, **`Boot errors = 0x0`**, **`Boot warnings = 0x0`** (`Boot completed without recorded errors.`).
  - **Remaining before formally closing Phase 19:** repeat `hrun baap.exe` twice in one QEMU session (Level 6, on the disk containing `BAAP.EXE`), run `hrun atomtest.exe` / `hrun p19test.exe` / `hrun p18test.exe` on the clean disk, and run final Linux `make BUILD=/tmp/heartos-phase19-fix test`. Phase 19 remains **INCOMPLETE** until those final checks finish.

### Phase 20 — Windows GUI subsystem, `USER32.dll`, `GDI32.dll`, and window manager (in progress on `phase20-completion`)
- **Deterministic PE fixture normalization (2026-12-21 update):** `scripts/pe_iat_permissions.py` now also zeroes the PE COFF timestamp and PE32+ optional-header checksum after validating the image and IAT layout. The existing permission rule is unchanged: sections containing IAT slots are made writable only when necessary, executable IAT sections are rejected, and execute permission is never added. The operation is idempotent. `tests/pe_iat_permissions_test.py` covers timestamp/checksum normalization, repeat-pass byte stability, writable-IAT behavior, and executable-IAT rejection. `tests/reproducible_fixture_test.py` now explicitly validates zero timestamp/checksum and independent-build equality for each of the 11 Phase 20 executables.
- **Verification boundary for this update (2026-12-22):** `test-reproducible-fixtures` passes using the local MinGW-w64 toolchain: both independent builds of all 11 fixtures are byte-identical with timestamp/checksum zero, and the launcher ELF/PE plus GPT/FAT32 image are reproducible. `test-pe-iat-permissions` (3 tests), `test-phase20-generated`, `test-phase20-gui`, `test-pe-loader`, and `test-winapi-compat` pass. The full UEFI link and QEMU guest GUI acceptance remain unverified in this environment (no QEMU; local `ld` rejects the existing `-z max-page-size` option). Do not treat Phase 20 as complete until guest acceptance and full Linux `make test` pass.

Branched from Phase 19 commit `7f3d058` without modifying any Phase 17/18/19 stub offsets or weakening W^X/NX/ring-3 isolation/`is_low_user_range_safe`/`HEARTOS_QEMU_UTC_RTC` (syscall `99`/`0x63` stays unassigned). Added:
- Win64 GUI ABI header (`kernel/process/win64_gui_abi.hpp`) with `static_assert`-verified structs, deterministic 5×7 ASCII bitmap font (`kernel/process/win64_gui_font.cpp`), and bounded lazy-allocated window manager/GDI32/compositor/input/clipboard engine (`kernel/process/win64_gui.hpp`/`.cpp`, 0 pages allocated for console apps, 5 metadata pages + non-contiguous surface pages per GUI process, reclaimed on exit).
- Generated RX stub pages (`scripts/phase20_user32_stubs.S`, `scripts/phase20_gdi32_stubs.S`, `scripts/generate_phase20_pe64.py` -> `kernel/process/phase20_stubs.hpp`, exact 4096 + 4096 bytes, zero relocations) mapped at `stub_base + 0xE000` (`USER32.dll`) and `stub_base + 0xF000` (`GDI32.dll`); bumped `PE_CRT_PAGES` from `8` to `10` (static TLS shifted to `+0x10000`/`+0x11000`). All `WndProc` callbacks run strictly in ring 3.
- Syscalls `120` (`GUI_USER32`), `121` (`GUI_GDI32`), `122` (`GUI_PRESENT`), `123` (`GUI_POLL_INPUT`), wired in `include/heartos_syscall.h`, `kernel/syscall/syscall.hpp`/`.cpp`, and `HostHooks` installed in `Process::initialize()` (`#ifndef HEARTOS_HOST_TEST`) with `cleanup_process` in `clear_process`.
- **85 `USER32.dll` + 32 `GDI32.dll` exports** wired identically for static PE IAT (`resolve_import`) and dynamic `GetProcAddress` (`resolve_export`) with strict owning-module checks and ordinal rejections. Added bounded stock `LoadCursorA/W`/`LoadIconA/W` stubs plus `SendNotifyMessageA/W` (PostMessage alias) and `Get/SetWindowLongA/W` (LongPtr aliases); `DestroyWindow` now delivers `WM_DESTROY` synchronously to the ring-3 top-level `WndProc` and `DefWindowProcA/W(WM_CLOSE)` routes through it.
- Host verification (`tests/phase20_gui_host_test.cpp`): export parity, cross-process HWND isolation, `BUTTON`/`EDIT`/`STATIC` controls, keyboard & mouse routing (drag/close/click), timers, `RegisterWindowMessageA/W`, modal `MessageBoxA`, GDI32 rasterization (`SetPixel`/`GetPixel`/`FillRect`/`Rectangle`/`Ellipse`/`LineTo`/`BitBlt`/`StretchBlt`/`TextOut`/`GetTextMetrics`/`GetTextExtentPoint32`), compositor row blitting (`400 blits`, max run `260 <= 512`), clipboard (`CF_TEXT`/`CF_UNICODETEXT`), and zero page leaks.
- 11 independently compiled MinGW-w64 Win64 GUI fixtures under `tests/win64_gui_app/` (shared `p20_fixture.h`; compile flags `-O2 -Wall -Wextra -Werror -mwindows -nostdlib -fno-builtin -Wl,--entry=WinMain`) with `scripts/build_phase20_fixtures.py`: `P20TEST.EXE` (interactive demo, 41 imports), `WINTST.EXE` (33), `MSGTEST.EXE` (17), `INPUTGUI.EXE` (33), `GDITEST.EXE` (43), `TEXTGUI.EXE` (34), `CTRLTEST.EXE` (26), `DLGTEST.EXE` (23), `CLIPTEST.EXE` (7), `MULTIWIN.EXE` (24), `WINPAD.EXE` (20). All fixtures compile warning-free and every named import resolves through the production WinAPI resolver (`301/301` import entries checked); the 9 non-interactive fixtures self-check and exit 0/10..18.
- **First Phase 20 clean-disk UEFI QEMU boot verified (user log, 2026-12-21):** `HeartBoot: kernel file read (504728 bytes)`, `span = 0x2A2740` (**374 KiB headroom below `0x400000`**), `FAT32/VFS root listing self-test passed.`, `Low-base (0x500000) PE32+ launch self-test passed.`, `PIT timer interrupt self-test passed.` (`0x8` ticks), `AHCI MSI completion self-test passed.`, `PS/2 keyboard` & `mouse` ready, **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**, guest shell `hls` listed the existing 34 fixtures through `P19TEST.EXE`; this exposed that Phase 20 GUI binaries were not yet integrated into the launcher image.
- Host verification (Windows MSYS2, 2026-12-21): `phase20_gui_host_test` PASS (85+32 parity, 0 page leaks), `winapi_compat_host_test` PASS, `pe_loader_host_test` PASS, `pe64_host_test` PASS, `generate_phase20_pe64.py --check` PASS (8192 production bytes), `build_phase20_fixtures.py` PASS (11/11 fixtures), and freestanding kernel compiles of `win64_gui.cpp`/`win64_gui_font.cpp`/`winapi_compat.cpp`/`pe_loader.cpp`/`pe64.cpp`/`process.cpp`/`syscall.cpp`/`win64_phase19.cpp` all EXIT 0.
- **Guest fixture integration patch (this working-tree increment):** `create_ahci_test_disk.py` now accepts the 11 Phase 20 PE images after the existing P19 argument, allocates sequential FAT32 clusters from each actual file size (up to 64 KiB per GUI fixture), links their FAT chains, and places all 11 root entries in the dynamically sized extended root directory. The existing disk geometry, UEFI/QEMU flags, earlier fixtures, and boot media layout are unchanged. `prepare-ahci-launcher-disk`/`run-uefi` now build the fixtures and include them automatically. The disk host test checks all 11 names and streams each full PE image through the FAT32/VFS read-only streamer before validating its PE metadata and every import. `test-reproducible-fixtures` now rebuilds the GUI fixtures and launcher image as part of byte-reproducibility coverage.
- **Verification status for this increment:** Python syntax checks passed. This execution environment does not contain `x86_64-w64-mingw32-gcc` or QEMU, so the fixture rebuild, full Linux test suite, and actual guest GUI acceptance have not been run here. The earlier user-provided host/UEFI evidence applies to the pre-integration state only.
- See `kernel/process/PHASE20_GUI.md`. Phase 20 remains **INCOMPLETE** until guest QEMU runs verify the nine auto-exit fixtures (expected exit code 0), interactive Ubuntu/QEMU execution of `P20TEST.EXE`/`WINPAD.EXE` verifies visible rendering, keyboard/mouse input, dialog interaction, close/reopen, and clean boot diagnostics, the 11 fixtures appear in QEMU `hls`, all 11 launch/auto-exit tests pass as specified, interactive `P20TEST.EXE`/`WINPAD.EXE` rendering and input are observed, and Linux `make test` passes.

### Phase 20.5 — desktop application launching and GUI pointer coordinate correction (partial)

Audited the uploaded 2026-12-21 source snapshot. HDesktop already had a FAT32 browser, native windowing, pointer polling, and the Win64 compositor already consumed PS/2 mouse events. The browser displayed at most 48 entries and treated non-TXT files as preview-only; it did not launch PE executables. Increased its bounded entry index to 64 (the existing 2048-byte syscall result buffer remains the hard byte bound) and routed `.EXE` activation through the existing `HEARTOS_SYSCALL_RUN_PROGRAM` path with empty arguments. This retains kernel-side user-pointer validation, ValveManager confirmation, PE64 loader checks, and W^X policy. The desktop resumes after the synchronous launch returns and refreshes the current directory; this is not background/multi-process desktop task management.

Corrected Win64 GUI mouse Y conversion: PS/2 reports positive Y deltas upward, while GUI coordinates use a top-left origin. Updated the host mouse-event generator to model the PS/2 convention. Promoted the exact Phase 20 launcher root listing (P19 fixture sequence plus all eleven Phase 20 files) into the normal boot self-test expected-options table, including the existing optional `HSHELL.CFG` suffix handling. This removes the separate fallback matcher and makes the 45-entry Phase 20 directory an ordinary explicit self-test case.

Verification in this environment (2026-12-22 update): `test-phase20-generated`, `test-phase20-gui`, `test-pe-loader`, `test-winapi-compat`, and `test-reproducible-fixtures` pass; the changed freestanding objects compile. Full UEFI linking and guest checks are not completed here (`qemu-system-x86_64` is not installed and the local `ld` rejects the Makefile's `-z max-page-size` link option). No QEMU mouse or desktop-launch acceptance is claimed. Phase 20.5 remains incomplete pending full Linux build and guest testing.


### Phase 20.5 mouse-routing correction (2026-12-22 source-snapshot update)

Audited the uploaded source rather than applying the earlier stale patch. The PS/2 driver already maintains independent bounded shell/HDesktop and Win64 GUI event rings, and `Process::initialize()` installs `Mouse::read_gui_event` as the GUI pump source; the prior single-consumer explanation is therefore not supported by this snapshot. The confirmed compositor defect was release routing: button-up was re-hit-tested at the current pointer position, so a release outside the original child/window could be dropped and leave a control visually pressed. Mouse movement was also sent to the active top-level window rather than the captured child, with child coordinates lacking the parent's client origin.

The correction adds compositor-level press capture for left/right buttons, routes releases to the original target even outside its bounds, only activates a button when release remains inside it, clears pressed state on outside release, and sends captured-child mouse movement in child-client coordinates. Capture state is cleared on process cleanup/reset. Existing PS/2 packet decoding, separate event rings, user/kernel isolation, W^X/NX, IAT permissions, and syscall validation are unchanged.

Verification performed on this extracted ZIP snapshot: `make BUILD=/tmp/heartos-mouse-build test-phase20-gui test-phase20-generated test-winapi-compat test-pe-loader test-pe64` PASS; `make BUILD=/tmp/heartos-mouse-build test-phase20-gui` after adding outside-release recovery and WM_MOUSEMOVE regression assertions PASS; freestanding object compilation of `win64_gui.cpp`, `process.cpp`, and `mouse.cpp` PASS. Full UEFI build could not start because this ZIP omits `boot/HeartBoot/uefi/x86_64/Makefile`; `qemu-system-x86_64`, NASM, and MinGW-w64 are unavailable in this execution environment. Actual guest movement/click/drag and both `hrun`/HDesktop WINPAD launch paths remain **PENDING**, not claimed as verified.

### Phase 20 deterministic PE verification (2026-12-22 working tree)

`make test-reproducible-fixtures` now passes in the local MSYS2/MinGW-w64 environment. Two independent builds of all 11 Phase 20 GUI fixtures are byte-identical; every fixture reports `timestamp=0, checksum=0` (P20TEST 19350, WINTST 16359, MSGTEST 11826, INPUTGUI 16995, GDITEST 19655, TEXTGUI 17560, CTRLTEST 14986, DLGTEST 13396, CLIPTEST 8703, MULTIWIN 14109, WINPAD 13434 bytes). The launcher ELF/PE fixtures and GPT/FAT32 image are also byte-reproducible. `test-pe-iat-permissions` (3 tests), `test-pe-loader`, and `test-winapi-compat` pass in the same environment. No commit or push was made.

### Phase 20.5 desktop-launched Win64 GUI input handoff (2026-12-22 working tree)

HDesktop and Win64 GUI applications have separate input rings, but previously shared neither pointer state nor a clean session handoff. HDesktop moved the VGA cursor via `GUI_SET_POINTER` without updating the Win64 compositor's private `g_mouse_x/g_mouse_y/g_mouse_buttons`; the GUI ring also accumulated events while HDesktop owned the screen. Launching WINPAD (or any GUI application) from HDesktop could therefore start with a mismatched pointer and consume stale movement/button events, and events accumulated during the synchronous child run were replayed by HDesktop on return.

The working tree now:
- Updates Win64 compositor pointer coordinates/buttons from successful `GUI_SET_POINTER` calls (`Process::Win64::Gui::set_pointer_position`), so absolute native-desktop cursor state is current before a GUI window is created.
- Adds `Mouse::flush_gui_events()` (IRQ-safe tail/head reset) and `HostHooks::flush_mouse_events`; when the first Win64 GUI slot is created with no visible windows, pending GUI-ring events are discarded and stale button state is cleared.
- Drains HDesktop's pending mouse events and resynchronizes the hardware cursor after synchronous `RUN_PROGRAM` returns, preventing child-session input replay.
- Adds host regressions for pointer handoff, stale-event flush, click down/up at the handed-off position, and movement after flush.

Verification: `make test-phase20-gui` PASS in MSYS2/MinGW-w64, including the new handoff test and zero page leaks; kernel/desktop/mouse/syscall freestanding objects compile (`make build-x86_64-w64-mingw32/kernel.elf` compiles all objects, then link is blocked in this environment because the local `ld` rejects the existing `-z max-page-size` option). Actual QEMU guest mouse/desktop acceptance remains **PENDING**: `qemu-system-x86_64` is not installed here, so no physical/QEMU input success is claimed.

### Phase 20.5 — Win64 message-wait deadlock correction (2026-12-22 snapshot audit)

The current archive confirmed a separate, more fundamental input freeze than the earlier pointer/capture hypotheses. `install_user_syscall_gate()` installs vector `0x80` as a DPL-3 **interrupt gate** (`0xEE`). x86 interrupt-gate entry clears IF. However, Win64 `U32_GET_MESSAGE` repeatedly called `poll_input(10)`, and `poll_input()` spun waiting for `Interrupts::timer_ticks()` to advance. With maskable interrupts disabled for the duration of the syscall, the PIT tick cannot advance: the first empty GetMessage wait can therefore spin indefinitely before the application returns to ring 3. `U32_MSGBOX_CHECK` also used the timed poll path.

The fix makes `poll_input()` a single bounded, non-blocking input/timer pass and changes GetMessage to: check queued messages/quit, pump one input batch, check the queue/quit again, then return `WM_NULL` when still empty. The application message loop re-enters the syscall from ring 3, between which PIT and PS/2 interrupts can run. `MSGBOX_CHECK` now uses the same non-blocking poll. This avoids enabling interrupts inside kernel syscall dispatch and does not change the syscall gate, scheduler, process isolation, W^X/NX, IAT protections, or user-buffer validation.

A focused host regression holds the simulated tick counter constant, verifies an empty GetMessage returns `WM_NULL` rather than waiting for a tick, then injects a fresh left-button event and verifies the next GetMessage delivers `WM_LBUTTONDOWN`. Existing capture/outside-release, desktop pointer handoff, and event-flush tests remain enabled.

Verification on this extracted archive: `make BUILD=/tmp/heartos_mouse_freeze_build test-phase20-gui` PASS (exit 0); `test-winapi-compat` PASS (exit 0); `test-pe-loader` PASS (exit 0); `test-pe64` PASS (exit 0); `test-filesystem` PASS (exit 0); `test-fat32-copy` PASS (exit 0); freestanding `win64_gui.o`, `process.o`, and `mouse.o` compilation PASS. `test-reproducible-fixtures` BLOCKED (exit 2) because `x86_64-w64-mingw32-gcc` is not installed. `make uefi` BLOCKED (exit 2) because the supplied ZIP omits `boot/HeartBoot/uefi/x86_64/Makefile`; `qemu-system-x86_64` is unavailable. Actual hrun/HDesktop QEMU interaction is **PENDING**. The desktop's RUN_PROGRAM call remains synchronous, so HDesktop itself does not continue its native event loop while the child is running; this patch fixes the child's message wait, not background desktop task management.


### Phase 20.6 — WinPad multiline edit rendering (2026-12-22 snapshot audit)

The uploaded snapshot's built-in EDIT renderer vertically centred all text, regardless of the `ES_MULTILINE` style. This made WinPad's initial two-line content appear around the vertical midpoint of its large edit area, while the caret was always drawn on the first line. Multiline edit controls now start at a consistent top content inset, render line breaks at the expected line height, and place the caret at the end of the final line. Enter inserts a line break into multiline built-in edits; Backspace removes the line break as a character. A host regression checks visible first/second-line glyph placement and Enter insertion. `make BUILD=/tmp/heartos-p206-build test-phase20-gui` passes.

The fixture lifecycle explains the brief/missing windows: `WINTST`, `MSGTEST`, `INPUTGUI`, `GDITEST`, `TEXTGUI`, `CTRLTEST`, `DLGTEST`, and `MULTIWIN` are self-checking fixtures that deliberately destroy their windows after a short timer interval and exit. `CLIPTEST` is deliberately windowless and tests clipboard syscalls before exiting. `P20TEST` and `WINPAD` are the persistent interactive GUI fixtures. `INPUTGUI` exit code 12 means its self-check failed; its checks require physical keyboard, mouse movement, left/right clicks, wheel input and exact client coordinates within its short test interval. QEMU guest acceptance was not run in this environment.

Verification: Phase 20 generated-stub, GUI host, WinAPI compatibility, PE loader, PE64 and FAT32 filesystem/path tests pass. `test-fat32-copy` fails three copy/overwrite/missing-source assertions in this snapshot (exit 2); it is not modified by this GUI change. Reproducibility and UEFI/QEMU verification are pending because MinGW-w64, NASM and QEMU are unavailable here.


## Phase 20.6 compositor follow-up (2026-12-22)

- Fixed the Win64 compositor's stale-frame behavior by capturing the framebuffer beneath the GUI on first presentation and restoring that background before recompositing visible windows. This removes the previous-frame window image when a window moves, closes, or is minimized.
- Added a minimized-window taskbar strip and click-to-restore handling. The title-bar minimize control now becomes reversible through the compositor taskbar.
- Mouse polling now requests a compositor presentation after a batch containing input/timer events, so drag movement is reflected without waiting for an unrelated application paint.
- The background snapshot is bounded to the currently supported 1280x800 GOP viewport (4 MiB). Larger viewports fail capture safely; guest acceptance is still required.
- Host GUI, WinAPI compatibility, PE loader, and PE64 tests passed after these changes. Freestanding compilation of `win64_gui.cpp`, `vga.cpp`, and `process.cpp` passed.
- UEFI image build is blocked in this source archive because `boot/HeartBoot/uefi/x86_64/Makefile` is absent. QEMU acceptance of drag cleanup, minimize/restore, and WinPad performance remains pending.
- `WINTST.EXE` is intentionally a finite lifecycle fixture: its source destroys its test window after `P20_AUTO_CLOSE_TICKS` and exits with the assertion result. This is not an application-lifecycle regression.

## Phase 20.6 overnight verification & fixes (2026-12-27)

- **Codex context resume:** `codex.exe exec resume 01a0cfad-d464-7e70-a20d-6ef6f3b834d5` failed with `thread ... already has an active writer (code -32600)`; proceeded from repository docs and source.
- **Baseline full host suite (MSYS2 UCRT64):** `make -k BUILD=build-overnight-host test` exited `0` — **56/56 targets passed** (`116 PASS`, `0 FAIL`), logged in `overnight-evidence/baseline_make_test.log`. Both `test-fat32-copy` and `test-filesystem` pass when run cleanly via `make test` (each invokes `prepare-ahci-test-disk` in its own sub-`make`). Running them together in a single `make test-fat32-copy test-filesystem` invocation causes `test-filesystem` to fail because GNU Make runs the `.PHONY` image generator only once while `fat32_copy_host_test` mutates the image in place.
- **Critical `.bss` fix (`kernel/drivers/vga.cpp`, `kernel/drivers/vga.hpp`, `Makefile`):** the uncommitted 2026-12-22 static `uint32_t gui_background[1280 * 800]` array added 4 MiB to `.bss`, pushing `vga.o` alone to `4,227,904` bytes (`0x408340`) — violating the `< 0x400000` kernel footprint invariant for non-relocatable `0x400000` PE32+ images (`LOWBASE.EXE`, `BAAP.EXE`). Replaced with lazily allocated 4 KiB physical pages (`uint64_t gui_background_pages[1000]`, 64-page free-memory reserve, OOM rollback, `VGA::gui_release_background()`). Freestanding `vga.o` `.bss` dropped to **`139,904` bytes (`0x22280`)** — a 3.90 MiB reduction, with zero warnings and only `Memory::Physical::{allocate_page,available_pages,free_page}` imported.
- **Compositor/taskbar fixes (`kernel/process/win64_gui.hpp`, `kernel/process/win64_gui.cpp`, `kernel/process/process.cpp`):**
  - Fixed taskbar button text rendering (`ty = 0` per row with `0x00302028u` background clear and per-row blit instead of calling `draw_text_in_row(..., ty=5)` into the same buffer and blitting it 7 times).
  - Optimized taskbar strip background fill to populate `min(disp_w, chunk_max)` once instead of refilling `disp_w` modulo `MAX_SURFACE_WIDTH` per row.
  - Stopped swallowing left clicks in the bottom 24 pixels when no visible minimized window exists.
  - Wired `HostHooks::release_background` and reset `g_gui_background_captured`/`g_compositor_dirty` in `cleanup_process()`, `present_desktop()`, and `reset_all()`.
- **`INPUTGUI.EXE` audit & fix (`tests/win64_gui_app/inputgui.c`):** corrected the inaccurate 2026-12-22 note — `inputgui.c` self-posts all 9 synthetic messages via `PostMessageA`; it does not require physical input. Its fragility was `P20_CHECK(g_last_x == 123 && g_last_y == 77)`, which failed (exit 12) if any real PS/2 mouse packet arrived before `P20_AUTO_CLOSE_TICKS`. Switched to `g_saw_exact_pos` so the synthetic coordinate check stays enforced without racing live pointer motion.
- **Regression test & post-fix verification:** added `test_taskbar_minimize_restore_and_background_release()` to `tests/phase20_gui_host_test.cpp`. Post-fix `test-phase20-gui`, `test-winapi-compat`, `test-pe-loader`, `test-pe64`, `test-pe-iat-permissions`, `test-reproducible-fixtures` (`INPUTGUI.EXE` = 16,993 bytes, timestamp=0, checksum=0, 33/33 imports), `test-elf64-disk` (301/301 GUI imports), `test-filesystem`, `test-fat32-copy`, `test-virtual-query`, `test-virtual-protect`, `test-user-realloc`, `test-local-atom`, and freestanding `vga.o`/`win64_gui.o`/`process.o` compiles all PASS (`overnight-evidence/post_fix_tests.log`, `overnight-evidence/process_tests.log`, `overnight-evidence/freestanding_check.log`).
- **UEFI/QEMU verification in Ubuntu 25.04 VM (`ubunto`):**
  - Built via `make BUILD=/tmp/heartos-overnight-linux uefi prepare-ahci-launcher-disk`: `BOOTX64.EFI` (`66,314` bytes), `kernel.elf` (`510,080` bytes pre-`CTRL_STATIC` fix; `510,144` bytes post-fix), `LOAD` segments `0x100000..0x1696A2` and `0x16A000..0x3A5900` (`span = 0x2A5900`, ~362 KiB below `0x400000`).
  - Full Linux `make -k BUILD=/tmp/heartos-overnight-linux test` at commit `cb74c63`: **`117 PASS`, `0 FAIL`, `0` errors** (`overnight-evidence/linux_make_test.log`).
  - **Round 1 headless QEMU+OVMF** (`overnight-evidence/qemu_serial.log`): GOP `1280x800`, `FAT32/VFS root listing` (all 45 entries listed via `Hls`), `Low-base (0x500000)`, `PIT` (`0x7` ticks), `AHCI MSI`, **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**. All **9/9 auto-exit Phase 20 GUI fixtures exited `0x0000000000000000`** (`WINTST`, `MSGTEST`, `INPUTGUI`, `GDITEST`, `TEXTGUI`, `CTRLTEST`, `DLGTEST`, `CLIPTEST`, `MULTIWIN`; `MULTIWIN` exceeded the 30s script timeout before printing its `0x0` exit line and was re-verified cleanly in round 2). Visual inspection of `03_winpad_initial.png`–`05_winpad_mouse_moved.png` confirmed top-aligned multiline text, `Enter` + typing `QEMU OK!`, caret tracking, and mouse motion, while catching two visual bugs: `CTRL_STATIC` didn't clear its background before redrawing updated text (overlapping glyphs on `Characters: 43`→`52`), and `EDIT` bottom/right borders were white `CTRL_HIGHLIGHT` against the white client area.
  - **Visual fixes (`kernel/process/win64_gui.cpp`, `tests/phase20_gui_host_test.cpp`):** drew 4-sided `EDIT` border using `border` and cleared `CTRL_STATIC` bounds using `resolve_brush_rgb(slot, parent.hbr_bg)` (first tried `DEFAULT_BG_COLOR`, caught the dark label boxes in round 2 screenshots, then fixed to `parent.hbr_bg` and re-verified in round 3). Added `CTRL_STATIC` repaint-clear regression test to `phase20_gui_host_test.cpp`.
  - **Round 2 & Round 3 headless QEMU+OVMF** (`qemu_serial_round2.log`, `qemu_serial_round3.log`, `screenshots/r2_*.png`, `screenshots/r3_*.png`):
    - `MULTIWIN.EXE` exited `0x0000000000000000`; `LOWBASE.EXE` exited `0x0000000000000000`.
    - `WINPAD.EXE`: top-aligned multiline text, `Enter` + typing, crisp 4-sided crimson `EDIT` border, crisp non-overlapping `Characters: 49` on white (`r3_01_winpad_typed.png`), titlebar drag `(280,90)->(480,210)` with pixel-clean background restore (`r2_03_winpad_dragged.png`), minimize button → legible white `HeartOS WinPad` taskbar button (`r2_04_winpad_minimized_taskbar.png`), click taskbar restore (`r2_05_winpad_restored.png`), close button exit `0x0000000000000000`.
    - `P20TEST.EXE`: GDI32 rectangle/ellipse/line/BitBlt, crisp non-overlapping `HeartOS Phase 20 GUI` and `Tick: even` (`r3_02_p20test_initial.png`), `Greet` → modal `MessageBoxA` (`r2_08_p20test_msgbox.png`) → `Enter` dismiss → `Close` button exit `0x0000000000000000`.
    - `Hdesktop`: rendered cleanly (`r2_09_hdesktop.png`) and returned to HeartShell on `Esc` (`r2_10_after_hdesktop.png`).
    - Guest `mem` free pages stayed at **`0x1C6C7` (`116,423` pages)** before and after every run (**0 leaked physical pages**).
  - **Remaining unautomated guest checks:** interactive dual-window z-order dragging and launching an `.EXE` directly from `Hdesktop`'s Files browser UI (vs. `Hrun`).
