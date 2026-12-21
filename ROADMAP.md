# HeartOS Development Roadmap

## Phase 0 — Environment
- Ubuntu VM
- NASM
- GCC/G++
- binutils
- QEMU
- VirtualBox shared folder

## Phase 1 — HeartBoot
- [x] 512-byte Stage 1
- [x] Stage 2 loader
- [x] A20 enable
- [x] CPUID / Long Mode check
- [x] Protected Mode
- [x] 4-level paging
- [x] Long Mode
- [x] 64-bit kernel handoff

## Phase 2 — CPU
- IDT
- Exceptions
- PIC/APIC
- PIT/HPET
- CPU abstraction

## Phase 3 — Memory
Status: checklist implemented for the current scope (single CPU, UEFI memory
map, physical memory below 4 GiB). Source, host-test, and boot-message evidence
for each item is mapped in `kernel/memory/README.md`.

- [x] Physical frame allocator (bitmap built from UEFI conventional memory)
- [x] Page-frame manager (frame state, reserved ranges, and counters; no
  per-frame reference counts or owners)
- [x] Virtual memory manager (4 KiB map/unmap/translate, NX gating; real code
  host-tested on simulated RAM by `make test-virtual-memory`)
- [x] Kernel heap (first-fit; single allocations up to 4032 bytes)
- [x] User address spaces (isolated clone, per-page permissions, NX/W^X)

Future work, not part of this checklist: SMP startup and TLB shootdown (memory
code uses IRQ-save spinlocks on a single CPU; multi-CPU use is unsupported),
BIOS memory maps, memory above 4 GiB,
per-frame reference counts, demand paging, `mmap`, swapping, copy-on-write,
ASLR, huge pages, larger heap allocations, and kernel-side W^X.

Verification: the supplied QEMU UEFI boot log shows the current boot
self-tests passing. `make test-memory`, `make test-nx-permissions`, and
`make test-virtual-memory` cover the allocator, heap, NX/permission logic, and
the real page-table routines on simulated RAM. Real CR3/TLB behavior, CPU
enforcement of NX and user bits, page faults, and successful user copies are
checked only by the boot self-tests (`make run-uefi`).

## Phase 4 — Processes
- Process/thread structures
- Context switching
- Scheduler
- Synchronization primitives

## Phase 5 — Drivers
- PS/2 keyboard
- serial logging
- PCI
- storage
- framebuffer
- timer

## Phase 6 — Storage and syscalls
- VFS
- filesystem
- file descriptors
- syscall ABI
- user/kernel separation

## Phase 7 — User space
- HeartShell
- basic utilities
- process launcher: restricted static ELF64 launcher implemented (`Hrun`,
  including initial `argc`/`argv`); dynamic linking remains unsupported
- [x] session-level shell identity configuration (`Hconfig user`, `Hwhoami`)
- [x] explicit non-secret display-name persistence (`Hconfig save/load`, `/HSHELL.CFG`) through the guarded test-disk path only; host storage check passes and QEMU confirmed the name loads after restart using the same image (boot errors 0)
- user accounts and authentication (blocked: no entropy source, salted slow password hash, protected credential store, or kernel session identity)

## Phase 8 — GUI
- [x] GOP framebuffer primitives for ring-3 applications
- [x] Bounded ring-3 pixel-row transfer for software surfaces
- [x] PS/2 mouse packet events exposed through a bounded syscall queue
- [x] Bounded ring-3 pixel-row transfer and caller-owned software-surface compositor foundation
- [x] Early `Hdesktop` with a real VFS browser and HeartMonitor shortcut
- [x] Files and HeartMonitor windows can stay open together; keyboard focus, pointer selection, and lightweight drag behavior are implemented
- [x] HeartShell-backed Terminal window with shared path/name state, command history, and Page Up/Down output scrolling; QEMU-verified
- [x] Tab cycles through visible app windows; hiding an app transfers focus; active window borders and minimize/close behavior are distinct; dock stays accessible above windows for restore
- [x] Mouse pointer rendering and sidebar click navigation in HeartMonitor
- [x] Nonblocking dock focus pulse; timer updates redraw only the dock band, and QEMU input checks remain responsive
- [x] Session-only Settings page toggles dock motion and reports live GOP resolution and font-cell size
- [x] Tick-driven 120 ms window-border transitions on open, minimize, and close: elapsed-PIT-tick timing and border geometry are host-tested (`make test-gui-transition`); user confirmed visible behavior in QEMU

## Phase 9 — HeartAI / BrainAI
- AI bridge
- ValveManager
- model/voice integration
- permissions and isolation

## Phase 10 — Hardening
- [x] ValveManager SAFE/CONFIRM/BLOCK policy evaluator and syscall confirmation gate
- [x] Kernel-assigned launch and test-disk mutation capability checks
- [x] Read-only `Hcaps` self-inspection of the current process capability mask
- [x] Ring-3 invalid-pointer fault injection for syscall buffers and file paths
- [x] One serial `make test` entry point for existing host regression checks
- User authentication, capability delegation, and object-level permissions remain
- tests
- fault injection
- boot diagnostics
- [x] Byte-for-byte reproducibility check for generated ELF fixtures and disposable GPT/FAT32 launcher image
- documentation

## Phase 11 — HeartTelemetry foundation
- [x] Versioned ring-3 snapshot syscall for PIT ticks, free pages, and live process count
- [x] HeartOS `status` command
- [x] Idle, kernel, and process-attributed PIT tick counters in the snapshot
- [x] Requesting process's own accumulated scheduler ticks
- Precise CPU utilization, cross-process accounting, device health, and tracing remain

## Phase 12 — Heart state machine
- [x] Deterministic NORMAL, ALERT, PROTECT, and RECOVERY transition engine
- [x] ValveManager decisions consume the live state
- [x] Security breach signal escalates directly to PROTECT
- [x] Trusted detection and containment are supplied by the Phase 15 engine (narrow syscall-probe, low-memory, and run-queue monitors; ValveManager gates; PIT termination of marked ELF apps)
- Broader sensors, kernel-service containment, and any exit from PROTECT other than an explicit `RecoveryStarted` observation (no current monitor reports one) remain

## Phase 13 — HeartAI neural inference foundation
- [x] Compact fixed-point feed-forward inference for six inputs and five advisory labels
- [x] Host scenarios for normal, load, memory, anomaly, and critical inputs
- Training/export, real sensor features, and user-space service integration remain

## Phase 14 — HeartAI learning pipeline
- [x] Labeled CSV input validation and stratified train/validation split
- [x] Offline fixed-point weight training/export; inference consumes exported header
- [x] Deterministic provenance manifest for exported models (provenance only; does not validate labels, data, or model fitness)
- Real telemetry dataset, reviewed labels, and trained-model validation remain

## Phase 15 — Heart Instinct Engine
- [x] Kernel-only typed observation-to-state response path
- [x] Security breach and severe memory pressure escalate to PROTECT
- [x] PROTECT reuses ValveManager gates to deny program launches and guarded disk changes
- [x] Repeated unsupported syscall probe detector with QEMU fixture
- [x] Syscall-probe window boundary, reset, and unsigned-wrap behavior covered by host tests (fixed window; heuristic only)
- [x] Once-per-second low-free-memory monitor with hysteresis
- [x] Run-queue pressure monitor with ALERT/recovery hysteresis
- [x] PIT containment for running ELF-launched applications while protected
- Broader trusted sensors and kernel-service containment remain; a breach- or memory-driven PROTECT is latched until reboot because no monitor reports `RecoveryStarted`

## Phase 16 — Heart records
- [x] Bounded volatile history of accepted Heart signals and state transitions
- [x] Read-only ring-3 access and `Hrecords` shell display
- Persistent records await a safe writable storage design; richer cardiac data remain

## Phase 17 — Windows application compatibility
- [x] C12a fixed C-locale codepage guest acceptance (supplied LOCTEST log, exit zero)
- [x] Bounded MSVCRT getenv for empty environment (host and disk checks)
- [x] Updated CRTTEST guest acceptance and repeat launch (supplied QEMU log)
- [x] Fixed C setlocale query/explicit C and localeconv (host checks)
- [ ] Updated LOCTEST locale-data guest acceptance
- [x] Bounded PE32+ x86-64 executable header/section inspection and malformed-image rejection
- [x] PE image mapping into a separate ring-3 process at its preferred base
- [x] Windows x64 entry stack and process-return handling
- [x] Bounded KERNEL32 console output and process-exit import bridge
- [x] Relocation-aware runtime placement at a free 64 KiB-aligned base with bounded DIR64 fixups
- [x] Bounded synchronous Win64 memory, read-only file, seek, size, attribute, timing, CRT-primitive, and per-thread last-error APIs (host and Unicorn verified; supplied QEMU log shows clean boot and default MEMTEST exit 0)
- [x] Command-line arguments (`GetCommandLineA/W` from `hrun`, printable ASCII bounded to 256 arg bytes / 320 chars) and deterministic host/Unicorn PE fixture suite (QEMU default MEMTEST path verified)
- [x] Win64 ABI audit of supported stubs: nonvolatile registers, stack restoration, internal-call alignment/shadow space, DWORD handling, and return trampoline (55 Unicorn tests; supplied QEMU default fixture exits 0)
- [x] Bounded `GetModuleHandleW` / `GetProcAddress` lookup for built-in shim modules and existing exports; `MODULETEST.EXE` passed Unicorn, PE/VFS host, reproducibility, and QEMU checks (QEMU boot errors/warnings 0)
- [x] Bounded KERNEL32 `VirtualQuery` at syscall 78; region tracking from actual page-table permissions, `MEMORY_BASIC_INFORMATION` x86-64 layout, safe user-copy, host tests pass; `VIRTUALQUERY.EXE` is included in the generated launcher disk; supplied QEMU exit 0
- [x] Bounded KERNEL32 `VirtualProtect` at syscall 79; page-aligned range, tracked-page validation, W^X and unsupported-protection rejection, whole-page region split/merge with capacity pre-check, rollback on output/metadata failure, and host tests pass; supplied QEMU VPROTECT exit 0
- [x] Bounded KERNEL32 `TerminateProcess` for the current-process pseudo-handle only; `TERMTEST.EXE` passed the supplied QEMU run with exit code 0. Other process handles and cross-process termination remain unsupported.
- [x] Opt-in read-only target runtime metadata inventory (nine focused Python host tests passed; no new guest API)
- [x] Repair PE loader host harness for tracked regions; focused host tests and freestanding process/syscall object compilation pass against full source handoff
- [x] Bounded fixed-C-locale `MSVCRT.dll!isspace` leaf (host layout/binding, synthetic native behavior, STRTEST-only determinism and disk integration pass)
- [x] Updated STRTEST full fixture reproducibility and QEMU acceptance (supplied Ubuntu log, exit 0)
- [ ] Optional Unicorn repeat for updated STRTEST
- [x] Fail-closed PE32+ static TLS directory preflight, with malformed envelope rejection, no child launch or leaked file pages (host tests, freestanding objects and full fixture reproducibility pass)
- [x] TLSREJ.EXE negative QEMU acceptance; existing dynamic TLS/CRT regression in QEMU (supplied serial log, intended rejection and shell recovery)
- [x] Bounded inner static TLS metadata validation (template, zero-fill, writable index, executable file-backed callbacks and bounded termination; host verified; no static TLS execution)
- [x] Six bounded MSVCRT C-locale exports and `_initterm` callback dispatch (host binding/native synthetic tests, PE/VFS integration, freestanding compilation)
- [x] LOCTEST.EXE QEMU acceptance and full fixture reproducibility repeat (supplied Ubuntu log; exit 0, boot errors/warnings 0)
- [x] Correct consolidated WinAPI host-test DLL-name buffer overflow (fortified host rerun passes; Ubuntu repeat pending)
- [ ] Optional Unicorn execution of LOCTEST.EXE
- [x] Opt-in QEMU q35 UTC RTC and bounded `GetSystemTimeAsFileTime` (host calendar/snapshot/user-copy contract, stub layout, disk integration and freestanding objects verified)
- [x] CLOCKTST.EXE QEMU acceptance and full fixture reproducibility repeat (supplied serial/Ubuntu log; exit zero and UTC sample decoded)
- [ ] Independent simultaneous host UTC comparison; physical-hardware UTC clock remains unsupported
- [x] Initial-thread MSVCRT startup argv, private errno/DOS errno, and four CRT data exports (host, native synthetic, loader W^X and disk integration verified)
- [x] CRTTEST.EXE first QEMU acceptance (supplied log: startup argv/process-local state success, exit zero)
- [ ] Repeat CRTTEST launch and full B2 fixture reproducibility repeat
- [x] Bounded MSVCRT unbuffered console output subset (`__iob_func`, `_fileno`, `_write`, `fputc`/`putc`, `fputs`, `fwrite`, `fflush`); host/disk/reproducibility checks and supplied COUTTEST QEMU run pass
- [ ] Broader CRT streams, formatted output/input, writable files and shutdown remain unsupported
- [x] Fixed-base initial-thread static TLS allocation, index/vector, minimal TEB, GS context and RX process-attach trampoline (host mapping/metadata/region tests, freestanding compilation and TLSINIT guest exit zero)
- [x] TLSINIT.EXE initial guest acceptance (supplied serial log, exit zero)
- [ ] TLSINIT.EXE repeat launch and oversized TLSREJ rejection on Patch A or later
- [ ] Relocated static TLS, full PEB/TEB, thread attach/detach and process-detach callbacks
- [ ] AMD64 SEH/unwind, CRT startup and target-specific acceptance in QEMU
- [ ] Broader user-space Windows runtime (file writes, async I/O, threads, and additional Win32 APIs)
- GUI subsystem and window/message APIs
- Dynamic linking and broader Win32 compatibility

- [x] C10 target import audit and existing CRT file-stream dynamic resolver parity (host checks; 97/145 static and dynamic matches)
- [x] Phase 17-A.14/A.15 bounded CRT ext page (`crt_ext_stubs.S`, 34 MSVCRT exports), `EXTTEST.EXE` (4096 bytes), cross-platform host tests, and aggregate `make test` wiring (host verified on Windows MSYS2)
- [x] Phase 17-A.16 exact `baap programming.exe` import matrix reconciliation (116/145 static and dynamic matches, 0 mismatches; 29 unresolved documented in `docs/PHASE17_COMPLETION_REPORT.md`)
- [ ] Linux full `make test`, UEFI image build, and QEMU guest acceptance (`FILETEST.EXE`, `EXTTEST.EXE`, and regression fixtures)
- [ ] Remaining 29 target import entries (Phase 18 threads/context/SEH/unwind, Phase 19 DLL/CRT internals, 6 deferred CRT time/wide-stream APIs)

## Phase 18 — Windows x64 process runtime (in progress on `phase18-completion`)
- [x] Bounded PEB64/TEB64 (`+0xA000`/`+0xB000`, `GS_BASE` for all PE processes), `phase18_stubs.S` (`+0x9000`, 4096 bytes, zero relocations)
- [x] User threads, typed thread handles (`0x200..0x207`), `_beginthreadex`/`_endthreadex`, suspend/resume, priority, `Get/SetThreadContext`, `RtlCaptureContext`, recursive CRT `_lock`/`_unlock` (syscalls 88–97)
- [x] Bounded AMD64 `.pdata`/`.xdata` unwind (`RtlLookupFunctionEntry`, `RtlAddFunctionTable`, `RtlVirtualUnwind`, syscalls 98, 100, 101; 99 reserved) and ring-3 SEH/control flow (`RaiseException`, `RtlUnwindEx`, `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `__C_specific_handler`, `_setjmp`, `longjmp`, `signal`)
- [x] `P18TEST.EXE` (4096 bytes, 15 imports), `tests/phase18_runtime_host_test.cpp`, exact target import matrix **137/145 (94.5%)**, `KERNEL32.dll` **59/59** (0 mismatches)
- [ ] Linux full `make test`, UEFI packaging, and QEMU guest acceptance (`hrun p18test.exe` + Phase 17 regressions)
- [ ] Remaining 8 non-Phase-18 `msvcrt.dll` imports (`__dllonexit`, `__pioinfo`, `_ftime`, `strftime`, `wcsftime`, `getwc`, `putwc`, `ungetwc`) — addressed in Phase 19

## Phase 19 — Dynamic DLL loader, system libraries & advanced CRT (in progress on `phase19-completion`)
- [x] Remaining 8 `baap programming.exe` imports (`__dllonexit`, `__pioinfo` RW data export, `_ftime`, `strftime`, `wcsftime`, `getwc`, `putwc`, `ungetwc`); target matrix **145/145 (100.0%, static == dynamic)**
- [x] `phase19_stubs.S` (`+0xC000` RX, 4096 bytes, zero relocations) + RW data page (`+0xD000`: `__pioinfo`, `ioinfo[16]`, wide pushback, `PEB_LDR_DATA64`); `PE_CRT_PAGES=8`, `PE_TLS_PAGES=2`
- [x] `pe64` DLL inspection + Export Directory (named, ordinal, forwarder) + process-local module manager & dynamic PE32+ DLL loader (`LoadLibrary*`, `FreeLibrary`, `GetModuleHandleEx*`, `DisableThreadLibraryCalls`, unified `GetProcAddress` + API-set mapping, ring-3 `DllMain`/TLS callbacks)
- [x] Bounded RW/RO file mapping (`CreateFileMapping*`, `OpenFileMapping*`, `MapViewOfFile[Ex]`, `UnmapViewOfFile`, `FlushViewOfFile`), truthful sync-only overlapped helpers (`GetOverlappedResult`, `CancelIo[Ex]`), bounded process-local registry (`RegOpenKeyExA`, `RegCreateKeyExA`, `RegQueryValueExA`, `RegSetValueExA`, `RegDeleteValueA`, `RegCloseKey`, `RegEnumKeyExA`, `RegEnumValueA`)
- [x] `P19TEST.EXE` (4096 bytes, 18 imports, 3 DLLs), `tests/phase19_runtime_host_test.cpp`, `kernel/process/PHASE19_COMPAT.md`
- [x] Reduced kernel `.bss` below `0x400000` (`scheduler.cpp` privilege stack 64→32 KiB, `process.cpp` transient DLL pages; `span = 0x296260`) and added exact `VFS::FileLoadResult` + layout diagnostics in `pe_loader.cpp` so non-relocatable `BAAP.EXE` (`0x400000`, `0xFF000`) loads cleanly
- [x] Bounded process-local named mutexes (`CreateMutexA` with `lpName`, `ERROR_ALREADY_EXISTS = 183`), low-window eager RW+NX heap (`0x04000000..0x18000000`) for `< 4 GiB` PE32+ images, wall-clock PIT-bounded AHCI DMA polling (`DMA_WAIT_TICKS = 500`), and `DuplicateHandle(-1, -2, ...)` + `GET_THREAD_PRIORITY` (`119`); Windows MSYS2 `make -k test` **53/53 passed**
- [x] Unmodified `BAAP.EXE` (`baap programming.exe`) Level 5 functional execution in QEMU (2026-12-21): printed `PRESS S TO START E TO EXIT:`, accepted `S`/`44`/`E` keyboard input, rendered all 44 rows of the inverted `*` triangle, looped back to the prompt, and exited cleanly with `0x0000000000000000` (`PIT timer interrupt self-test passed`, `0x8` ticks; `Boot errors = 0x1` solely from external `BAAP.EXE` in root listing)
- [x] Removed temporary `Exit(3)` backtrace diagnostic from `kernel/syscall/syscall.cpp`
- [x] Clean-disk QEMU boot (post-cleanup, 2026-12-21): `FAT32/VFS root listing self-test passed.`, `Low-base (0x500000) PE32+ launch self-test passed.`, `PIT timer interrupt self-test passed.` (`0x7` ticks), **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**
- [ ] Final closure checks: repeat `hrun baap.exe` twice in one QEMU session (Level 6), run `hrun atomtest.exe` / `hrun p19test.exe` / `hrun p18test.exe` on clean disk, and run final Linux `make BUILD=/tmp/heartos-phase19-fix test`
