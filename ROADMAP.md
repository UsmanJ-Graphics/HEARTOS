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

## Phase 20 — Windows GUI subsystem, USER32, GDI32 & window manager (in progress on `phase20-completion`)
- [x] Deterministic PE metadata normalization implemented: fixture normalizer zeros COFF timestamp and PE32+ checksum while preserving the existing writable/non-executable IAT rule; synthetic idempotence and W^X regression tests pass.
- [x] Independently rebuilt all 11 fixtures and ran `make test-reproducible-fixtures` (2026-12-22 MSYS2 MinGW-w64): all fixtures byte-identical with timestamp/checksum zero, including launcher ELF/PE and GPT/FAT32 image.
- [ ] Full Linux `make test` and QEMU guest acceptance of all 11 fixtures, including interactive `P20TEST.EXE` and `WINPAD.EXE`.
- [x] Bounded Win64 GUI ABI (`win64_gui_abi.hpp`), 5×7 ASCII bitmap font (`win64_gui_font.cpp`), lazy-allocated window manager/GDI32/compositor/input/clipboard engine (`win64_gui.cpp`, 0 pages for console apps, reclaimed on exit)
- [x] Generated RX stub pages (`phase20_user32_stubs.S` at `+0xE000`, `phase20_gdi32_stubs.S` at `+0xF000`, exact 4096 + 4096 bytes, 0 relocations); `PE_CRT_PAGES=10`, ring-3-only `WndProc` dispatch
- [x] Syscalls `120..123` (`GUI_USER32`, `GUI_GDI32`, `GUI_PRESENT`, `GUI_POLL_INPUT`; syscall `99` unassigned) and kernel `HostHooks` wiring in `process.cpp`
- [x] **85 `USER32.dll` + 32 `GDI32.dll` exports** with static/dynamic parity and strict owning-module checks; bounded stock `LoadCursorA/W`/`LoadIconA/W`, `SendNotifyMessageA/W` alias, `Get/SetWindowLongA/W` aliases, and `DestroyWindow` synchronous ring-3 `WM_DESTROY` delivery; `tests/phase20_gui_host_test.cpp` passes (0 page leaks)
- [x] 11 MinGW-w64 GUI fixtures under `tests/win64_gui_app/` with `scripts/build_phase20_fixtures.py`: `P20TEST.EXE` (19,350 bytes, 41/41 imports), `WINTST.EXE` (33), `MSGTEST.EXE` (17), `INPUTGUI.EXE` (33), `GDITEST.EXE` (43), `TEXTGUI.EXE` (34), `CTRLTEST.EXE` (26), `DLGTEST.EXE` (23), `CLIPTEST.EXE` (7), `MULTIWIN.EXE` (24), `WINPAD.EXE` (20) - all compile with `-Werror` and resolve 301/301 imports
- [x] Host regression suite (2026-12-21): `phase20_gui_host_test`, `winapi_compat_host_test`, `pe_loader_host_test`, `pe64_host_test`, `generate_phase20_pe64.py --check` (8192 bytes), fixture build/import check, and freestanding kernel compiles all pass
- [x] Clean-disk Phase 20 UEFI QEMU boot verified (2026-12-21): `kernel.elf` `504,728` bytes, `span = 0x2A2740` (374 KiB below `0x400000`), `PIT` (`0x8` ticks), `AHCI MSI`, `FAT32/VFS root listing`, `Low-base (0x500000)`, **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**
- [x] Launcher-disk integration implemented: all 11 GUI fixtures are appended after P19 in the FAT32 data-cluster map, included in the extended root directory, and wired into `prepare-ahci-launcher-disk`/`run-uefi`; reproducibility and host disk tests now verify names, streamed PE images, and imports. Actual execution of this integration remains pending in the current environment.
- [ ] Guest QEMU run of the 9 auto-exit fixtures (`WINTST`..`MULTIWIN`, expected exit code 0) and interactive acceptance of `P20TEST.EXE`/`WINPAD.EXE` (visible GOP rendering, keyboard/mouse controls, `MessageBoxA`, titlebar drag, close/reopen) plus Linux `make test`

### Phase 20.5 — HDesktop / Win64 GUI integration (in progress)

- [x] Audit existing PS/2 mouse, GUI input polling, HDesktop browser, Win64 compositor, and root-listing self-test paths.
- [x] HDesktop `.EXE` activation now calls the existing RUN_PROGRAM syscall; ValveManager approval and the existing PE loader remain authoritative. Directory is refreshed after return.
- [x] Correct PS/2 upward-positive Y delta conversion for Win64 top-left GUI coordinates; host event simulation follows the hardware convention.
- [x] Make the 45-entry Phase 20 launcher directory an explicit normal root-listing self-test option, with optional persisted config support.
- [ ] Verify complete host regression, launcher-disk reproducibility, and freestanding UEFI build.
- [ ] QEMU acceptance: real PS/2 mouse movement/clicks, all eleven Phase 20 applications, HDesktop EXE launch/return, multi-window focus/drag/close.
- [x] Correct compositor mouse capture: route left/right releases to the original press target outside window bounds; preserve button state and child-client coordinate mapping. Host regression covers outside release recovery and WM_MOUSEMOVE.
- [x] Synchronize the Win64 compositor pointer with native `GUI_SET_POINTER`, flush stale GUI-ring events when a new Win64 GUI session starts, and drain HDesktop events accumulated during synchronous child execution. Host regression covers desktop pointer handoff, stale-event discard/button reset, click down/up routing at the handed-off position, and post-flush movement (`test-phase20-gui` PASS).
- [ ] Integrate native HDesktop surfaces and Win64 application windows into one compositor/taskbar. Current RUN_PROGRAM launch is synchronous; HDesktop resumes after the application exits and is not a concurrent desktop task manager.

Phase 20.5 is **INCOMPLETE** until the pending full build and actual guest acceptance checks pass. The 2026-12-22 host-side mouse capture and desktop-launch input handoff corrections pass the listed GUI/loader host tests and freestanding object compilation, but QEMU interaction remains pending. Host GUI tests do not establish physical/QEMU mouse delivery.

- [x] **2026-12-22: fix Win64 GUI syscall input-wait deadlock.** The `int 0x80` DPL-3 gate is an interrupt gate (`0xEE`), which clears IF. `GetMessage` previously called a timed `poll_input(10)` loop that waited for PIT ticks which cannot advance while still inside the syscall. `poll_input` is now one bounded non-blocking pass; `GetMessage` pumps once and returns `WM_NULL` if empty, allowing the user-mode loop to re-enter with interrupts enabled. `MSGBOX_CHECK` also uses non-blocking polling. Regression verifies empty-queue return with a frozen tick source and delivery of a subsequent fresh mouse-button event.
- [ ] QEMU acceptance of the above fix remains pending. `make uefi` is blocked in this archive because `boot/HeartBoot/uefi/x86_64/Makefile` is absent; QEMU is not installed. `test-reproducible-fixtures` is blocked because MinGW-w64 is absent. The desktop still launches through synchronous RUN_PROGRAM, so concurrent native HDesktop interaction while a child runs is not implemented.


### Phase 20.6 — Win64 multiline EDIT rendering
- [x] Fix `ES_MULTILINE` built-in edit text to be top-aligned rather than vertically centred; place the caret on the final line.
- [x] Accept Enter as a newline in multiline edit controls and cover line placement/newline insertion in the Phase 20 GUI host regression.
- [x] **2026-12-27:** Fix `INPUTGUI.EXE` live-mouse fragility (`g_saw_exact_pos` records synthetic `(123, 77)` rather than requiring no real PS/2 mouse packet overwrite `g_last_x`/`g_last_y`). Note: `inputgui.c` self-posts all 9 synthetic messages via `PostMessageA`; it does not require physical input. Rebuilt fixtures remain byte-reproducible (`INPUTGUI.EXE` = 16,993 bytes, 33/33 imports).
- [ ] QEMU acceptance of WinPad typing, caret placement, Copy/Clear/Close, window dragging/repaint, and all fixture behavior remains pending (Ubuntu VM powered off / password unavailable in overnight session; Windows lacks QEMU/OVMF/GNU-EFI/ELF64 `ld`).


## Phase 20.6 — GUI compositor follow-up

- [x] **2026-12-27:** Replace the static 4 MiB `gui_background[1280 * 800]` `.bss` array in `kernel/drivers/vga.cpp` with lazily allocated physical 4 KiB pages (max 1,000 pages, 64-page free reserve, OOM rollback, `VGA::gui_release_background()`). `vga.o` `.bss` dropped from `4,227,904` bytes (`0x408340`) to `139,904` bytes (`0x22280`), preserving the `< 0x400000` kernel footprint invariant (`kernel.elf` `LOAD` ends at `0x3A5900`, `span = 0x2A5900`, ~362 KiB headroom).
- [x] **2026-12-27:** Fix taskbar button text rendering (`ty = 0` per row with background fill), optimize taskbar fill loop, stop swallowing bottom-24px left clicks when no window is minimized, wire `release_background()` / reset `g_gui_background_captured`, draw 4-sided `EDIT` borders, and clear `CTRL_STATIC` backgrounds using the resolved parent brush (`parent.hbr_bg`) so live-updating labels never overlap stale glyphs.
- [x] **2026-12-27:** Full Linux `make -k test` in Ubuntu 25.04 (`117 PASS`, `0 FAIL`, `0` errors) plus `make uefi` (`BOOTX64.EFI` = 66,314 bytes; `kernel.elf` = 510,144 bytes after `CTRL_STATIC` fix) and headless QEMU+OVMF verification:
  - Clean UEFI boot: GOP `1280x800`, `FAT32/VFS root listing`, `Low-base (0x500000)`, `PIT` (`0x7` ticks), `AHCI MSI`, **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**.
  - All **9/9 auto-exit Phase 20 GUI fixtures** + `LOWBASE.EXE` exited `0x0000000000000000` (`WINTST`, `MSGTEST`, `INPUTGUI`, `GDITEST`, `TEXTGUI`, `CTRLTEST`, `DLGTEST`, `CLIPTEST`, `MULTIWIN`, `LOWBASE`).
  - Interactive `WINPAD.EXE` verified via QEMU screenshots: top-aligned multiline text, `Enter` + typing, crisp 4-sided `EDIT` border, crisp non-overlapping `Characters: 49`, titlebar drag with clean background restore, minimize to legible `HeartOS WinPad` taskbar button, click-to-restore, close button exit `0x0`.
  - Interactive `P20TEST.EXE` verified via QEMU screenshots: GDI32 shapes/BitBlt, crisp non-overlapping `Tick: even`, `Greet` modal `MessageBoxA` + `Enter` dismiss, `Close` button exit `0x0`.
  - `Hdesktop` rendered cleanly and returned to HeartShell on `Esc`.
  - Guest physical page leak check (`mem`): `0x1C6C7` (`116,423` pages) before and after all runs (**0 leaked pages**).
- [ ] Remaining interactive checks not yet automated in QEMU: overlapping dual-window mouse drag/z-order swap in a live interactive app and launching an `.EXE` directly from `Hdesktop`'s Files browser (vs. `Hrun`). `WINTST.EXE` remains an intentional auto-exit fixture used to validate timer/window teardown.
