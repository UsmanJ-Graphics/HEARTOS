# HeartOS Phase 20 — Windows GUI Subsystem (`USER32.dll`, `GDI32.dll`, Window Manager)

Status: **Implemented & host-verified; pending interactive Ubuntu/QEMU visual verification** (do not mark complete until `P20TEST.EXE` is interactively verified on the GOP display).

## Architecture Summary

HeartOS Phase 20 adds a bounded, process-isolated Windows x64 GUI compatibility subsystem backed by the existing GOP row-blit path (`VGA::gui_blit_row`), PS/2 keyboard (`Keyboard::read_key`), and PS/2 mouse (`Mouse::read_event`).

- **No raw framebuffer exposure:** ring-3 code never receives framebuffer mappings or kernel pointers.
- **No kernel-mode GUI callbacks:** all `WndProc` invocations happen strictly in ring 3 inside the `USER32.dll` RX stub page (`CreateWindowExA/W`, `DispatchMessageA/W`, `SendMessageA/W`).
- **Lazy allocation:** console processes allocate **0 GUI pages**. Each active GUI process lazily allocates 5 physical 4 KiB metadata pages (`MetaPage`, `WindowsPage`, `MessagesPage`, `GdiPage`, `SurfacesPage`) plus non-contiguous 4 KiB pages for client/bitmap surfaces, all reclaimed in `Process::Win64::Gui::cleanup_process()` on process exit.
- **Security preserved:** W^X, NX, ring-3 isolation, `is_low_user_range_safe`, ValveManager, and `HEARTOS_QEMU_UTC_RTC` remain unchanged. Syscall `99` (`0x63`) remains unassigned.

## Virtual Address Map Additions

| Offset from `stub_base` | Size | Perms | Purpose |
| --- | --- | --- | --- |
| `+0x0000..+0xDFFF` | 56 KiB | (unchanged) | Phase 17/18/19 stub, state, PEB, TEB, and data pages |
| `+0xE000` | 4 KiB | RX | `USER32.dll` Win64-ABI ring-3 stub page (syscall 120/121) |
| `+0xF000` | 4 KiB | RX | `GDI32.dll` Win64-ABI ring-3 stub page (syscall 121) |
| `+0x10000`, `+0x11000` | 8 KiB | RW / RX | Static TLS template & callback trampoline (shifted cleanly; `PE_CRT_PAGES = 10`) |

## New Syscalls

- `120` (`HEARTOS_SYSCALL_GUI_USER32`): `USER32.dll` dispatch (`U32_*` opcodes 1..52, including bounded stock `U32_LOAD_CURSOR = 51` and `U32_LOAD_ICON = 52`).
- `121` (`HEARTOS_SYSCALL_GUI_GDI32`): `GDI32.dll` dispatch (`G32_*` opcodes 1..31).
- `122` (`HEARTOS_SYSCALL_GUI_PRESENT`): composite visible windows and pointer to the GOP framebuffer (max `HEARTOS_GUI_MAX_BLIT_ROW_PIXELS = 512` pixels per blit).
- `123` (`HEARTOS_SYSCALL_GUI_POLL_INPUT`): drain PS/2 keyboard and mouse queues, route input to focused/hit-tested window or control, and fire due timers.

## Exported Compatibility Surface

Static PE IAT resolution (`WinAPI::resolve_import`) and dynamic `GetProcAddress` (`WinAPI::resolve_export`) share the exact same dispatch tables and enforce strict owning-module checks (cross-module and ordinal imports fail closed).

- **`USER32.dll` (85 exports):** `RegisterClassA/W`, `RegisterClassExA/W`, `UnregisterClassA/W`, `CreateWindowExA/W`, `DestroyWindow`, `IsWindow`, `ShowWindow`, `UpdateWindow`, `MoveWindow`, `SetWindowPos`, `GetWindowRect`, `GetClientRect`, `GetWindowTextA/W`, `SetWindowTextA/W`, `GetParent`, `SetParent`, `EnableWindow`, `IsWindowEnabled`, `IsWindowVisible`, `GetMessageA/W`, `PeekMessageA/W`, `PostMessageA/W`, `PostQuitMessage`, `DefWindowProcA/W`, `DispatchMessageA/W`, `SendMessageA/W`, `TranslateMessage`, `RegisterWindowMessageA/W`, `SetFocus`, `GetFocus`, `SetCapture`, `ReleaseCapture`, `GetCapture`, `SetActiveWindow`, `GetActiveWindow`, `GetForegroundWindow`, `GetKeyState`, `GetAsyncKeyState`, `GetSystemMetrics`, `InvalidateRect`, `OpenClipboard`, `CloseClipboard`, `EmptyClipboard`, `SetClipboardData`, `GetClipboardData`, `IsClipboardFormatAvailable`, `SetTimer`, `KillTimer`, `SetWindowLongPtrA/W`, `GetWindowLongPtrA/W`, `SetWindowLongA/W`, `GetWindowLongA/W`, `GetDlgItem`, `MessageBoxA/W`, `GetDC`, `ReleaseDC`, `BeginPaint`, `EndPaint`, `FillRect`, `DrawTextA/W`, `LoadCursorA/W`, `LoadIconA/W`, `SendNotifyMessageA/W`.
- **`GDI32.dll` (32 exports):** `CreateCompatibleDC`, `DeleteDC`, `CreateCompatibleBitmap`, `CreateSolidBrush`, `CreatePen`, `CreateFontA/W`, `CreateFontIndirectA/W`, `SelectObject`, `DeleteObject`, `GetStockObject`, `MoveToEx`, `LineTo`, `Rectangle`, `Ellipse`, `SetPixel`, `GetPixel`, `BitBlt`, `StretchBlt`, `PatBlt`, `SetBkMode`, `SetTextColor`, `SetBkColor`, `TextOutA/W`, `GetTextMetricsA/W`, `GetTextExtentPoint32A/W`, `CreateDCA/W`.

## Resource Bounds

- `MAX_GUI_CLASSES = 16`, `MAX_GUI_WINDOWS = 16` per process, `MAX_DESKTOP_WINDOWS = 16`, `MAX_GUI_MESSAGES = 64` per process, `MAX_GUI_TIMERS = 8`, `MAX_GUI_REGISTERED_MSGS = 16`.
- `MAX_GUI_DCS = 16`, `MAX_GUI_OBJECTS = 64`, `MAX_SURFACE_WIDTH = 640`, `MAX_SURFACE_HEIGHT = 480`, `MAX_SURFACE_PAGES = 300`, `MAX_CLIPBOARD_BYTES = 1024`.
- Built-in 5×7 ASCII bitmap font (`0x20..0x7E`, 6×8 cell) in `kernel/process/win64_gui_font.cpp`.
- Built-in controls: `BUTTON` (`BN_CLICKED`), `EDIT` (typing, backspace, caret, `EN_CHANGE`), `STATIC`.
- `DestroyWindow` delivers `WM_DESTROY` synchronously to the top-level ring-3 `WndProc` before removing the window, and `DefWindowProcA/W(WM_CLOSE)` routes through that same path, so `PostQuitMessage` from `WM_DESTROY` exits the message loop cleanly.

## Files Added / Updated

- **New:** `kernel/process/win64_gui_abi.hpp`, `kernel/process/win64_gui.hpp`, `kernel/process/win64_gui.cpp`, `kernel/process/win64_gui_font.cpp`, `kernel/process/phase20_stubs.hpp`, `scripts/phase20_user32_stubs.S`, `scripts/phase20_gdi32_stubs.S`, `scripts/generate_phase20_pe64.py`, `scripts/build_phase20_fixtures.py`, `tests/phase20_gui_host_test.cpp`, `tests/win64_gui_app/p20_fixture.h`, and the 11 independently compiled GUI fixtures under `tests/win64_gui_app/` (`p20test.c`, `wintst.c`, `msgtest.c`, `inputgui.c`, `gditest.c`, `textgui.c`, `ctrltest.c`, `dlgtest.c`, `cliptest.c`, `multiwin.c`, `winpad.c`).
- **Updated:** `include/heartos_syscall.h`, `kernel/syscall/syscall.hpp`, `kernel/syscall/syscall.cpp`, `kernel/process/winapi_compat.hpp`, `kernel/process/winapi_compat.cpp`, `kernel/process/pe_loader.cpp`, `kernel/process/process.cpp`, `tests/pe_loader_host_test.cpp`, `Makefile`.

## Fixture Matrix

All fixtures are compiled with MinGW-w64 (`-O2 -Wall -Wextra -Werror -mwindows -nostdlib -fno-builtin -Wl,--entry=WinMain`, linking only `kernel32`, `user32`, `gdi32`) and every named import is verified through the production resolver (`scripts/heartos_import_checker.cpp`).

| Fixture | Coverage | Imports | Auto-exit |
| --- | --- | --- | --- |
| `P20TEST.EXE` | Interactive demo: controls, clipboard, MessageBox, timer, GDI painting | 41/41 | Manual |
| `WINTST.EXE` | Class/window lifecycle, show/enable/move/setpos, rects, A/W text, long pointers, cursor/icon handles | 33/33 | `0` pass / `10` fail |
| `MSGTEST.EXE` | `SendMessage`, `PostMessage`, `PeekMessage`, `SendNotifyMessage`, `RegisterWindowMessageA/W`, `WM_APP`/`WM_USER` | 17/17 | `0` pass / `11` fail |
| `INPUTGUI.EXE` | Focus, capture, active/foreground, key state, metrics, queued key/mouse/wheel messages, live input panel | 33/33 | `0` pass / `12` fail |
| `GDITEST.EXE` | Stock objects, brushes/pens/fonts, shapes, `SetPixel`/`GetPixel`, memory DC/bitmap, `BitBlt`/`StretchBlt`/`PatBlt`, text, repaint | 43/43 | `0` pass / `13` fail |
| `TEXTGUI.EXE` | `CreateFontIndirectA/W`, 14-arg `CreateFontA`, metrics/extents A/W, colors/background modes, `DrawTextA/W`, `TextOutA/W` | 34/34 | `0` pass / `14` fail |
| `CTRLTEST.EXE` | `STATIC`/`EDIT`/`BUTTON`, `GetDlgItem`, parent/child, control text A/W, enable/visibility, focus, `WM_COMMAND` | 26/26 | `0` pass / `15` fail |
| `DLGTEST.EXE` | Popup dialog-style window, child controls, focus, `IDOK`/`IDCANCEL` command flow, modal-pattern close | 23/23 | `0` pass / `16` fail |
| `CLIPTEST.EXE` | Clipboard ownership/open/close errors, empty, `CF_TEXT`/`CF_UNICODETEXT`, availability, invalid format | 7/7 | `0` pass / `17` fail |
| `MULTIWIN.EXE` | Two top-level windows with children, active/focus switching, independent geometry/titles, recursive destroy | 24/24 | `0` pass / `18` fail |
| `WINPAD.EXE` | Interactive notepad-style app: multi-line `EDIT`, Copy/Clear/Close buttons, live char count, `WM_SIZE` layout | 20/20 | Manual |

## Known Limitations

- Single-byte ASCII 5A-7 bitmap font only (no TrueType/ClearType/DirectWrite/DPI scaling).
- `GetClipboardData(fmt)` returns the stored byte count (not a dereferenceable `HGLOBAL` pointer) when called with the 1-arg Win32 signature, because kernel pointers are never exposed to ring 3; paste-from-clipboard is therefore not exposed through that call.
- `WM_CREATE` passes `lParam = 0` instead of a full `CREATESTRUCT`.
- `MessageBoxA/W` uses a modal polling loop supporting `MB_OK`, `MB_OKCANCEL`, and `MB_YESNO`.
- `LoadCursorA/W`/`LoadIconA/W` return typed bounded stock pseudo-handles (`HCURSOR_STOCK = 0x00050001`, `HICON_STOCK = 0x00050002`); embedded icon/cursor resources are not loaded or dereferenced.
- `SendNotifyMessageA/W` aliases `PostMessageA/W`; `GetWindowLongA/W` and `SetWindowLongA/W` map to the 64-bit `Get/SetWindowLongPtr` stubs. Only `GWLP_USERDATA` (`-21`), `GWL_STYLE` (`-16`) and `GWL_WNDPROC` (`-4`) indices are supported.
- `WM_DESTROY` is delivered synchronously to the top-level ring-3 `WndProc` by `DestroyWindow`; child windows are removed recursively without individual `WM_DESTROY` notifications, and kernel-internal teardown paths (modal `MessageBox` close and process-exit cleanup) do not dispatch `WM_DESTROY`.
- `DialogBoxParamA/W`, `EndDialog`, `IsDialogMessageA/W` and `CreateWindowA/W` are not implemented (fixtures use popup windows plus `WM_COMMAND`); `LISTBOX`, `COMBOBOX` and `SCROLLBAR` controls are not built in.
- No OpenGL/WGL, Direct2D/D3D, Qt, menus, scrollbars, combo boxes, or multi-monitor support (deferred to Phase 21+).
- Window resize via mouse border-drag is not yet implemented (`MoveWindow`/`SetWindowPos` programmatic resize and titlebar drag are implemented).
- Interactive Ubuntu/QEMU execution of `P20TEST.EXE` and the other GUI fixtures has **not yet been run** (Windows host has no `qemu-system-x86_64`).

## Verification
- Deterministic fixture metadata normalization: `scripts/pe_iat_permissions.py` zeros COFF `TimeDateStamp` and PE32+ optional-header `CheckSum` after validating the import table and IAT placement. It preserves all other bytes except the IAT-containing section's `IMAGE_SCN_MEM_WRITE` bit when needed; it rejects executable IAT sections and never grants execute permission. Synthetic tests verify idempotence and byte-level preservation.
- `make test-pe-iat-permissions`: PASS (3 synthetic PE tests). `make test-phase20-generated`, `make test-phase20-gui`, `make test-pe-loader`, `make test-winapi-compat`, and `make test-reproducible-fixtures`: PASS in the 2026-12-22 local verification run.
- `make test-reproducible-fixtures` (MSYS2/MinGW-w64): PASS; all 11 Phase 20 fixtures are byte-identical across independent builds with timestamp=0/checksum=0, and launcher ELF/PE plus GPT/FAT32 image are reproducible.
- Pending in this environment: full UEFI link (local `ld` rejects the Makefile's `-z max-page-size` option), full Linux `make test`, and QEMU guest acceptance. `qemu-system-x86_64` is not available here.


- `python3 scripts/generate_phase20_pe64.py --check kernel/process/phase20_stubs.hpp`: PASS (`USER32 4096 + GDI32 4096` bytes, 0 relocations, all 8192 production bytes match the assembly sources).
- `tests/phase20_gui_host_test.cpp` (MinGW host build): PASS (`85 USER32 + 32 GDI32` parity & strict rejections, windows/controls/input/timers/MessageBox/isolation, GDI32 rasterization, compositor `400 blits`, max run `260 <= 512`, clipboard `CF_TEXT`/`CF_UNICODETEXT`, 0 page leaks).
- `tests/winapi_compat_host_test.cpp`: PASS (bounded Win64 stub layout, CRT/KERNEL32 resolution).
- `tests/pe_loader_host_test.cpp` and `tests/pe64_host_test.cpp`: PASS (`p20_u32`/`p20_g32` mapped RX at `+0xE000`/`+0xF000`, TLS shifted to `+0x10000`/`+0x11000`, transient-page cleanup).
- Freestanding kernel compile (`win64_gui.cpp`, `win64_gui_font.cpp`, `winapi_compat.cpp`, `pe_loader.cpp`, `pe64.cpp`, `process.cpp`, `syscall.cpp`, `win64_phase19.cpp` with the Makefile `CXXFLAGS` set): all EXIT 0.
- `python3 scripts/build_phase20_fixtures.py --out <dir>`: PASS, 11/11 fixtures built with `-Werror` and all imports resolved (P20TEST 41, WINTST 33, MSGTEST 17, INPUTGUI 33, GDITEST 43, TEXTGUI 34, CTRLTEST 26, DLGTEST 23, CLIPTEST 7, MULTIWIN 24, WINPAD 20).
- Clean-disk Phase 20 UEFI QEMU boot (user log, 2026-12-21): `504,728` bytes, `span = 0x2A2740` (`374 KiB` headroom below `0x400000`), `FAT32/VFS root listing`, `Low-base (0x500000)`, `PIT` (`0x8` ticks), `AHCI MSI`, `PS/2 keyboard/mouse`, `User file`/`Heart record` self-tests passed, **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**.
- MinGW-w64 `P20TEST.EXE` (`tests/win64_gui_app/p20test.c`, 19,350 bytes, `IMAGE_SUBSYSTEM_WINDOWS_GUI`): `PE64::inspect OK` (6 sections, W^X valid), **41/41 imports resolved (missing=0)**.
- Pending: guest QEMU run of all 11 fixtures (expected auto-exit codes above), interactive `P20TEST.EXE`/`WINPAD.EXE` acceptance, and Linux `make test`.


## Launcher disk integration (guest acceptance pending)

The launcher image now includes the complete Phase 20 fixture set. `make run-uefi` invokes `prepare-ahci-launcher-disk`, which builds the 11 GUI executables under `$(BUILD)/phase20-fixtures/` and appends them to the existing `heartos-launcher-test.img`. The disk generator places their actual file lengths in sequential FAT32 clusters after `P19TEST.EXE`, writes matching FAT chains and root entries, and grows the extended root directory to the required number of clusters without changing the existing GPT/FAT32 geometry or earlier fixtures. The PE files are streamed from FAT32/VFS by the PE loader; they are not constrained by the 4096-byte contiguous VFS cache-file limit.

On Linux with MinGW-w64 and QEMU/OVMF installed:

```bash
cd /media/sf_HEART_OS
make BUILD=build-x86_64-linux-gnu phase20-fixtures
make BUILD=build-x86_64-linux-gnu prepare-ahci-launcher-disk
make BUILD=build-x86_64-linux-gnu run-uefi
```

At the HeartOS shell, run `hls`; it should list `P20TEST.EXE`, `WINTST.EXE`, `MSGTEST.EXE`, `INPUTGUI.EXE`, `GDITEST.EXE`, `TEXTGUI.EXE`, `CTRLTEST.EXE`, `DLGTEST.EXE`, `CLIPTEST.EXE`, `MULTIWIN.EXE`, and `WINPAD.EXE`. Launch the nine self-checking fixtures with `hrun wintst.exe`, `hrun msgtest.exe`, `hrun inputgui.exe`, `hrun gditest.exe`, `hrun textgui.exe`, `hrun ctrltest.exe`, `hrun dlgtest.exe`, `hrun cliptest.exe`, and `hrun multiwin.exe`; verify their documented self-check result and expected exit codes. Launch `hrun p20test.exe` and `hrun winpad.exe` for interactive rendering/input checks; verify window painting, keyboard/mouse interaction, dialogs, close/reopen, and process cleanup. The `make test-elf64-disk` host fixture verifies all 11 FAT32 streams and their imports; `make test-reproducible-fixtures` verifies deterministic fixture and image generation.

**Evidence boundary:** the earlier user QEMU log predates this integration and only lists through `P19TEST.EXE`. No guest `hls` output or GUI application execution has yet been observed with the newly generated disk. Phase 20 remains incomplete until the above guest checks are performed.

## Phase 20.5 integration increment (partial; guest acceptance pending)

The uploaded source snapshot already contained an HDesktop FAT32 browser and a separate Win64 GUI compositor. The browser's `open_selected()` handled directories and TXT previews only. It now recognizes `.EXE` case-insensitively and invokes `HEARTOS_SYSCALL_RUN_PROGRAM` with an empty argument string. The syscall retains its existing bounded user-copy checks, ValveManager launch confirmation, PE64 loader and process protections. After the synchronous application returns, HDesktop refreshes the current directory and displays a bounded result message. This is deliberately not advertised as asynchronous/background launching: the desktop resumes after the application exits.

The browser's entry-pointer array is now bounded to 64 entries; the 2048-byte directory result buffer remains unchanged and is still the maximum listing payload. The Win64 GUI pointer Y coordinate now converts PS/2 positive-up deltas to top-left-origin screen coordinates. The host mouse fixture now emits deltas using the PS/2 convention. The boot root-listing self-test now includes the exact 45-entry Phase 20 launcher directory as a normal expected option, retaining optional trailing `HSHELL.CFG` handling.

Host evidence from this increment: generated Phase 20 stubs check passed; Phase 20 GUI host suite passed, including synthetic mouse button, drag, control and compositor checks. The PE loader compile/test command was attempted but terminated before a result; full `make test`, reproducibility, freestanding UEFI build, and QEMU guest testing were not completed in this environment. QEMU, NASM and MinGW-w64 are unavailable here. In particular, actual PS/2 IRQ12 movement, mouse click delivery, launching from HDesktop, and return-to-desktop behavior remain **UNVERIFIED**. A shared native/Win64 desktop compositor, taskbar, asynchronous application lifecycle, and concurrent native desktop interaction remain future work.


## Mouse routing correction (2026-12-22; guest acceptance pending)

The PS/2 driver has two independent bounded event rings: the shell/HDesktop syscall reader and the Win64 GUI pump (`Mouse::read_gui_event`). The Win64 pump is installed through `Process::initialize()`, so this snapshot does not support the earlier hypothesis that HDesktop and Win64 destructively consume one shared queue. The reproduced code-path defect was in compositor routing: releases were re-hit-tested at the pointer's release location, dropping releases outside the original target; child mouse movement also used incomplete coordinates.

The compositor now captures the target of left/right presses until their matching release, delivers release to that original target even when the pointer leaves the window, and only emits `BN_CLICKED` when a child button is released inside its bounds. A child control's mouse-move coordinates are converted from screen space through the parent client origin and child offset. Capture is cleared on process cleanup/reset. The existing PS/2 decoder and independent queues are unchanged.

Host evidence on the 2026-12-22 uploaded source snapshot: Phase 20 GUI tests (including outside-release recovery and WM_MOUSEMOVE assertions), generated-stub check, WinAPI compatibility, PE loader, and PE64 host tests passed. Freestanding object compilation for `win64_gui.cpp`, `process.cpp`, and `mouse.cpp` passed. Full UEFI build was blocked because the uploaded ZIP lacks `boot/HeartBoot/uefi/x86_64/Makefile`; QEMU/NASM/MinGW-w64 were unavailable. Therefore actual QEMU mouse movement, left/right clicks, dragging, edit interaction, and `hrun` versus HDesktop-launched WINPAD acceptance remain **PENDING**. Host tests do not establish guest hardware interaction.

## Deterministic PE fixture verification (2026-12-22)

`make test-reproducible-fixtures` passes with the local MinGW-w64 toolchain. Both independent builds of all 11 fixtures produce identical bytes with zero COFF timestamps and PE checksums, and the launcher ELF/PE plus GPT/FAT32 image are reproducible. `test-pe-iat-permissions`, `test-pe-loader`, and `test-winapi-compat` also pass. Phase 20 completion still requires the pending QEMU guest acceptance and full Linux `make test` runs.

## Desktop-launched GUI input handoff correction (2026-12-22; QEMU pending)

While HDesktop is active it reads only the desktop ring, whereas Win64 GUI pumps read `Mouse::read_gui_event`. Two defects remained for launching a Windows GUI application from HDesktop:

- `GUI_SET_POINTER` updated the VGA cursor but not the Win64 compositor's private `g_mouse_x/g_mouse_y/g_mouse_buttons`, so a new application could start with a stale absolute pointer.
- Events accumulated in the GUI ring while HDesktop owned the screen (and any residual GUI-ring events from the previous GUI session) could be consumed by the first window-message poll of the newly launched application.

The correction connects the handoff without merging the rings or changing PS/2 decoding:
- Successful `GUI_SET_POINTER` syscalls call `Process::Win64::Gui::set_pointer_position()` to mirror clamped desktop cursor coordinates/buttons into the compositor.
- `Mouse::flush_gui_events()` resets the GUI ring under an IRQ-safe critical section. It is exposed through `HostHooks::flush_mouse_events` and invoked when a Win64 GUI slot is created with no visible windows; stale button state is cleared at the same point.
- HDesktop `open_selected()` reports when a synchronous application was launched (return action 3), absorbs the net movement/button events that accumulated on its own ring while the child ran, calls `HeartGui_set_pointer`, and updates its local button state so the launch click and child-era input are not replayed.

Host regression coverage in `tests/phase20_gui_host_test.cpp` simulates desktop pointer handoff, queued stale GUI events, first-slot cleanup, click down/up at the handed-off coordinate, and movement after flush. `make test-phase20-gui` passes with zero page leaks. Freestanding compilation of the changed kernel/desktop objects passes; actual QEMU interaction remains pending because QEMU is not installed in this environment. This remains a synchronous launch: HDesktop returns after the child exits.

## Win64 GetMessage input freeze correction (2026-12-22; guest acceptance pending)

The latest archive showed why earlier pointer synchronization and capture fixes were insufficient. The syscall gate at vector `0x80` is installed as an interrupt gate with attributes `0xEE`; x86 clears IF on entry. The Win64 `U32_GET_MESSAGE` path repeatedly called `poll_input(10)`, while `poll_input` busy-waited for `get_ticks()` to advance. PIT interrupts cannot advance the tick counter while this syscall is executing with IF clear, so an application that reached an empty message queue could remain trapped in the kernel and stop consuming all later mouse/keyboard input. The MessageBox check path used the same timed poll and had the same risk.

The correction keeps the interrupt gate and makes input pumping non-blocking: `poll_input()` processes one bounded batch of keyboard/mouse events and due timers, then returns. `GetMessage` checks the queue, pumps one batch, checks again, and returns `WM_NULL` if there is still no message. The app's user-mode loop retries in a new syscall, allowing interrupts between calls. `MSGBOX_CHECK` uses `poll_input(0)`. No interrupts are enabled from inside syscall dispatch.

A host regression holds the simulated tick count fixed, checks that an empty `GetMessage` returns `WM_NULL`, then injects a new left-button transition and verifies that the next `GetMessage` returns `WM_LBUTTONDOWN`. Existing host coverage continues to check child-control focus, mouse movement, button capture/release outside the target, and desktop pointer handoff. This proves the host-side polling contract only; it cannot prove that real QEMU PS/2 IRQ12 events arrive.

Observed host results on this archive: `test-phase20-gui`, `test-winapi-compat`, `test-pe-loader`, `test-pe64`, `test-filesystem`, and `test-fat32-copy` passed. Freestanding compilation of `win64_gui.cpp`, `process.cpp`, and `mouse.cpp` passed. `test-reproducible-fixtures` could not run because MinGW-w64 is absent. UEFI build could not start because the archive lacks `boot/HeartBoot/uefi/x86_64/Makefile`; QEMU is not installed. Therefore `hrun` and HDesktop guest input tests (WINPAD, INPUTGUI, WINTST, MULTIWIN), including real click, edit, drag, close and repeated launch, remain **PENDING**.

The native HDesktop `.EXE` launch still calls synchronous `RUN_PROGRAM` and waits for the child to exit. This means HDesktop's own event loop is suspended while the child runs. The current process/PE loader lifecycle does not expose a safe detached-child/reap interface to the desktop; asynchronous desktop task management and a unified desktop/application compositor remain explicitly out of scope for this input-wait fix.


## Phase 20.6 multiline edit layout correction (2026-12-22)

The prior built-in EDIT renderer vertically centred its entire text buffer and always drew the caret on line one. For `ES_MULTILINE`, this put WinPad's initial text in the middle of the large edit area. The renderer now uses a top content inset, preserves line stepping for LF, and computes the caret from the final line. The built-in edit keyboard path stores Enter as LF for multiline controls. A focused host regression verifies glyphs on the first and second lines at their expected top-relative positions and verifies Enter insertion.

Host verification: `make BUILD=/tmp/heartos-p206-build test-phase20-gui` PASS. The generated-stub, WinAPI compatibility, PE loader, PE64, FAT32 path/filesystem tests also PASS. `test-fat32-copy` currently FAILS three existing copy/overwrite/missing-source assertions and was not changed by this GUI fix. QEMU/UEFI guest testing was not available and remains PENDING.

Fixture lifecycle note: WINTST, MSGTEST, INPUTGUI, GDITEST, TEXTGUI, CTRLTEST, DLGTEST and MULTIWIN are self-checking fixtures that intentionally destroy their windows after a short timer interval. CLIPTEST is a windowless clipboard API test and intentionally displays no window. P20TEST and WINPAD are the interactive persistent GUI fixtures. INPUTGUI exit code 12 is its assertion-failure code; it expects actual keyboard, mouse movement, left/right button, wheel and exact-coordinate events during its short test interval. Host tests do not establish those physical/QEMU input observations.


## Compositor repaint and minimize follow-up (2026-12-22)

The compositor now snapshots the framebuffer background when the first Win64 GUI window is presented, restores it before recomposition, and clears the snapshot session when the last GUI window disappears. This addresses stale pixels left at old window positions. The snapshot is deliberately bounded to a 1280x800 viewport; unsupported larger viewports fall back without snapshot restoration.

Minimized top-level windows are represented in a bottom taskbar strip. Clicking an entry clears the minimized flag, raises the window, posts `WM_PAINT`, and recomposes. Input/timer polling triggers a presentation after an event batch, allowing drag movement and minimize state to appear promptly.

Host validation: Phase 20 GUI, WinAPI compatibility, PE loader, and PE64 targets passed; freestanding `win64_gui.cpp`, `vga.cpp`, and `process.cpp` compilation passed. UEFI build and QEMU guest acceptance remain pending in the supplied archive. `WINTST.EXE` intentionally auto-closes after its bounded timer-based lifecycle assertions; it is not intended as a persistent interactive application.

## Overnight verification & fixes (2026-12-27)

- Replaced the 4 MiB static `.bss` `gui_background` array in `kernel/drivers/vga.cpp` with lazily allocated 4 KiB physical pages (max 1,000 pages, 64-page free reserve, OOM rollback, `VGA::gui_release_background()`). `vga.o` `.bss` fell from `4,227,904` bytes (`0x408340`) to `139,904` bytes (`0x22280`), keeping kernel footprint below `0x400000`.
- Fixed `win64_gui.cpp` taskbar button text rendering (`ty = 0` per row with button background clear), taskbar strip fill loop, unconditional bottom-24px click swallowing when no window is minimized, and missing background release / flag reset in `cleanup_process()` and `reset_all()`. Added `HostHooks::release_background` and wired it in `kernel/process/process.cpp`.
- Corrected the `INPUTGUI.EXE` lifecycle note above: `tests/win64_gui_app/inputgui.c` self-posts all 9 synthetic messages via `PostMessageA`; it does not require physical input. Changed `P20_CHECK(g_last_x == 123 && g_last_y == 77)` to `g_saw_exact_pos` so live PS/2 mouse motion during the timer window cannot cause a false exit code 12.
- Added `test_taskbar_minimize_restore_and_background_release()` to `tests/phase20_gui_host_test.cpp`.
- Baseline MSYS2 UCRT64 `make -k BUILD=build-overnight-host test`: **56/56 targets passed** (116 `PASS`, 0 `FAIL`). Both `test-fat32-copy` and `test-filesystem` pass when run cleanly via `make test`.
- Post-fix `test-phase20-gui`, `test-winapi-compat`, `test-pe-loader`, `test-pe64`, `test-pe-iat-permissions`, `test-reproducible-fixtures` (`INPUTGUI.EXE` 16,993 bytes, timestamp=0, checksum=0), `test-elf64-disk`, `test-filesystem`, `test-fat32-copy`, and freestanding `vga.o`/`win64_gui.o`/`process.o` compiles all PASS.
- Ubuntu 25.04 VM (`ubunto`) verification: full `make -k BUILD=/tmp/heartos-overnight-linux test` at `cb74c63` passed (`117 PASS`, `0 FAIL`, `0` errors); `make uefi` built `BOOTX64.EFI` (`66,314` bytes) and `kernel.elf` (`510,144` bytes after `CTRL_STATIC` fix, `LOAD` ends at `0x3A5900`).
- Headless QEMU+OVMF acceptance (rounds 1–3, logs & PNG screenshots under `overnight-evidence/`): **`Boot errors = 0x0`**, **`Boot warnings = 0x0`**, `Hls` lists all 45 entries, all **9/9 auto-exit Phase 20 fixtures + `LOWBASE.EXE` exited `0x0000000000000000`**, `WINPAD.EXE` verified (multiline top-aligned text, `Enter` + typing, 4-sided crimson `EDIT` border, non-overlapping `Characters: 49`, titlebar drag + clean background restore, minimize to legible `HeartOS WinPad` taskbar button, click-to-restore, close exit `0x0`), `P20TEST.EXE` verified (GDI32 shapes/BitBlt, non-overlapping `Tick: even`, `Greet` modal `MessageBoxA`, `Close` exit `0x0`), `Hdesktop` rendered and returned on `Esc`, and guest `mem` stayed at `0x1C6C7` (`116,423` pages, **0 leaked pages**).
- Additional visual fixes caught during QEMU inspection: drew 4-sided `EDIT` borders and cleared `CTRL_STATIC` backgrounds using `resolve_brush_rgb(slot, parent.hbr_bg)` (with regression test in `phase20_gui_host_test.cpp`).
- Remaining unautomated guest checks: interactive dual-window overlapping drag and launching `.EXE` directly from `Hdesktop`'s Files browser UI.
