# HeartOS desktop direction

## Product goal

Build a simple, efficient HeartOS desktop with a distinct dark burgundy and
ECG-red identity. The supplied image is visual inspiration: a desktop panel,
real file manager, terminal, app shortcuts, and a dock. Keep the interface
native to HeartOS instead of copying another operating system's labels or
appearance.

The desktop must make actual storage visible. Drive and file views must come
from kernel device and VFS information; never show sample files, capacities, or
devices as if they were installed. Today the AHCI FAT32 test volume is mounted
read-only in normal boots. Guarded write-enabled builds may expose test-disk
mutations only through ValveManager confirmation. The file manager should make
those limits clear.

## Interaction and visual requirements

- A desktop surface with a compact top panel, a small set of functional app
  shortcuts, and a bottom dock. Each icon must open a working app or be omitted.
- Draggable, focused windows with clear title bars and close/minimize controls.
  Keyboard focus and shortcuts must remain usable without a mouse.
- A file manager that browses real VFS directories, displays names and entry
  types, navigates into and out of folders, and opens supported text files.
  Show file size or drive capacity only when the kernel API provides a real
  value. Distinguish RAM files from disk files and show the mounted volume's
  actual access mode.
- A terminal window that runs the existing HeartOS shell and preserves its
  current command history, editing, and path behavior.
- A HeartMonitor shortcut that opens the existing telemetry application.
- HeartOS styling: black/burgundy glass-like panels, neon ECG red accents,
  readable text, and green health indicators only for a healthy state.
- Keep drawing and input work bounded. Redraw changed regions rather than the
  entire screen for routine window changes.
- Add restrained open, close, focus, and dock motion only after the window and
  input model is stable. Use timer-driven steps and avoid blur or other effects
  that require expensive full-screen redraws. Animations must not block input.

## Implementation sequence

1. **Desktop and window manager:** use the current ring-3 surface/compositor
   foundation to draw a desktop panel, dock, focus order, and movable windows.
   Pointer hit testing and Tab cycling across visible windows are implemented;
   focused windows have a distinct border. The dock draws above app windows
   and stays clickable. Minimize hides and preserves app state for dock
   restore, while close hides and resets the app's window state.
2. **Real file manager:** query VFS paths and device state through bounded
   syscalls; show `/`, nested folders, and the actual mounted test volume. Add
   directory navigation and supported text-file viewing. Do not invent a Home
   tree, Trash behavior, or writable disk volume before those services exist.
3. **App integration:** HeartMonitor and the existing HeartShell now run as
   desktop windows. The Terminal calls the real command dispatcher, shares the
   shell's current directory and session display name, and has its own line
   editor, bounded command history, and Page Up/Down output scrolling. QEMU
   checks confirmed commands, identity updates, history, scrolling, and Escape
   navigation.
4. **Polish:** a 240 ms tick-driven pulse now marks the focused dock item. It
   redraws only the dock band, and the event loop continues to accept input
   while it runs. Terminal edits redraw only the input row, while submitted
   commands and output scrolling redraw only the Terminal window. The live
   prompt has a separated, shaded input row and uses the renderer's actual
   12-pixel cell width. The desktop now has a Settings page with a session-only
   dock-motion toggle and live display metrics. Opening, minimizing, and
   closing windows now pulse only the affected border over 120 ms, without
   blocking the event loop. The timing is in `transition.h` and follows elapsed
   PIT ticks on every event-loop wakeup, so held keys cannot freeze the border
   and slow redraws cannot stretch it. The clock starts when the first frame is
   drawn, border strips are clipped to the display, and Settings cancels an
   in-flight transition (as does the small-display Monitor fallback). The border
   is painted before the dock, which sits above windows, so it never covers the
   dock. The final full redraw erases the border. The dock-motion
   toggle does not yet gate window transitions. Host timing and geometry checks
   run with `make test-gui-transition`. QEMU verification of these latest
   settings and transition changes remains; broader visual refinement is next.

## First desktop acceptance checks

- QEMU boots to the shell or desktop without losing the existing boot checks.
- The desktop opens the monitor and terminal, and windows can be focused,
  moved, and closed with mouse and keyboard. The Terminal runs real HeartShell
  commands and keeps the shell's current directory and session name. Page
  Up/Down scrolls terminal output without taking away Up/Down shell history.
  Tab cycles only through visible app windows; minimizing preserves window
  state for restore, closing resets that app window, and focus transfers when
  an app is hidden. The dock remains mouse accessible while windows are open,
  shows the active app, and pulses without blocking keyboard or pointer input.
- File Manager lists entries returned by VFS, navigates nested directories,
  and opens a readable text file. The visible drive and access mode match the
  mounted kernel volume.
- Unsupported actions are unavailable or explained; no placeholder storage
  data is presented as real.
- Window movement and opening do not freeze input or require a full-screen
  animation.
- Opening, minimizing, and closing a window each show a brief border pulse that
  ends after about 120 ms, leaves no stale border pixels, and keeps keyboard and
  pointer input responsive, including while a key is held. Not yet observed in
  QEMU.
