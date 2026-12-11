# User space

The current x86-64 user program is the UEFI ring-3 HeartOS shell embedded in
the kernel image. It uses the `int 0x80` syscall ABI for keyboard input,
console output, ticks, free memory, and per-process RAM-file descriptors.
The `status` command requests one versioned HeartTelemetry snapshot containing
PIT ticks, estimated uptime at the configured 100 Hz PIT rate, free physical
pages below 4 GiB, active process count, and the current safety state. CPU
activity is shown only as a coarse estimate from 100 Hz PIT context-tick samples
between two `status` runs (percentages rounded down; invalid snapshots are
rejected without replacing the baseline). Precise CPU utilization, per-process
resource usage, and storage health are not measured yet. `Hrecords` displays the newest 32 kernel-recorded Heart signals with their
state transitions. `hai` prints a read-only HeartAI advisory built from the
same telemetry snapshot syscall: CPU load (after a second `hai` run supplies a
baseline), memory pressure, and process load, with I/O and temperature shown
as unavailable. It also reads the read-only Heart records once and reports
security-threat only from validated kernel records: a recorded breach, or no
breach in a complete (not full) history; a full history without a breach, a
failed read, or malformed records leave it unavailable, and Heart state alone
never sets it. It never prints a classification today, is labeled advisory and
unvalidated (the starter model is hand-authored), and cannot change Heart state,
capabilities, programs, files, or ValveManager decisions. See
`heart/HeartAI/README.md` for its limits.
Eight unsupported syscall numbers within one PIT second
trigger the initial probe detector; the disposable QEMU disk includes
`PROBE.ELF` for testing. `Heart::report` is kernel-only, so the shell can inspect
records but cannot create events or set safety state.
Available file commands are `Htouch <name>`, `write <name> <text>`,
`Hcat <path>`, and `Hls [directory]`. `Hcd <directory>` changes the current
directory and `Hpwd` prints it. Relative disk paths use the current directory;
absolute paths start at `/`, and `.`/`..` path components are normalized.
`Htree [path]` prints a bounded recursive listing with full paths and depth
indentation; it stops after 32 directories or 8 levels.
The FAT32 test volume can be browsed and read using root or nested 8.3 aliases
and printable-ASCII long filenames, such as `Hcat DOCS/Long Notes File.txt`.
Guarded disk commands include `Hcreate`, `Hwrite`, `Hrm`, `Hmkdir`, `Hrmdir`,
and `Hrename <old path> => <new path>`; they are limited to the disposable
test volume. `Hcopy <source path> => <new path>` copies an existing disk file
up to 4096 bytes to an unused destination on that volume. Unicode long
names are not yet supported by the path interface. Files created by `Htouch`
and `write` remain in RAM until reboot; those two RAM-file commands still
create files at the root.

`Hrun <path>` launches a restricted static x86-64 ELF executable as a ring-3
child, waits for it to exit, and prints its exit code. `HELLO.ELF` is included
in the disposable FAT32 QEMU test disk as a first runnable program. Executables
must fit in the VFS 4096-byte file limit and use page-aligned, non-overlapping
load segments without dynamic linking or writable/executable pages. `Hrun`
passes up to seven space-separated arguments; quote an argument to include
spaces. The argument text is limited to 256 bytes total. Background jobs are not
implemented. The sample accepts `alpha` and prints it, returning `0x2B`;
without arguments it returns `0x2A`. Before launch, the kernel requests a
one-action Y/N confirmation; Escape cancels. A cancelled or rejected launch
returns to the shell without starting the child. The interactive shell
continues after the child exits. Guarded FAT32 mutations use the same prompt in
the write-enabled test build.

`Hwhoami` displays the shell's current display name. `Hconfig user <name>`
changes that name in the prompt; names are limited to 15 ASCII letters, digits,
underscores, or hyphens. By itself the change is session-only and returns to
`guest` after reboot. The name is a label, not an identity: it is never
authenticated and does not change capabilities.

Optional persistence of that non-secret name is explicit and uses only the
existing guarded test-disk path. `Hconfig save` serializes
`HSHELL1\nname=<name>\n` and writes it to the already-existing `/HSHELL.CFG`
through `GUARDED_FAT32_OVERWRITE`, so the usual capability check, ValveManager
confirmation, and disposable-disk guard apply; it then reads the file back and
verifies it. Create the file once with `Hcreate HSHELL.CFG` on the test disk.
On the normal read-only mount `Hconfig save` fails and nothing is written.
`Hconfig load` and shell startup read `/HSHELL.CFG` through the ordinary
read-only VFS and apply it only if it matches the strict format; otherwise the
name stays `guest`. Nothing is saved automatically, and RAM files named
`HSHELL.CFG` are volatile. The file holds no secrets and is not trusted for
anything beyond the prompt label.

### Save and restore the display name in QEMU

Needs the opt-in guarded build and ONE disposable image that is not regenerated
between runs. `make run-uefi` rebuilds that image every time, and `make clean`
deletes it, either of which erases a saved `/HSHELL.CFG`.

```sh
make clean
make FAT32_WRITE_SELF_TEST=1 uefi
make FAT32_WRITE_SELF_TEST=1 run-uefi        # creates the image, boots HeartShell
```

In HeartShell: `Hcreate HSHELL.CFG` (once), `Hconfig user <label>`,
`Hconfig save`, and approve the ValveManager prompt. Close QEMU, then relaunch
against the same image:

```sh
make FAT32_WRITE_SELF_TEST=1 run-uefi-existing-test-disk
```

Startup should print `[INFO] Display name loaded from /HSHELL.CFG (not
authenticated).`, and `Hwhoami` should show the saved label. Use the same
`BUILD=` and `*_WRITE_SELF_TEST=` values for every command. The target stops
with a clear message if the image does not exist. The label is display-only: it
is not login, not authentication, and changes no capabilities.

`make test-shell-config-persist` is a host-only check of the storage path
(create, guarded overwrite, and reload in a second process on one image). It is
not QEMU or ring-3 shell evidence.

HeartOS user accounts, passwords, and login are not implemented. They require
an entropy source, a salted slow password hash, protected credential storage,
and a kernel identity model. Do not store credentials in `/HSHELL.CFG`.

The GOP text console renders upper- and lowercase characters. The interactive
shell waits for keyboard input through the blocking `WAIT_CHAR` syscall, so it
does not continuously poll while idle. Up and Down arrows cycle through the
shell's 16-entry command history; commands longer than 127 characters are not
saved in history. Left and Right move the input cursor; typing inserts at the
cursor, and Backspace removes the character before it. The prompt uses the
temporary `guest` identity by default and displays the current directory.
HeartOS does not have user accounts or authentication
yet, and the shell has no mouse selection or host clipboard integration.
`Hmouse` is a diagnostic for the PS/2 mouse event path: move or click the mouse
to print relative X/Y deltas and left/right/middle button state, then press
Escape to return. `Hmonitor` uses a visible pointer and left-clicks on sidebar
items to change pages; keyboard arrow navigation remains available.
`Hdesktop` opens the early HeartOS desktop and its VFS browser; Escape returns
to the shell. The browser is a movable window with close/minimize controls,
real VFS entries, and supported text-file previews. Dragging shows a lightweight
outline and commits the window position on release to avoid redrawing the full
desktop for every mouse event. The HeartOS Monitor shortcut opens the full
multi-page monitor in a clipped desktop window alongside the file manager.
Tab switches window focus; arrows navigate the focused app or monitor page.
Monitor title-bar controls hide it, and the desktop shortcut/dock can reopen it.
Escape returns focus to the desktop while preserving both app windows and the
browser path. On displays too narrow for the monitor's full layout, the Monitor
opens full-screen to keep its text and panels readable. Disk capacity reporting
and a terminal window are not implemented yet.

The planned desktop direction and staged acceptance checks are in
[`gui/DESKTOP_PLAN.md`](gui/DESKTOP_PLAN.md). The desktop must list real VFS
contents and report the actual mounted volume/access mode; it must not show
placeholder files or hardware as real.
