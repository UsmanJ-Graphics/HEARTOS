# HeartOS Phase 19 — Dynamic DLL Loader, System Libraries, Advanced CRT & Target Reconciliation

**Branch:** `phase19-completion` (based on Phase 18 commit `f97c12a`)
**Status:** **NEAR COMPLETE** (unmodified `BAAP.EXE` **PASSED Level 5 functional execution in QEMU** with exit code `0x0`; temporary `Exit(3)` diagnostic removed; clean-disk QEMU passed with **`Boot errors = 0x0`, `Boot warnings = 0x0`**, `FAT32/VFS root listing self-test passed.`. Level 6 repeat launch, guest `ATOMTEST.EXE`/`P19TEST.EXE`/`P18TEST.EXE` re-runs, and final Linux `make test` remain before formal closure).

## 1. Exact Target Qualification (`baap programming.exe`)

- **File size:** `1,921,651` bytes (fits 4 MiB streamed PE loader; exceeds 4096-byte RAM VFS fixture cap)
- **SHA-256:** `ADF694C9778D3A5ACA0A42F19FEB01D67F6494587C3FD165F01DD8589C17F716`
- **Architecture:** PE32+ AMD64 (`0x8664`, magic `0x20B`), Subsystem `3` (Windows CUI)
- **Preferred ImageBase:** `0x400000` (relocations stripped), Entry RVA: `0x1500`, `SizeOfImage`: `0xFF000`, `SizeOfHeaders`: `0x600`, 17 sections
- **Static TLS:** template 96 bytes (zero-fill 0), 3 callbacks (`0x40EA30`, `0x40EA00`, `0x41C4C0`)
- **Exception Directory (`.pdata`):** RVA `0x95000`, Size `0x7434` (2,479 `RUNTIME_FUNCTION` records)
- **Import Coverage:** **145 / 145 (100.0%)** resolved statically and dynamically with zero mismatches (`KERNEL32.dll` 59/59, `msvcrt.dll` 86/86)

### Target Compatibility Levels (Evidence-Based)

| Level | Criterion | Status | Evidence |
|---|---|---|---|
| 0 | PE inspected | **PASS (host)** | `PE64::inspect` succeeds (`err=0`, 17 sections, 2 mods, 145 imports, TLS, `.pdata`) |
| 1 | Loader requirements understood | **PASS (host)** | Streamed 4 MiB loader supports 1.92 MB, fixed base `0x400000`, TLS, `.pdata` |
| 2 | Imports resolved (static == dynamic) | **PASS (host)** | `phase19_runtime_host_test` verified 145/145 |
| 3 | Process created (QEMU) | **PASS (QEMU)** | Mapped at `0x400000`, 145/145 imports bound, zero AHCI errors |
| 4 | Entry point reached (QEMU) | **PASS (QEMU)** | Passed TLS callbacks, `mainCRTStartup`, `__shmem_winpthreads_grab`, `pthread_spin_lock`, entered `std::ios_base::InitC1Ev` |
| 5 | Functional execution (QEMU) | **PASS (QEMU)** | Printed `PRESS S TO START E TO EXIT:`, accepted `S`/`44`/`E` input, rendered all 44 rows of the inverted `*` triangle, looped back to prompt, exited cleanly `0x0000000000000000` |
| 6 | Stable repeated execution (QEMU) | **PENDING** | Run `hrun baap.exe` twice consecutively in one QEMU session |

## 2. Per-Process Memory Layout (`PE_CRT_PAGES = 8`, `PE_TLS_PAGES = 2`)

All Phase 17 and Phase 18 stub offsets remain unchanged.

| Offset from `stub_base` | Protection | Contents |
|---|---|---|
| `+0x0000` | RX | Legacy WinAPI stubs (unchanged) |
| `+0x1000` | RO | Command line A/W (unchanged) |
| `+0x2000..0x5FFF` | RW | Main thread stack (4 pages, unchanged) |
| `+0x6000` | RW | CRT state page (unchanged) |
| `+0x7000` | RX | CRT code page 1 (unchanged) |
| `+0x8000` | RX | CRT code page 2 (`crt_ext_stubs.S`, unchanged) |
| `+0x9000` | RX | Phase 18 runtime page (`phase18_stubs.S`, `RaiseException` caller-RIP fix applied) |
| `+0xA000` | RW | PEB64 (`PEB->Ldr` wired to `+0xD600`) + process parameters + UEF + signal table |
| `+0xB000` | RW | Main-thread TEB64 (`GS_BASE`) |
| `+0xC000` | RX | Phase 19 runtime page (`phase19_stubs.S`, exact 4096 bytes, zero relocations) |
| `+0xD000` | RW | Phase 19 data page: `__pioinfo` pointer array (`+0x000`), `ioinfo[16]` (`+0x200`), wide pushback (`+0x580..0x5AF`), `PEB_LDR_DATA64` (`+0x600`) |
| `+0xE000` | RW | Optional static TLS template (when `.tls` present) |
| `+0xF000` | RX | Optional static TLS callback trampoline (when `.tls` present) |

Secondary process-local regions:
- Dynamic DLL window: `0x6000000000 + slot * 0x100000` (up to 16 modules, 256 KiB/DLL, strict W^X per section)
- File-mapping view window: `0x6200000000 + vslot * 0x100000` (up to 8 mappings/views, 256 KiB/mapping, RW/RO only)

## 3. Syscalls Added (102–118; syscall 99 / `0x63` remains reserved unassigned)

| # | Name | Semantics |
|---|---|---|
| 102 | `LOAD_LIBRARY` | Load built-in or VFS PE32+ DLL (relocations, import resolution, W^X mapping, returns ring-3 `DllMain`/TLS init info) |
| 103 | `FREE_LIBRARY` | Phase-1 detach query + phase-0 refcount decrement/unmap/free (skips pinned modules) |
| 104 | `GET_MODULE_HANDLE_EX` | Lookup by name (A/W) or address; supports `PIN`, `UNCHANGED_REFCOUNT`, `FROM_ADDRESS` |
| 105 | `GET_MODULE_FILE_NAME` | Reserved in syscall header |
| 106 | `GET_PROC_ADDRESS_EX` | Named, ordinal, and forwarded export lookup (API-set mapping, max depth 8) |
| 107 | `DISABLE_THREAD_LIB_CALLS` | Sets `disable_thread_calls` on loaded DLL |
| 108 | `CREATE_FILE_MAPPING` | Anonymous or file-backed RW/RO mapping (rejects exec/COW) |
| 109 | `MAP_VIEW_OF_FILE` | Maps page-aligned view of mapping into current process |
| 110 | `UNMAP_VIEW_OF_FILE` | Unmaps view owned by current process |
| 111 | `FLUSH_VIEW_OF_FILE` | Writes dirty writable file-backed view back to owning descriptor |
| 112 | `OPEN_FILE_MAPPING` | Opens named process-local mapping respecting RO/RW access |
| 113 | `GET_OVERLAPPED_RESULT` | Truthful synchronous model (`STATUS_PENDING` returns `-EAGAIN`, never fabricated) |
| 114 | `REG_OPEN_OR_CREATE` | Bounded process-local `HKCU`/`HKLM` open/create/close |
| 115 | `REG_QUERY_VALUE` | Value lookup, type/size query, `ERROR_MORE_DATA` handling |
| 116 | `REG_SET_VALUE` | `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_QWORD` (<= 256B) |
| 117 | `REG_DELETE_VALUE` | Delete value from open key |
| 118 | `REG_ENUM` | `RegEnumKeyExA` and `RegEnumValueA` |

## 4. Remaining 8 Target CRT Imports Implemented (A.2)

- `msvcrt.dll!__dllonexit` — bounded table growth via CRT `realloc` (<= 32 entries) or fallback to `crt_onexit` for NULL/`-1` sentinels.
- `msvcrt.dll!__pioinfo` — genuine **data export** pointing to RW `p19_data + 0x000` (`ioinfo*[64]`, slot 0 initialized with `ioinfo[16]`, stride 56B, fds 0–2 open dev/text).
- `msvcrt.dll!_ftime` — calls `HEARTOS_SYSCALL_GET_SYSTEM_FILETIME` (80), converts 1601->1970 Unix epoch + `millitm`, honest UTC (`timezone=0`, `dstflag=0`), sets `errno=EIO` on clock failure (never fabricates clock values).
- `msvcrt.dll!strftime` / `wcsftime` — deterministic C-locale formatter (`%Y %y %m %d %H %I %M %S %p %w %j %a %A %b %B %F %T %n %t %%`), rejects unsupported specifiers and non-ASCII wide format chars with `EINVAL` and empty output.
- `msvcrt.dll!getwc` / `putwc` / `ungetwc` — bounded C-locale single-byte subset with independent 1-slot wide pushback per fd (0..15); rejects `wc > 0xFF` with `EILSEQ` rather than silently truncating.

## 5. Explicit Limitations

- **Registry:** process-local in-memory only (not persisted across reboots; ANSI `A` variants wired).
- **Async I/O:** synchronous truthful model only; `CancelIo`/`CancelIoEx` validate handle and report no pending ops; `GetOverlappedResult` never fabricates completion for `STATUS_PENDING`.
- **File Mapping:** process-local only (no cross-process shared memory or copy-on-write or executable mappings).
- **Wide streams:** single-byte C-locale subset (`0x00..0xFF`); full UTF-16/MBCS conversion is out of scope.
- **Timezone:** UTC only (`timezone=0`, `dstflag=0`).
- **Dynamic DLLs:** bounded to 16 modules / 256 KiB per DLL; full Win32 GUI/networking/COM/.NET/Electron remain Phases 20–24.
- **Static `baap programming.exe` execution:** awaits QEMU guest testing on Ubuntu VM.

## 6. Verification Commands for Ubuntu VM (`/media/sf_HEART_OS`)

```bash
cd /media/sf_HEART_OS
make BUILD=/tmp/heartos-phase19-fix test-phase19-generated test-phase19-runtime
make BUILD=/tmp/heartos-phase19-fix test
make BUILD=/tmp/heartos-phase19-fix run-uefi
```

Inside HeartOS guest shell:
```
hrun p19test.exe
hrun p19test.exe
hrun p18test.exe
hrun filetest.exe
hrun exttest.exe
```

### Kernel Footprint & Launch Diagnostic Fix (2026-12-21)
- Root cause of `BAAP.EXE` (`preferred_base = 0x400000`, `SizeOfImage = 0xFF000`, relocations stripped) failing with `"PE image has no free supported layout."`: total kernel image + `.bss` loaded at `0x100000` extended past `0x400000` (`end_from_1M = 0x474F04`), causing `Memory::Physical::is_low_user_range_safe(0x400000, 0x10F000)` to reject the fixed-base span (preserving identity-mapping safety).
- Fix (zero weakening of `is_low_user_range_safe`, W^X, NX, or kernel/user isolation): reduced `THREAD_PRIVILEGE_STACK_SIZE` in `kernel/process/scheduler.cpp` from `65536` to `32768` (measured max syscall/VFS/FAT32/PE stack frame is ≤ 4.5 KiB; 64-byte `0xA5` guard preserved). This saves `0xF8000` (992 KiB) of static `.bss`, moving the entire kernel end below `0x400000` (`~0x37CF04`, > 524 KiB headroom below `0x400000`).
- Added exact `VFS::FileLoadResult` diagnostics (`NotFound`, `Error`, `Empty`, `TooLarge`, `OOM`) and `choose_image_layout` hex diagnostics (`preferred_base`, `total_span`, `has_relocs`) in `kernel/process/pe_loader.cpp` to pinpoint any future `BAAP.EXE` read or layout failure on the first QEMU run.
- Note on boot error when `BAAP.EXE` is placed on the FAT32 test disk: `FAT32/VFS root listing self-test` checks an exact hardcoded fixture list (`expected_*_names[]` in `kernel/core/kernel_main.cpp`), so adding an external binary like `BAAP.EXE` to the test disk image causes a single `[ERROR] FAT32/VFS root listing self-test failed.` diagnostic without disabling VFS or the launcher.

### Host Fix Applied (2026-12-21)
- `tests/phase19_runtime_host_test.cpp`: added `__attribute__((ms_abi))` to `native_syscall_hook` and all 6 native stub function-pointer typedefs (`FtimeFn`, `StrftimeFn`, `WcsftimeFn`, `CancelFn`, `CancelExFn`, `RegEnumValFn`) so Linux GCC (SysV AMD64 default) invokes Win64-ABI stubs cleanly instead of passing arguments in `rdi`/`rsi`. Also copied the `RegEnumValueA` stack argument bundle inside `native_syscall_hook` while the stub frame is live (eliminating a post-return stack read).
