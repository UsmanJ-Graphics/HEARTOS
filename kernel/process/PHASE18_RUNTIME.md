# HeartOS Phase 18 Report — Bounded Windows x64 Process Runtime

**Branch:** `phase18-completion` (branched from verified Phase 17 commit `6a64f1a`)
**Date:** 2026-12-21
**Status:** **INCOMPLETE** (host runtime implementation, freestanding compilation, generated-code parity, PE fixture reproducibility, and target import reconciliation pass on Windows MSYS2; Linux full `make test`, UEFI image packaging, and QEMU guest acceptance for `P18TEST.EXE` remain pending because `qemu-system-x86_64` is not installed on this Windows host).

## 1. Phase 17 Baseline Reconciliation

- Verified commit `6a64f1a` (`feat(phase17): add bounded CRT lifecycle and runtime functions`) on `phase17-completion`.
- `tests/elf64_disk_host_test.cpp` has zero uncommitted line-ending drift.
- The single remaining uncommitted diff from before Phase 18 (`tests/syscall_buffer_probe_fixture_test.py`) was preserved untouched.
- Existing stub offsets on `stub_base + 0x0000` (WinAPI), `+0x6000` (`crt_state` RW), `+0x7000` (`crt_code` RX), and `+0x8000` (`crt_code2` RX) were preserved byte-for-byte.

## 2. Phase 18 Milestone Status (A.1–A.12)

| Milestone | Scope | Host Evidence | QEMU Guest Evidence | Status |
|---|---|---|---|---|
| A.1 | Runtime architecture audit (reuse existing `Scheduler`, `Process`, `Memory::Virtual`, typed handles) | Verified against live source | — | Complete |
| A.2 | Bounded PEB64 & `RTL_USER_PROCESS_PARAMETERS64` at `stub_base + 0xA000` (RW) | `test-phase18-runtime`, `test-pe-loader` | Pending (`P18TEST.EXE`) | Host verified |
| A.3 | Per-thread TEB64 at `stub_base + 0xB000` (RW) for main thread + per-thread TEB for worker threads; GS base restored on context switch | `test-phase18-runtime`, `test-pe-loader` | Pending (`P18TEST.EXE`, `TLSINIT.EXE`) | Host verified |
| A.4 | Bounded user-thread lifecycle (`CreateThread`, `ExitThread`, `GetExitCodeThread`, syscalls 88–90, max 8 threads/process, 4-page stacks) | `test-phase18-runtime`, freestanding objects | Pending | Host verified |
| A.5 | Process-local typed thread handles (`0x200..0x207`, `GetCurrentThread` `-2`), `GetHandleInformation`, stale rejection, cleanup on process exit | `test-phase18-runtime`, freestanding objects | Pending | Host verified |
| A.6 | CRT `_beginthreadex` / `_endthreadex` (Win64 ABI, rejects nonzero `initflag` with `EINVAL`) | `test-phase18-runtime` | Pending | Host verified |
| A.7 | `SuspendThread` / `ResumeThread` (bounded count 0..127) and `SetThreadPriority` (mapped to scheduler quantum 1..5 ticks), syscalls 91–93 | `test-phase18-runtime`, freestanding objects | Pending | Host verified |
| A.8 | Verified 1232-byte `CONTEXT` (`GetThreadContext`, `SetThreadContext`, `RtlCaptureContext`, syscalls 94–95; privilege/CS/SS/IOPL/IF protected) | `test-phase18-runtime`, `P18TEST.EXE` | Pending | Host verified |
| A.9 | Real per-process recursive CRT `_lock` / `_unlock` (36 slots, owner-checked unlock, syscalls 96–97) | `test-phase18-runtime`, `P18TEST.EXE` | Pending | Host verified |
| A.10 | AMD64 `.pdata`/`.xdata` unwind (`win64_unwind.cpp`), `RtlLookupFunctionEntry`, `RtlAddFunctionTable`, `RtlVirtualUnwind` (syscalls 98, 100, 101; 99 reserved unassigned) | `test-phase18-runtime` (synthetic unwind + malformed v2 + truncated stack) | Pending | Host verified |
| A.11 | Ring-3 SEH & control flow (`RaiseException`, `RtlUnwindEx`, `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `__C_specific_handler`, `_setjmp`, `longjmp`, `signal`) | `test-phase18-runtime`, `P18TEST.EXE` | Pending | Host verified |
| A.12 | Exact target import reconciliation (`137/145`, `KERNEL32.dll` **59/59**), `P18TEST.EXE` (4096 bytes, 15 imports), docs | Passing (`test-elf64-disk`, `test-reproducible-fixtures`) | Pending | Host verified |

## 3. Runtime Memory Layout (Per PE Process)

- `stub_base + 0x0000`: Legacy WinAPI stub page (RX, unchanged)
- `stub_base + 0x1000`: Command-line A/W page (RO, unchanged)
- `stub_base + 0x2000..0x5FFF`: Main-thread user stack (4 pages RW, unchanged)
- `stub_base + 0x6000`: CRT state page (`errno`, `doserrno`, `argv`, `lconv`, `FILE` slots, `onexit_table`, RW, unchanged)
- `stub_base + 0x7000`: CRT code page 1 (RX, unchanged)
- `stub_base + 0x8000`: CRT code page 2 (`crt_ext_stubs.S`, RX, unchanged)
- `stub_base + 0x9000`: Phase 18 runtime code page (`phase18_stubs.S`, RX, **new**)
- `stub_base + 0xA000`: Bounded PEB64 + `RTL_USER_PROCESS_PARAMETERS64` + UEF/signal table + `RUNTIME_FUNCTION` scratch (RW, **new**)
- `stub_base + 0xB000`: Main-thread TEB64 (`GS_BASE` set for all PE processes, RW, **new**)
- `stub_base + 0xC000`: Optional static TLS template page (RW)
- `stub_base + 0xD000`: Optional static TLS callback trampoline (RX)
- Secondary user threads: distinct high VA `0x5000000000 + (pid<<24) + (slot<<16)` with 4-page RW stack + guard page + 1-page RW TEB; all physical pages freed on process exit.

## 4. Target Executable Audit (`baap programming.exe`)

- **Size / SHA-256:** `1,921,651` bytes / `ADF694C9778D3A5ACA0A42F19FEB01D67F6494587C3FD165F01DD8589C17F716`
- **Format:** PE32+ AMD64, base `0x400000`, entry RVA `0x1500`, `SizeOfImage = 0xFF000`, CUI (`3`), relocations stripped, `.tls` (96B, 3 callbacks), `.pdata` (2,479 `RUNTIME_FUNCTION` entries).
- **Compatibility level:** PE inspected = **YES**; loader accepted / launched = **NO** (8 remaining non-Phase-18 `msvcrt.dll` imports fail closed).
- **Imports resolved:** **137 / 145 (94.5%)** — `KERNEL32.dll`: **59 / 59 (100%)**; `msvcrt.dll`: **78 / 86**; static/dynamic mismatches: **0**.

### Exact 145-Entry Target Import Compatibility Matrix

| # | DLL | Import | Hint | Static | Dynamic | Stub Offset | Classification | Dependency |
|---:|---|---|---|---|---|---|---|---|
| 1 | `KERNEL32.dll` | `AddAtomA` | 0x0003 | OK | OK | `0xb80` | 2 - Phase 17 verified baseline | Phase 17 |
| 2 | `KERNEL32.dll` | `CloseHandle` | 0x0055 | OK | OK | `0x380` | 2 - Phase 17 verified baseline | Phase 17 |
| 3 | `KERNEL32.dll` | `CreateEventA` | 0x0086 | OK | OK | `0x3e0` | 2 - Phase 17 verified baseline | Phase 17 |
| 4 | `KERNEL32.dll` | `CreateMutexA` | 0x00a0 | OK | OK | `0xe20` | 2 - Phase 17 verified baseline | Phase 17 |
| 5 | `KERNEL32.dll` | `CreateSemaphoreA` | 0x00b1 | OK | OK | `0xea0` | 2 - Phase 17 verified baseline | Phase 17 |
| 6 | `KERNEL32.dll` | `DeleteCriticalSection` | 0x00d8 | OK | OK | `0x20` | 2 - Phase 17 verified baseline | Phase 17 |
| 7 | `KERNEL32.dll` | `DuplicateHandle` | 0x00f2 | OK | OK | `0x9d5` | 2 - Phase 17 verified baseline | Phase 17 |
| 8 | `KERNEL32.dll` | `EnterCriticalSection` | 0x00f8 | OK | OK | `0x40` | 2 - Phase 17 verified baseline | Phase 17 |
| 9 | `KERNEL32.dll` | `FindAtomA` | 0x0138 | OK | OK | `0xba0` | 2 - Phase 17 verified baseline | Phase 17 |
| 10 | `KERNEL32.dll` | `GetAtomNameA` | 0x0179 | OK | OK | `0xbc0` | 2 - Phase 17 verified baseline | Phase 17 |
| 11 | `KERNEL32.dll` | `GetCurrentProcess` | 0x01cd | OK | OK | `0x580` | 2 - Phase 17 verified baseline | Phase 17 |
| 12 | `KERNEL32.dll` | `GetCurrentProcessId` | 0x01ce | OK | OK | `0x540` | 2 - Phase 17 verified baseline | Phase 17 |
| 13 | `KERNEL32.dll` | `GetCurrentThread` | 0x01d1 | OK | OK | `0x5d0` | 2 - Phase 17 verified baseline | Phase 17 |
| 14 | `KERNEL32.dll` | `GetCurrentThreadId` | 0x01d2 | OK | OK | `0x5c0` | 2 - Phase 17 verified baseline | Phase 17 |
| 15 | `KERNEL32.dll` | `GetHandleInformation` | 0x020d | OK | OK | `0xaf4` | 2 - Phase 17 verified baseline | Phase 17 |
| 16 | `KERNEL32.dll` | `GetLastError` | 0x0210 | OK | OK | `0x160` | 2 - Phase 17 verified baseline | Phase 17 |
| 17 | `KERNEL32.dll` | `GetModuleHandleW` | 0x0227 | OK | OK | `0xa80` | 2 - Phase 17 verified baseline | Phase 17 |
| 18 | `KERNEL32.dll` | `GetProcAddress` | 0x0256 | OK | OK | `0xe8d` | 2 - Phase 17 verified baseline | Phase 17 |
| 19 | `KERNEL32.dll` | `GetProcessAffinityMask` | 0x0257 | OK | OK | `0x548` | 2 - Phase 17 verified baseline | Phase 17 |
| 20 | `KERNEL32.dll` | `GetStartupInfoA` | 0x0273 | OK | OK | `0x4d0` | 2 - Phase 17 verified baseline | Phase 17 |
| 21 | `KERNEL32.dll` | `GetSystemTimeAsFileTime` | 0x028a | OK | OK | `0x246` | 2 - Phase 17 verified baseline | Phase 17 |
| 22 | `KERNEL32.dll` | `GetThreadContext` | 0x0298 | OK | OK | `phase18_stubs.S` (0x9330) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 23 | `KERNEL32.dll` | `GetThreadPriority` | 0x02a0 | OK | OK | `0x5e0` | 2 - Phase 17 verified baseline | Phase 17 |
| 24 | `KERNEL32.dll` | `GetTickCount` | 0x02a5 | OK | OK | `0x700` | 2 - Phase 17 verified baseline | Phase 17 |
| 25 | `KERNEL32.dll` | `InitializeCriticalSection` | 0x02f9 | OK | OK | `0x0` | 2 - Phase 17 verified baseline | Phase 17 |
| 26 | `KERNEL32.dll` | `IsDBCSLeadByteEx` | 0x0310 | OK | OK | `0x621` | 2 - Phase 17 verified baseline | Phase 17 |
| 27 | `KERNEL32.dll` | `LeaveCriticalSection` | 0x034b | OK | OK | `0x60` | 2 - Phase 17 verified baseline | Phase 17 |
| 28 | `KERNEL32.dll` | `MultiByteToWideChar` | 0x037a | OK | OK | `0x168` | 2 - Phase 17 verified baseline | Phase 17 |
| 29 | `KERNEL32.dll` | `QueryPerformanceCounter` | 0x03bb | OK | OK | `0x740` | 2 - Phase 17 verified baseline | Phase 17 |
| 30 | `KERNEL32.dll` | `RaiseException` | 0x03c6 | OK | OK | `phase18_stubs.S` (0x9b20) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 31 | `KERNEL32.dll` | `ReleaseMutex` | 0x03e7 | OK | OK | `0xe60` | 2 - Phase 17 verified baseline | Phase 17 |
| 32 | `KERNEL32.dll` | `ReleaseSemaphore` | 0x03eb | OK | OK | `0xee0` | 2 - Phase 17 verified baseline | Phase 17 |
| 33 | `KERNEL32.dll` | `ResetEvent` | 0x03fc | OK | OK | `0x710` | 2 - Phase 17 verified baseline | Phase 17 |
| 34 | `KERNEL32.dll` | `ResumeThread` | 0x0400 | OK | OK | `phase18_stubs.S` (0x92b0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 35 | `KERNEL32.dll` | `RtlAddFunctionTable` | 0x0401 | OK | OK | `phase18_stubs.S` (0x9510) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 36 | `KERNEL32.dll` | `RtlCaptureContext` | 0x0402 | OK | OK | `phase18_stubs.S` (0x93f0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 37 | `KERNEL32.dll` | `RtlLookupFunctionEntry` | 0x0409 | OK | OK | `phase18_stubs.S` (0x94c0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 38 | `KERNEL32.dll` | `RtlUnwindEx` | 0x040f | OK | OK | `phase18_stubs.S` (0x99b0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 39 | `KERNEL32.dll` | `RtlVirtualUnwind` | 0x0410 | OK | OK | `phase18_stubs.S` (0x9550) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 40 | `KERNEL32.dll` | `SetCriticalSectionSpinCount` | 0x0444 | OK | OK | `0xa0` | 2 - Phase 17 verified baseline | Phase 17 |
| 41 | `KERNEL32.dll` | `SetEvent` | 0x0453 | OK | OK | `0x590` | 2 - Phase 17 verified baseline | Phase 17 |
| 42 | `KERNEL32.dll` | `SetLastError` | 0x046c | OK | OK | `0x680` | 2 - Phase 17 verified baseline | Phase 17 |
| 43 | `KERNEL32.dll` | `SetProcessAffinityMask` | 0x0477 | OK | OK | `0xe00` | 2 - Phase 17 verified baseline | Phase 17 |
| 44 | `KERNEL32.dll` | `SetThreadContext` | 0x048a | OK | OK | `phase18_stubs.S` (0x9370) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 45 | `KERNEL32.dll` | `SetThreadPriority` | 0x0492 | OK | OK | `phase18_stubs.S` (0x92f0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 46 | `KERNEL32.dll` | `SetUnhandledExceptionFilter` | 0x049f | OK | OK | `phase18_stubs.S` (0x95f0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 47 | `KERNEL32.dll` | `Sleep` | 0x04ac | OK | OK | `0x600` | 2 - Phase 17 verified baseline | Phase 17 |
| 48 | `KERNEL32.dll` | `SuspendThread` | 0x04b4 | OK | OK | `phase18_stubs.S` (0x9270) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 49 | `KERNEL32.dll` | `TerminateProcess` | 0x04ba | OK | OK | `0x527` | 2 - Phase 17 verified baseline | Phase 17 |
| 50 | `KERNEL32.dll` | `TlsAlloc` | 0x04bf | OK | OK | `0x128` | 2 - Phase 17 verified baseline | Phase 17 |
| 51 | `KERNEL32.dll` | `TlsGetValue` | 0x04c1 | OK | OK | `0x137` | 2 - Phase 17 verified baseline | Phase 17 |
| 52 | `KERNEL32.dll` | `TlsSetValue` | 0x04c2 | OK | OK | `0x141` | 2 - Phase 17 verified baseline | Phase 17 |
| 53 | `KERNEL32.dll` | `TryEnterCriticalSection` | 0x04c8 | OK | OK | `0x80` | 2 - Phase 17 verified baseline | Phase 17 |
| 54 | `KERNEL32.dll` | `UnhandledExceptionFilter` | 0x04ce | OK | OK | `phase18_stubs.S` (0x9610) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 55 | `KERNEL32.dll` | `VirtualProtect` | 0x04ec | OK | OK | `0xfdc` | 2 - Phase 17 verified baseline | Phase 17 |
| 56 | `KERNEL32.dll` | `VirtualQuery` | 0x04ee | OK | OK | `0x1ac` | 2 - Phase 17 verified baseline | Phase 17 |
| 57 | `KERNEL32.dll` | `WaitForMultipleObjects` | 0x04f4 | OK | OK | `0x410` | 2 - Phase 17 verified baseline | Phase 17 |
| 58 | `KERNEL32.dll` | `WaitForSingleObject` | 0x04f6 | OK | OK | `0x7a0` | 2 - Phase 17 verified baseline | Phase 17 |
| 59 | `KERNEL32.dll` | `WideCharToMultiByte` | 0x050e | OK | OK | `0x814` | 2 - Phase 17 verified baseline | Phase 17 |
| 60 | `msvcrt.dll` | `__C_specific_handler` | 0x0037 | OK | OK | `phase18_stubs.S` (0x9630) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 61 | `msvcrt.dll` | `___lc_codepage_func` | 0x003f | OK | OK | `0x70e0` | 2 - Phase 17 verified baseline | Phase 17 |
| 62 | `msvcrt.dll` | `__dllonexit` | 0x004e | NO | NO | — | 5 - Phase 19 (DLL / CRT internal tables) | Phase 19 |
| 63 | `msvcrt.dll` | `__doserrno` | 0x004f | OK | OK | `0x7010` | 2 - Phase 17 verified baseline | Phase 17 |
| 64 | `msvcrt.dll` | `__getmainargs` | 0x0051 | OK | OK | `0x7020` | 2 - Phase 17 verified baseline | Phase 17 |
| 65 | `msvcrt.dll` | `__initenv` | 0x0052 | OK | OK | `0x6018` | 2 - Phase 17 verified baseline | Phase 17 |
| 66 | `msvcrt.dll` | `__iob_func` | 0x0053 | OK | OK | `0x7120` | 2 - Phase 17 verified baseline | Phase 17 |
| 67 | `msvcrt.dll` | `__lconv_init` | 0x005a | OK | OK | `0x81b0` | 2 - Phase 17 verified baseline | Phase 17 |
| 68 | `msvcrt.dll` | `__mb_cur_max` | 0x005b | OK | OK | `0x600c` | 2 - Phase 17 verified baseline | Phase 17 |
| 69 | `msvcrt.dll` | `__pioinfo` | 0x005d | NO | NO | — | 5 - Phase 19 (DLL / CRT internal tables) | Phase 19 |
| 70 | `msvcrt.dll` | `__set_app_type` | 0x0060 | OK | OK | `0x8190` | 2 - Phase 17 verified baseline | Phase 17 |
| 71 | `msvcrt.dll` | `__setusermatherr` | 0x0062 | OK | OK | `0x81a0` | 2 - Phase 17 verified baseline | Phase 17 |
| 72 | `msvcrt.dll` | `_acmdln` | 0x0074 | OK | OK | `0x6010` | 2 - Phase 17 verified baseline | Phase 17 |
| 73 | `msvcrt.dll` | `_amsg_exit` | 0x007b | OK | OK | `0x8150` | 2 - Phase 17 verified baseline | Phase 17 |
| 74 | `msvcrt.dll` | `_beginthreadex` | 0x0089 | OK | OK | `phase18_stubs.S` (0x9130) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 75 | `msvcrt.dll` | `_cexit` | 0x008d | OK | OK | `0x8080` | 2 - Phase 17 verified baseline | Phase 17 |
| 76 | `msvcrt.dll` | `_endthreadex` | 0x00c7 | OK | OK | `phase18_stubs.S` (0x9220) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 77 | `msvcrt.dll` | `_errno` | 0x00cb | OK | OK | `0x7000` | 2 - Phase 17 verified baseline | Phase 17 |
| 78 | `msvcrt.dll` | `_fdopen` | 0x00e2 | OK | OK | `0x7b2c` | 2 - Phase 17 verified baseline | Phase 17 |
| 79 | `msvcrt.dll` | `_filelengthi64` | 0x00eb | OK | OK | `0x77d0` | 2 - Phase 17 verified baseline | Phase 17 |
| 80 | `msvcrt.dll` | `_fileno` | 0x00ed | OK | OK | `0x7140` | 2 - Phase 17 verified baseline | Phase 17 |
| 81 | `msvcrt.dll` | `_fileno` | 0x00ee | OK | OK | `0x7140` | 2 - Phase 17 verified baseline | Phase 17 |
| 82 | `msvcrt.dll` | `_fmode` | 0x00fd | OK | OK | `0x6008` | 2 - Phase 17 verified baseline | Phase 17 |
| 83 | `msvcrt.dll` | `_fstat64` | 0x010e | OK | OK | `0x8200` | 2 - Phase 17 verified baseline | Phase 17 |
| 84 | `msvcrt.dll` | `_ftime` | 0x0111 | NO | NO | — | 4 - Deferred CRT (time / wide stream) | Phase 19 |
| 85 | `msvcrt.dll` | `_initterm` | 0x0149 | OK | OK | `0xbdd` | 2 - Phase 17 verified baseline | Phase 17 |
| 86 | `msvcrt.dll` | `_lock` | 0x01b9 | OK | OK | `phase18_stubs.S` (0x93b0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 87 | `msvcrt.dll` | `_lseeki64` | 0x01bf | OK | OK | `0x7fa8` | 2 - Phase 17 verified baseline | Phase 17 |
| 88 | `msvcrt.dll` | `_onexit` | 0x0262 | OK | OK | `0x8000` | 2 - Phase 17 verified baseline | Phase 17 |
| 89 | `msvcrt.dll` | `_read` | 0x0281 | OK | OK | `0x7580` | 2 - Phase 17 verified baseline | Phase 17 |
| 90 | `msvcrt.dll` | `_setjmp` | 0x029a | OK | OK | `phase18_stubs.S` (0x97e0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 91 | `msvcrt.dll` | `_strnicmp` | 0x02eb | OK | OK | `0x911` | 2 - Phase 17 verified baseline | Phase 17 |
| 92 | `msvcrt.dll` | `_unlock` | 0x0332 | OK | OK | `phase18_stubs.S` (0x93d0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 93 | `msvcrt.dll` | `_write` | 0x03d8 | OK | OK | `0x7100` | 2 - Phase 17 verified baseline | Phase 17 |
| 94 | `msvcrt.dll` | `_write` | 0x03d9 | OK | OK | `0x7100` | 2 - Phase 17 verified baseline | Phase 17 |
| 95 | `msvcrt.dll` | `abort` | 0x0406 | OK | OK | `0x8130` | 2 - Phase 17 verified baseline | Phase 17 |
| 96 | `msvcrt.dll` | `calloc` | 0x0414 | OK | OK | `0xf80` | 2 - Phase 17 verified baseline | Phase 17 |
| 97 | `msvcrt.dll` | `exit` | 0x041f | OK | OK | `0x80e0` | 2 - Phase 17 verified baseline | Phase 17 |
| 98 | `msvcrt.dll` | `fclose` | 0x0422 | OK | OK | `0x7920` | 2 - Phase 17 verified baseline | Phase 17 |
| 99 | `msvcrt.dll` | `fflush` | 0x0425 | OK | OK | `0x7fc0` | 2 - Phase 17 verified baseline | Phase 17 |
| 100 | `msvcrt.dll` | `fgetpos` | 0x0427 | OK | OK | `0x7c50` | 2 - Phase 17 verified baseline | Phase 17 |
| 101 | `msvcrt.dll` | `fopen` | 0x042e | OK | OK | `0x7800` | 2 - Phase 17 verified baseline | Phase 17 |
| 102 | `msvcrt.dll` | `fprintf` | 0x0430 | OK | OK | `0x7440` | 2 - Phase 17 verified baseline | Phase 17 |
| 103 | `msvcrt.dll` | `fputc` | 0x0432 | OK | OK | `0x7e20` | 2 - Phase 17 verified baseline | Phase 17 |
| 104 | `msvcrt.dll` | `fputs` | 0x0433 | OK | OK | `0x7f20` | 2 - Phase 17 verified baseline | Phase 17 |
| 105 | `msvcrt.dll` | `fread` | 0x0436 | OK | OK | `0x7980` | 2 - Phase 17 verified baseline | Phase 17 |
| 106 | `msvcrt.dll` | `free` | 0x0437 | OK | OK | `0xa00` | 2 - Phase 17 verified baseline | Phase 17 |
| 107 | `msvcrt.dll` | `fsetpos` | 0x043e | OK | OK | `0x7df0` | 2 - Phase 17 verified baseline | Phase 17 |
| 108 | `msvcrt.dll` | `fwrite` | 0x0442 | OK | OK | `0x7990` | 2 - Phase 17 verified baseline | Phase 17 |
| 109 | `msvcrt.dll` | `getc` | 0x0445 | OK | OK | `0x7d40` | 2 - Phase 17 verified baseline | Phase 17 |
| 110 | `msvcrt.dll` | `getenv` | 0x0447 | OK | OK | `0x70f0` | 2 - Phase 17 verified baseline | Phase 17 |
| 111 | `msvcrt.dll` | `getwc` | 0x044a | NO | NO | — | 4 - Deferred CRT (time / wide stream) | Phase 19 |
| 112 | `msvcrt.dll` | `isspace` | 0x0457 | OK | OK | `0x9a0` | 2 - Phase 17 verified baseline | Phase 17 |
| 113 | `msvcrt.dll` | `iswctype` | 0x045d | OK | OK | `0x7080` | 2 - Phase 17 verified baseline | Phase 17 |
| 114 | `msvcrt.dll` | `localeconv` | 0x046a | OK | OK | `0x77c0` | 2 - Phase 17 verified baseline | Phase 17 |
| 115 | `msvcrt.dll` | `longjmp` | 0x0470 | OK | OK | `phase18_stubs.S` (0x98a0) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 116 | `msvcrt.dll` | `malloc` | 0x0471 | OK | OK | `0x9c0` | 2 - Phase 17 verified baseline | Phase 17 |
| 117 | `msvcrt.dll` | `memchr` | 0x0477 | OK | OK | `0xa60` | 2 - Phase 17 verified baseline | Phase 17 |
| 118 | `msvcrt.dll` | `memcmp` | 0x0478 | OK | OK | `0x8c0` | 2 - Phase 17 verified baseline | Phase 17 |
| 119 | `msvcrt.dll` | `memcpy` | 0x0479 | OK | OK | `0x800` | 2 - Phase 17 verified baseline | Phase 17 |
| 120 | `msvcrt.dll` | `memmove` | 0x047a | OK | OK | `0x840` | 2 - Phase 17 verified baseline | Phase 17 |
| 121 | `msvcrt.dll` | `memset` | 0x047c | OK | OK | `0x880` | 2 - Phase 17 verified baseline | Phase 17 |
| 122 | `msvcrt.dll` | `printf` | 0x0480 | OK | OK | `0x7400` | 2 - Phase 17 verified baseline | Phase 17 |
| 123 | `msvcrt.dll` | `putc` | 0x0482 | OK | OK | `0x7e20` | 2 - Phase 17 verified baseline | Phase 17 |
| 124 | `msvcrt.dll` | `putwc` | 0x0485 | NO | NO | — | 4 - Deferred CRT (time / wide stream) | Phase 19 |
| 125 | `msvcrt.dll` | `realloc` | 0x048c | OK | OK | `0xfa0` | 2 - Phase 17 verified baseline | Phase 17 |
| 126 | `msvcrt.dll` | `setlocale` | 0x0494 | OK | OK | `0x7790` | 2 - Phase 17 verified baseline | Phase 17 |
| 127 | `msvcrt.dll` | `setvbuf` | 0x0495 | OK | OK | `0x73d0` | 2 - Phase 17 verified baseline | Phase 17 |
| 128 | `msvcrt.dll` | `signal` | 0x0496 | OK | OK | `phase18_stubs.S` (0x9960) | 2 - Phase 18 bounded (host verified; QEMU pending) | Phase 18 |
| 129 | `msvcrt.dll` | `sprintf` | 0x0499 | OK | OK | `0x74c0` | 2 - Phase 17 verified baseline | Phase 17 |
| 130 | `msvcrt.dll` | `strcmp` | 0x04a2 | OK | OK | `0x940` | 2 - Phase 17 verified baseline | Phase 17 |
| 131 | `msvcrt.dll` | `strcoll` | 0x04a3 | OK | OK | `0x940` | 2 - Phase 17 verified baseline | Phase 17 |
| 132 | `msvcrt.dll` | `strerror` | 0x04a7 | OK | OK | `0x8410` | 2 - Phase 17 verified baseline | Phase 17 |
| 133 | `msvcrt.dll` | `strftime` | 0x04a8 | NO | NO | — | 4 - Deferred CRT (time / wide stream) | Phase 19 |
| 134 | `msvcrt.dll` | `strlen` | 0x04a9 | OK | OK | `0x900` | 2 - Phase 17 verified baseline | Phase 17 |
| 135 | `msvcrt.dll` | `strncmp` | 0x04ac | OK | OK | `0xa98` | 2 - Phase 17 verified baseline | Phase 17 |
| 136 | `msvcrt.dll` | `strxfrm` | 0x04b9 | OK | OK | `0x298` | 2 - Phase 17 verified baseline | Phase 17 |
| 137 | `msvcrt.dll` | `towlower` | 0x04c7 | OK | OK | `0xc0` | 2 - Phase 17 verified baseline | Phase 17 |
| 138 | `msvcrt.dll` | `towupper` | 0x04c8 | OK | OK | `0x728` | 2 - Phase 17 verified baseline | Phase 17 |
| 139 | `msvcrt.dll` | `ungetc` | 0x04c9 | OK | OK | `0x7d90` | 2 - Phase 17 verified baseline | Phase 17 |
| 140 | `msvcrt.dll` | `ungetwc` | 0x04ca | NO | NO | — | 4 - Deferred CRT (time / wide stream) | Phase 19 |
| 141 | `msvcrt.dll` | `vfprintf` | 0x04cb | OK | OK | `0x7480` | 2 - Phase 17 verified baseline | Phase 17 |
| 142 | `msvcrt.dll` | `wcscoll` | 0x04dc | OK | OK | `0x894` | 2 - Phase 17 verified baseline | Phase 17 |
| 143 | `msvcrt.dll` | `wcsftime` | 0x04e0 | NO | NO | — | 4 - Deferred CRT (time / wide stream) | Phase 19 |
| 144 | `msvcrt.dll` | `wcslen` | 0x04e1 | OK | OK | `0xb10` | 2 - Phase 17 verified baseline | Phase 17 |
| 145 | `msvcrt.dll` | `wcsxfrm` | 0x04f4 | OK | OK | `0xa12` | 2 - Phase 17 verified baseline | Phase 17 |

## 5. Remaining 8 Non-Phase-18 Unresolved Imports

- **Phase 19 (dynamic DLL / internal CRT tables):** `msvcrt.dll!__dllonexit`, `msvcrt.dll!__pioinfo`.
- **Deferred CRT (time formatting / wide streams):** `msvcrt.dll!_ftime`, `msvcrt.dll!strftime`, `msvcrt.dll!wcsftime`, `msvcrt.dll!getwc`, `msvcrt.dll!putwc`, `msvcrt.dll!ungetwc`.

## 6. Explicit Limitations

- Single-CPU scheduler only (no SMP/TLB shootdown).
- `SetThreadContext` accepts `CONTEXT_CONTROL | CONTEXT_INTEGER` only; cannot alter `CS`/`SS`/`IOPL`/`IF`/kernel addresses.
- `GetThreadContext` reads the ring-3 register snapshot captured at the thread's most recent syscall boundary.
- `_beginthreadex` rejects nonzero `initflag` (such as `CREATE_SUSPENDED`) with `EINVAL`.
- `CreateThread` / `_beginthreadex` use a fixed 4-page user stack and reject security descriptors.
- `signal()` stores process-local handlers for `SIGINT`/`SIGILL`/`SIGFPE`/`SIGSEGV`/`SIGTERM`/`SIGABRT`; hardware fault-to-signal delivery is not wired (native fault isolation still terminates the offending ring-3 process).
- Full C++ exception handling (`_CxxThrowException`, `type_info`, RTTI) and `FPU/XSTATE` context restore remain future work.
- All guest handlers (`__C_specific_handler`, `UnhandledExceptionFilter`, `__finally`, user thread entrypoints) execute strictly in ring 3.

## 7. Linux & QEMU Verification Commands

```bash
cd /media/sf_HEART_OS
make BUILD=/tmp/heartos-phase18-final test-phase18-generated
make BUILD=/tmp/heartos-phase18-final test-phase18-runtime
make BUILD=/tmp/heartos-phase18-final test
make BUILD=/tmp/heartos-phase18-final QEMU_UTC_RTC=1 run-uefi
```

Guest acceptance (approve ValveManager prompts):

```text
hrun p18test.exe
hrun p18test.exe
hrun filetest.exe
hrun exttest.exe
hrun couttest.exe
hrun loctest.exe
hrun crttest.exe alpha "two words" ""
hrun strtest.exe
hrun realloc.exe
hrun cintest.exe
hrun linetest.exe
hrun termtest.exe
hrun tlsinit.exe
hrun clocktst.exe
```

## 8. Recommended First Phase 19 Task

Implement the bounded PE/DLL export directory parser (`Export Directory` index 0) and minimal loaded-module list (`PEB->Ldr`), then expose process-local `__pioinfo` and `__dllonexit` plus the 6 remaining deferred CRT imports (`_ftime`, `strftime`, `wcsftime`, `getwc`, `putwc`, `ungetwc`) to bring `baap programming.exe` to **145/145** import resolution for controlled guest launch qualification.
