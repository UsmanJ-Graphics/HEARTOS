#!/usr/bin/env python3
"""Check that HeartOS's generated launcher fixtures are byte-reproducible."""

import hashlib
import pathlib
import struct
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE_SCRIPTS = (
    ("build_hello_elf.py", "HELLO.ELF", ()),
    ("build_syscall_probe_elf.py", "PROBE.ELF", ()),
    ("build_capability_probe_elf.py", "CAPTEST.ELF", ()),
    ("build_hello_pe64.py", "HELLO.EXE", ()),
    ("build_memory_api_pe64.py", "MEMTEST.EXE", ()),
    ("build_overwrite_pointer_probe_elf.py", "BADWRITE.ELF", ()),
    ("build_syscall_buffer_probe_elf.py", "BADPTR.ELF", ()),
    ("build_lowbase_pe64.py", "LOWBASE.EXE", ()),
    ("build_memory_api_pe64.py", "REALLOC.EXE", ("--realloc-suite",)),
    ("build_memory_api_pe64.py", "ATOMTEST.EXE", ("--atom-suite",)),
    ("build_memory_api_pe64.py", "TLSTEST.EXE", ("--tls-suite",)),
    ("build_memory_api_pe64.py", "CRITSECT.EXE",
     ("--critical-section-suite",)),
    ("build_memory_api_pe64.py", "STRTEST.EXE", ("--crt-string-suite",)),
    ("build_memory_api_pe64.py", "DBCSTEST.EXE", ("--dbcs-suite",)),
    ("build_memory_api_pe64.py", "WIDETEST.EXE", ("--wide-char-suite",)),
    ("build_memory_api_pe64.py", "MODULETEST.EXE", ("--module-test",)),
    ("build_virtualquery_pe64.py", "VIRTUALQUERY.EXE", ("--virtualquery-suite",)),
    ("build_vprotect_pe64.py", "VPROTECT.EXE", ("--vprotect-suite",)),
    ("build_terminate_process_pe64.py", "TERMTEST.EXE", ()),
    ("build_static_tls_reject_pe64.py", "TLSREJ.EXE", ()),
    ("build_crt_locale_pe64.py", "LOCTEST.EXE", ()),
    ("build_static_tls_pe64.py", "TLSINIT.EXE", ()),
    ("build_clock_pe64.py", "CLOCKTST.EXE", ()),
    ("build_crt_startup_pe64.py", "CRTTEST.EXE", ()),
    ("build_crt_console_pe64.py", "COUTTEST.EXE", ()),
    ("build_crt_input_pe64.py", "CINTEST.EXE", ()),
    ("build_crt_line_pe64.py", "LINETEST.EXE", ()),
    ("build_crt_file_pe64.py", "FILETEST.EXE", ()),
    ("build_crt_ext_pe64.py", "EXTTEST.EXE", ()),
    ("build_phase18_pe64.py", "P18TEST.EXE", ()),
    ("build_phase19_pe64.py", "P19TEST.EXE", ()),
)


def digest(path: pathlib.Path) -> bytes:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            result.update(chunk)
    return result.digest()


def build_fixture_set(directory):
    directory.mkdir(parents=True)
    outputs = {
        "HELLO.ELF": directory / "HELLO.ELF",
        "PROBE.ELF": directory / "PROBE.ELF",
        "CAPTEST.ELF": directory / "CAPTEST.ELF",
        "HELLO.EXE": directory / "HELLO.EXE",
        "MEMTEST.EXE": directory / "MEMTEST.EXE",
        "BADWRITE.ELF": directory / "BADWRITE.ELF",
        "BADPTR.ELF": directory / "BADPTR.ELF",
        "LOWBASE.EXE": directory / "LOWBASE.EXE",
        "REALLOC.EXE": directory / "REALLOC.EXE",
        "ATOMTEST.EXE": directory / "ATOMTEST.EXE",
        "TLSTEST.EXE": directory / "TLSTEST.EXE",
        "CRITSECT.EXE": directory / "CRITSECT.EXE",
        "STRTEST.EXE": directory / "STRTEST.EXE",
        "DBCSTEST.EXE": directory / "DBCSTEST.EXE",
        "WIDETEST.EXE": directory / "WIDETEST.EXE",
        "MODULETEST.EXE": directory / "MODULETEST.EXE",
        "VIRTUALQUERY.EXE": directory / "VIRTUALQUERY.EXE",
        "VPROTECT.EXE": directory / "VPROTECT.EXE",
        "TERMTEST.EXE": directory / "TERMTEST.EXE",
        "TLSREJ.EXE": directory / "TLSREJ.EXE",
        "LOCTEST.EXE": directory / "LOCTEST.EXE",
        "TLSINIT.EXE": directory / "TLSINIT.EXE",
        "CLOCKTST.EXE": directory / "CLOCKTST.EXE",
        "CRTTEST.EXE": directory / "CRTTEST.EXE",
        "COUTTEST.EXE": directory / "COUTTEST.EXE",
        "CINTEST.EXE": directory / "CINTEST.EXE",
        "LINETEST.EXE": directory / "LINETEST.EXE",
        "FILETEST.EXE": directory / "FILETEST.EXE",
        "EXTTEST.EXE": directory / "EXTTEST.EXE",
        "P18TEST.EXE": directory / "P18TEST.EXE",
        "P19TEST.EXE": directory / "P19TEST.EXE",
        **{name + ".EXE": directory / "phase20" / (name + ".EXE")
           for name in ("P20TEST", "WINTST", "MSGTEST", "INPUTGUI",
                        "GDITEST", "TEXTGUI", "CTRLTEST", "DLGTEST",
                        "CLIPTEST", "MULTIWIN", "WINPAD")},
    }
    for script, name, extra_args in FIXTURE_SCRIPTS:
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script),
             str(outputs[name]), *extra_args],
            cwd=ROOT,
            check=True,
            stdout=subprocess.DEVNULL,
        )

    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_phase20_fixtures.py"),
         "--out", str(directory / "phase20")],
        cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
    )

    disk_image = directory / "launcher-test.img"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "create_ahci_test_disk.py"),
            str(disk_image),
            str(outputs["HELLO.ELF"]),
            str(outputs["PROBE.ELF"]),
            str(outputs["CAPTEST.ELF"]),
            str(outputs["HELLO.EXE"]),
            str(outputs["MEMTEST.EXE"]),
            str(outputs["BADWRITE.ELF"]),
            str(outputs["BADPTR.ELF"]),
            str(outputs["LOWBASE.EXE"]),
            str(outputs["REALLOC.EXE"]),
            str(outputs["ATOMTEST.EXE"]),
            str(outputs["TLSTEST.EXE"]),
            str(outputs["CRITSECT.EXE"]),
            str(outputs["STRTEST.EXE"]),
            str(outputs["DBCSTEST.EXE"]),
            str(outputs["WIDETEST.EXE"]),
            str(outputs["MODULETEST.EXE"]),
            str(outputs["VIRTUALQUERY.EXE"]),
            str(outputs["VPROTECT.EXE"]),
            str(outputs["TERMTEST.EXE"]),
            str(outputs["TLSREJ.EXE"]),
            str(outputs["LOCTEST.EXE"]),
            str(outputs["TLSINIT.EXE"]),
            str(outputs["CLOCKTST.EXE"]),
            str(outputs["CRTTEST.EXE"]),
            str(outputs["COUTTEST.EXE"]),
            str(outputs["CINTEST.EXE"]),
            str(outputs["LINETEST.EXE"]),
            str(outputs["FILETEST.EXE"]),
            str(outputs["EXTTEST.EXE"]),
            str(outputs["P18TEST.EXE"]),
            str(outputs["P19TEST.EXE"]),
            *(str(outputs[name + ".EXE"]) for name in
              ("P20TEST", "WINTST", "MSGTEST", "INPUTGUI", "GDITEST",
               "TEXTGUI", "CTRLTEST", "DLGTEST", "CLIPTEST",
               "MULTIWIN", "WINPAD")),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    outputs["launcher-test.img"] = disk_image
    return outputs


def memory_fixture_import_calls(path: pathlib.Path):
    image = path.read_bytes()
    text = image[0x200:0xA00]
    if b"/HELLO.TXT\0" not in text:
        return False
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_off + 24
    import_rva = struct.unpack_from("<I", image, optional + 112 + 8)[0]
    expected_targets = set()
    descriptor = 0
    while True:
        desc_off = 0xA00 + import_rva - 0x2000 + descriptor * 20
        ilt, _, _, module, iat = struct.unpack_from("<IIIII", image, desc_off)
        if not any((ilt, module, iat)):
            break
        index = 0
        while struct.unpack_from("<Q", image, 0xA00 + ilt - 0x2000 + index * 8)[0]:
            expected_targets.add(iat + index * 8)
            index += 1
        descriptor += 1
    calls = []
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        calls.append(target)
    return len(calls) >= 40


def tls_fixture_import_contract(path: pathlib.Path):
    image = path.read_bytes()
    if len(image) > 4096 or b"Win32 process-private TLS APIs passed.\r\n" not in image:
        return False
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_off + 24
    import_rva = struct.unpack_from("<I", image, optional + 112 + 8)[0]
    names = set()
    expected_targets = set()
    descriptor = 0
    while True:
        desc_off = 0xA00 + import_rva - 0x2000 + descriptor * 20
        ilt, _, _, _, iat = struct.unpack_from("<IIIII", image, desc_off)
        if not any((ilt, iat)):
            break
        index = 0
        while True:
            thunk = struct.unpack_from(
                "<Q", image, 0xA00 + ilt - 0x2000 + index * 8)[0]
            if not thunk:
                break
            name_off = 0xA00 + thunk - 0x2000 + 2
            names.add(image[name_off:image.index(b"\0", name_off)].decode())
            expected_targets.add(iat + index * 8)
            index += 1
        descriptor += 1
    text = image[0x200:0xA00]
    call_targets = []
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        call_targets.append(target)
    return names == {
        "ExitProcess", "GetStdHandle", "WriteFile", "GetLastError",
        "SetLastError", "TlsAlloc", "TlsGetValue", "TlsSetValue",
    } and len(call_targets) >= 20


def critical_section_fixture_import_contract(path: pathlib.Path):
    image = path.read_bytes()
    if (len(image) != 4096 or
            b"Win64 critical-section subset passed.\r\n" not in image):
        return False
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_off + 24
    import_rva = struct.unpack_from("<I", image, optional + 112 + 8)[0]
    names = set()
    expected_targets = set()
    descriptor = 0
    while True:
        desc_off = 0xA00 + import_rva - 0x2000 + descriptor * 20
        ilt, _, _, _, iat = struct.unpack_from("<IIIII", image, desc_off)
        if not any((ilt, iat)):
            break
        index = 0
        while True:
            thunk = struct.unpack_from(
                "<Q", image, 0xA00 + ilt - 0x2000 + index * 8)[0]
            if not thunk:
                break
            name_off = 0xA00 + thunk - 0x2000 + 2
            names.add(image[name_off:image.index(b"\0", name_off)].decode())
            expected_targets.add(iat + index * 8)
            index += 1
        descriptor += 1
    text = image[0x200:0xA00]
    call_targets = set()
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        call_targets.add(target)
    return (names == {
        "ExitProcess", "GetStdHandle", "WriteFile",
        "InitializeCriticalSection", "DeleteCriticalSection",
        "EnterCriticalSection", "LeaveCriticalSection",
        "TryEnterCriticalSection", "SetCriticalSectionSpinCount",
    } and call_targets == expected_targets)


def crt_string_fixture_import_contract(path: pathlib.Path):
    image = path.read_bytes()
    if (len(image) != 4096 or
            b"Win64 CRT/query/_strnicmp/isspace/affinity and duplicated-handle APIs passed.\r\n"
            not in image):
        return False
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_off + 24
    import_rva = struct.unpack_from("<I", image, optional + 112 + 8)[0]
    names = set()
    expected_targets = set()
    descriptor = 0
    while True:
        desc_off = 0xA00 + import_rva - 0x2000 + descriptor * 20
        ilt, _, _, _, iat = struct.unpack_from("<IIIII", image, desc_off)
        if not any((ilt, iat)):
            break
        index = 0
        while True:
            thunk = struct.unpack_from(
                "<Q", image, 0xA00 + ilt - 0x2000 + index * 8)[0]
            if not thunk:
                break
            name_off = 0xA00 + thunk - 0x2000 + 2
            names.add(image[name_off:image.index(b"\0", name_off)].decode())
            expected_targets.add(iat + index * 8)
            index += 1
        descriptor += 1
    text = image[0x200:0xA00]
    call_targets = set()
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        call_targets.add(target)
    return (names == {
        "ExitProcess", "GetStdHandle", "WriteFile",
        "GetStartupInfoA", "GetCurrentProcess", "GetCurrentThread",
        "GetThreadPriority",
        "GetProcessAffinityMask", "SetProcessAffinityMask", "GetLastError",
        "SetLastError", "CreateEventA", "SetEvent", "WaitForSingleObject",
        "CloseHandle",
        "GetHandleInformation", "DuplicateHandle",
        "memchr", "strncmp", "_strnicmp", "wcslen", "isspace",
    } and call_targets == expected_targets)


def dbcs_fixture_import_contract(path: pathlib.Path):
    image = path.read_bytes()
    if (len(image) != 4096 or
            b"Win64 DBCS lead-byte query subset passed.\r\n" not in image):
        return False
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_off + 24
    import_rva = struct.unpack_from("<I", image, optional + 112 + 8)[0]
    names = set()
    expected_targets = set()
    descriptor = 0
    while True:
        desc_off = 0xA00 + import_rva - 0x2000 + descriptor * 20
        ilt, _, _, module_rva, iat = struct.unpack_from(
            "<IIIII", image, desc_off)
        if not any((ilt, module_rva, iat)):
            break
        module_off = 0xA00 + module_rva - 0x2000
        if image[module_off:image.index(b"\0", module_off)] != b"KERNEL32.dll":
            return False
        index = 0
        while True:
            thunk = struct.unpack_from(
                "<Q", image, 0xA00 + ilt - 0x2000 + index * 8)[0]
            if not thunk:
                break
            name_off = 0xA00 + thunk - 0x2000 + 2
            names.add(image[name_off:image.index(b"\0", name_off)].decode())
            expected_targets.add(iat + index * 8)
            index += 1
        descriptor += 1
    text = image[0x200:0xA00]
    call_targets = set()
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        call_targets.add(target)
    return (names == {
        "ExitProcess", "GetStdHandle", "WriteFile", "IsDBCSLeadByteEx",
        "SetLastError", "GetLastError",
    } and call_targets == expected_targets)


def wide_char_fixture_import_contract(path: pathlib.Path):
    image = path.read_bytes()
    if (len(image) != 4096 or
            b"Win64 UTF-8 and CP1252 codepage subset passed.\r\n" not in image):
        return False
    pe_off = struct.unpack_from("<I", image, 0x3C)[0]
    optional = pe_off + 24
    import_rva = struct.unpack_from("<I", image, optional + 112 + 8)[0]
    names = set()
    expected_targets = set()
    descriptor = 0
    while True:
        desc_off = 0xA00 + import_rva - 0x2000 + descriptor * 20
        ilt, _, _, module_rva, iat = struct.unpack_from(
            "<IIIII", image, desc_off)
        if not any((ilt, module_rva, iat)):
            break
        module_off = 0xA00 + module_rva - 0x2000
        if image[module_off:image.index(b"\0", module_off)] != b"KERNEL32.dll":
            return False
        index = 0
        while True:
            thunk = struct.unpack_from(
                "<Q", image, 0xA00 + ilt - 0x2000 + index * 8)[0]
            if not thunk:
                break
            name_off = 0xA00 + thunk - 0x2000 + 2
            names.add(image[name_off:image.index(b"\0", name_off)].decode())
            expected_targets.add(iat + index * 8)
            index += 1
        descriptor += 1
    text = image[0x200:0xA00]
    call_targets = set()
    for offset in range(len(text) - 5):
        if text[offset:offset + 2] != b"\xFF\x15":
            continue
        displacement = struct.unpack_from("<i", text, offset + 2)[0]
        target = 0x1000 + offset + 6 + displacement
        if target not in expected_targets:
            return False
        call_targets.add(target)
    return (names == {
        "ExitProcess", "GetStdHandle", "WriteFile", "MultiByteToWideChar",
        "WideCharToMultiByte", "SetLastError", "GetLastError",
    } and call_targets == expected_targets)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="heartos-repro-") as temporary:
        root = pathlib.Path(temporary)
        first = build_fixture_set(root / "first")
        second = build_fixture_set(root / "second")

        if not memory_fixture_import_calls(first["MEMTEST.EXE"]):
            print("FAIL: MEMTEST.EXE has an unpatched or unexpected import call")
            return 1
        if not tls_fixture_import_contract(first["TLSTEST.EXE"]):
            print("FAIL: TLSTEST.EXE imports or calls are incomplete")
            return 1
        if not critical_section_fixture_import_contract(first["CRITSECT.EXE"]):
            print("FAIL: CRITSECT.EXE imports or calls are incomplete")
            return 1
        if not crt_string_fixture_import_contract(first["STRTEST.EXE"]):
            print("FAIL: STRTEST.EXE imports or calls are incomplete")
            return 1
        if not dbcs_fixture_import_contract(first["DBCSTEST.EXE"]):
            print("FAIL: DBCSTEST.EXE imports or calls are incomplete")
            return 1
        if not wide_char_fixture_import_contract(first["WIDETEST.EXE"]):
            print("FAIL: WIDETEST.EXE imports or calls are incomplete")
            return 1

        # Verify static TLS structure; never execute the fixture on the host.
        tls = first["TLSREJ.EXE"].read_bytes()
        if (len(tls) != 0x600 or
                struct.unpack_from("<II", tls, 0x80 + 24 + 112 + 9 * 8) != (0x2000, 40) or
                struct.unpack_from("<QQQQII", tls, 0x400) != (
                    0x140002040, 0x140002048, 0x140002050, 0x140002058, 4096, 0) or
                tls[0x440:0x448] != b"TLSprobe" or
                struct.unpack_from("<QQ", tls, 0x458) != (0x140001010, 0) or
                tls[0x200:0x203] != b"\x31\xc0\xc3" or tls[0x210] != 0xC3):
            print("FAIL: TLSREJ.EXE static TLS fixture contract")
            return 1

        locale = first["LOCTEST.EXE"].read_bytes()
        if len(locale) != 4096 or b"Win64 CRT C-locale and _initterm subset passed.\r\n" not in locale:
            print("FAIL: LOCTEST.EXE fixture size/message")
            return 1
        clock = first["CLOCKTST.EXE"].read_bytes()
        if not 0 < len(clock) <= 4096 or b"GetSystemTimeAsFileTime\0" not in clock:
            print("FAIL: CLOCKTST.EXE fixture contract")
            return 1
        crt = first["CRTTEST.EXE"].read_bytes()
        if len(crt) != 3072 or b"Win64 CRT startup argv and process-local state passed.\r\n" not in crt:
            print("FAIL: CRTTEST.EXE fixture contract")
            return 1
        console = first["COUTTEST.EXE"].read_bytes()
        if (len(console) != 3072 or b"Win64 CRT unbuffered console output passed.\n" not in console
                or b"Win64 CRT bounded formatting passed.\n" not in console):
            print("FAIL: COUTTEST.EXE fixture contract")
            return 1
        input_pe = first["CINTEST.EXE"].read_bytes()
        if len(input_pe) != 3072 or b"Win64 CRT raw console input and pushback passed.\n" not in input_pe:
            print("FAIL: CINTEST.EXE fixture contract")
            return 1
        line_pe = first["LINETEST.EXE"].read_bytes()
        if len(line_pe) != 3072 or b"Win64 CRT cooked console lines passed.\n" not in line_pe:
            print("FAIL: LINETEST.EXE fixture contract")
            return 1
        positive_tls = first["TLSINIT.EXE"].read_bytes()
        if (len(positive_tls) != 4096 or
                b"Win64 static TLS initial-thread callbacks passed.\r\n" not in positive_tls or
                struct.unpack_from("<QQQQII", positive_tls, 0xc00) !=
                    (0x140002240, 0x140002248, 0x140002250, 0x140002258, 8, 0)):
            print("FAIL: TLSINIT.EXE fixture contract")
            return 1
        phase20_names = ("P20TEST", "WINTST", "MSGTEST", "INPUTGUI",
                         "GDITEST", "TEXTGUI", "CTRLTEST", "DLGTEST",
                         "CLIPTEST", "MULTIWIN", "WINPAD")
        for name in phase20_names:
            image = first[name + ".EXE"].read_bytes()
            if len(image) < 0x100 or image[:2] != b"MZ":
                print(f"FAIL: {name}.EXE is not a complete PE image")
                return 1
            pe = struct.unpack_from("<I", image, 0x3C)[0]
            if pe + 24 > len(image) or image[pe:pe + 4] != b"PE\0\0":
                print(f"FAIL: {name}.EXE has an invalid PE signature")
                return 1
            coff = pe + 4
            optional = coff + 20
            optional_size = struct.unpack_from("<H", image, coff + 16)[0]
            if (struct.unpack_from("<H", image, optional)[0] != 0x20B or
                    optional_size < 68 or optional + optional_size > len(image)):
                print(f"FAIL: {name}.EXE has an invalid PE32+ optional header")
                return 1
            timestamp = struct.unpack_from("<I", image, coff + 4)[0]
            checksum = struct.unpack_from("<I", image, optional + 64)[0]
            if timestamp != 0 or checksum != 0:
                print(f"FAIL: {name}.EXE is not normalized (timestamp={timestamp:#x}, checksum={checksum:#x})")
                return 1
            if digest(first[name + ".EXE"]) != digest(second[name + ".EXE"]):
                print(f"FAIL: {name}.EXE differs between independent builds")
                return 1
            print(f"PASS: {name}.EXE deterministic ({len(image)} bytes, timestamp=0, checksum=0)")

        for name in first:
            if digest(first[name]) != digest(second[name]):
                print(f"FAIL: generated {name} differs between identical builds")
                return 1

    print("PASS: launcher ELF/PE fixtures and GPT/FAT32 image are byte-reproducible")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
