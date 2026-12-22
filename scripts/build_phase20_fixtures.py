#!/usr/bin/env python3
"""Build and import-check the HeartOS Phase 20 GUI fixtures.

Every fixture is an independently compiled PE32+ x86-64 Windows GUI executable
built with MinGW-w64. Fixtures use -nostdlib -Wl,--entry=WinMain so they bind
only against the bounded KERNEL32/USER32/GDI32 imports supported by HeartOS.
The script compiles each fixture with -Werror, rejects import module names that
exceed the PE64 loader's 31-byte storage, and verifies every named import
through the production WinAPI resolver using heartos_import_checker.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = ROOT / "tests" / "win64_gui_app"
FIXTURES = [
    "p20test",
    "wintst",
    "msgtest",
    "inputgui",
    "gditest",
    "textgui",
    "ctrltest",
    "dlgtest",
    "cliptest",
    "multiwin",
    "winpad",
]

TOOL_DIRS = [
    Path(r"C:\msys64\ucrt64\bin"),
    Path(r"C:\msys64\mingw64\bin"),
    Path(r"C:\msys64\usr\bin"),
]


def find_tool(*names):
    for name in names:
        found = shutil.which(name)
        if found:
            return found
        for directory in TOOL_DIRS:
            candidate = directory / name
            if candidate.exists():
                return str(candidate)
    raise SystemExit("error: required tool not found: " + " / ".join(names))


def run(args, **kwargs):
    proc = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if proc.returncode != 0:
        sys.stderr.write("command failed: " + " ".join(map(str, args)) + "\n")
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode)
    return proc


def build_fixture(cc, name, outdir):
    exe = outdir / (name.upper() + ".EXE")
    src = FIXTURE_DIR / (name + ".c")
    if not src.exists():
        raise SystemExit(f"error: missing fixture source {src}")
    run([
        cc,
        "-O2", "-Wall", "-Wextra", "-Werror",
        "-mwindows", "-nostdlib", "-fno-builtin",
        "-Wl,--entry=WinMain,--no-insert-timestamp",
        str(src),
        "-lkernel32", "-luser32", "-lgdi32",
        "-o", str(exe),
    ])
    # GNU ld may merge .idata into read-only .rdata. The kernel correctly
    # requires every FirstThunk slot to be writable during import binding.
    # Mark only sections containing IAT slots writable; never grant execute.
    run([sys.executable, str(ROOT / "scripts" / "pe_iat_permissions.py"),
         str(exe)])
    return exe


def check_imports(python, checker, exe):
    report = run([python, str(ROOT / "scripts" / "pe_import_report.py"),
                  "--json", str(exe)])
    data = json.loads(report.stdout)
    if data.get("format") != "PE32+":
        return [f"{exe.name}: not PE32+ ({data.get('format')})"]
    if data.get("machine") != "0x8664":
        return [f"{exe.name}: unexpected machine {data.get('machine')}"]

    errors = []
    lines = []
    for module in data.get("imports", []):
        dll = module.get("dll", "")
        if not dll:
            errors.append(f"{exe.name}: empty import module name")
            continue
        if len(dll) >= 32:
            errors.append(
                f"{exe.name}: module name exceeds 31-byte PE64 loader field: {dll}")
            continue
        for entry in module.get("imports", []):
            name = entry.get("name")
            if not name:
                errors.append(f"{exe.name}: ordinal import from {dll} unsupported")
            elif len(name) >= 64:
                errors.append(
                    f"{exe.name}: import name exceeds 63-byte PE64 loader field: {name}")
            else:
                lines.append(f"{dll} {name}")

    if not lines and not errors:
        errors.append(f"{exe.name}: no named imports found")
    if errors:
        return errors

    resolved = run([str(checker)], input="\n".join(lines) + "\n")
    out_lines = [line for line in resolved.stdout.splitlines() if line.strip()]
    if len(out_lines) != len(lines):
        return [f"{exe.name}: checker returned {len(out_lines)} of {len(lines)} rows"]
    for line in out_lines:
        parts = line.split("\t")
        if len(parts) != 3 or parts[2] != "resolved":
            errors.append(f"{exe.name}: unresolved import: {line}")
    if not errors:
        print(f"PASS {exe.name}: size={exe.stat().st_size} imports={len(lines)} "
              f"resolved={len(lines)}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(ROOT / "build" / "phase20-fixtures"),
                        help="output directory for built fixtures")
    parser.add_argument("--only", nargs="*", default=None,
                        help="optional subset of fixture names")
    args = parser.parse_args()

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)

    suffix = ".exe" if os.name == "nt" else ""
    cc = find_tool("x86_64-w64-mingw32-gcc" + suffix,
                   "x86_64-w64-mingw32-gcc")
    cxx_name = "g++" + suffix if os.name == "nt" else "g++"
    cxx = find_tool(cxx_name, "x86_64-w64-mingw32-g++" + suffix,
                    "x86_64-w64-mingw32-g++")
    python = sys.executable

    checker = outdir / ("p20_import_checker" + suffix)
    run([
        cxx, "-std=c++17", "-O2", "-Wall", "-Wextra",
        "-DHEARTOS_HOST_TEST", "-I", str(ROOT),
        str(ROOT / "scripts" / "heartos_import_checker.cpp"),
        str(ROOT / "kernel" / "process" / "winapi_compat.cpp"),
        "-o", str(checker),
    ])

    names = args.only if args.only else FIXTURES
    for name in names:
        if name not in FIXTURES:
            raise SystemExit(f"error: unknown fixture {name}")

    all_errors = []
    for name in names:
        exe = build_fixture(cc, name, outdir)
        all_errors.extend(check_imports(python, checker, exe))

    if all_errors:
        for err in all_errors:
            sys.stderr.write("FAIL: " + err + "\n")
        raise SystemExit(1)
    print(f"PASS: {len(names)} Phase 20 GUI fixtures built; all imports resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
