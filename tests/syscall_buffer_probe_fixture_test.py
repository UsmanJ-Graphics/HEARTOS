#!/usr/bin/env python3
"""Host check of the generated BADPTR.ELF fixture (standard library only).

What this validates: the generated ELF bytes, the instruction encodings the
generator emits (via a tiny emulator that understands only those
instructions), the syscall numbers and register arguments handed to WRITE,
GET_TELEMETRY and GET_HEART_RECORDS, the exact 64-bit return-value handling,
the console output, the exit codes, the "stop at the first unexpected result"
behavior, and where the fixture lands in the disposable GPT/FAT32 image.

What it does NOT validate: the real kernel. Nothing here executes ring-3
code or runs heartos_syscall_dispatch. `kernel_model` below is a small model
of the documented argument checks, used only to feed the emulator plausible
return values for the fixture's own arguments; it is not evidence that the
kernel behaves that way. QEMU (`hrun BADPTR.ELF`) is required to exercise the
real dispatcher.
"""

import importlib.util
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_module(name, relative_path):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe = load_module("badptr", "scripts/build_syscall_buffer_probe_elf.py")
badwrite = load_module("badwrite", "scripts/build_overwrite_pointer_probe_elf.py")
capprobe = load_module("capprobe", "scripts/build_capability_probe_elf.py")
diskgen = load_module("diskgen", "scripts/create_ahci_test_disk.py")
SCRIPT = ROOT / "scripts" / "build_syscall_buffer_probe_elf.py"
HEADER = (ROOT / "include" / "heartos_syscall.h").read_text()

MASK64 = (1 << 64) - 1
PAGE = 4096
EINVAL = -22
EFAULT = -14
MAX_WRITE_LENGTH = 256  # kernel/syscall/syscall.cpp MAX_WRITE_LENGTH


def header_define(name):
    match = re.search(rf"#define {name} (\d+)\b", HEADER)
    assert match, f"{name} missing from heartos_syscall.h"
    return int(match.group(1))


def source_constant(relative_path, name):
    text = (ROOT / relative_path).read_text()
    match = re.search(rf"{name}\s*=\s*(0x[0-9A-Fa-f]+)", text)
    assert match, f"{name} not found in {relative_path}"
    return int(match.group(1), 16)


class EmulationError(AssertionError):
    pass


def kernel_model(number, rdi, rsi, readable, writable, history_count):
    """Documented argument checks, for feeding the emulator only."""
    def inside(ranges, address, size):
        return any(start <= address and address + size <= stop
                   for start, stop in ranges)

    if number == probe.SYSCALL_WRITE:
        if rsi > MAX_WRITE_LENGTH:
            return EINVAL
        return rsi if inside(readable, rdi, max(rsi, 1)) else EFAULT
    if number == probe.SYSCALL_GET_TELEMETRY:
        return 0 if rdi and inside(writable, rdi, 1) else EFAULT
    if number == probe.SYSCALL_GET_HEART_RECORDS:
        if rsi == 0 or rsi > 32:
            return EINVAL
        if history_count == 0:
            return 0  # empty history returns before the pointer is checked
        return min(history_count, rsi) if rdi and inside(writable, rdi, 1) \
            else EFAULT
    raise EmulationError(f"model has no syscall {number}")


def run_fixture(image, results=None, history_count=3):
    """Emulate the fixture.

    results maps a bad-pointer syscall number to a fixed return value;
    anything missing falls back to kernel_model. Calls that pass a pointer
    inside the image (the fixture's own messages) always use the model.
    """
    results = results or {}
    base = probe.USER_BASE
    entry, = struct.unpack_from("<Q", image, 24)
    mapped = (base, base + ((len(image) + PAGE - 1) // PAGE) * PAGE)
    readable, writable = [mapped], []  # the image is mapped R+X only
    regs = {"rax": 0, "rdi": 0, "rsi": 0}
    stack, flag_equal = [], False
    calls, writes = [], []
    rip = entry - base

    def signed8(offset):
        return struct.unpack_from("<b", image, offset)[0]

    for _ in range(1000):
        if not 0 <= rip < len(image):
            raise EmulationError(f"RIP left the image: {rip:#x}")
        op = image[rip]
        if op == 0x6A:  # push imm8
            stack.append(signed8(rip + 1) & MASK64)
            rip += 2
        elif op == 0x58:  # pop rax
            regs["rax"] = stack.pop()
            rip += 1
        elif op == 0x5F:  # pop rdi
            regs["rdi"] = stack.pop()
            rip += 1
        elif image[rip:rip + 3] == b"\x48\x8D\x3D":  # lea rdi,[rip+disp32]
            disp, = struct.unpack_from("<i", image, rip + 3)
            regs["rdi"] = base + rip + 7 + disp  # address only, no load
            rip += 7
        elif image[rip:rip + 2] == b"\x48\xBF":  # movabs rdi,imm64
            regs["rdi"], = struct.unpack_from("<Q", image, rip + 2)
            rip += 10
        elif op in (0xBE, 0xBF):  # mov esi/edi, imm32 (zero-extends)
            value, = struct.unpack_from("<I", image, rip + 1)
            regs["rsi" if op == 0xBE else "rdi"] = value
            rip += 5
        elif image[rip:rip + 3] == b"\x48\x83\xF8":  # cmp rax,imm8 (sign-ext)
            flag_equal = regs["rax"] == (signed8(rip + 3) & MASK64)
            rip += 4
        elif image[rip:rip + 2] == b"\xEB\xFE":
            raise EmulationError("reached the final jmp $ without EXIT")
        elif op == 0xEB:  # jmp rel8
            rip += 2 + signed8(rip + 1)
        elif op == 0xE9:  # jmp rel32
            distance, = struct.unpack_from("<i", image, rip + 1)
            rip += 5 + distance
        elif op == 0x74:  # je rel8
            rip += 2 + (signed8(rip + 1) if flag_equal else 0)
        elif image[rip:rip + 2] == b"\xCD\x80":  # int 0x80
            number = regs["rax"]
            rip += 2
            if number == probe.SYSCALL_EXIT:
                return {"exit": regs["rdi"], "calls": calls, "writes": writes,
                        "stack": stack, "mapped": mapped}
            own_buffer = (number == probe.SYSCALL_WRITE and
                          mapped[0] <= regs["rdi"] < mapped[1])
            calls.append((number, regs["rdi"], regs["rsi"], own_buffer))
            if number not in (probe.SYSCALL_WRITE, probe.SYSCALL_GET_TELEMETRY,
                              probe.SYSCALL_GET_HEART_RECORDS):
                raise EmulationError(f"unexpected syscall {number}")
            if not own_buffer and number in results:
                result = results[number]
            else:
                result = kernel_model(number, regs["rdi"], regs["rsi"],
                                      readable, writable, history_count)
            if own_buffer and result == regs["rsi"]:
                start = regs["rdi"] - base
                writes.append(bytes(image[start:start + regs["rsi"]]))
            regs["rax"] = result & MASK64
        else:
            raise EmulationError(f"unsupported opcode at {rip:#x}: {op:#04x}")
    raise EmulationError("step limit exceeded")


class SyscallBufferProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe.build_image()

    def bad_calls(self, result):
        return [call for call in result["calls"] if not call[3]]

    def test_constants_match_the_public_header(self):
        self.assertEqual(probe.SYSCALL_WRITE, header_define("HEARTOS_SYSCALL_WRITE"))
        self.assertEqual(probe.SYSCALL_EXIT, header_define("HEARTOS_SYSCALL_EXIT"))
        self.assertEqual(probe.SYSCALL_GET_TELEMETRY,
                         header_define("HEARTOS_SYSCALL_GET_TELEMETRY"))
        self.assertEqual(probe.SYSCALL_GET_HEART_RECORDS,
                         header_define("HEARTOS_SYSCALL_GET_HEART_RECORDS"))
        self.assertEqual((probe.SYSCALL_WRITE, probe.SYSCALL_EXIT,
                          probe.SYSCALL_GET_TELEMETRY,
                          probe.SYSCALL_GET_HEART_RECORDS), (1, 2, 23, 24))
        self.assertEqual(probe.EFAULT_RESULT, EFAULT)

    def test_elf_layout_and_size(self):
        image = self.image
        self.assertLessEqual(len(image), 512)  # one FAT32 cluster
        self.assertEqual(image[:4], b"\x7fELF")
        self.assertEqual(image[4:6], b"\x02\x01")  # ELF64, little endian
        (e_type, machine, _, entry, phoff, _, _, ehsize, phentsize, phnum,
         *_rest) = struct.unpack_from("<HHIQQQIHHH", image, 16)
        self.assertEqual((e_type, machine, phnum), (2, 0x3E, 1))
        self.assertEqual((ehsize, phentsize, phoff), (64, 56, 64))
        p_type, flags, offset, vaddr, _, filesz, memsz, _ = \
            struct.unpack_from("<IIQQQQQQ", image, phoff)
        self.assertEqual((p_type, flags, offset), (1, 5, 0))  # PT_LOAD, R+X
        self.assertEqual(vaddr, probe.USER_BASE)
        self.assertEqual((filesz, memsz), (len(image), len(image)))
        self.assertEqual(entry, probe.USER_BASE + probe.CODE_OFFSET)

    def test_all_efault_exits_zero_with_three_distinct_success_lines(self):
        result = run_fixture(self.image)
        self.assertEqual(result["exit"], 0)
        self.assertEqual([call[0] for call in result["calls"]],
                         [1, 1, 23, 1, 24, 1])  # bad, ok, bad, ok, bad, ok
        self.assertEqual(result["writes"],
                         [probe.WRITE_OK_MESSAGE, probe.TELEMETRY_OK_MESSAGE,
                          probe.RECORDS_OK_MESSAGE])
        self.assertNotIn(probe.FAILURE_MESSAGE, result["writes"])
        self.assertEqual(result["stack"], [])  # balanced

    def test_bad_pointer_calls_use_the_published_register_abi(self):
        calls = self.bad_calls(run_fixture(self.image))
        self.assertEqual([call[0] for call in calls], [1, 23, 24])
        write, telemetry, records = calls
        self.assertEqual(write[1:3], (probe.UNMAPPED_ADDRESS, probe.WRITE_LENGTH))
        self.assertEqual(telemetry[1], probe.UNMAPPED_ADDRESS)
        self.assertEqual(records[1:3], (probe.UNMAPPED_ADDRESS,
                                        probe.HEART_CAPACITY))

    def test_lengths_and_capacity_are_valid_so_only_the_pointer_is_bad(self):
        self.assertGreater(probe.WRITE_LENGTH, 0)
        self.assertLessEqual(probe.WRITE_LENGTH, MAX_WRITE_LENGTH)
        readme = (ROOT / "kernel" / "syscall" / "README.md").read_text()
        top = int(re.search(r"entry capacity \(1 through (\d+)\)", readme).group(1))
        self.assertGreaterEqual(probe.HEART_CAPACITY, 1)
        self.assertLessEqual(probe.HEART_CAPACITY, top)

    def test_bad_pointer_is_canonical_user_window_and_unmapped(self):
        address = probe.UNMAPPED_ADDRESS
        low = source_constant("kernel/memory/virtual.cpp", "USER_MIN_ADDRESS")
        high = source_constant("kernel/memory/virtual.cpp", "USER_MAX_ADDRESS")
        self.assertLess(address >> 47, 1)                  # canonical lower half
        self.assertGreaterEqual(address, low)               # never a kernel/low address
        self.assertLess(address + PAGE, high)               # inside the user window
        image_end = probe.USER_BASE + \
            ((len(self.image) + PAGE - 1) // PAGE) * PAGE
        self.assertGreaterEqual(address, image_end)         # not in the loaded image
        self.assertEqual(address % PAGE, 0)

    def test_fixture_never_hands_the_kernel_a_readable_bad_range(self):
        # Every pointer given to WRITE for the fixture's own text is inside
        # the image; the only other pointers are the unmapped one.
        result = run_fixture(self.image)
        lo, hi = result["mapped"]
        for number, rdi, rsi, own in result["calls"]:
            if own:
                self.assertTrue(lo <= rdi and rdi + rsi <= hi)
            else:
                self.assertEqual(rdi, probe.UNMAPPED_ADDRESS)

    def test_model_arguments_yield_efault_for_each_case(self):
        readable = [(probe.USER_BASE, probe.USER_BASE + PAGE)]
        for number, length in ((1, probe.WRITE_LENGTH), (23, 0),
                               (24, probe.HEART_CAPACITY)):
            self.assertEqual(kernel_model(number, probe.UNMAPPED_ADDRESS, length,
                                          readable, [], 3), EFAULT)
        # Sanity of the model itself: a good buffer is not EFAULT.
        self.assertEqual(kernel_model(1, probe.USER_BASE, 4, readable, [], 3), 4)
        self.assertEqual(kernel_model(23, probe.USER_BASE, 0, readable,
                                      readable, 3), 0)

    def test_empty_heart_history_returns_zero_and_is_reported(self):
        # The real GET_HEART_RECORDS returns 0 before checking the pointer
        # when no Heart record exists; the unused output buffer isn't touched.
        result = run_fixture(self.image, history_count=0)
        self.assertEqual(result["exit"], probe.EXIT_SUCCESS)
        self.assertEqual(result["writes"],
                         [probe.WRITE_OK_MESSAGE,
                          probe.TELEMETRY_OK_MESSAGE,
                          probe.RECORDS_EMPTY_MESSAGE])
        self.assertNotIn(probe.FAILURE_MESSAGE, result["writes"])

    def check_failure(self, number, exit_code, ok_before, value):
        result = run_fixture(self.image, results={number: value})
        label = f"syscall {number} result {value:#x}"
        self.assertEqual(result["exit"], exit_code, label)
        self.assertNotEqual(result["exit"], 0, label)
        self.assertEqual(result["writes"], ok_before + [probe.FAILURE_MESSAGE],
                         label)
        # Immediate exit: only the failure WRITE follows the bad call.
        numbers = [call[0] for call in result["calls"]]
        self.assertEqual(numbers[-1], 1, label)
        later = {1: (23, 24), 23: (24,), 24: ()}[number]
        for call in later:
            self.assertNotIn(call, numbers, label)
        self.assertEqual(result["stack"], [], label)

    OTHER_VALUES = (0, 1, 16, 4096, -1, -3, -13, -22, -38,
                    0xFFFFFFF2,               # -14 truncated to 32 bits
                    0x7FFFFFFFFFFFFFF2,       # wrong high bit
                    0xFFFFFFFFFFFFFFF1, 1 << 63, MASK64, 0xFFFFFFFF00000000)

    def test_unexpected_write_result_exits_one_immediately(self):
        for value in self.OTHER_VALUES:
            self.check_failure(1, probe.EXIT_WRITE_FAILED, [], value)

    def test_unexpected_telemetry_result_exits_two_immediately(self):
        for value in self.OTHER_VALUES:
            self.check_failure(23, probe.EXIT_TELEMETRY_FAILED,
                               [probe.WRITE_OK_MESSAGE], value)

    def test_unexpected_records_result_exits_three_immediately(self):
        # 0 is the documented no-records result; -EFAULT is the expected
        # result when history is nonempty. Other values must fail.
        for value in (value for value in self.OTHER_VALUES if value != 0):
            self.check_failure(24, probe.EXIT_RECORDS_FAILED,
                               [probe.WRITE_OK_MESSAGE,
                                probe.TELEMETRY_OK_MESSAGE], value)

    def test_exit_codes_and_messages_are_distinct(self):
        codes = {probe.EXIT_SUCCESS, probe.EXIT_WRITE_FAILED,
                 probe.EXIT_TELEMETRY_FAILED, probe.EXIT_RECORDS_FAILED}
        self.assertEqual(len(codes), 4)
        self.assertEqual(probe.EXIT_SUCCESS, 0)
        self.assertEqual(len(set(probe.MESSAGES)), len(probe.MESSAGES))
        for message in probe.MESSAGES:
            self.assertTrue(message.endswith(b"\r\n"))
            message.decode("ascii")
            self.assertLessEqual(len(message), MAX_WRITE_LENGTH)

    def test_output_paths_write_only_known_messages_in_full(self):
        runs = [run_fixture(self.image)]
        for number in (1, 23, 24):
            for value in (EFAULT, 0, 7, EINVAL):
                runs.append(run_fixture(self.image, results={number: value}))
        for result in runs:
            for text in result["writes"]:
                self.assertIn(text, probe.MESSAGES)

    def test_cli_output_matches_build_image_and_is_deterministic(self):
        self.assertEqual(probe.build_image(), self.image)
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "BADPTR.ELF"
            subprocess.run([sys.executable, str(SCRIPT), str(output)],
                           check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(output.read_bytes(), self.image)

    def test_fixture_is_independent_of_badwrite(self):
        self.assertNotEqual(probe.build_image(), badwrite.build_image())
        self.assertNotIn(b"BADWRITE", self.image)
        self.assertNotIn(b"/", self.image[probe.CODE_OFFSET:])  # no file paths


def stand_in(seed, size):
    return bytes((index * seed + seed) & 0xFF for index in range(size))


class DiskImagePlacementTests(unittest.TestCase):
    """Parses the generated GPT/FAT32 image itself (no kernel code)."""

    FULL_NAMES = ("HELLO   ELF", "PROBE   ELF", "CAPTEST ELF", "HELLO   EXE",
                  "MEMTEST EXE", "BADWRITEELF", "BADPTR  ELF")

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.fixtures = {
            "HELLO   ELF": stand_in(3, 230),
            "PROBE   ELF": stand_in(5, 194),
            "CAPTEST ELF": capprobe.build_image(),
            "HELLO   EXE": stand_in(7, 1538),   # spans several clusters
            "MEMTEST EXE": stand_in(11, 4096),  # spans eight clusters
            "BADWRITEELF": badwrite.build_image(),
            "BADPTR  ELF": probe.build_image(),
        }
        cls.paths = {}
        for name, data in cls.fixtures.items():
            path = pathlib.Path(cls.directory.name) / name.replace(" ", "_")
            path.write_bytes(data)
            cls.paths[name] = path

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def build_disk(self, names):
        image = pathlib.Path(self.directory.name) / f"disk{len(names)}.img"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "create_ahci_test_disk.py"),
             str(image)] + [str(self.paths[name]) for name in names],
            check=True, stdout=subprocess.DEVNULL)
        return image

    @staticmethod
    def volume():
        first_fat = diskgen.PARTITION_START + diskgen.FAT32_RESERVED_SECTORS
        return first_fat, first_fat + 2 * diskgen.FAT32_SIZE_SECTORS

    def read_sectors(self, image, lba, count=1):
        with image.open("rb") as stream:
            stream.seek(lba * diskgen.SECTOR_SIZE)
            return stream.read(count * diskgen.SECTOR_SIZE)

    def root_entries(self, image):
        _, first_data = self.volume()
        root = self.read_sectors(image, first_data)
        entries = []
        for offset in range(0, len(root), 32):
            raw = root[offset:offset + 32]
            if raw[0] == 0:
                break
            high, = struct.unpack_from("<H", raw, 20)
            low, = struct.unpack_from("<H", raw, 26)
            size, = struct.unpack_from("<I", raw, 28)
            entries.append((bytes(raw[:11]), (high << 16) | low, size))
        return entries

    def chain(self, image, first_cluster):
        first_fat, _ = self.volume()
        fat = self.read_sectors(image, first_fat, diskgen.FAT32_SIZE_SECTORS)
        clusters, cluster = [], first_cluster
        while cluster < 0x0FFFFFF8:
            clusters.append(cluster)
            self.assertLess(len(clusters), 64, "FAT chain did not terminate")
            cluster, = struct.unpack_from("<I", fat, cluster * 4)
            cluster &= 0x0FFFFFFF
        return clusters

    def file_bytes(self, image, first_cluster, size):
        _, first_data = self.volume()
        data = b"".join(self.read_sectors(image, first_data + cluster - 2)
                        for cluster in self.chain(image, first_cluster))
        return data[:size]

    def test_badptr_is_placed_after_badwrite_in_its_own_cluster(self):
        image = self.build_disk(self.FULL_NAMES)
        entries = {name: (cluster, size)
                   for name, cluster, size in self.root_entries(image)}
        bw_cluster, bw_size = entries[b"BADWRITEELF"]
        bp_cluster, bp_size = entries[b"BADPTR  ELF"]
        self.assertEqual(bp_cluster, bw_cluster + 1)
        self.assertEqual(bp_size, len(self.fixtures["BADPTR  ELF"]))
        self.assertEqual(self.chain(image, bp_cluster), [bp_cluster])
        self.assertEqual(self.file_bytes(image, bp_cluster, bp_size),
                         self.fixtures["BADPTR  ELF"])
        # BADWRITE.ELF is untouched and does not share a cluster.
        self.assertEqual(self.chain(image, bw_cluster), [bw_cluster])
        self.assertEqual(self.file_bytes(image, bw_cluster, bw_size),
                         self.fixtures["BADWRITEELF"])

    def test_root_listing_order_and_every_fixture_survives(self):
        image = self.build_disk(self.FULL_NAMES)
        entries = self.root_entries(image)
        names = [name.decode("ascii") for name, _, _ in entries]
        self.assertEqual(names, ["HELLO   TXT", "DOCS       ", "RWTEST  TXT"] +
                         list(self.FULL_NAMES))
        by_name = {name.decode("ascii"): (cluster, size)
                   for name, cluster, size in entries}
        for name, data in self.fixtures.items():
            cluster, size = by_name[name]
            self.assertEqual(size, len(data), name)
            self.assertEqual(self.file_bytes(image, cluster, size), data, name)
        clusters = [c for n in self.FULL_NAMES
                    for c in self.chain(image, by_name[n][0])]
        self.assertEqual(len(clusters), len(set(clusters)))  # no overlaps

    def test_without_badptr_the_previous_layout_is_unchanged(self):
        image = self.build_disk(self.FULL_NAMES[:-1])
        names = [name for name, _, _ in self.root_entries(image)]
        self.assertNotIn(b"BADPTR  ELF", names)
        self.assertEqual(len(names), 9)
        self.assertEqual(names[-1], b"BADWRITEELF")

    def test_kernel_startup_listing_matches_the_generated_root(self):
        # Secondary guard tying kernel_main.cpp's expected root listing to the
        # generated image; the kernel itself is only exercised in QEMU.
        image = self.build_disk(self.FULL_NAMES)
        listing = b""
        for name, _, _ in self.root_entries(image):
            text = name.decode("ascii")
            if text.startswith("DOCS"):
                listing += b"DOCS/\0"
            else:
                base, extension = text[:8].rstrip(), text[8:].rstrip()
                listing += (base + ("." + extension if extension else "")).encode() + b"\0"
        source = (ROOT / "kernel" / "core" / "kernel_main.cpp").read_text()
        expected = {}
        for match in re.finditer(
                r'const char (expected_\w+_names)\[\] =\s*"((?:[^"\\]|\\.)*)"',
                source):
            expected[match.group(1)] = \
                match.group(2).replace("\\0", "\0").encode("ascii")
        self.assertIn(listing, expected.values())
        options = re.search(r"expected_options\[\] = \{(.*?)\};", source, re.S)
        option_names = re.findall(r"expected_\w+_names", options.group(1))
        self.assertEqual(sorted(option_names), sorted(expected))
        # The kernel derives the loop bound from the options array itself.
        self.assertRegex(source, r"option\s*<\s*sizeof\(expected_options\)\s*/\s*"
                                 r"sizeof\(expected_options\[0\]\)")
        lengths = re.search(r"expected_lengths\[\] =\s*\{(.*?)\};", source, re.S)
        self.assertIsNotNone(lengths, "missing startup listing lengths")
        length_names = re.findall(r"sizeof\((expected_\w+_names)\)\s*-\s*1",
                                  lengths.group(1))
        self.assertEqual(length_names, option_names)
        self.assertLessEqual(len(listing) + len(b"HSHELL.CFG\0"), 256)


if __name__ == "__main__":
    unittest.main()
