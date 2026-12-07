#!/usr/bin/env python3
"""Host check of the generated BADWRITE.ELF fixture (standard library only).

What this validates: the generated ELF bytes, the instruction encodings the
generator emits (via a tiny emulator that understands only those
instructions), the syscall number and arguments handed to
GUARDED_FAT32_OVERWRITE, the exact 64-bit return-value handling, the console
output, the exit codes, and where the fixture lands in the disposable
GPT/FAT32 image.

What it does NOT validate: the real kernel. Nothing here executes ring-3
code or runs heartos_syscall_dispatch, so it cannot show that the kernel
really returns -EFAULT. `kernel_contract_model` below is a small model of the
ordering documented in kernel/syscall/README.md; it only lets us check that
the arguments chosen by the fixture are the ones that model rejects. QEMU
(`hrun BADWRITE.ELF`) is required to exercise the real dispatcher.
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
    path = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe = load_module("badwrite", "scripts/build_overwrite_pointer_probe_elf.py")
capprobe = load_module("capprobe", "scripts/build_capability_probe_elf.py")
diskgen = load_module("diskgen", "scripts/create_ahci_test_disk.py")
SCRIPT = ROOT / "scripts" / "build_overwrite_pointer_probe_elf.py"
HEADER = (ROOT / "include" / "heartos_syscall.h").read_text()

MASK64 = (1 << 64) - 1
PAGE = 4096
EINVAL = -22
EFAULT = -14
EACCES = -13


def header_define(name):
    match = re.search(rf"#define {name} (\d+)\b", HEADER)
    assert match, f"{name} missing from heartos_syscall.h"
    return int(match.group(1))


class EmulationError(AssertionError):
    pass


def kernel_contract_model(path, data_pointer, length, mapped):
    """Model of the documented GUARDED_FAT32_OVERWRITE ordering.

    mapped is a list of (start, end) user ranges. The order mirrors
    kernel/syscall/README.md: length, path, data-buffer readability, then
    authorization (an ELF-launched app has no capability, so -EACCES).
    """
    if length == 0 or length > header_define("HEARTOS_MAX_FAT32_WRITE_SIZE"):
        return EINVAL
    if not path or len(path) > header_define("HEARTOS_MAX_FILE_PATH_LENGTH"):
        return EFAULT
    if data_pointer + length > (1 << 64):
        return EFAULT
    cursor = data_pointer
    end = data_pointer + length
    while cursor < end:
        for start, stop in mapped:
            if start <= cursor < stop:
                cursor = min(stop, end)
                break
        else:
            return EFAULT
    return EACCES


def run_fixture(image, overwrite_result):
    """Emulate the fixture. overwrite_result is an int or a callable
    (path, data_pointer, length, mapped) -> int. Returns a dict."""
    base = probe.USER_BASE
    entry, = struct.unpack_from("<Q", image, 24)
    mapped = [(base, base + ((len(image) + PAGE - 1) // PAGE) * PAGE)]
    regs = {"rax": 0, "rdi": 0, "rsi": 0, "rdx": 0}
    stack, flag_equal = [], False
    syscalls, writes, overwrite_calls, reads = [], [], [], []
    rip = entry - base

    def signed8(offset):
        return struct.unpack_from("<b", image, offset)[0]

    def read_image(address, size):
        start = address - base
        if not (0 <= start and start + size <= len(image)):
            raise EmulationError(f"read outside the image: {address:#x}")
        reads.append((address, size))
        return bytes(image[start:start + size])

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
        elif image[rip:rip + 3] == b"\x48\x8D\x3D":  # lea rdi,[rip+disp32]
            disp, = struct.unpack_from("<i", image, rip + 3)
            regs["rdi"] = base + rip + 7 + disp  # address only, no load
            rip += 7
        elif image[rip:rip + 2] == b"\x48\xBE":  # movabs rsi,imm64
            regs["rsi"], = struct.unpack_from("<Q", image, rip + 2)
            rip += 10
        elif op in (0xBE, 0xBF, 0xBA):  # mov esi/edi/edx, imm32
            value, = struct.unpack_from("<I", image, rip + 1)
            regs[{0xBE: "rsi", 0xBF: "rdi", 0xBA: "rdx"}[op]] = value
            rip += 5
        elif image[rip:rip + 3] == b"\x48\x83\xF8":  # cmp rax,imm8 (sign-ext)
            flag_equal = regs["rax"] == (signed8(rip + 3) & MASK64)
            rip += 4
        elif image[rip:rip + 2] == b"\xEB\xFE":
            raise EmulationError("reached the final jmp $ without EXIT")
        elif op == 0xEB:  # jmp rel8
            rip += 2 + signed8(rip + 1)
        elif op == 0x74:  # je rel8
            rip += 2 + (signed8(rip + 1) if flag_equal else 0)
        elif image[rip:rip + 2] == b"\xCD\x80":  # int 0x80
            number = regs["rax"]
            syscalls.append(number)
            rip += 2
            if number == probe.SYSCALL_WRITE:
                writes.append(read_image(regs["rdi"], regs["rsi"]))
                regs["rax"] = regs["rsi"]
            elif number == probe.SYSCALL_GUARDED_FAT32_OVERWRITE:
                start = regs["rdi"] - base
                path = bytes(image[start:image.index(b"\0", start) + 1])
                reads.append((regs["rdi"], len(path)))
                overwrite_calls.append(
                    (path, regs["rsi"], regs["rdx"]))
                result = (overwrite_result(path, regs["rsi"], regs["rdx"],
                                           mapped)
                          if callable(overwrite_result) else overwrite_result)
                regs["rax"] = result & MASK64
            elif number == probe.SYSCALL_EXIT:
                return {"exit": regs["rdi"], "syscalls": syscalls,
                        "writes": writes, "calls": overwrite_calls,
                        "reads": reads, "mapped": mapped}
            else:
                raise EmulationError(f"unexpected syscall {number}")
        else:
            raise EmulationError(f"unsupported opcode at {rip:#x}: {op:#04x}")
    raise EmulationError("step limit exceeded")


class OverwritePointerProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe.build_image()

    def run_case(self, result):
        return run_fixture(self.image, result)

    def test_constants_match_the_public_header(self):
        self.assertEqual(probe.SYSCALL_WRITE,
                         header_define("HEARTOS_SYSCALL_WRITE"))
        self.assertEqual(probe.SYSCALL_EXIT,
                         header_define("HEARTOS_SYSCALL_EXIT"))
        self.assertEqual(
            probe.SYSCALL_GUARDED_FAT32_OVERWRITE,
            header_define("HEARTOS_SYSCALL_GUARDED_FAT32_OVERWRITE"))
        self.assertEqual(probe.SYSCALL_GUARDED_FAT32_OVERWRITE, 15)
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

    def test_efault_exits_zero_with_distinct_success_message(self):
        result = self.run_case(EFAULT)
        self.assertEqual(result["exit"], 0)
        self.assertEqual(result["syscalls"], [1, 15, 1, 2])
        self.assertEqual(result["writes"],
                         [probe.ATTEMPT_MESSAGE, probe.SUCCESS_MESSAGE])
        self.assertNotIn(probe.UNEXPECTED_MESSAGE, result["writes"])
        self.assertNotIn(probe.AUTHORIZATION_MESSAGE, result["writes"])

    def test_overwrite_arguments(self):
        result = self.run_case(EFAULT)
        self.assertEqual(len(result["calls"]), 1)  # exactly one attempt
        path, data_pointer, length = result["calls"][0]
        self.assertEqual(path, probe.TARGET_PATH)
        self.assertEqual(data_pointer, probe.UNMAPPED_DATA_ADDRESS)
        self.assertEqual(length, probe.DATA_LENGTH)

    def test_path_is_valid_and_length_is_valid_and_nonzero(self):
        path = probe.TARGET_PATH
        self.assertEqual(path.count(b"\0"), 1)
        self.assertTrue(path.endswith(b"\0"))
        self.assertTrue(path.startswith(b"/"))
        self.assertLessEqual(len(path) - 1,
                             header_define("HEARTOS_MAX_FILE_PATH_LENGTH"))
        self.assertTrue(all(0x20 < byte < 0x7F for byte in path[:-1]))
        self.assertGreater(probe.DATA_LENGTH, 0)
        self.assertLessEqual(probe.DATA_LENGTH,
                             header_define("HEARTOS_MAX_FAT32_WRITE_SIZE"))

    def test_data_pointer_is_canonical_user_address_on_an_unmapped_page(self):
        address, length = probe.UNMAPPED_DATA_ADDRESS, probe.DATA_LENGTH
        self.assertLess(address + length, 1 << 47)       # canonical lower half
        self.assertGreaterEqual(address, probe.USER_BASE)  # not a kernel/low addr
        mapped_start = probe.USER_BASE
        mapped_end = probe.USER_BASE + \
            ((len(self.image) + PAGE - 1) // PAGE) * PAGE
        self.assertTrue(address >= mapped_end or address + length <= mapped_start)
        self.assertEqual(
            kernel_contract_model(probe.TARGET_PATH[:-1], address, length,
                                  [(mapped_start, mapped_end)]), EFAULT)

    def test_fixture_never_reads_the_bad_buffer(self):
        result = self.run_case(kernel_contract_model)
        bad_start = probe.UNMAPPED_DATA_ADDRESS
        bad_end = bad_start + probe.DATA_LENGTH
        for address, size in result["reads"]:
            self.assertTrue(address + size <= bad_start or address >= bad_end)
        # Only the path and its own messages are ever read by the harness.
        self.assertEqual(result["exit"], 0)

    def test_fixture_arguments_are_rejected_by_the_contract_model(self):
        # With the fixture's real arguments the modelled ordering yields
        # -EFAULT, so the fixture exits 0. Not a kernel execution.
        result = self.run_case(kernel_contract_model)
        self.assertEqual(result["exit"], probe.EXIT_SUCCESS)

    def test_contract_model_orders_buffer_check_before_authorization(self):
        base = probe.USER_BASE
        mapped = [(base, base + PAGE)]
        path = b"/X.TMP"
        # Valid buffer reaches authorization (no capability -> -EACCES).
        self.assertEqual(kernel_contract_model(path, base, 16, mapped), EACCES)
        # Buffer crossing into an unmapped page, or fully unmapped: -EFAULT.
        self.assertEqual(
            kernel_contract_model(path, base + PAGE - 8, 16, mapped), EFAULT)
        self.assertEqual(
            kernel_contract_model(path, base + 0x40000000, 16, mapped), EFAULT)
        self.assertEqual(kernel_contract_model(path, base, 0, mapped), EINVAL)
        self.assertEqual(kernel_contract_model(path, base, 4097, mapped), EINVAL)

    def test_authorization_reached_exits_two(self):
        result = self.run_case(EACCES)
        self.assertEqual(result["exit"], probe.EXIT_AUTHORIZATION_REACHED)
        self.assertEqual(result["writes"][-1], probe.AUTHORIZATION_MESSAGE)
        self.assertNotIn(probe.SUCCESS_MESSAGE, result["writes"])

    def test_every_other_result_fails_nonzero(self):
        others = (0, 1, 16, 4096, -1, -3, -8, -11, -12, -15, -22, -38,
                  0xFFFFFFF2,                    # -14 truncated to 32 bits
                  0x7FFFFFFFFFFFFFF2,            # wrong high bit
                  0xFFFFFFFFFFFFFFF1, 1 << 63, MASK64, 0xFFFFFFFF00000000)
        for value in others:
            result = self.run_case(value)
            self.assertEqual(result["exit"], probe.EXIT_UNEXPECTED_RESULT, value)
            self.assertNotEqual(result["exit"], 0)
            self.assertEqual(result["writes"][-1], probe.UNEXPECTED_MESSAGE)
            self.assertNotIn(probe.SUCCESS_MESSAGE, result["writes"], value)

    def test_exit_codes_and_messages_are_distinct(self):
        codes = {probe.EXIT_SUCCESS, probe.EXIT_UNEXPECTED_RESULT,
                 probe.EXIT_AUTHORIZATION_REACHED}
        self.assertEqual(len(codes), 3)
        self.assertEqual(probe.EXIT_SUCCESS, 0)
        self.assertEqual(len(set(probe.MESSAGES)), len(probe.MESSAGES))
        for message in probe.MESSAGES:
            self.assertTrue(message.endswith(b"\r\n"))
            message.decode("ascii")

    def test_output_paths_write_only_known_messages_in_full(self):
        for value in (EFAULT, EACCES, 0, 7):
            for text in self.run_case(value)["writes"]:
                self.assertIn(text, probe.MESSAGES)

    def test_contract_guard_source_order_matches_the_model(self):
        # Secondary guard only: keeps the model above honest. The behavioural
        # checks are the emulator tests, and the kernel is exercised in QEMU.
        source = (ROOT / "kernel" / "syscall" / "syscall.cpp").read_text()
        start = source.index("if (number == Syscall::GUARDED_FAT32_OVERWRITE)")
        block = source[start:source.index("Syscall::GUARDED_FAT32_CREATE", start)]
        order = [block.index(token) for token in (
            "argument3 == 0", "copy_user_path", "user_range_readable",
            "ValveManager::authorize", "copy_from_user")]
        self.assertEqual(order, sorted(order))

    def test_cli_output_matches_build_image_and_is_deterministic(self):
        self.assertEqual(probe.build_image(), self.image)
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "BADWRITE.ELF"
            subprocess.run([sys.executable, str(SCRIPT), str(output)],
                           check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(output.read_bytes(), self.image)


def stand_in(seed, size):
    return bytes((index * seed + seed) & 0xFF for index in range(size))


class DiskImagePlacementTests(unittest.TestCase):
    """Parses the generated GPT/FAT32 image itself (no kernel code)."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.fixtures = {
            "HELLO   ELF": stand_in(3, 230),
            "PROBE   ELF": stand_in(5, 194),
            "CAPTEST ELF": capprobe.build_image(),
            "HELLO   EXE": stand_in(7, 1538),   # spans several clusters
            "MEMTEST EXE": stand_in(11, 4096),  # spans eight clusters
            "BADWRITEELF": probe.build_image(),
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
    def volume(image):
        first_fat = diskgen.PARTITION_START + diskgen.FAT32_RESERVED_SECTORS
        first_data = first_fat + 2 * diskgen.FAT32_SIZE_SECTORS
        return first_fat, first_data

    def read_sectors(self, image, lba, count=1):
        with image.open("rb") as stream:
            stream.seek(lba * diskgen.SECTOR_SIZE)
            return stream.read(count * diskgen.SECTOR_SIZE)

    def root_entries(self, image):
        _, first_data = self.volume(image)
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
        first_fat, _ = self.volume(image)
        fat = self.read_sectors(image, first_fat, diskgen.FAT32_SIZE_SECTORS)
        clusters, cluster = [], first_cluster
        while cluster < 0x0FFFFFF8:
            clusters.append(cluster)
            self.assertLess(len(clusters), 64, "FAT chain did not terminate")
            cluster, = struct.unpack_from("<I", fat, cluster * 4)
            cluster &= 0x0FFFFFFF
        return clusters

    def file_bytes(self, image, first_cluster, size):
        _, first_data = self.volume(image)
        data = b"".join(self.read_sectors(image, first_data + cluster - 2)
                        for cluster in self.chain(image, first_cluster))
        return data[:size]

    def test_every_fixture_reads_back_and_chains_do_not_overlap(self):
        image = self.build_disk(list(self.fixtures))
        entries = {name: (cluster, size)
                   for name, cluster, size in self.root_entries(image)}
        used = {}
        for name, expected in self.fixtures.items():
            self.assertIn(name.encode(), entries)
        for name, expected in self.fixtures.items():
            cluster, size = entries[name.encode()]
            self.assertEqual(size, len(expected), name)
            self.assertEqual(self.file_bytes(image, cluster, size), expected, name)
            for member in self.chain(image, cluster):
                self.assertNotIn(member, used, f"{name} shares cluster {member}")
                used[member] = name

    def test_badwrite_is_last_root_entry_and_one_cluster(self):
        image = self.build_disk(list(self.fixtures))
        entries = self.root_entries(image)
        names = [entry[0] for entry in entries]
        self.assertEqual(names[-2:], [b"MEMTEST EXE", b"BADWRITEELF"])
        self.assertEqual(names[:3], [b"HELLO   TXT", b"DOCS       ",
                                     b"RWTEST  TXT"])
        cluster = dict((n, c) for n, c, _ in entries)[b"BADWRITEELF"]
        self.assertEqual(len(self.chain(image, cluster)), 1)

    def test_disk_without_badwrite_has_no_entry(self):
        image = self.build_disk(list(self.fixtures)[:-1])
        names = [entry[0] for entry in self.root_entries(image)]
        self.assertNotIn(b"BADWRITEELF", names)
        self.assertEqual(names[-1], b"MEMTEST EXE")

    def test_oversized_badwrite_is_rejected(self):
        big = pathlib.Path(self.directory.name) / "BIG.ELF"
        big.write_bytes(bytes(513))
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "create_ahci_test_disk.py"),
             str(pathlib.Path(self.directory.name) / "big.img"),
             *[str(self.paths[n]) for n in list(self.fixtures)[:5]], str(big)],
            capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("BADWRITE.ELF", result.stderr + result.stdout)

    def test_root_listing_names_fit_the_host_test_buffer(self):
        # tests/elf64_disk_host_test.cpp lists the root into a 128-byte buffer.
        names = ("HELLO.TXT", "DOCS/", "RWTEST.TXT", "HELLO.ELF", "PROBE.ELF",
                 "CAPTEST.ELF", "HELLO.EXE", "MEMTEST.EXE", "BADWRITE.ELF")
        self.assertLess(sum(len(n) + 1 for n in names), 128)


if __name__ == "__main__":
    unittest.main()
