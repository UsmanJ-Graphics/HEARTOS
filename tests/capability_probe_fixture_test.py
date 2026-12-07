#!/usr/bin/env python3
"""Host check of the generated CAPTEST.ELF fixture (standard library only).

This does NOT execute the fixture in ring 3 and does not exercise the kernel.
It parses the generated ELF bytes and walks the machine code with a tiny
emulator that understands only the handful of x86-64 instructions the
generator emits, with fake syscall results. That checks the encodings,
RIP-relative message/path references, branch targets, syscall numbers and
exit codes. QEMU is still required to validate the real ring-3 path.
"""

import importlib.util
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_capability_probe_elf.py"
spec = importlib.util.spec_from_file_location("capprobe", SCRIPT)
capprobe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capprobe)

MASK64 = (1 << 64) - 1


class EmulationError(AssertionError):
    pass


def run_fixture(image, capabilities, create_result):
    """Run the fixture's code; return (exit_code, syscalls, writes)."""
    entry, = struct.unpack_from("<Q", image, 24)
    base = capprobe.USER_BASE
    regs = {"rax": 0, "rdi": 0, "rsi": 0}
    stack, zero_flag = [], False
    syscalls, writes = [], []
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
        elif image[rip:rip + 3] == b"\x48\x8D\x3D":  # lea rdi,[rip+disp32]
            disp, = struct.unpack_from("<i", image, rip + 3)
            regs["rdi"] = base + rip + 7 + disp
            rip += 7
        elif op in (0xBE, 0xBF):  # mov esi/edi, imm32
            value, = struct.unpack_from("<I", image, rip + 1)
            regs["rsi" if op == 0xBE else "rdi"] = value
            rip += 5
        elif image[rip:rip + 3] == b"\x48\x85\xC0":  # test rax,rax
            zero_flag = regs["rax"] == 0
            rip += 3
        elif image[rip:rip + 3] == b"\x48\x83\xF8":  # cmp rax,imm8
            zero_flag = regs["rax"] == (signed8(rip + 3) & MASK64)
            rip += 4
        elif op == 0x74:  # je/jz rel8
            rip += 2 + (signed8(rip + 1) if zero_flag else 0)
        elif image[rip:rip + 2] == b"\xEB\xFE":
            raise EmulationError("reached the final jmp $ without EXIT")
        elif image[rip:rip + 2] == b"\xCD\x80":  # int 0x80
            number = regs["rax"]
            syscalls.append(number)
            rip += 2
            if number == capprobe.SYSCALL_GET_CAPABILITIES:
                regs["rax"] = capabilities & MASK64
            elif number == capprobe.SYSCALL_WRITE:
                start = regs["rdi"] - base
                writes.append(bytes(image[start:start + regs["rsi"]]))
                regs["rax"] = regs["rsi"]
            elif number == capprobe.SYSCALL_GUARDED_FAT32_CREATE:
                start = regs["rdi"] - base
                path = bytes(image[start:image.index(b"\0", start) + 1])
                if path != capprobe.TARGET_PATH:
                    raise EmulationError(f"unexpected create path {path!r}")
                regs["rax"] = create_result & MASK64
            elif number == capprobe.SYSCALL_EXIT:
                return regs["rdi"], syscalls, writes
            else:
                raise EmulationError(f"unexpected syscall {number}")
        else:
            raise EmulationError(f"unsupported opcode at {rip:#x}: {op:#04x}")
    raise EmulationError("step limit exceeded")


class CapabilityProbeFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = capprobe.build_image()

    def run_case(self, capabilities, create_result=capprobe.EACCES_RESULT):
        return run_fixture(self.image, capabilities, create_result)

    def test_syscall_numbers_match_the_public_header(self):
        header = (ROOT / "include" / "heartos_syscall.h").read_text()
        for name, value in (
                ("WRITE", capprobe.SYSCALL_WRITE),
                ("EXIT", capprobe.SYSCALL_EXIT),
                ("GUARDED_FAT32_CREATE", capprobe.SYSCALL_GUARDED_FAT32_CREATE),
                ("GET_CAPABILITIES", capprobe.SYSCALL_GET_CAPABILITIES)):
            self.assertIn(f"#define HEARTOS_SYSCALL_{name} {value}\n", header)

    def test_elf_layout_and_size(self):
        image = self.image
        self.assertLessEqual(len(image), 512)
        self.assertEqual(image[:4], b"\x7fELF")
        self.assertEqual(image[4:6], b"\x02\x01")  # ELF64, little endian
        (e_type, machine, _, entry, phoff, _, _, ehsize, phentsize, phnum,
         *_rest) = struct.unpack_from("<HHIQQQIHHH", image, 16)
        self.assertEqual((e_type, machine, phnum), (2, 0x3E, 1))
        p_type, flags, offset, vaddr, _, filesz, memsz, _ = \
            struct.unpack_from("<IIQQQQQQ", image, phoff)
        self.assertEqual((p_type, flags, offset), (1, 5, 0))  # PT_LOAD, R+X
        self.assertEqual(vaddr, capprobe.USER_BASE)
        self.assertEqual((filesz, memsz), (len(image), len(image)))
        self.assertEqual(entry, capprobe.USER_BASE + capprobe.CODE_OFFSET)

    def test_zero_capabilities_and_denied_create_exit_zero(self):
        code, syscalls, writes = self.run_case(0)
        self.assertEqual(code, 0)
        # GET_CAPABILITIES first; create is attempted after both notices.
        self.assertEqual(syscalls, [25, 1, 1, 16, 1, 2])
        self.assertEqual(writes, [capprobe.CAPABILITY_ZERO_MESSAGE,
                                  capprobe.ATTEMPT_MESSAGE,
                                  capprobe.DENIED_MESSAGE])

    def test_any_nonzero_mask_fails_before_create(self):
        for mask in (1, 2, 3, 1 << 31, 1 << 32, 1 << 63, MASK64):
            code, syscalls, writes = self.run_case(mask)
            self.assertEqual(code, capprobe.EXIT_CAPABILITIES_NONZERO, mask)
            self.assertNotIn(capprobe.SYSCALL_GUARDED_FAT32_CREATE, syscalls)
            self.assertEqual(writes, [capprobe.CAPABILITY_ERROR_MESSAGE])

    def test_create_that_is_not_denied_fails(self):
        for result in (0, 1, -14, -1):
            code, _, writes = self.run_case(0, result)
            self.assertEqual(code, capprobe.EXIT_GATE_REACHED, result)
            self.assertEqual(writes[-1], capprobe.ERROR_MESSAGE)
            self.assertNotIn(capprobe.DENIED_MESSAGE, writes)

    def test_exit_codes_are_distinct_and_success_is_zero(self):
        codes = {capprobe.EXIT_SUCCESS, capprobe.EXIT_GATE_REACHED,
                 capprobe.EXIT_CAPABILITIES_NONZERO}
        self.assertEqual(len(codes), 3)
        self.assertEqual(capprobe.EXIT_SUCCESS, 0)

    def test_cli_output_matches_build_image(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "CAPTEST.ELF"
            subprocess.run([sys.executable, str(SCRIPT), str(output)],
                           check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(output.read_bytes(), self.image)


if __name__ == "__main__":
    unittest.main()
