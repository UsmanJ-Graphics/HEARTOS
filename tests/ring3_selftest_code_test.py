#!/usr/bin/env python3
"""Static host check of the boot ring-3 syscall self-test (kernel/cpu/user_mode.cpp).

WHAT THIS IS: a source/byte-stream check. It decodes the hand-assembled ring-3
test code, lists the syscalls it makes and where it keeps each result, and
cross-checks that against the frame-slot checks in kernel/syscall/syscall.cpp
and the register push order in kernel/interrupts/isr.asm. It also pins the
documented ordering of the GET_HEART_RECORDS dispatcher branch.

WHAT THIS IS NOT: it never runs ring-3 code or heartos_syscall_dispatch, and it
does not model kernel return values. Only a kernel boot (QEMU) exercises the
real dispatcher; the startup log line "Heart records nonempty-history
invalid-pointer self-test passed (-EFAULT)." is that evidence.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + [f"r{i}" for i in range(8, 16)]
EFAULT, EINVAL, ENOSYS, ESRCH = -14, -22, -38, -3


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8", newline="") as f:
        return f.read()


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


def extract_code(src):
    m = re.search(r"user_test_code\[\]\s*=\s*\{(.*?)\n    \};", src, re.S)
    check(m, "user_test_code array not found")
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", body))


def decode(code):
    """Decode only the instruction forms the test uses; anything else (in
    particular any memory operand) is rejected, so the code cannot dereference
    a user pointer itself."""
    out, i = [], 0
    while i < len(code):
        rex = 0
        if 0x48 <= code[i] <= 0x4F:
            rex = code[i]
            i += 1
        op = code[i]
        if rex and 0xB8 <= op <= 0xBF:                       # mov r64, imm64
            reg = (op - 0xB8) + (8 if rex & 1 else 0)
            out.append(("movi", REGS[reg], int.from_bytes(code[i + 1:i + 9], "little")))
            i += 9
        elif rex and op == 0x89:                             # mov r/m64, r64 (reg-reg only)
            modrm = code[i + 1]
            check(modrm >> 6 == 3, f"memory operand at offset {i} (code must not dereference)")
            src = ((modrm >> 3) & 7) + (8 if rex & 4 else 0)
            dst = (modrm & 7) + (8 if rex & 1 else 0)
            out.append(("mov", REGS[dst], REGS[src]))
            i += 2
        elif not rex and op == 0xCD and code[i + 1] == 0x80:
            out.append(("int80",))
            i += 2
        elif not rex and op == 0x0F and code[i + 1] == 0x0B:
            out.append(("ud2",))
            i += 2
        else:
            fail(f"unsupported instruction byte 0x{op:02X} at offset {i}")
    return out


def trace(insns):
    """Return [(rax, rdi, rsi, result_register_or_None)] for each int 0x80."""
    regs, calls = {}, []
    for n, ins in enumerate(insns):
        if ins[0] == "movi":
            regs[ins[1]] = ins[2]
        elif ins[0] == "mov":
            regs[ins[1]] = regs.get(ins[2])
        elif ins[0] == "int80":
            nxt = insns[n + 1] if n + 1 < len(insns) else None
            result = nxt[1] if nxt and nxt[0] == "mov" and nxt[2] == "rax" else None
            calls.append({"number": regs.get("rax"), "rdi": regs.get("rdi"),
                          "rsi": regs.get("rsi"), "result": result})
            regs["rax"] = None
    return calls


def main():
    um = read("kernel/cpu/user_mode.cpp")
    sc = read("kernel/syscall/syscall.cpp")
    sh = read("kernel/syscall/syscall.hpp")
    isr = read("kernel/interrupts/isr.asm")

    code = extract_code(um)
    insns = decode(code)
    calls = trace(insns)

    # Layout: the message lives at +0x200 of the code page; unmapped page is between code and stack.
    code_addr = int(re.search(r"USER_CODE_ADDRESS\s*=\s*(0x[0-9A-Fa-f]+)", um).group(1), 16)
    stack_addr = int(re.search(r"USER_STACK_ADDRESS\s*=\s*(0x[0-9A-Fa-f]+)", um).group(1), 16)
    check(len(code) < 0x200, f"test code ({len(code)} bytes) would overlap the message at +0x200")
    unmapped = code_addr + 0x1000
    check(stack_addr == code_addr + 0x2000, "test layout changed; revisit the unmapped address")
    check(unmapped < (1 << 47), "unmapped test pointer must be canonical")

    # Syscalls made, in order, with the register each result is kept in.
    expected = [
        (0, None, None, "r12"),                 # GET_TICKS
        (1, code_addr + 0x200, 18, "r13"),      # WRITE valid message
        (1, unmapped, 1, "r14"),                # WRITE unmapped input
        (1, code_addr + 0x200, 0x101, "r15"),   # WRITE oversized
        (23, unmapped, None, "rbp"),            # GET_TELEMETRY unmapped output
        (24, unmapped, 4, "rcx"),               # GET_HEART_RECORDS, capacity 4, unmapped output
        (7, unmapped, 1, "r11"),                # OPEN_FILE unmapped path
        (0x63, None, None, "rbx"),              # unknown syscall (user_test_active suppresses the monitor)
        (5, 1, unmapped, "r8"),                 # SEND_MESSAGE unmapped source
        (6, code_addr + 0x200, None, "r9"),     # RECEIVE_MESSAGE read-only destination
        (5, 1, code_addr + 0x300, "r10"),       # SEND_MESSAGE unknown target
        ((1 << 64) - 2, None, None, None),      # private TEST_COMPLETE
    ]
    check(len(calls) == len(expected), f"expected {len(expected)} syscalls, decoded {len(calls)}")
    for n, (c, e) in enumerate(zip(calls, expected)):
        number, rdi, rsi, result = e
        check(c["number"] == number, f"call {n}: number {c['number']!r} != {number!r}")
        if rdi is not None and n != len(calls) - 1:
            check(c["rdi"] == rdi, f"call {n}: rdi {c['rdi']!r} != {rdi!r}")
        if rsi is not None:
            check(c["rsi"] == rsi, f"call {n}: rsi {c['rsi']!r} != {rsi!r}")
        if n != len(calls) - 1:
            check(c["result"] == result, f"call {n}: result register {c['result']!r} != {result!r}")

    # The new call: valid capacity (1..32) and an unmapped, never-dereferenced pointer.
    heart = calls[5]
    check(heart["number"] == 24 and 1 <= heart["rsi"] <= 32, "GET_HEART_RECORDS capacity must be valid")
    check(heart["rdi"] == unmapped and heart["rdi"] not in (code_addr, stack_addr), "pointer must be the unmapped page")

    # Nothing may overwrite RCX after the Heart result is saved.
    mov_rcx = [n for n, i in enumerate(insns) if i[0] in ("movi", "mov") and i[1] == "rcx"]
    check(len(mov_rcx) == 1, "RCX must be written exactly once (by the Heart result save)")

    # isr.asm: frame[-k] is the k-th pushed register in user_syscall_common.
    block = isr.split("user_syscall_common:")[1].split("mov r12, rsp")[0]
    pushed = re.findall(r"push\s+(\w+)", block)
    check(len(pushed) == 15 and pushed[0] == "rax", "unexpected user_syscall_common push list")
    slot = {reg: -(idx + 1) for idx, reg in enumerate(pushed)}
    check(slot["rcx"] == -3 and slot["rax"] == -1 and slot["rdi"] == -7, "register slot map changed")

    # syscall.cpp: TEST_COMPLETE checks, as slot -> (expected constant, failure bit)
    handler = sc.split("number == Syscall::TEST_COMPLETE")[1].split("if (!user_test_active)")[0]
    checks = {}
    for m in re.finditer(r"interrupt_frame\[(-\d+)\]\s*!=\s*(\w+)\)\s*failures \|= ([^;]+);", handler):
        checks[int(m.group(1))] = (m.group(2), m.group(3).strip())
    expected_const = {"r13": "TEST_WRITE_LENGTH", "r14": "EFAULT_VALUE", "r15": "EINVAL_VALUE",
                      "rbp": "EFAULT_VALUE", "r11": "EFAULT_VALUE", "rbx": "ENOSYS_VALUE",
                      "r8": "EFAULT_VALUE", "r9": "EFAULT_VALUE", "r10": "ESRCH_VALUE",
                      "rcx": "EFAULT_VALUE"}
    for reg, const in expected_const.items():
        got = checks.get(slot[reg])
        check(got is not None, f"no TEST_COMPLETE check for {reg} (frame slot {slot[reg]})")
        check(got[0] == const, f"{reg}: handler compares against {got[0]}, expected {const}")
    check(checks[-3][1] == "Syscall::HEART_RECORDS_RESULT_FAILURE", "RCX check must set the Heart-records result bit")
    check(re.search(r"HEART_RECORDS_RESULT_FAILURE\s*=\s*1ULL << 13", sh) and
          re.search(r"HEART_RECORDS_HISTORY_FAILURE\s*=\s*1ULL << 14", sh),
          "Heart-records failure bits changed")
    check("user_test_saw_heart_history" in handler and "HEART_RECORDS_HISTORY_FAILURE" in handler,
          "handler must require that the dispatcher saw nonempty history")
    check("user_test_saw_heart_history = false" in sc.split("reset_user_round_trip_test")[1][:400],
          "reset must clear the history-seen flag")

    # Dispatcher branch order: capacity check, then empty history returns 0 BEFORE the
    # pointer check (so 0 is never pointer rejection), then the writability check -> EFAULT.
    branch = sc.split("number == Syscall::GET_HEART_RECORDS")[1].split("number == Syscall::SEND_MESSAGE")[0]
    order = [branch.find(s) for s in ("argument2 == 0", "Heart::record_count()", "if (total == 0)",
                                       "user_range_writable", "EFAULT_VALUE")]
    check(all(o >= 0 for o in order) and order == sorted(order),
          "GET_HEART_RECORDS branch order changed (capacity -> total -> empty return -> pointer check)")
    check("user_test_saw_heart_history = total != 0" in branch and
          branch.find("user_test_saw_heart_history") < branch.find("if (total == 0)"),
          "history-seen flag must be set before the empty-history early return")

    # Window selection and no-partial-copy. tests/heart_state_machine_host_test.cpp
    # runs a mirror of this logic against the real ring; pin the dispatcher text so
    # the mirror cannot drift: newest min(total, capacity) records, read oldest to
    # newest into a kernel-local array, -EAGAIN on any failed read, and exactly one
    # copy to the user buffer, only after every read has succeeded.
    for needle in ("argument2 > HEARTOS_HEART_RECORD_CAPACITY",
                   "const size_t count = total < capacity",
                   "const uint64_t first_sequence = total - count + 1;",
                   "Heart::read_record(first_sequence + index, &record)",
                   "HeartOSHeartRecord output[HEARTOS_HEART_RECORD_CAPACITY]{}"):
        check(needle in branch, f"GET_HEART_RECORDS branch no longer contains: {needle}")
    check(branch.count("copy_to_user") == 1 and
          0 <= branch.find("EAGAIN_VALUE") < branch.find("copy_to_user"),
          "GET_HEART_RECORDS must copy to user once, only after all reads succeeded (-EAGAIN first)")

    print("PASS: ring-3 self-test code makes a nonempty-history GET_HEART_RECORDS call with an unmapped "
          "pointer, keeps its result in RCX, and the handler checks exactly -14 plus dispatcher-seen "
          "history (static check; does not execute the kernel)")


if __name__ == "__main__":
    main()
