#!/usr/bin/env python3
"""Build a guest-only fixed-base PE32+ static TLS acceptance fixture."""
import pathlib
import struct
import sys


def build(path):
    out = bytearray(4096)
    base, pe, opt = 0x140000000, 0x80, 0x98
    out[:2] = b'MZ'
    struct.pack_into('<I', out, 0x3c, pe)
    struct.pack_into('<IHHIIIHH', out, pe, 0x4550, 0x8664, 2, 0, 0, 0, 0xf0, 0x23)
    struct.pack_into('<H', out, opt, 0x20b)
    struct.pack_into('<II', out, opt + 4, 0x800, 0x600)
    struct.pack_into('<IIQ', out, opt + 16, 0x1000, 0x1000, base)
    struct.pack_into('<II', out, opt + 32, 0x1000, 0x200)
    struct.pack_into('<HH', out, opt + 40, 6, 0)
    struct.pack_into('<II', out, opt + 56, 0x3000, 0x200)
    struct.pack_into('<H', out, opt + 68, 3)
    struct.pack_into('<I', out, opt + 108, 16)
    struct.pack_into('<II', out, opt + 120, 0x2000, 40)
    struct.pack_into('<II', out, opt + 112 + 9 * 8, 0x2200, 40)
    for off, name, rva, size, raw, flags in (
        (opt + 0xf0, b'.text', 0x1000, 0x800, 0x200, 0x60000020),
        (opt + 0xf0 + 40, b'.data', 0x2000, 0x600, 0xa00, 0xc0000040),
    ):
        out[off:off + len(name)] = name
        struct.pack_into('<IIII', out, off + 8, size, rva, size, raw)
        struct.pack_into('<I', out, off + 36, flags)

    def put(rva, data):
        assert 0x2000 <= rva and rva + len(data) <= 0x2600
        off = 0xa00 + rva - 0x2000
        out[off:off + len(data)] = data

    put(0x2000, struct.pack('<IIIII', 0x2040, 0, 0, 0x20a0, 0x2080))
    put(0x20a0, b'KERNEL32.dll\0')
    cursor = 0x20c0
    iats = {}
    for i, name in enumerate(('ExitProcess', 'GetStdHandle', 'WriteFile', 'Sleep')):
        data = b'\0\0' + name.encode() + b'\0'
        put(cursor, data)
        put(0x2040 + i * 8, struct.pack('<Q', cursor))
        put(0x2080 + i * 8, struct.pack('<Q', cursor))
        iats[name] = 0x2080 + i * 8
        cursor += len(data)
    template, index, callbacks, state, msg = 0x2240, 0x2250, 0x2258, 0x2270, 0x2280
    put(template, struct.pack('<II', 0x12345678, 0x9abcdef0))
    put(index, struct.pack('<I', 0xffffffff))
    message = b'Win64 static TLS initial-thread callbacks passed.\r\n'
    put(msg, message)
    put(0x2200, struct.pack('<QQQQII', base + template, base + template + 8,
                           base + index, base + callbacks, 8, 0))
    code = bytearray()
    fail = []

    def emit(data):
        code.extend(data)

    def jne():
        fail.append(len(code))
        emit(b'\x0f\x85\0\0\0\0')

    def rel(prefix, target):
        emit(prefix + struct.pack('<i', target - (0x1000 + len(code) + len(prefix) + 4)))

    def call(name):
        rel(b'\xff\x15', iats[name])

    def ecx(value):
        emit(b'\xb9' + struct.pack('<I', value))

    def check_tls(first, marker):
        # index is loader-initialized to zero; GS:[58h] -> vector -> template.
        rel(b'\x8b\x05', index)
        emit(b'\x85\xc0'); jne()
        emit(b'\x65\x48\x8b\x04\x25\x58\0\0\0\x48\x8b\x00')
        emit(b'\x81\x38' + struct.pack('<I', first)); jne()
        emit(b'\x81\x78\x04\xf0\xde\xbc\x9a'); jne()
        emit(b'\x83\x78\x08\x00'); jne()
        emit(b'\x83\x78\x0c\x00'); jne()
        rel(b'\x8b\x0d', state)
        emit(b'\x83\xf9' + bytes([marker])); jne()

    def finish_fail():
        target = len(code)
        ecx(1); call('ExitProcess'); emit(b'\x0f\x0b')
        for at in fail:
            struct.pack_into('<i', code, at + 2, target - at - 6)
        fail.clear()

    # PE entry: both callbacks ran before us, with correct static TLS data.
    emit(b'\x48\x83\xec\x38')
    check_tls(0x22222222, 2)
    ecx(0xfffffff5); call('GetStdHandle')
    emit(b'\x48\x89\xc1'); rel(b'\x48\x8d\x15', msg)
    emit(b'\x41\xb8' + struct.pack('<I', len(message)))
    emit(b'\x45\x31\xc9\x48\xc7\x44\x24\x20\0\0\0\0')
    call('WriteFile'); emit(b'\x83\xf8\x01'); jne()
    ecx(0); call('ExitProcess'); emit(b'\x0f\x0b')
    finish_fail()
    callback_vas = []
    for before, after, old, new in ((0, 1, 0x12345678, 0x11111111),
                                    (1, 2, 0x11111111, 0x22222222)):
        callback_vas.append(base + 0x1000 + len(code))
        # Win64 attach args and stack alignment before touching the home area.
        emit(b'\x48\xb8' + struct.pack('<Q', base) + b'\x48\x39\xc1'); jne()
        emit(b'\x83\xfa\x01'); jne()
        emit(b'\x4d\x85\xc0'); jne()
        emit(b'\x48\x89\xe0\x83\xe0\x0f\x83\xf8\x08'); jne()
        for off in (8, 16, 24, 32):
            emit(b'\x48\xc7\x44\x24' + bytes([off]) + b'\x78\x56\x34\x12')
        # Callback local call frame; failed checks return to loader with no state update.
        check_tls(old, before)
        if before == 0:
            emit(b'\x48\x83\xec\x28'); ecx(50); call('Sleep'); emit(b'\x48\x83\xc4\x28')
            check_tls(old, before)
        emit(b'\xc7\x00' + struct.pack('<I', new))
        emit(b'\xb8' + struct.pack('<I', after)); rel(b'\x89\x05', state)
        ret = len(code); emit(b'\xc3')
        for at in fail:
            struct.pack_into('<i', code, at + 2, ret - at - 6)
        fail.clear()
    put(callbacks, struct.pack('<QQQ', *callback_vas, 0))
    assert len(code) <= 0x800
    out[0x200:0x200 + len(code)] = code
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: build_static_tls_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
