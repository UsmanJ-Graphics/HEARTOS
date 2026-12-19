#!/usr/bin/env python3
"""Build a deterministic synthetic PE32+ C-locale acceptance fixture."""
import pathlib
import struct
import sys


def build(path):
    out = bytearray(0x1000)
    pe, opt = 0x80, 0x98
    out[:2] = b'MZ'
    struct.pack_into('<I', out, 0x3c, pe)
    struct.pack_into('<IHHIIIHH', out, pe, 0x4550, 0x8664, 2, 0, 0, 0, 0xf0, 0x22)
    struct.pack_into('<H', out, opt, 0x20b)
    struct.pack_into('<II', out, opt + 4, 0x800, 0x600)
    struct.pack_into('<IIQ', out, opt + 16, 0x1000, 0x1000, 0x140000000)
    struct.pack_into('<II', out, opt + 32, 0x1000, 0x200)
    struct.pack_into('<HH', out, opt + 40, 6, 0)
    struct.pack_into('<HH', out, opt + 48, 6, 0)
    struct.pack_into('<II', out, opt + 56, 0x3000, 0x200)
    struct.pack_into('<H', out, opt + 68, 3)
    struct.pack_into('<I', out, opt + 108, 16)
    struct.pack_into('<II', out, opt + 120, 0x2000, 60)
    for off, name, rva, size, raw, flags in (
        (opt + 0xf0, b'.text', 0x1000, 0x800, 0x200, 0x60000020),
        (opt + 0xf0 + 40, b'.idata', 0x2000, 0x600, 0xa00, 0xc0000040),
    ):
        out[off:off + len(name)] = name
        struct.pack_into('<IIII', out, off + 8, size, rva, size, raw)
        struct.pack_into('<I', out, off + 36, flags)

    modules = (
        ('KERNEL32.dll', ('ExitProcess', 'GetStdHandle', 'WriteFile', 'SetLastError', 'GetLastError'), 0x2040, 0x2080, 0x2180),
        ('MSVCRT.dll', ('strcoll', 'wcscoll', 'strxfrm', 'wcsxfrm', 'towlower', 'towupper', '_initterm', '___lc_codepage_func', 'setlocale', 'localeconv'), 0x20c0, 0x2120, 0x2190),
    )
    cursor = 0x21a0
    iats = {}
    def put(rva, data):
        assert 0x2000 <= rva and rva + len(data) <= 0x2600
        at = 0xa00 + rva - 0x2000
        out[at:at + len(data)] = data
    for j, (dll, names, ilt, iat, dll_rva) in enumerate(modules):
        put(0x2000 + j * 20, struct.pack('<IIIII', ilt, 0, 0, dll_rva, iat))
        put(dll_rva, dll.encode() + b'\0')
        for k, name in enumerate(names):
            item = b'\0\0' + name.encode() + b'\0'
            put(cursor, item)
            put(ilt + k * 8, struct.pack('<Q', cursor))
            put(iat + k * 8, struct.pack('<Q', cursor))
            iats[name] = iat + k * 8
            cursor += len(item)
    cursor = (cursor + 7) & ~7
    data = {}
    for name, value in (
        ('locale_c', b'C\0'), ('locale_bad', b'en-US\0'), ('a', b'\x80\0'), ('b', b'\x7f\0'),
        ('wa', struct.pack('<3H', 0x8000, 1, 0)),
        ('wb', struct.pack('<2H', 0x7fff, 0)),
        ('dst', b'XXXXXX'), ('wdst', struct.pack('<5H', 9, 9, 9, 9, 9)),
        ('src', b'ab\0'), ('init_state', bytes(8)), ('init_table', bytes(40)), ('message', b'Win64 CRT C-locale and _initterm subset passed.\r\n'),
    ):
        cursor = (cursor + 7) & ~7
        data[name] = cursor
        put(cursor, value)
        cursor += len(value)

    data['init_end'] = data['init_table'] + 40
    code = bytearray()
    fails = []
    def emit(b):
        code.extend(b)
    def call(name):
        disp = iats[name] - (0x1000 + len(code) + 6)
        emit(b'\xff\x15' + struct.pack('<i', disp))
    def imm(reg, n):
        emit({'ecx': b'\xb9', 'r8d': b'\x41\xb8'}[reg] + struct.pack('<I', n))
    def lea(reg, name):
        disp = data[name] - (0x1000 + len(code) + 7)
        emit({'rcx': b'\x48\x8d\x0d', 'rdx': b'\x48\x8d\x15'}[reg] + struct.pack('<i', disp))
    def jne():
        fails.append(len(code))
        emit(b'\x0f\x85\0\0\0\0')
    def expect(value):
        emit(b'\x3d' + struct.pack('<I', value))
        jne()
    def compare_data(name, value):
        lea('rcx', name)
        emit(b'\x81\x39' + struct.pack('<I', value))
        jne()
    emit(b'\x48\x83\xec\x38')
    imm('ecx', 0x13572468); call('SetLastError')
    for name, arg, result in (('towlower', 65, 97), ('towupper', 122, 90),
                              ('towlower', 0xffff, 0xffff), ('towupper', 0x03c9, 0x03c9)):
        imm('ecx', arg); call(name); expect(result)
    call('___lc_codepage_func'); expect(0)
    for category in range(6):
        imm('ecx', category); emit(b'\x31\xd2'); call('setlocale')
        emit(b'\x48\x85\xc0'); fails.append(len(code)); emit(b'\x0f\x84\0\0\0\0')
        emit(b'\x66\x81\x38\x43\x00'); jne()
    imm('ecx', 0); lea('rdx', 'locale_c'); call('setlocale')
    emit(b'\x48\x85\xc0'); fails.append(len(code)); emit(b'\x0f\x84\0\0\0\0')
    emit(b'\x66\x81\x38\x43\x00'); jne()
    imm('ecx', 0); lea('rdx', 'locale_bad'); call('setlocale')
    emit(b'\x48\x85\xc0'); jne()
    call('localeconv'); emit(b'\x48\x85\xc0'); fails.append(len(code)); emit(b'\x0f\x84\0\0\0\0')
    emit(b'\x48\x8b\x10\x66\x81\x3a\x2e\x00'); jne()
    emit(b'\x48\x8b\x50\x08\x80\x3a\x00'); jne()
    emit(b'\x80\x78\x50\x7f'); jne()
    call('GetLastError'); expect(0x13572468)
    lea('rcx', 'a'); lea('rdx', 'b'); call('strcoll'); expect(1)
    lea('rcx', 'wa'); lea('rdx', 'wb'); call('wcscoll'); expect(1)
    for name, src, dst, expected, sentinel in (
        ('strxfrm', 'src', 'dst', 0x58006261, 0x58585858),
        ('wcsxfrm', 'wa', 'wdst', 0x00018000, 0x00090009),
    ):
        emit(b'\x31\xc9'); lea('rdx', src); imm('r8d', 0); call(name); expect(2)
        lea('rcx', dst); lea('rdx', src); imm('r8d', 2); call(name); expect(2)
        compare_data(dst, sentinel)
        lea('rcx', dst); lea('rdx', src); imm('r8d', 3); call(name); expect(2)
        compare_data(dst, expected)
    # wide terminator and untouched next word
    lea('rcx', 'wdst'); emit(b'\x81\x79\x04\x00\x00\x09\x00'); jne()
    lea('rcx', 'init_table'); lea('rdx', 'init_table'); call('_initterm')
    compare_data('init_state', 0)
    lea('rcx', 'init_table'); lea('rdx', 'init_end'); call('_initterm')
    compare_data('init_state', 12)
    call('GetLastError'); expect(0x13572468)
    imm('ecx', 0xfffffff5); call('GetStdHandle')
    emit(b'\x48\x89\xc1'); lea('rdx', 'message')
    imm('r8d', len(b'Win64 CRT C-locale and _initterm subset passed.\r\n'))
    emit(b'\x45\x31\xc9\x48\xc7\x44\x24\x20\0\0\0\0')
    call('WriteFile'); expect(1)
    imm('ecx', 0); call('ExitProcess'); emit(b'\x0f\x0b')
    failure = len(code)
    imm('ecx', 1); call('ExitProcess'); emit(b'\x0f\x0b')
    # Callback functions themselves are guest-only synthetic machine code.
    # Check entry stack alignment, touch the full shadow area, then update
    # state only if called in the expected order. No absolute code references.
    callback_vas = []
    for before, after in ((0, 1), (1, 12)):
        callback_vas.append(0x140001000 + len(code))
        emit(b'\x48\x89\xe0\x83\xe0\x0f\x83\xf8\x08')
        bad_alignment = len(code); emit(b'\x75\x00')
        for off in (8, 16, 24, 32):
            emit(b'\x48\xc7\x44\x24' + bytes([off]) + b'\x78\x56\x34\x12')
        lea('rcx', 'init_state')
        emit(b'\x83\x39' + bytes([before]))
        bad_order = len(code); emit(b'\x75\x00')
        emit(b'\xc7\x01' + struct.pack('<I', after))
        ret = len(code); emit(b'\xc3')
        code[bad_alignment + 1] = ret - bad_alignment - 2
        code[bad_order + 1] = ret - bad_order - 2
    put(data['init_table'], struct.pack('<5Q', 0, callback_vas[0], 0, callback_vas[1], 0))
    for branch in fails:
        struct.pack_into('<i', code, branch + 2, failure - branch - 6)
    assert len(code) <= 0x800
    out[0x200:0x200 + len(code)] = code
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: build_crt_locale_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
