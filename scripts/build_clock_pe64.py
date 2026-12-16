#!/usr/bin/env python3
"""Build a deterministic synthetic PE32+ UTC wall-clock probe."""
import pathlib
import struct
import sys


def build(path):
    out = bytearray(0x800)
    pe, opt = 0x80, 0x98
    out[:2] = b'MZ'
    struct.pack_into('<I', out, 0x3c, pe)
    struct.pack_into('<IHHIIIHH', out, pe, 0x4550, 0x8664, 2, 0, 0, 0, 0xf0, 0x22)
    struct.pack_into('<H', out, opt, 0x20b)
    struct.pack_into('<II', out, opt + 4, 0x400, 0x200)
    struct.pack_into('<IIQ', out, opt + 16, 0x1000, 0x1000, 0x140000000)
    struct.pack_into('<II', out, opt + 32, 0x1000, 0x200)
    struct.pack_into('<HH', out, opt + 40, 6, 0)
    struct.pack_into('<HH', out, opt + 48, 6, 0)
    struct.pack_into('<II', out, opt + 56, 0x3000, 0x200)
    struct.pack_into('<H', out, opt + 68, 3)
    struct.pack_into('<I', out, opt + 108, 16)
    struct.pack_into('<II', out, opt + 120, 0x2000, 40)
    for off, name, rva, size, raw, flags in (
        (opt + 0xf0, b'.text', 0x1000, 0x400, 0x200, 0x60000020),
        (opt + 0xf0 + 40, b'.idata', 0x2000, 0x200, 0x600, 0xc0000040),
    ):
        out[off:off + len(name)] = name
        struct.pack_into('<IIII', out, off + 8, size, rva, size, raw)
        struct.pack_into('<I', out, off + 36, flags)
    names = ('GetSystemTimeAsFileTime','Sleep','SetLastError','GetLastError',
             'GetStdHandle','WriteFile','ExitProcess')
    def put(rva, data):
        assert 0x2000 <= rva and rva + len(data) <= 0x2200
        off = 0x600 + rva - 0x2000
        out[off:off+len(data)] = data
    put(0x2000, struct.pack('<IIIII', 0x2040, 0, 0, 0x20c0, 0x2080))
    put(0x20c0, b'KERNEL32.dll\0')
    cursor = 0x20d0
    iats = {}
    for i, name in enumerate(names):
        item = b'\0\0' + name.encode() + b'\0'
        put(cursor,item)
        put(0x2040 + 8*i, struct.pack('<Q',cursor))
        put(0x2080 + 8*i, struct.pack('<Q',cursor))
        iats[name] = 0x2080 + 8*i
        cursor += len(item)
    cursor = (cursor + 7) & ~7
    first, second = cursor, cursor + 8
    message_rva = cursor + 16
    message = b'Win64 UTC FILETIME clock passed. Sample=0x0000000000000000\r\n'
    put(message_rva,message)
    code = bytearray(); failures = []
    def emit(b): code.extend(b)
    def call(name): emit(b'\xff\x15' + struct.pack('<i',iats[name] - (0x1000+len(code)+6)))
    def lea(op, rva): emit(op + struct.pack('<i',rva-(0x1000+len(code)+7)))
    def imm(op,n): emit(op+struct.pack('<I',n))
    def branch(op): failures.append(len(code)); emit(b'\x0f'+bytes([op])+bytes(4))
    def expect(n): imm(b'\x3d',n); branch(0x85)
    emit(b'\x48\x83\xec\x38')
    imm(b'\xb9',0x13572468); call('SetLastError')
    lea(b'\x48\x8d\x0d',first); call('GetSystemTimeAsFileTime')
    lea(b'\x48\x8d\x0d',first); emit(b'\x48\x8b\x01')
    # Bounded date interval and one-second granularity, not uptime.
    emit(b'\x48\xba'+struct.pack('<Q',125911584000000000)+b'\x48\x39\xd0'); branch(0x82)
    emit(b'\x48\xba'+struct.pack('<Q',157469184000000000)+b'\x48\x39\xd0'); branch(0x83)
    emit(b'\x31\xd2'); imm(b'\xb9',10000000); emit(b'\x48\xf7\xf1\x48\x85\xd2'); branch(0x85)
    imm(b'\xb9',2100); call('Sleep')
    lea(b'\x48\x8d\x0d',second); call('GetSystemTimeAsFileTime')
    lea(b'\x48\x8d\x0d',second); emit(b'\x48\x8b\x01')
    lea(b'\x48\x8d\x15',first); emit(b'\x48\x2b\x02'); branch(0x82)
    emit(b'\x48\x3d'+struct.pack('<I',10000000)); branch(0x82)
    call('GetLastError'); expect(0x13572468)
    # Format second sample as 16 hexadecimal digits (right to left).
    lea(b'\x48\x8d\x0d',second); emit(b'\x48\x8b\x01')
    lea(b'\x48\x8d\x15',message_rva+message.index(b'0000000000000000')+15)
    imm(b'\xb9',16)
    loop = len(code)
    emit(b'\x41\x89\xc0\x41\x83\xe0\x0f\x41\x80\xc0\x30\x41\x80\xf8\x39\x76\x04\x41\x80\xc0\x07')
    emit(b'\x44\x88\x02\x48\xff\xca\x48\xc1\xe8\x04\xff\xc9')
    emit(b'\x75'+struct.pack('<b',loop-(len(code)+2)))
    imm(b'\xb9',0xfffffff5); call('GetStdHandle'); emit(b'\x48\x89\xc1')
    lea(b'\x48\x8d\x15',message_rva); imm(b'\x41\xb8',len(message))
    emit(b'\x45\x31\xc9\x48\xc7\x44\x24\x20\0\0\0\0'); call('WriteFile'); expect(1)
    imm(b'\xb9',0); call('ExitProcess'); emit(b'\x0f\x0b')
    fail = len(code); imm(b'\xb9',1); call('ExitProcess'); emit(b'\x0f\x0b')
    for pos in failures: struct.pack_into('<i',code,pos+2,fail-pos-6)
    assert len(code) <= 0x400
    out[0x200:0x200+len(code)] = code
    path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv) != 2: raise SystemExit('usage: build_clock_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
