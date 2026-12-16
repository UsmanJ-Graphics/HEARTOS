#!/usr/bin/env python3
"""Deterministic bounded MSVCRT standard console output test (PE32+)."""
import pathlib
import struct
import sys


def build(path):
    out = bytearray(0xc00)
    pe, opt = 0x80, 0x98
    out[:2] = b'MZ'
    struct.pack_into('<I', out, 0x3c, pe)
    struct.pack_into('<IHHIIIHH', out, pe, 0x4550, 0x8664, 2, 0, 0, 0, 0xf0, 0x22)
    struct.pack_into('<H', out, opt, 0x20b)
    struct.pack_into('<II', out, opt+4, 0x600, 0x400)
    struct.pack_into('<IIQ', out, opt+16, 0x1000, 0x1000, 0x140000000)
    struct.pack_into('<II', out, opt+32, 0x1000, 0x200)
    struct.pack_into('<HH', out, opt+40, 6, 0)
    struct.pack_into('<HH', out, opt+48, 6, 0)
    struct.pack_into('<II', out, opt+56, 0x3000, 0x200)
    struct.pack_into('<H', out, opt+68, 3)
    struct.pack_into('<I', out, opt+108, 16)
    struct.pack_into('<II', out, opt+120, 0x2000, 60)
    for off, name, rva, size, raw, flags in (
        (opt+0xf0, b'.text', 0x1000, 0x600, 0x200, 0x60000020),
        (opt+0xf0+40, b'.idata', 0x2000, 0x400, 0x800, 0xc0000040),
    ):
        out[off:off+len(name)] = name
        struct.pack_into('<IIII', out, off+8, size, rva, size, raw)
        struct.pack_into('<I', out, off+36, flags)
    cursor = 0x2040
    def put(rva, data):
        assert 0x2000 <= rva and rva+len(data) <= 0x2400
        off = 0x800+rva-0x2000
        out[off:off+len(data)] = data
    def alloc(data, alignment=1):
        nonlocal cursor
        cursor = (cursor+alignment-1)&-alignment
        rva = cursor
        put(rva,data)
        cursor += len(data)
        return rva
    iats = {}
    for i,(dll,names) in enumerate((
        ('KERNEL32.dll',('ExitProcess','SetLastError','GetLastError')),
        ('MSVCRT.dll',('_write','__iob_func','_fileno','fputc','putc','fputs','fwrite','fflush','_errno','__doserrno','printf','fprintf','vfprintf','sprintf')),
    )):
        mod=alloc(dll.encode()+b'\0')
        ilt=alloc(bytes((len(names)+1)*8),8)
        iat=alloc(bytes((len(names)+1)*8),8)
        put(0x2000+20*i,struct.pack('<IIIII',ilt,0,0,mod,iat))
        for n,name in enumerate(names):
            hn=alloc(b'\0\0'+name.encode()+b'\0',2)
            put(ilt+8*n,struct.pack('<Q',hn))
            put(iat+8*n,struct.pack('<Q',hn))
            iats[name]=iat+8*n
    message=b'Win64 CRT unbuffered console output passed.\n\0'
    message_rva=alloc(message)
    prefix=alloc(b'CRT output: \0')
    sample=alloc(b'ABCD')
    overlong=alloc(b'x'*257+b'\0')
    fmt=alloc(b'Format: %s %05d %X %u\n\0')
    word=alloc(b'OK\0')
    onefmt=alloc(b'%d\n\0')
    sfmt=alloc(b'%s:%u\0')
    badfmt=alloc(b'NO OUTPUT %n\0')
    dst=alloc(bytes(16),8)
    fmtmsg=alloc(b'Win64 CRT bounded formatting passed.\n\0')
    code=bytearray(); failures=[]
    def emit(b): code.extend(b)
    def rel(op,rva): emit(op+struct.pack('<i',rva-(0x1000+len(code)+len(op)+4)))
    def call(name): rel(b'\xff\x15',iats[name])
    def imm(op,n): emit(op+struct.pack('<I',n&0xffffffff))
    def branch(op=0x85): failures.append(len(code)); emit(b'\x0f'+bytes([op])+bytes(4))
    def eax(n): imm(b'\x3d',n); branch()
    def mem32(n): imm(b'\x81\x38',n); branch()
    def store32(n): imm(b'\xc7\x00',n)
    def error(e,d):
        call('_errno'); mem32(e); call('__doserrno'); mem32(d)
    def fd_write(fd, ptr, n):
        imm(b'\xb9',fd)
        if ptr is None: emit(b'\x31\xd2')
        elif ptr == 1: imm(b'\xba',1)
        else: rel(b'\x48\x8d\x15',ptr)
        imm(b'\x41\xb8',n); call('_write')
    emit(b'\x48\x83\xec\x38')
    imm(b'\xb9',0x13572468); call('SetLastError')
    call('_errno'); mem32(0); store32(17)
    call('__doserrno'); mem32(0); store32(51)
    call('__iob_func'); emit(b'\x49\x89\xc4') # r12 = stdin
    emit(b'\x4d\x8d\x6c\x24\x30\x4d\x8d\x74\x24\x60') # r13/r14 stdout/stderr
    for i,reg in enumerate((b'\x4c\x89\xe1',b'\x4c\x89\xe9',b'\x4c\x89\xf1')):
        emit(reg); call('_fileno'); eax(i)
    emit(b'\x31\xc9'); call('_fileno'); eax(-1); error(9,6)
    call('_errno'); store32(17); call('__doserrno'); store32(51)
    fd_write(1,prefix,12); eax(12)
    fd_write(2,None,0); eax(0)
    rel(b'\x48\x8d\x0d',sample); imm(b'\xba',2); imm(b'\x41\xb8',2)
    emit(b'\x4d\x89\xf1'); call('fwrite'); eax(2)
    imm(b'\xb9',ord('!')); emit(b'\x4c\x89\xea'); call('fputc'); eax(ord('!'))
    imm(b'\xb9',10); emit(b'\x4c\x89\xf2'); call('putc'); eax(10)
    emit(b'\x31\xc9'); call('fflush'); eax(0)
    emit(b'\x4c\x89\xe9'); call('fflush'); eax(0); error(17,51)
    fd_write(0,prefix,1); eax(-1); error(9,6)
    fd_write(1,None,1); eax(-1); error(14,998)
    fd_write(1,1,1); eax(-1); error(14,998)
    fd_write(1,prefix,257); eax(-1); error(22,87)
    rel(b'\x48\x8d\x0d',overlong); emit(b'\x4c\x89\xea'); call('fputs'); eax(-1); error(22,87)
    imm(b'\xb9',1); emit(b'\x4c\x89\xea'); call('fputs'); eax(-1); error(14,998)
    rel(b'\x48\x8d\x0d',sample); emit(b'\x48\xc7\xc2\xff\xff\xff\xff'); imm(b'\x41\xb8',2)
    emit(b'\x4d\x89\xe9'); call('fwrite'); eax(0); error(22,87)
    emit(b'\x4c\x89\xe1'); call('fflush'); eax(-1); error(9,6)
    call('GetLastError'); eax(0x13572468)
    rel(b'\x48\x8d\x0d',message_rva); emit(b'\x4c\x89\xea'); call('fputs'); eax(0)
    # printf(format, word, -7, 0x2a, 9): fourth variable argument on stack.
    rel(b'\x48\x8d\x0d',fmt); rel(b'\x48\x8d\x15',word)
    imm(b'\x41\xb8',-7); imm(b'\x41\xb9',0x2a)
    imm(b'\xc7\x44\x24\x20',9); call('printf'); eax(len(b'Format: OK -0007 2A 9\n'))
    emit(b'\x4c\x89\xf1'); rel(b'\x48\x8d\x15',onefmt); imm(b'\x41\xb8',42); call('fprintf'); eax(3)
    emit(b'\x4c\x89\xe9'); rel(b'\x48\x8d\x15',onefmt)
    emit(b'\x48\xc7\x44\x24\x28\x2b\x00\x00\x00\x4c\x8d\x44\x24\x28'); call('vfprintf'); eax(3)
    rel(b'\x48\x8d\x0d',dst); rel(b'\x48\x8d\x15',sfmt); rel(b'\x4c\x8d\x05',word); imm(b'\x41\xb9',7); call('sprintf'); eax(4)
    rel(b'\x48\x8d\x05',dst); mem32(int.from_bytes(b'OK:7','little')); emit(b'\x80\x78\x04\x00'); branch()
    rel(b'\x48\x8d\x0d',badfmt); call('printf'); eax(-1); error(22,87)
    imm(b'\xb9',1); rel(b'\x48\x8d\x15',sfmt); rel(b'\x4c\x8d\x05',word); imm(b'\x41\xb9',7); call('sprintf'); eax(-1); error(14,998)
    call('GetLastError'); eax(0x13572468)
    rel(b'\x48\x8d\x0d',fmtmsg); call('printf'); eax(len(b'Win64 CRT bounded formatting passed.\n'))
    imm(b'\xb9',0); call('ExitProcess'); emit(b'\x0f\x0b')
    fail=len(code); imm(b'\xb9',1); call('ExitProcess'); emit(b'\x0f\x0b')
    for pos in failures: struct.pack_into('<i',code,pos+2,fail-pos-6)
    assert len(code)<=0x600
    out[0x200:0x200+len(code)]=code
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build_crt_console_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
