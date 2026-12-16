#!/usr/bin/env python3
"""Deterministic bounded MSVCRT standard console input test (PE32+)."""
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
        ('MSVCRT.dll',('_read','getc','ungetc','__iob_func','_errno','__doserrno','printf')),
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
    prompt_text=b'Type lowercase ab then Enter (input is not echoed):\n'
    success_text=b'Win64 CRT raw console input and pushback passed.\n'
    prompt=alloc(prompt_text+b'\0')
    success=alloc(success_text+b'\0')
    buf=alloc(b'Z'*8,8)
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
    def read(fd, pointer, count):
        imm(b'\xb9',fd)
        if pointer is None: emit(b'\x31\xd2')
        elif pointer==1: imm(b'\xba',1)
        else: rel(b'\x48\x8d\x15',pointer)
        imm(b'\x41\xb8',count); call('_read')
    def push(c, stream=b'\x4c\x89\xe2'):
        imm(b'\xb9',c); emit(stream); call('ungetc')
    def get(c):
        emit(b'\x4c\x89\xe1'); call('getc'); eax(c)
    emit(b'\x48\x83\xec\x38')
    imm(b'\xb9',0x13572468); call('SetLastError')
    call('__iob_func'); emit(b'\x49\x89\xc4')
    read(1,buf,1); eax(-1); error(9,6)
    read(0,buf,257); eax(-1); error(22,87)
    read(0,None,1); eax(-1); error(14,998)
    read(0,1,1); eax(-1); error(14,998)
    read(0,None,0); eax(0); error(14,998)
    rel(b'\x48\x8d\x05',buf); mem32(0x5a5a5a5a)
    emit(b'\x31\xc9'); call('getc'); eax(-1); error(9,6)
    push(65,b'\x31\xd2'); eax(-1); error(9,6)
    call('_errno'); store32(17); call('__doserrno'); store32(51)
    push(-1); eax(-1)
    push(0); eax(0)
    push(66); eax(-1)
    get(0)
    push(255); eax(255); get(255)
    error(17,51)
    rel(b'\x48\x8d\x0d',prompt); call('printf'); eax(len(prompt_text))
    read(0,buf,1); eax(1)
    rel(b'\x48\x8d\x05',buf); mem32(0x5a5a5a61)
    get(ord('b')); get(10)
    error(17,51); call('GetLastError'); eax(0x13572468)
    rel(b'\x48\x8d\x0d',success); call('printf'); eax(len(success_text))
    imm(b'\xb9',0); call('ExitProcess'); emit(b'\x0f\x0b')
    fail=len(code); imm(b'\xb9',1); call('ExitProcess'); emit(b'\x0f\x0b')
    for pos in failures: struct.pack_into('<i',code,pos+2,fail-pos-6)
    assert len(code)<=0x600
    out[0x200:0x200+len(code)]=code
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build_crt_input_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
