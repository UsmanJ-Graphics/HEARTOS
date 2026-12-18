#!/usr/bin/env python3
"""Deterministic MSVCRT cooked console input demonstration (PE32+)."""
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
        ('MSVCRT.dll',('fgets','__iob_func','printf','strlen','_errno','ungetc','getc')),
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
    name_prompt=alloc(b'Enter your name: \0')
    age_prompt=alloc(b'Enter your age (0-999): \0')
    sentence_prompt=alloc(b'Enter a sentence: \0')
    name_fmt=alloc(b'Name: %s\0')
    age_fmt=alloc(b'Age: %d\n\0')
    sentence_fmt=alloc(b'Sentence: %s\0')
    success=alloc(b'Win64 CRT cooked console lines passed.\n\0')
    name=alloc(bytes(64)); age=alloc(bytes(16)); sentence=alloc(bytes(128))
    code=bytearray(); failures=[]
    def emit(b): code.extend(b)
    def rel(op,rva): emit(op+struct.pack('<i',rva-(0x1000+len(code)+len(op)+4)))
    def call(fn): rel(b'\xff\x15',iats[fn])
    def imm(op,n): emit(op+struct.pack('<I',n&0xffffffff))
    def branch(op=0x85): failures.append(len(code)); emit(b'\x0f'+bytes([op])+bytes(4))
    def eax(n): imm(b'\x3d',n); branch()
    def print_prompt(rva): rel(b'\x48\x8d\x0d',rva); call('printf')
    def line(rva,n):
        rel(b'\x48\x8d\x0d',rva); imm(b'\xba',n); emit(b'\x4d\x89\xe0'); call('fgets')
        rel(b'\x48\x8d\x15',rva); emit(b'\x48\x39\xd0'); branch()
        # Require a full nonempty line including LF, not a truncated prefix.
        rel(b'\x48\x8d\x0d',rva); call('strlen'); emit(b'\x48\x83\xf8\x02'); branch(0x82)
        rel(b'\x4c\x8d\x15',rva); emit(b'\x41\x80\x7c\x02\xff\x0a'); branch()
    emit(b'\x48\x83\xec\x38')
    imm(b'\xb9',0x13572468); call('SetLastError')
    call('__iob_func'); emit(b'\x49\x89\xc4')
    # Bad pointer: no key should be consumed. Check errno.
    emit(b'\x31\xc9'); imm(b'\xba',64); emit(b'\x4d\x89\xe0'); call('fgets'); emit(b'\x48\x85\xc0'); branch()
    call('_errno'); imm(b'\x81\x38',14); branch()
    print_prompt(name_prompt); line(name,64)
    print_prompt(age_prompt); line(age,16)
    # Parse decimal digits in the fixture (not a new CRT conversion export).
    rel(b'\x4c\x8d\x15',age); emit(b'\x31\xdb')
    loop=len(code)
    emit(b'\x41\x0f\xb6\x02\x3c\x0a')
    done=len(code); emit(b'\x0f\x84'+bytes(4))
    emit(b'\x83\xe8\x30\x83\xf8\x09'); branch(0x87)
    emit(b'\x6b\xdb\x0a\x01\xc3'); imm(b'\x81\xfb',999); branch(0x87)
    emit(b'\x49\xff\xc2'); emit(b'\xe9'+struct.pack('<i',loop-len(code)-5))
    struct.pack_into('<i',code,done+2,len(code)-done-6)
    print_prompt(sentence_prompt); line(sentence,128)
    rel(b'\x48\x8d\x0d',name_fmt); rel(b'\x48\x8d\x15',name); call('printf')
    rel(b'\x48\x8d\x0d',age_fmt); emit(b'\x89\xda'); call('printf')
    rel(b'\x48\x8d\x0d',sentence_fmt); rel(b'\x48\x8d\x15',sentence); call('printf')
    call('GetLastError'); eax(0x13572468)
    print_prompt(success)
    imm(b'\xb9',0); call('ExitProcess'); emit(b'\x0f\x0b')
    fail=len(code); imm(b'\xb9',1); call('ExitProcess'); emit(b'\x0f\x0b')
    for pos in failures: struct.pack_into('<i',code,pos+2,fail-pos-6)
    assert len(code)<=0x600
    out[0x200:0x200+len(code)]=code
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build_crt_line_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
