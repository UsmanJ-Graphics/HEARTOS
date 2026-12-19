#!/usr/bin/env python3
"""Deterministic initial-thread MSVCRT argument/data export test (PE32+)."""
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
        ('KERNEL32.dll',('GetStdHandle','WriteFile','ExitProcess','SetLastError','GetLastError','GetCommandLineA','Sleep')),
        ('MSVCRT.dll',('_errno','__doserrno','__getmainargs','_acmdln','__initenv','_fmode','__mb_cur_max','strcmp','getenv')),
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
    argc=alloc(bytes(4),4); argv=alloc(bytes(8),8); env=alloc(bytes(8),8); mode=alloc(bytes(4),4)
    values=[alloc(x+b'\0') for x in (b'C:\\crttest.exe',b'alpha',b'two words',b'')]
    env_name=alloc(b'PATH\0')
    message=b'Win64 CRT startup argv and process-local state passed.\r\n'
    message_rva=alloc(message)
    code=bytearray(); failures=[]
    def emit(b): code.extend(b)
    def rel(op,rva): emit(op+struct.pack('<i',rva-(0x1000+len(code)+len(op)+4)))
    def call(name): rel(b'\xff\x15',iats[name])
    def imm(op,n): emit(op+struct.pack('<I',n&0xffffffff))
    def branch(op=0x85): failures.append(len(code)); emit(b'\x0f'+bytes([op])+bytes(4))
    def eax(n): imm(b'\x3d',n); branch()
    def mem32(n): imm(b'\x81\x38',n); branch()
    def store32(n): imm(b'\xc7\x00',n)
    def load_iat(name): rel(b'\x48\x8b\x05',iats[name])
    def getargs(wildcard):
        rel(b'\x48\x8d\x0d',argc); rel(b'\x48\x8d\x15',argv); rel(b'\x4c\x8d\x05',env)
        imm(b'\x41\xb9',wildcard); rel(b'\x48\x8d\x05',mode)
        emit(b'\x48\x89\x44\x24\x20'); call('__getmainargs')
    emit(b'\x48\x83\xec\x38')
    imm(b'\xb9',0x13572468); call('SetLastError')
    call('_errno'); mem32(0); store32(17)
    call('__doserrno'); mem32(0); store32(51)
    load_iat('_fmode'); mem32(0x4000)
    load_iat('__mb_cur_max'); mem32(1)
    getargs(0); eax(0)
    rel(b'\x48\x8d\x05',argc); mem32(4)
    for i,value in enumerate(values):
        rel(b'\x48\x8b\x05',argv); emit(b'\x48\x8b\x48'+bytes([8*i]))
        rel(b'\x48\x8d\x15',value); call('strcmp'); eax(0)
    rel(b'\x48\x8b\x05',argv); emit(b'\x48\x83\x78\x20\x00'); branch()
    load_iat('__initenv'); emit(b'\x48\x8b\x00'); rel(b'\x48\x3b\x05',env); branch()
    emit(b'\x48\x83\x38\x00'); branch()
    rel(b'\x48\x8d\x0d',env_name); call('getenv'); emit(b'\x48\x85\xc0'); branch()
    call('GetCommandLineA'); emit(b'\x48\x89\xc2'); rel(b'\x48\x8b\x0d',iats['_acmdln'])
    emit(b'\x48\x8b\x09'); call('strcmp'); eax(0)
    imm(b'\xb9',20); call('Sleep')
    call('_errno'); mem32(17); call('__doserrno'); mem32(51)
    getargs(1); eax(-1)
    rel(b'\x48\x8d\x05',argc); mem32(4)
    call('_errno'); mem32(22); call('__doserrno'); mem32(51)
    call('GetLastError'); eax(0x13572468)
    imm(b'\xb9',0xfffffff5); call('GetStdHandle'); emit(b'\x48\x89\xc1')
    rel(b'\x48\x8d\x15',message_rva); imm(b'\x41\xb8',len(message))
    emit(b'\x45\x31\xc9\x48\xc7\x44\x24\x20\0\0\0\0'); call('WriteFile'); eax(1)
    imm(b'\xb9',0); call('ExitProcess'); emit(b'\x0f\x0b')
    fail=len(code); imm(b'\xb9',1); call('ExitProcess'); emit(b'\x0f\x0b')
    for pos in failures: struct.pack_into('<i',code,pos+2,fail-pos-6)
    assert len(code)<=0x600
    out[0x200:0x200+len(code)]=code
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(out)


if __name__ == '__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build_crt_startup_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
