#!/usr/bin/env python3
"""Deterministic MSVCRT file stream demonstration (PE32+)."""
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
    struct.pack_into('<II', out, opt+4, 0x800, 0x600)
    struct.pack_into('<IIQ', out, opt+16, 0x1000, 0x1000, 0x140000000)
    struct.pack_into('<II', out, opt+32, 0x1000, 0x200)
    struct.pack_into('<HH', out, opt+40, 6, 0)
    struct.pack_into('<HH', out, opt+48, 6, 0)
    struct.pack_into('<II', out, opt+56, 0x3000, 0x200)
    struct.pack_into('<H', out, opt+68, 3)
    struct.pack_into('<I', out, opt+108, 16)
    struct.pack_into('<II', out, opt+120, 0x2000, 60)
    for off, name, rva, size, raw, flags in (
        (opt+0xf0, b'.text', 0x1000, 0x800, 0x200, 0x60000020),
        (opt+0xf0+40, b'.idata', 0x2000, 0x600, 0xa00, 0xc0000040),
    ):
        out[off:off+len(name)] = name
        struct.pack_into('<IIII', out, off+8, size, rva, size, raw)
        struct.pack_into('<I', out, off+36, flags)
    cursor = 0x2040
    def put(rva, data):
        assert 0x2000 <= rva and rva+len(data) <= 0x2600
        off = 0xa00+rva-0x2000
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
        ('KERNEL32.dll',('ExitProcess','SetLastError','GetLastError','CreateFileA')),
        ('MSVCRT.dll',('fopen','fclose','fread','fwrite','printf','fseek','ftell','rewind','feof','ferror','clearerr','fgetc','ungetc','fputc','fgets','fputs','fflush','fgetpos','fsetpos','setvbuf','_fileno','_filelengthi64','_lseeki64','_fdopen','_open','_close','_read','_write')),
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
    path_rva=alloc(b'/CRTFILE.TXT\0')
    wm=alloc(b'wb\0'); rm=alloc(b'rb\0'); am=alloc(b'a+b\0')
    payload=alloc(b'Hello HeartOS!\0')
    output=alloc(bytes(15)); linebuf=alloc(bytes(32)); suffix=alloc(b'\n\0'); saved_pos=alloc(bytes(8),8)
    success=alloc(b'Win64 CRT file stream, fdopen and raw descriptor round trip passed.\n\0')
    code=bytearray(); failures=[]
    def emit(b): code.extend(b)
    def rel(op,rva): emit(op+struct.pack('<i',rva-(0x1000+len(code)+len(op)+4)))
    def call(fn): rel(b'\xff\x15',iats[fn])
    def branch(op=0x85): failures.append(len(code)); emit(b'\x0f'+bytes([op])+bytes(4))
    def imm(op,n): emit(op+struct.pack('<I',n&0xffffffff))
    def opened(mode):
        rel(b'\x48\x8d\x0d',path_rva); rel(b'\x48\x8d\x15',mode)
        call('fopen'); emit(b'\x48\x85\xc0'); branch(0x84)
        emit(b'\x49\x89\xc4') # r12 = FILE*
    def io(fn,buf):
        rel(b'\x48\x8d\x0d',buf); imm(b'\xba',1); imm(b'\x41\xb8',14)
        emit(b'\x4d\x89\xe1'); call(fn)
        imm(b'\x3d',14); branch()
    def close():
        emit(b'\x4c\x89\xe1'); call('fclose'); emit(b'\x85\xc0'); branch()
    emit(b'\x48\x83\xec\x38')
    opened(wm)
    emit(b'\x4c\x89\xe1\x31\xd2\x41\xb8\x04\x00\x00\x00\x45\x31\xc9'); call('setvbuf'); emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1\x31\xd2\x45\x31\xc0\x45\x31\xc9'); call('setvbuf'); imm(b'\x3d',-1); branch()
    io('fwrite',payload)
    emit(b'\x4c\x89\xe1'); call('_fileno'); emit(b'\x89\xc1'); call('_filelengthi64'); emit(b'\x48\x83\xf8\x0e'); branch()
    emit(b'\x4c\x89\xe1'); call('ftell'); imm(b'\x3d',14); branch()
    imm(b'\xb9',-1); call('_filelengthi64'); emit(b'\x48\x83\xf8\xff'); branch()
    emit(b'\x4c\x89\xe1'); call('_fileno'); emit(b'\x89\xc1\x48\xc7\xc2\xff\xff\xff\xff\x41\xb8\x02\x00\x00\x00'); call('_lseeki64'); emit(b'\x48\x83\xf8\x0d'); branch()
    emit(b'\x4c\x89\xe1'); call('_fileno'); emit(b'\x89\xc1\x31\xd2\x41\xb8\x02\x00\x00\x00'); call('_lseeki64'); emit(b'\x48\x83\xf8\x0e'); branch()
    imm(b'\xb9',33); emit(b'\x4c\x89\xe2'); call('fputc')
    imm(b'\x3d',33); branch()
    rel(b'\x48\x8d\x0d',suffix); emit(b'\x4c\x89\xe2'); call('fputs')
    emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('fflush'); emit(b'\x85\xc0'); branch()
    emit(b'\x31\xc9'); call('fflush'); emit(b'\x85\xc0'); branch()
    close()
    emit(b'\x4c\x89\xe1'); call('fflush'); imm(b'\x3d',-1); branch()
    opened(rm); io('fread',output)
    # Seek to the end of the appended suffix before testing EOF.
    emit(b'\x4c\x89\xe1'); imm(b'\xba',0); imm(b'\x41\xb8',2); call('fseek')
    emit(b'\x85\xc0'); branch()
    # Reading past EOF sets the indicator; seeking clears it.
    rel(b'\x48\x8d\x0d',output) # scratch buffer
    imm(b'\xba',1); imm(b'\x41\xb8',1); emit(b'\x4d\x89\xe1'); call('fread')
    emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('feof'); emit(b'\x85\xc0'); branch(0x84)
    emit(b'\x4c\x89\xe1'); imm(b'\xba',-6); imm(b'\x41\xb8',2); call('fseek')
    emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('ftell'); imm(b'\x3d',10); branch()
    emit(b'\x4c\x89\xe1'); call('feof'); emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('rewind')
    emit(b'\x4c\x89\xe1'); call('ftell'); emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('ferror'); emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('clearerr')
    emit(b'\x4c\x89\xe1'); call('fgetc'); imm(b'\x3d',ord('H')); branch()
    imm(b'\xb9',ord('Z')); emit(b'\x4c\x89\xe2'); call('ungetc')
    imm(b'\x3d',ord('Z')); branch()
    emit(b'\x4c\x89\xe1'); rel(b'\x48\x8d\x15',saved_pos); call('fgetpos')
    emit(b'\x85\xc0'); branch()
    rel(b'\x48\x8d\x0d',linebuf); imm(b'\xba',32); emit(b'\x4d\x89\xe0'); call('fgets')
    rel(b'\x48\x8d\x15',linebuf); emit(b'\x48\x39\xd0'); branch()
    emit(b'\x80\x3a\x5a'); branch()
    emit(b'\x4c\x89\xe1'); rel(b'\x48\x8d\x15',saved_pos); call('fsetpos')
    emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('fgetc'); imm(b'\x3d',ord('H')); branch()
    close()
    rel(b'\x48\x8d\x0d',payload); rel(b'\x48\x8d\x15',output)
    imm(b'\x41\xb8',14)
    loop=len(code)
    emit(b'\x8a\x01\x3a\x02'); branch()
    emit(b'\x48\xff\xc1\x48\xff\xc2\x41\xff\xc8')
    emit(b'\x0f\x85'+struct.pack('<i',loop-len(code)-6))
    # Append must still write at EOF after a seek to the beginning.
    opened(am)
    emit(b'\x4c\x89\xe1'); imm(b'\xba',0); imm(b'\x41\xb8',0); call('fseek')
    emit(b'\x85\xc0'); branch()
    imm(b'\xb9',ord('?')); emit(b'\x4c\x89\xe2'); call('fputc')
    imm(b'\x3d',ord('?')); branch()
    emit(b'\x4c\x89\xe1'); imm(b'\xba',-1); imm(b'\x41\xb8',2); call('fseek')
    emit(b'\x85\xc0'); branch()
    emit(b'\x4c\x89\xe1'); call('fgetc'); imm(b'\x3d',ord('?')); branch()
    close()
    # CreateFileA returns a raw read-only descriptor on HeartOS.
    # Supply all seven Win64 arguments; retain the descriptor in r13d.
    rel(b'\x48\x8d\x0d',path_rva); imm(b'\xba',0x80000000)
    emit(b'\x45\x31\xc0\x45\x31\xc9')
    imm(b'\xc7\x44\x24\x20',3)
    emit(b'\x31\xc0\x48\x89\x44\x24\x28\x48\x89\x44\x24\x30')
    call('CreateFileA'); emit(b'\x48\x83\xf8\xff'); branch(0x84)
    emit(b'\x41\x89\xc5')
    def attach(mode):
        emit(b'\x44\x89\xe9'); rel(b'\x48\x8d\x15',mode); call('_fdopen')
        emit(b'\x48\x85\xc0')
    # Full-width seek, upper bound, failure atomicity, and negative displacement.
    def seek64(offset, origin, expected):
        emit(b'\x44\x89\xe9\x48\xba'+struct.pack('<q',offset))
        imm(b'\x41\xb8',origin); call('_lseeki64')
        emit(b'\x48\xb9'+struct.pack('<q',expected)+b'\x48\x39\xc8'); branch()
    seek64(0xfffffffe,0,0xfffffffe)
    seek64(1,1,-1)
    seek64(0,1,0xfffffffe)
    seek64(-0xfffffffd,1,1)
    # Failed attachment must leave the descriptor and cursor intact.
    attach(wm); branch()
    emit(b'\x44\x89\xe9'); imm(b'\xba',1); emit(b'\x45\x31\xc0')
    call('_lseeki64'); emit(b'\x48\x83\xf8\x01'); branch()
    attach(rm); branch(0x84); emit(b'\x49\x89\xc4')
    attach(rm); branch() # duplicate ownership rejected
    emit(b'\x44\x89\xe9'); call('_close'); imm(b'\x3d',-1); branch() # stream owns fd
    emit(b'\x4c\x89\xe1'); call('_fileno'); emit(b'\x44\x39\xe8'); branch()
    emit(b'\x4c\x89\xe1'); call('ftell'); imm(b'\x3d',1); branch()
    emit(b'\x4c\x89\xe1'); call('fgetc'); imm(b'\x3d',ord('e')); branch()
    close()
    attach(rm); branch() # stale descriptor rejected
    emit(b'\x44\x89\xe9'); call('_filelengthi64'); emit(b'\x48\x83\xf8\xff'); branch()
    imm(b'\xb9',-1); rel(b'\x48\x8d\x15',rm); call('_fdopen'); emit(b'\x48\x85\xc0'); branch()
    # Raw binary descriptor round trip, then reject a stale descriptor.
    rel(b'\x48\x8d\x0d',path_rva); imm(b'\xba',0x8002); emit(b'\x45\x31\xc0')
    call('_open'); emit(b'\x83\xf8\xff'); branch(0x84)
    emit(b'\x41\x89\xc5')
    emit(b'\x44\x89\xe9'); rel(b'\x48\x8d\x15',suffix); imm(b'\x41\xb8',1)
    call('_write'); imm(b'\x3d',1); branch()
    seek64(0,0,0)
    emit(b'\x44\x89\xe9'); rel(b'\x48\x8d\x15',output); imm(b'\x41\xb8',1)
    call('_read'); imm(b'\x3d',1); branch()
    rel(b'\x48\x8d\x0d',output); emit(b'\x80\x39\x0a'); branch()
    emit(b'\x44\x89\xe9'); call('_close'); emit(b'\x85\xc0'); branch()
    emit(b'\x44\x89\xe9'); call('_close'); imm(b'\x3d',-1); branch()
    rel(b'\x48\x8d\x0d',success); call('printf')
    imm(b'\xb9',0); call('ExitProcess'); emit(b'\x0f\x0b')
    fail=len(code); imm(b'\xb9',1); call('ExitProcess'); emit(b'\x0f\x0b')
    for pos in failures: struct.pack_into('<i',code,pos+2,fail-pos-6)
    assert len(code)<=0x800
    out[0x200:0x200+len(code)]=code
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(out)

if __name__=='__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build_crt_file_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
