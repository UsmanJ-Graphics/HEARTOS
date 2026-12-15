#!/usr/bin/env python3
"""Build the bounded TerminateProcess current-process PE32+ acceptance fixture."""
import pathlib, struct, sys

MESSAGE = b"TerminateProcess invalid-handle check passed.\r\n"

def build(path):
    out = bytearray(0x1000); pe=0x80; opt=pe+24; st=opt+0xF0
    out[:2]=b'MZ'; struct.pack_into('<I',out,0x3c,pe)
    struct.pack_into('<I',out,pe,0x4550); struct.pack_into('<HHIIIHH',out,pe+4,0x8664,2,0,0,0,0xf0,0x22)
    struct.pack_into('<H',out,opt,0x20b); out[opt+2]=14
    struct.pack_into('<I',out,opt+4,0x600); struct.pack_into('<I',out,opt+16,0x1000); struct.pack_into('<I',out,opt+20,0x1000)
    struct.pack_into('<Q',out,opt+24,0x140000000); struct.pack_into('<II',out,opt+32,0x1000,0x200)
    struct.pack_into('<HH',out,opt+40,6,0); struct.pack_into('<HH',out,opt+48,6,0)
    struct.pack_into('<I',out,opt+56,0x3000); struct.pack_into('<I',out,opt+60,0x200); struct.pack_into('<H',out,opt+68,3)
    struct.pack_into('<I',out,opt+108,16); struct.pack_into('<II',out,opt+112+8,0x2000,40)
    def sec(at,name,vs,rva,rs,ro,flags):
        out[at:at+len(name)]=name; struct.pack_into('<IIII',out,at+8,vs,rva,rs,ro); struct.pack_into('<I',out,at+36,flags)
    sec(st,b'.text',0x600,0x1000,0x600,0x200,0x60000020); sec(st+40,b'.idata',0x600,0x2000,0x600,0x800,0xC0000040)
    code=bytearray(); fix=[]; labels={}
    def emit(b): at=len(code); code.extend(b); return at
    def label(n): labels[n]=len(code)
    def jcc(op,n): fix.append(('branch',emit(b'\x0f'+bytes([op])+b'\0'*4),n,6))
    def call(n): fix.append(('iat',emit(b'\xff\x15\0\0\0\0'),n,6))
    emit(b'\x48\x83\xec\x28') # shadow/alignment
    emit(b'\x31\xc9\xba\x55\x00\x00\x00'); call('TerminateProcess'); emit(b'\x85\xc0'); jcc(0x85,'fail')
    call('GetLastError'); emit(b'\x83\xf8\x06'); jcc(0x85,'fail')
    emit(b'\xb9\xf5\xff\xff\xff'); call('GetStdHandle')
    emit(b'\x48\x89\xc1'); fix.append(('rva',emit(b'\x48\x8d\x15\0\0\0\0'),'message',7))
    emit(b'\x41\xb8'+struct.pack('<I',len(MESSAGE))); emit(b'\x4c\x8d\x4c\x24\x20'); emit(b'\xc7\x44\x24\x20\0\0\0\0'); call('WriteFile')
    call('GetCurrentProcess'); emit(b'\x48\x89\xc1\x31\xd2'); call('TerminateProcess')
    label('fail'); emit(b'\xb9\x01\0\0\0'); call('ExitProcess'); emit(b'\x0f\x0b')
    label('message'); msg_rva=0x1000+len(code); code.extend(MESSAGE)
    # Import descriptor, lookup table, IAT and strings in .idata.
    base=0x800; names=['TerminateProcess','GetLastError','GetCurrentProcess','GetStdHandle','WriteFile','ExitProcess']
    struct.pack_into('<IIIII',out,base,0x2040,0,0,0x20C0,0x2080)
    struct.pack_into('<IIIII',out,base+20,0,0,0,0,0)
    iat_rva={}; lookup=base+0x40; iat=base+0x80
    for i,n in enumerate(names):
        nrva=0x2000+(base+0xD0+i*48-0x800); struct.pack_into('<Q',out,lookup+i*8,nrva); struct.pack_into('<Q',out,iat+i*8,nrva)
        struct.pack_into('<H',out,base+0xD0+i*48,0); out[base+0xD2+i*48:base+0xD2+i*48+len(n)+1]=n.encode()+b'\0'
        iat_rva[n]=0x2000+(iat+i*8-0x800)
    out[base+0xC0:base+0xCD]=b'KERNEL32.dll\0'
    # module name descriptor field
    struct.pack_into('<I',out,base+12,0x20C0)
    for kind,at,n,size in fix:
        target = (labels[n] + 0x1000 if kind == 'branch' else
                  msg_rva if kind == 'rva' else iat_rva[n])
        origin = 0x1000 + at + size
        struct.pack_into('<i',code,at+size-4,target-origin)
    out[0x200:0x200+len(code)]=code
    # PE RVA-to-file mapping: .idata RVA 0x2000 maps to file offset 0x800.
    path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(out[:0x1000])

if __name__=='__main__':
    if len(sys.argv)!=2: raise SystemExit('usage: build_terminate_process_pe64.py OUTPUT.EXE')
    build(pathlib.Path(sys.argv[1]))
