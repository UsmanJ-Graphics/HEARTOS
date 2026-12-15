#!/usr/bin/env python3
"""Host validation for TERMTEST.EXE PE layout and bounded imports."""
import pathlib, struct, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]

def imports(data):
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    opt = pe + 24
    rva = struct.unpack_from('<I', data, opt + 112 + 8)[0]
    def off(value): return 0x800 + value - 0x2000
    names=[]; at=off(rva)
    while True:
        oft,_,_,dll,iat=struct.unpack_from('<IIIII',data,at)
        if not (oft or dll or iat): break
        assert data[off(dll):off(dll)+13] == b'KERNEL32.dll\0'
        idx=0
        while True:
            thunk=struct.unpack_from('<Q',data,off(oft)+idx*8)[0]
            if not thunk: break
            nameoff=off(thunk)
            names.append(data[nameoff+2:data.index(0,nameoff+2)].decode())
            idx+=1
        at+=20
    return names

def main():
    with tempfile.TemporaryDirectory() as td:
        a=pathlib.Path(td)/'a.exe'; b=pathlib.Path(td)/'b.exe'
        cmd=[sys.executable,str(ROOT/'scripts/build_terminate_process_pe64.py')]
        subprocess.run(cmd+[str(a)],check=True); subprocess.run(cmd+[str(b)],check=True)
        data=a.read_bytes()
        assert len(data)<=4096 and len(data)==4096
        assert data==b.read_bytes()
        expected={'TerminateProcess','GetLastError','GetCurrentProcess','GetStdHandle','WriteFile','ExitProcess'}
        assert set(imports(data))==expected
        assert b'TerminateProcess invalid-handle check passed.' in data
    print('PASS: TERMTEST.EXE size, imports and deterministic output')
if __name__=='__main__': main()
