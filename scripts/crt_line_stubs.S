/* MSVCRT fgets: stdin only, shared private ungetc byte. */
.intel_syntax noprefix
.text
base:
.set state,base-0x1000
.set stdin_slot,state+0xa00
.set pushed,state+0xb00
.set fail,base+0x365
.org 0x700
fgets:
 lea rax,[rip+stdin_slot]
 cmp r8,rax
 jne bad_stream
 sub rsp,0x38
 mov [rsp+0x20],rcx
 mov edx,edx
 mov [rsp+0x28],edx
 mov r8d,[rip+pushed]
 call thunk
 test rax,rax
 js read_error
 cmp dword ptr [rsp+0x28],1
 jbe done
 mov dword ptr [rip+pushed],0
done:
 mov rax,[rsp+0x20]
 add rsp,0x38
 ret
read_error:
 call fail
 or dword ptr [rip+stdin_slot+24],0x20
 xor eax,eax
 add rsp,0x38
 ret
bad_stream:
 sub rsp,0x28
 mov eax,-9
 call fail
 add rsp,0x28
 xor eax,eax
 ret
.org 0x780
thunk:
 mov eax,84
 int 0x80
 ret
