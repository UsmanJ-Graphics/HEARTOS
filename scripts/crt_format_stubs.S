/* RX CRT extension +0x400. Win64 register home slots form the va_list. */
.intel_syntax noprefix
.text
base:
.set stream_fd,base+0x2e0
.set fail,base+0x365
.org 0x400
printf:
 mov [rsp+16],rdx
 mov [rsp+24],r8
 mov [rsp+32],r9
 mov rdx,rcx
 lea r8,[rsp+16]
 mov ecx,1
 xor r9d,r9d
 jmp dispatch
.org 0x440
fprintf:
 mov [rsp+24],r8
 mov [rsp+32],r9
 lea r8,[rsp+24]
 jmp vfprintf
.org 0x480
vfprintf:
 sub rsp,0x38
 mov [rsp+0x20],rdx
 mov rdx,rcx
 call stream_fd
 mov ecx,eax
 mov rdx,[rsp+0x20]
 add rsp,0x38
 xor r9d,r9d
 jmp dispatch
.org 0x4c0
sprintf:
 mov [rsp+24],r8
 mov [rsp+32],r9
 lea r8,[rsp+24]
 mov r9d,1
 jmp dispatch
.org 0x500
dispatch:
 sub rsp,0x28
 call thunk
 add rsp,0x28
 test rax,rax
 js fail
 ret
.org 0x540
thunk:
 mov eax,82
 int 0x80
 ret
