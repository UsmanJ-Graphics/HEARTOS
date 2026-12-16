/* RX extension +0x580. Only the stdin FILE slot is accepted. */
.intel_syntax noprefix
.text
base:
.set state,base-0x1000
.set stdin_slot,state+0xa00
.set pushed,state+0xb00
.set fail,base+0x365
.set badfd,base+0x360
.org 0x580
read:
 mov ecx,ecx
 mov r8d,r8d
 sub rsp,0x28
 call thunk
 add rsp,0x28
 test rax,rax
 js fail
 ret
.org 0x5c0
getc:
 lea rax,[rip+stdin_slot]
 cmp rcx,rax
 jne badfd
 mov eax,[rip+pushed]
 test eax,eax
 jz from_keyboard
 mov dword ptr [rip+pushed],0
 cmp eax,256
 ja from_keyboard
 dec eax
 ret
from_keyboard:
 sub rsp,0x38
 xor ecx,ecx
 lea rdx,[rsp+0x20]
 mov r8d,1
 call read
 cmp eax,1
 jne getc_fail
 movzx eax,byte ptr [rsp+0x20]
 jmp getc_ret
getc_fail:
 or dword ptr [rip+stdin_slot+24],0x20
 mov eax,-1
getc_ret:
 add rsp,0x38
 ret
.org 0x640
ungetc:
 lea rax,[rip+stdin_slot]
 cmp rdx,rax
 jne badfd
 cmp ecx,-1
 je ungetc_fail
 cmp dword ptr [rip+pushed],0
 jne ungetc_fail
 movzx eax,cl
 lea ecx,[rax+1]
 mov [rip+pushed],ecx
 and dword ptr [rip+stdin_slot+24],-17
 ret
ungetc_fail:
 mov eax,-1
 ret
.org 0x6a0
thunk:
 mov eax,83
 int 0x80
 ret
