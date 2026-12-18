/* MSVCRT file streams. RX CRT page +0x800. Eight private FILE slots. */
.intel_syntax noprefix
.text
base:
.set state,base-0x1000
.set slots,state+0xc00
.set fail,base+0x365
.set old_fwrite,base+0x220
.org 0x800
fopen:
 test rcx,rcx
 jz invalid
 test rdx,rdx
 jz invalid
 movzx eax,byte ptr [rdx]
 cmp eax,'r'
 je mode_read
 cmp eax,'w'
 jne invalid
 mov r8d,14 /* WRITE|CREATE|TRUNCATE */
 jmp mode_tail
mode_read:
 mov r8d,1
mode_tail:
 cmp byte ptr [rdx+1],0
 je find_slot
 cmp byte ptr [rdx+1],'b'
 jne invalid
 cmp byte ptr [rdx+2],0
 jne invalid
find_slot:
 lea r10,[rip+slots]
 mov r11d,8
slot_loop:
 cmp dword ptr [r10+28],0
 je open_slot
 add r10,48
 dec r11d
 jnz slot_loop
 mov eax,-24
 jmp failure
open_slot:
 sub rsp,0x38
 mov [rsp+0x20],r10
 mov [rsp+0x28],r8
 mov edx,r8d
 mov eax,7
 call syscall
 test eax,eax
 js open_fail
 mov r10,[rsp+0x20]
 inc eax
 mov [r10+28],eax
 mov r8d,[rsp+0x28]
 test r8d,1
 jz open_write
 mov dword ptr [r10+24],5
 jmp open_done
open_write:
 mov dword ptr [r10+24],6
open_done:
 mov rax,r10
 add rsp,0x38
 ret
open_fail:
 add rsp,0x38
 jmp failure
invalid:
 mov eax,-22
failure:
 sub rsp,0x28
 call fail
 add rsp,0x28
 xor eax,eax
 ret
.org 0x920
fclose:
 sub rsp,0x28
 mov [rsp+0x20],rcx
 call lookup
 test eax,eax
 js close_bad
 mov ecx,eax
 xor edx,edx
 xor r8d,r8d
 mov eax,11
 call syscall
 mov r10,[rsp+0x20]
 mov dword ptr [r10+28],0
 mov dword ptr [r10+24],0
 test eax,eax
 js close_bad
 xor eax,eax
 add rsp,0x28
 ret
close_bad:
 call fail
 mov eax,-1
 add rsp,0x28
 ret
.org 0x980
fread:
 xor r10d,r10d
 jmp transfer
.org 0x990
fwrite:
 lea rax,[rip+state+0xa00]
 add rax,48
 cmp r9,rax
 je console_write
 add rax,48
 cmp r9,rax
 je console_write
 mov r10d,1
 jmp transfer
console_write:
 jmp old_fwrite
.org 0x9c0
transfer:
 test rdx,rdx
 jz zero
 test r8,r8
 jz zero
 sub rsp,0x68
 mov [rsp+0x20],rcx /* buffer */
 mov [rsp+0x28],rdx /* element size */
 mov [rsp+0x30],r8  /* count */
 mov [rsp+0x38],r10 /* direction */
 mov [rsp+0x58],r9 /* FILE* */
 mov rcx,r9
 call lookup
 test eax,eax
 js transfer_bad
 mov [rsp+0x40],rax /* fd */
 mov rax,[rsp+0x28]
 mul qword ptr [rsp+0x30]
 test rdx,rdx
 jnz transfer_invalid
 cmp rax,4096
 ja transfer_invalid
 mov [rsp+0x48],rax /* total */
 mov qword ptr [rsp+0x50],0
transfer_loop:
 mov r8,[rsp+0x48]
 sub r8,[rsp+0x50]
 jz transfer_done
 cmp r8,256
 jbe chunk
 mov r8d,256
chunk:
 mov rdx,[rsp+0x20]
 add rdx,[rsp+0x50]
 jc transfer_invalid
 mov rcx,[rsp+0x40]
 mov eax,8
 cmp qword ptr [rsp+0x38],0
 je perform
 inc eax
perform:
 call syscall
 test rax,rax
 js transfer_error
 jz transfer_end
 add [rsp+0x50],rax
 jmp transfer_loop
transfer_end:
 cmp qword ptr [rsp+0x38],0
 jne transfer_done
 mov r10,[rsp+0x58]
 or dword ptr [r10+24],0x10 /* _IOEOF */
 jmp transfer_done
transfer_invalid:
 mov eax,-22
transfer_error:
 mov r10,[rsp+0x58]
 or dword ptr [r10+24],0x20 /* _IOERR */
 call fail
 jmp transfer_done
transfer_bad:
 call fail
 add rsp,0x68
zero:
 xor eax,eax
 ret
transfer_done:
 mov rax,[rsp+0x50]
 xor edx,edx
 div qword ptr [rsp+0x28]
 add rsp,0x68
 ret
.org 0xae0
lookup:
 lea r10,[rip+slots]
 mov r11d,8
lookup_loop:
 cmp rcx,r10
 je found
 add r10,48
 dec r11d
 jnz lookup_loop
bad:
 mov eax,-9
 ret
found:
 mov eax,[r10+28]
 test eax,eax
 jz bad
 dec eax
 ret
.org 0xb40
syscall:
.ifdef NATIVE_TEST
 sub rsp,0x28
 mov r9d,eax
 call qword ptr [rip+state+0xe00]
 add rsp,0x28
 ret
.else
 push rdi
 push rsi
 mov rdi,rcx
 mov rsi,rdx
 mov rdx,r8
 int 0x80
 pop rsi
 pop rdi
 ret
.endif

/* File positioning and status. Offsets are relative to the CRT code page. */
.org 0xb60
fseek:
 sub rsp,0x38
 mov [rsp+0x20],rcx
 mov [rsp+0x28],edx
 mov [rsp+0x30],r8d
 call lookup
 test eax,eax
 js seek_fail
 mov ecx,eax
 movsxd rdx,dword ptr [rsp+0x28]
 mov r8d,[rsp+0x30]
 mov eax,40
 call syscall
 test rax,rax
 js seek_fail
 mov r10,[rsp+0x20]
 and dword ptr [r10+24],-17 /* clear EOF on successful seek */
 xor eax,eax
 add rsp,0x38
 ret
seek_fail:
 call fail
 mov eax,-1
 add rsp,0x38
 ret
.org 0xbe0
ftell:
 sub rsp,0x28
 call lookup
 test eax,eax
 js tell_fail
 mov ecx,eax
 xor edx,edx
 mov r8d,1
 mov eax,40
 call syscall
 test rax,rax
 js tell_fail
 cmp rax,0x7fffffff
 ja tell_overflow
 add rsp,0x28
 ret
tell_overflow:
 mov eax,-22
tell_fail:
 call fail
 mov eax,-1
 add rsp,0x28
 ret
.org 0xc40
rewind:
 sub rsp,0x28
 mov [rsp+0x20],rcx
 xor edx,edx
 xor r8d,r8d
 call fseek
 mov rcx,[rsp+0x20]
 call clearerr
 add rsp,0x28
 ret
.org 0xc80
feof:
 call status_slot
 test rax,rax
 jz status_zero
 mov eax,[rax+24]
 and eax,0x10
 ret
.org 0xca0
ferror:
 call status_slot
 test rax,rax
 jz status_zero
 mov eax,[rax+24]
 and eax,0x20
 ret
.org 0xcc0
clearerr:
 call status_slot
 test rax,rax
 jz status_zero
 and dword ptr [rax+24],-49
status_zero:
 xor eax,eax
 ret
.org 0xd00
status_slot:
 /* Accept standard FILE identities and live file slots. */
 lea rax,[rip+state+0xa00]
 cmp rcx,rax
 je status_ret
 add rax,48
 cmp rcx,rax
 je status_ret
 add rax,48
 cmp rcx,rax
 je status_ret
 call lookup
 test eax,eax
 js status_missing
 mov rax,rcx
 ret
status_missing:
 xor eax,eax
status_ret:
 ret
