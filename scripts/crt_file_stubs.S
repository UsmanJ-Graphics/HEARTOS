/* MSVCRT file streams. RX CRT page +0x800. Eight private FILE slots. */
.intel_syntax noprefix
.text
base:
.set state,base-0x1000
.set slots,state+0xc00
.set fail,base+0x365
.set old_fwrite,base+0x220
.set old_getc,base+0x5c0
.set old_ungetc,base+0x640
.set old_fgets,base+0x700
.set old_fputs,base+0x1c0
.set old_putc,base+0x160
.set old_fflush,base+0x2a0
/* Copied separately into the preceding RX gap by build_crt_code_page. */
.org 0x7d0
filelengthi64:
 sub rsp,0x38
 mov ecx,ecx
 lea rdx,[rsp+0x20]
 xor r8d,r8d
 mov eax,39 /* GET_FILE_SIZE */
 call syscall
 test rax,rax
 js length_fail
 mov rax,[rsp+0x20]
 add rsp,0x38
 ret
length_fail:
 add rsp,0x38
 jmp fail
.org 0x800
fopen:
 xor r9d,r9d
mode_start:
 test rcx,rcx
 jz mode_invalid
 test rdx,rdx
 jz mode_invalid
 movzx eax,byte ptr [rdx]
 cmp eax,'r'
 je mode_read
 cmp eax,'w'
 je mode_write
 cmp eax,'a'
 jne mode_invalid
 mov r8d,22 /* WRITE|CREATE|APPEND */
 jmp mode_tail
mode_write:
 mov r8d,14 /* WRITE|CREATE|TRUNCATE */
 jmp mode_tail
mode_read:
 mov r8d,1
mode_tail:
 /* r9 bits 0/1 track modifiers; bit 2 selects descriptor attach */
mode_next:
 inc rdx
 movzx eax,byte ptr [rdx]
 test eax,eax
 jz find_slot
 cmp eax,'b'
 je mode_binary
 cmp eax,'+'
 jne mode_invalid
 test r9b,2
 jnz mode_invalid
 or r9b,2
 or r8d,3 /* READ|WRITE */
 jmp mode_next
mode_binary:
 test r9b,1
 jnz mode_invalid
 or r9b,1
 jmp mode_next
mode_invalid:
 jmp invalid
find_slot:
 lea r10,[rip+slots]
 push 8
 pop r11
 xor edx,edx
slot_loop:
 mov eax,[r10+28]
 test eax,eax
 jnz occupied
 test rdx,rdx
 cmovz rdx,r10
 jmp next_slot
occupied:
 test r9b,4
 jz next_slot
 dec eax
 cmp eax,ecx
 je invalid
next_slot:
 add r10,48
 dec r11d
 jnz slot_loop
 mov r10,rdx
 test r10,r10
 jnz open_slot
 push -24
 pop rax
 jmp failure
open_slot:
 sub rsp,0x38
 mov [rsp+0x20],r10
 mov [rsp+0x28],r8
 mov edx,r8d
 push 7
 pop rax
 test r9b,4
 jz do_open
 mov ecx,ecx
 mov al,85
do_open:
 call syscall
 test eax,eax
 js open_fail
 mov r10,[rsp+0x20]
 xor edx,edx
 mov [r10],edx /* discard stale pushback on slot reuse */
 inc eax
 mov [r10+28],eax
 mov r8d,[rsp+0x28]
 and r8d,1
 xor r8d,1
 add r8d,5
 mov [r10+24],r8d
open_done:
 mov rax,r10
 add rsp,0x38
 ret
open_fail:
 add rsp,0x38
 jmp failure
invalid:
 push -22
 pop rax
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
 test eax,eax
 js close_bad
 mov r10,[rsp+0x20]
 mov dword ptr [r10],0
 mov dword ptr [r10+28],0
 mov dword ptr [r10+24],0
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
.org 0x9b6
raw_open:
 mov edx,edx
 push 86
 pop rax
 jmp raw_call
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
 /* A pushed byte is shared by all file reads. */
 cmp qword ptr [rsp+0x38],0
 jne transfer_loop
 mov r10,[rsp+0x58]
 mov eax,[r10]
 test eax,eax
 jz transfer_loop
 mov rdx,[rsp+0x20]
 mov eax,[r10]
 dec eax
 mov [rdx],al
 mov dword ptr [r10],0
 mov qword ptr [rsp+0x50],1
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
.org 0xb00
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
.org 0xb2c
fdopen:
 mov ecx,ecx
 mov r9d,4
 jmp mode_start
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
 mov r10,[rsp+0x20]
 cmp dword ptr [r10],0
 je seek_displacement
 cmp dword ptr [rsp+0x30],1
 jne seek_displacement
 dec rdx
seek_displacement:
 mov r8d,[rsp+0x30]
 mov eax,40
 call syscall
 test rax,rax
 js seek_fail
 mov r10,[rsp+0x20]
 mov dword ptr [r10],0 /* discard pushback */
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
 sub rsp,0x38
 mov [rsp+0x20],rcx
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
 mov r10,[rsp+0x20]
 cmp dword ptr [r10],0
 je tell_check
 dec rax
tell_check:
 cmp rax,0x7fffffff
 ja tell_overflow
 add rsp,0x38
 ret
tell_overflow:
 mov eax,-22
tell_fail:
 call fail
 mov eax,-1
 add rsp,0x38
 ret
.org 0xc40
rewind:
 jmp rewind_impl
.org 0xc45
raw_result:
 test rax,rax
 js fail
 ret
.org 0xc50
fgetpos:
 sub rsp,0x38
 mov [rsp+0x20],rdx
 test rdx,rdx
 jz pos_invalid
 call ftell
 test eax,eax
 js getpos_done
 mov rdx,[rsp+0x20]
 cdqe
 mov [rdx],rax
 xor eax,eax
getpos_done:
 add rsp,0x38
 ret
.org 0xc80
feof:
 call status_slot
 test rax,rax
 jz status_zero
 mov eax,[rax+24]
 and eax,0x10
 ret
.org 0xc91
raw_close:
 lea rdx,[rip+slots]
 push 87
 pop rax
 jmp raw_call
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
.org 0xcd8
rewind_impl:
 sub rsp,0x28
 mov [rsp+0x20],rcx
 xor edx,edx
 xor r8d,r8d
 call fseek
 mov rcx,[rsp+0x20]
 add rsp,0x28
 jmp clearerr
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
status_ret: ret

/* Character and line operations. Standard streams retain the C3/C4 paths. */
.org 0xd30
pos_invalid:
 mov eax,-22
 jmp seek_fail
.org 0xd40
file_getc:
 lea rax,[rip+state+0xa00]
 cmp rcx,rax
 je old_getc
 sub rsp,0x38
 mov [rsp+0x20],rcx
 lea rcx,[rsp+0x30]
 mov edx,1
 mov r8d,1
 mov r9,[rsp+0x20]
 call fread
 cmp eax,1
 jne getc_eof
 movzx eax,byte ptr [rsp+0x30]
 jmp getc_done
getc_eof:
 mov eax,-1
getc_done:
 add rsp,0x38
 ret
.org 0xd90
file_ungetc:
 lea rax,[rip+state+0xa00]
 cmp rdx,rax
 je old_ungetc
 cmp ecx,-1
 je push_fail
 sub rsp,0x38
 mov [rsp+0x20],ecx
 mov [rsp+0x28],rdx
 mov rcx,rdx
 call lookup
 test eax,eax
 js push_bad
 cmp dword ptr [r10],0
 jne push_bad
 test dword ptr [r10+24],1
 jz push_bad
 movzx eax,byte ptr [rsp+0x20]
 lea edx,[rax+1]
 mov [r10],edx
 and dword ptr [r10+24],-17
 add rsp,0x38
 ret
push_bad:
 add rsp,0x38
push_fail:
 mov eax,-1
 ret
.org 0xdf0
fsetpos:
 sub rsp,0x38
 test rdx,rdx
 jz pos_invalid
 mov rdx,[rdx]
 cmp rdx,0x7fffffff
 ja pos_invalid
 add rsp,0x38
 xor r8d,r8d
 jmp fseek
.org 0xe20
file_putc:
 lea rax,[rip+state+0xa00]
 add rax,48
 cmp rdx,rax
 je old_putc
 add rax,48
 cmp rdx,rax
 je old_putc
 sub rsp,0x38
 mov [rsp+0x20],cl
 mov r9,rdx
 lea rcx,[rsp+0x20]
 mov edx,1
 mov r8d,1
 call fwrite
 cmp eax,1
 jne putc_fail
 movzx eax,byte ptr [rsp+0x20]
 jmp putc_done
putc_fail:
 mov eax,-1
putc_done:
 add rsp,0x38
 ret
.org 0xe80
file_fgets:
 lea rax,[rip+state+0xa00]
 cmp r8,rax
 je old_fgets
 test rcx,rcx
 jz gets_fail
 cmp edx,1
 jl gets_fail
 cmp edx,256
 jg gets_fail
 sub rsp,0x48
 mov [rsp+0x20],rcx /* destination */
 mov [rsp+0x28],edx /* capacity */
 mov [rsp+0x30],r8  /* stream */
 mov dword ptr [rsp+0x38],0
gets_loop:
 mov eax,[rsp+0x38]
 inc eax
 cmp eax,[rsp+0x28]
 jae gets_finish
 mov rcx,[rsp+0x30]
 call file_getc
 cmp eax,-1
 je gets_end
 mov r10,[rsp+0x20]
 mov edx,[rsp+0x38]
 mov [r10+rdx],al
 inc dword ptr [rsp+0x38]
 cmp al,10
 jne gets_loop
 jmp gets_finish
gets_end:
 cmp dword ptr [rsp+0x38],0
 je gets_empty
gets_finish:
 mov rax,[rsp+0x20]
 mov edx,[rsp+0x38]
 mov byte ptr [rax+rdx],0
 add rsp,0x48
 ret
gets_empty:
 add rsp,0x48
gets_fail:
 xor eax,eax
 ret
.org 0xf0e
raw_call:
 sub rsp,0x28
 call syscall
 add rsp,0x28
 jmp raw_result
.org 0xf20
file_fputs:
 lea rax,[rip+state+0xa00]
 add rax,48
 cmp rdx,rax
 je old_fputs
 add rax,48
 cmp rdx,rax
 je old_fputs
 test rcx,rcx
 jz puts_fail
 mov r8,rcx
 mov rcx,rdx
 call lookup
 test eax,eax
 js puts_fail
 mov rcx,r8
 xor r8d,r8d
puts_length:
 cmp byte ptr [rcx+r8],0
 je puts_write
 inc r8d
 cmp r8d,4096
 jbe puts_length
 jmp puts_fail
puts_write:
 test r8d,r8d
 jz puts_ok
 sub rsp,0x28
 mov r9,rdx
 mov edx,1
 mov [rsp+0x20],r8
 call fwrite
 cmp rax,[rsp+0x20]
 jne puts_bad
 add rsp,0x28
puts_ok:
 xor eax,eax
 ret
puts_bad:
 add rsp,0x28
puts_fail:
 mov eax,-1
 ret

/* Streams are unbuffered. VFS writes complete synchronously in RAM.
   fflush(NULL) and standard streams use the existing console handler. */
/* Descriptor seek: existing pointer-mode syscall, signed int64_t offset. */
.org 0xfa8
lseeki64:
.ifdef NATIVE_TEST
 sub rsp,0x38
 mov [rsp+0x20],rdx
 lea rdx,[rsp+0x20]
 mov ecx,ecx
 jmp lseek_call
.else
 push rbx
 push rdi
 push rsi
 push rdx
 mov rsi,rsp
 mov edi,ecx
 mov edx,r8d
 xor ebx,ebx
 jmp lseek_call
.endif
.org 0xfc0
file_fflush:
 sub rsp,0x28
 call lookup
 test eax,eax
 js flush_fallback
 xor eax,eax
 add rsp,0x28
 ret
flush_fallback:
 add rsp,0x28
 jmp old_fflush

.org 0xfe0
lseek_call:
.ifdef NATIVE_TEST
 mov r9d,0x53465058
 call qword ptr [rip+state+0xe08]
 add rsp,0x38
.else
 mov r8d,0x53465058
 push 40
 pop rax
 int 0x80
 add rsp,8
 pop rsi
 pop rdi
 pop rbx
.endif
 test rax,rax
 js fail
 ret
.org 0xffc
.long 0
