/* Source for crt_console_stubs.hpp. GNU as --64 + objcopy -O binary -j .text.
 * The first 0x100 bytes are omitted; they belong to the existing CRT extension.
 * All calls use private guest code; only syscall_thunk enters HeartOS. */
.intel_syntax noprefix
.text
base:
.set state, base-0x1000
.org 0x100
write:
 mov ecx,ecx
 mov r8d,r8d
 xor r9d,r9d
 jmp do_write
.org 0x120
iob:
 lea rax,[rip+state+0xa00]
 ret
.org 0x140
fileno:
 mov rdx,rcx
 call stream_fd
 test eax,eax
 jns fileno_ret
 mov rcx,rdx
 call base+0xb00
 test eax,eax
 js badfd
fileno_ret:
 ret
.org 0x160
putc:
 sub rsp,0x38
 mov byte ptr [rsp+0x20],cl
 call stream_fd
 mov ecx,eax
 lea rdx,[rsp+0x20]
 mov r8d,1
 call write
 test eax,eax
 js putc_ret
 movzx eax,byte ptr [rsp+0x20]
putc_ret:
 add rsp,0x38
 ret
.org 0x1c0
fputs:
 sub rsp,0x28
 mov r10,rcx
 call stream_fd
 mov ecx,eax
 mov rdx,r10
 xor r8d,r8d
 mov r9d,1
 call do_write
 test eax,eax
 js fputs_ret
 xor eax,eax
fputs_ret:
 add rsp,0x28
 ret
.org 0x220
fwrite:
 test rdx,rdx
 jz fwrite_zero
 test r8,r8
 jz fwrite_zero
 sub rsp,0x38
 mov [rsp+0x20],r8
 mov r10,rcx
 mov rax,rdx
 mul r8
 test rdx,rdx
 jnz fwrite_bad
 cmp rax,256
 ja fwrite_bad
 mov r8,rax
 mov rdx,r9
 call stream_fd
 mov ecx,eax
 mov rdx,r10
 call write
 test eax,eax
 js fwrite_fail
 mov rax,[rsp+0x20]
 jmp fwrite_ret
fwrite_bad:
 mov eax,-22
 call fail
fwrite_fail:
 xor eax,eax
fwrite_ret:
 add rsp,0x38
 ret
fwrite_zero:
 xor eax,eax
 ret
.org 0x2a0
fflush:
 test rcx,rcx
 jz flush_ok
 mov rdx,rcx
 call stream_fd
 cmp eax,1
 je flush_ok
 cmp eax,2
 jne badfd
flush_ok:
 xor eax,eax
 ret
.org 0x2e0
stream_fd:
 lea r11,[rip+state+0xa00]
 xor eax,eax
 cmp rdx,r11
 je stream_ret
 add r11,48
 inc eax
 cmp rdx,r11
 je stream_ret
 add r11,48
 inc eax
 cmp rdx,r11
 je stream_ret
 mov eax,-1
stream_ret:
 ret
.org 0x320
do_write:
 sub rsp,0x28
 call syscall_thunk
 add rsp,0x28
 test rax,rax
 js fail
 ret
.org 0x360
badfd:
 mov eax,-9
fail:
 neg eax
 mov edx,87
 cmp eax,22
 je save_error
 mov edx,6
 cmp eax,9
 je save_error
 mov edx,998
 cmp eax,14
 je save_error
 mov eax,5
 mov edx,31
save_error:
 mov [rip+state],eax
 mov [rip+state+4],edx
 mov rax,-1
 ret
.org 0x3c0
syscall_thunk:
 mov eax,81
 int 0x80
 ret
