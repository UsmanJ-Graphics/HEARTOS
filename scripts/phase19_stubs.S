/* Phase 19 Windows x64 CRT extension + DLL/module/map/async/registry stubs.
 * RX page at stub_base + 0xC000. Process-local RW data page at stub_base + 0xD000.
 * Preserves ALL existing offsets on stub_base+0x0000, +0x6000, +0x7000, +0x8000, +0x9000.
 *
 * Relative layout:
 *   stub_page = base - 0xC000  (WinAPI legacy RX page)
 *   state     = base - 0x6000  (CRT RW state page: errno +0x000, doserrno +0x004)
 *   code1     = base - 0x5000  (CRT RX page 1)
 *   code2     = base - 0x4000  (CRT RX page 2)
 *   p19_data  = base + 0x1000  (Phase 19 RW data page)
 *     p19_data + 0x000: uint64_t pioinfo_ptrs[64]  (__pioinfo data export!)
 *     p19_data + 0x200: ioinfo[16] (16 * 56 = 896 bytes, ends at 0x580)
 *     p19_data + 0x580: uint16_t wide_pushback[16] (32 bytes)
 *     p19_data + 0x5A0: uint8_t  wide_pushback_valid[16] (16 bytes)
 *     p19_data + 0x600: PEB_LDR_DATA64 + main module entry metadata (0x600..0x7FF)
 *     p19_data + 0xF00: uint64_t nat_sys_hook (NATIVE_TEST only)
 */
.intel_syntax noprefix
.text
base:
.set stub_page,      base - 0xC000
.set state,          base - 0x6000
.set code1,          base - 0x5000
.set code2,          base - 0x4000
.set p19_data,       base + 0x1000

.set set_last_error, stub_page + 0x680
.set crt_realloc,    stub_page + 0xFA0
.set crt_fileno,     code1 + 0x140
.set crt_file_getc,  code1 + 0xD40
.set crt_file_putc,  code1 + 0xE20
.set crt_onexit,     code2 + 0x000

.set wide_pb,        p19_data + 0x580
.set wide_pb_valid,  p19_data + 0x5A0
.set nat_sys_hook,   p19_data + 0xF00

/* --------------------------------------------------------------------------
 * 0x000: p19_syscall helper
 *   RCX=a1, RDX=a2, R8=a3, R9=a4, EAX=num -> RAX=result
 * -------------------------------------------------------------------------- */
.org 0x000
p19_syscall:
 .ifdef NATIVE_TEST
 sub rsp,0x38
 mov [rsp+0x20],rax
 call qword ptr [rip+nat_sys_hook]
 add rsp,0x38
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

/* --------------------------------------------------------------------------
 * 0x030: p19_err_set — map negative errno in EAX to Win32 LastError, return 0
 * -------------------------------------------------------------------------- */
.org 0x020
p19_err_set:
 neg eax
 mov ecx,87          /* ERROR_INVALID_PARAMETER */
 cmp eax,22
 je 1f
 mov ecx,6           /* ERROR_INVALID_HANDLE */
 cmp eax,9
 je 1f
 mov ecx,2           /* ERROR_FILE_NOT_FOUND */
 cmp eax,2
 je 1f
 mov ecx,998         /* ERROR_NOACCESS */
 cmp eax,14
 je 1f
 mov ecx,8           /* ERROR_NOT_ENOUGH_MEMORY */
 cmp eax,12
 je 1f
 mov ecx,5           /* ERROR_ACCESS_DENIED */
 cmp eax,13
 je 1f
 mov ecx,127         /* ERROR_PROC_NOT_FOUND */
 cmp eax,3
 je 1f
 mov ecx,31          /* ERROR_GEN_FAILURE */
1:
 .ifdef NATIVE_TEST
 mov [rip+state+4],ecx
 xor eax,eax
 ret
 .else
 sub rsp,0x28
 call set_last_error
 add rsp,0x28
 xor eax,eax
 ret
 .endif

/* --------------------------------------------------------------------------
 * 0x080: __dllonexit(func, pbegin, pend) -> func or NULL
 *   If pbegin/pend invalid or sentinel (NULL or -1), register via crt_onexit.
 *   Otherwise grow caller's bounded table (<=32 entries) via CRT realloc.
 * -------------------------------------------------------------------------- */
.org 0x080
p19_dllonexit:
 test rcx,rcx
 jz dllox_null
 test rdx,rdx
 jz dllox_global
 test r8,r8
 jz dllox_global
 mov rax,[rdx]       /* begin = *pbegin */
 test rax,rax
 jz dllox_global
 cmp rax,-1
 je dllox_global
 mov r9,[r8]         /* end = *pend */
 cmp r9,rax
 jb dllox_null
 mov r10,r9
 sub r10,rax         /* byte count */
 test r10,7
 jnz dllox_null
 shr r10,3           /* entry count */
 cmp r10,32
 jae dllox_null
 push rbx
 push rsi
 push rdi
 push r12
 sub rsp,0x28
 mov rbx,rcx         /* func */
 mov rsi,rdx         /* pbegin */
 mov rdi,r8          /* pend */
 mov r12,r10         /* count */
 mov rcx,rax         /* ptr */
 lea rdx,[r10*8+8]   /* new bytes */
 call crt_realloc
 test rax,rax
 jz dllox_fail_pop
 mov [rsi],rax
 mov [rax+r12*8],rbx
 lea rcx,[rax+r12*8+8]
 mov [rdi],rcx
 mov rax,rbx
 add rsp,0x28
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
dllox_fail_pop:
 add rsp,0x28
 pop r12
 pop rdi
 pop rsi
 pop rbx
dllox_null:
 xor eax,eax
 ret
dllox_global:
 jmp crt_onexit

/* --------------------------------------------------------------------------
 * 0x110: _ftime(struct __timeb64* tp)
 *   Calls HEARTOS_SYSCALL_GET_SYSTEM_FILETIME (80).
 *   Converts 100ns ticks since 1601-01-01 UTC -> Unix seconds + millitm.
 *   Honest UTC: timezone = 0, dstflag = 0. Never fabricates clock values.
 * -------------------------------------------------------------------------- */
.org 0x130
p19_ftime:
 test rcx,rcx
 jnz 1f
 mov dword ptr [rip+state],22 /* EINVAL */
 ret
1:
 push rbx
 sub rsp,0x30
 mov rbx,rcx
 lea rcx,[rsp+0x20]
 xor edx,edx
 xor r8d,r8d
 xor r9d,r9d
 mov qword ptr [rsp+0x20],0
 mov eax,80          /* HEARTOS_SYSCALL_GET_SYSTEM_FILETIME */
 call p19_syscall
 test rax,rax
 js ftime_err
 mov rax,[rsp+0x20]  /* FILETIME */
 mov rcx,0x019db1ded53e8000 /* 1601->1970 epoch offset in 100ns units */
 sub rax,rcx
 /* Divide signed 64-bit by 10,000,000 (100ns per sec) */
 cqo
 mov rcx,10000000
 idiv rcx            /* rax = seconds, rdx = rem 100ns */
 mov [rbx+0],rax     /* time (int64) */
 test rdx,rdx
 jns 2f
 add rdx,10000000
 dec qword ptr [rbx+0]
2:
 mov rax,rdx
 xor edx,edx
 mov rcx,10000
 div rcx             /* ax = millitm (0..999) */
 mov [rbx+8],ax
 mov word ptr [rbx+10],0 /* timezone = 0 (UTC) */
 mov word ptr [rbx+12],0 /* dstflag = 0 */
 add rsp,0x30
 pop rbx
 ret
ftime_err:
 mov qword ptr [rbx+0],0
 mov word ptr [rbx+8],0
 mov word ptr [rbx+10],0
 mov word ptr [rbx+12],0
 mov dword ptr [rip+state],5 /* EIO */
 add rsp,0x30
 pop rbx
 ret

/* --------------------------------------------------------------------------
 * 0x1A0: getwc(FILE* stream) -> wint_t (0..255) or WEOF (0xFFFF)
 *   Documented C-locale single-byte subset with independent 1-slot wide pushback.
 * -------------------------------------------------------------------------- */
.org 0x1f0
p19_getwc:
 test rcx,rcx
 jnz 1f
 mov dword ptr [rip+state],22 /* EINVAL */
 mov eax,0xffff
 ret
1:
 push rbx
 sub rsp,0x20
 mov rbx,rcx
 call crt_fileno
 cmp eax,0
 jl getwc_read
 cmp eax,16
 jae getwc_read
 lea rcx,[rip+wide_pb_valid]
 movsxd rdx,eax
 cmp byte ptr [rcx+rdx],0
 je getwc_read
 mov byte ptr [rcx+rdx],0
 lea rcx,[rip+wide_pb]
 movzx eax,word ptr [rcx+rdx*2]
 add rsp,0x20
 pop rbx
 ret
getwc_read:
 mov rcx,rbx
 call crt_file_getc
 cmp eax,-1
 je getwc_eof
 and eax,0xff
 add rsp,0x20
 pop rbx
 ret
getwc_eof:
 mov eax,0xffff
 add rsp,0x20
 pop rbx
 ret

/* --------------------------------------------------------------------------
 * 0x200: putwc(wint_t wc, FILE* stream) -> wc or WEOF (0xFFFF)
 *   Rejects wc > 0xFF with EILSEQ (42) rather than silently truncating.
 * -------------------------------------------------------------------------- */
.org 0x270
p19_putwc:
 test rdx,rdx
 jz putwc_einval
 movzx eax,cx
 cmp eax,0xff
 ja putwc_eilseq
 push rbx
 sub rsp,0x20
 mov ebx,eax
 mov ecx,eax
 call crt_file_putc
 cmp eax,-1
 je putwc_fail
 mov eax,ebx
 add rsp,0x20
 pop rbx
 ret
putwc_fail:
 mov eax,0xffff
 add rsp,0x20
 pop rbx
 ret
putwc_einval:
 mov dword ptr [rip+state],22
 mov eax,0xffff
 ret
putwc_eilseq:
 mov dword ptr [rip+state],42 /* EILSEQ */
 mov eax,0xffff
 ret

/* --------------------------------------------------------------------------
 * 0x250: ungetwc(wint_t wc, FILE* stream) -> wc or WEOF (0xFFFF)
 *   Rejects WEOF and wc > 0xFF; independent 1-slot wide pushback per fd (0..15).
 * -------------------------------------------------------------------------- */
.org 0x2d0
p19_ungetwc:
 test rdx,rdx
 jz ungetwc_einval
 movzx eax,cx
 cmp eax,0xffff
 je ungetwc_weof
 cmp eax,0xff
 ja ungetwc_eilseq
 push rbx
 sub rsp,0x20
 mov ebx,eax
 mov rcx,rdx
 call crt_fileno
 cmp eax,0
 jl ungetwc_fail
 cmp eax,16
 jae ungetwc_fail
 lea rcx,[rip+wide_pb_valid]
 movsxd rdx,eax
 cmp byte ptr [rcx+rdx],0
 jne ungetwc_fail    /* slot already full */
 mov byte ptr [rcx+rdx],1
 lea rcx,[rip+wide_pb]
 mov [rcx+rdx*2],bx
 mov eax,ebx
 add rsp,0x20
 pop rbx
 ret
ungetwc_fail:
 add rsp,0x20
 pop rbx
ungetwc_weof:
 mov eax,0xffff
 ret
ungetwc_einval:
 mov dword ptr [rip+state],22
 mov eax,0xffff
 ret
ungetwc_eilseq:
 mov dword ptr [rip+state],42
 mov eax,0xffff
 ret

/* --------------------------------------------------------------------------
 * Helper: emit_char(dst=rdi, pos=rbx, max=rsi, ch=al, wide=r12b) -> CF=1 on overflow
 * -------------------------------------------------------------------------- */
.org 0x360
sf_emit:
 lea r10,[rsi-1]
 cmp rbx,r10
 jae sf_ovf
 test r12b,r12b
 jnz sf_ew
 mov [rdi+rbx],al
 inc rbx
 clc
 ret
sf_ew:
 movzx eax,al
 mov [rdi+rbx*2],ax
 inc rbx
 clc
 ret
sf_ovf:
 stc
 ret

/* Helper: emit unsigned decimal with min digits (ecx=value, r8d=width, al=pad) */
sf_emit_u:
 push r13
 push r14
 push r15
 sub rsp,0x10
 mov r13d,ecx
 mov r14d,r8d
 mov r15b,al
 xor r9d,r9d
1:
 mov eax,r13d
 xor edx,edx
 mov r10d,10
 div r10d
 add dl,'0'
 mov [rsp+r9],dl
 inc r9d
 mov r13d,eax
 test eax,eax
 jnz 1b
2:
 cmp r9d,r14d
 jae 3f
 mov al,r15b
 call sf_emit
 jc sf_u_ovf
 dec r14d
 jmp 2b
3:
 test r9d,r9d
 jz sf_u_ok
 dec r9d
 mov al,[rsp+r9]
 call sf_emit
 jc sf_u_ovf
 jmp 3b
sf_u_ok:
 add rsp,0x10
 pop r15
 pop r14
 pop r13
 clc
 ret
sf_u_ovf:
 add rsp,0x10
 pop r15
 pop r14
 pop r13
 stc
 ret

/* Helper: emit NUL-terminated ASCII string in rcx */
sf_emit_str:
 push r13
 mov r13,rcx
1:
 mov al,[r13]
 test al,al
 jz 2f
 call sf_emit
 jc 3f
 inc r13
 jmp 1b
2:
 pop r13
 clc
 ret
3:
 pop r13
 stc
 ret

/* C-locale name tables (placed inline right here, RIP-relative) */
sf_wday_full:
 .asciz "Sunday"
 .asciz "Monday"
 .asciz "Tuesday"
 .asciz "Wednesday"
 .asciz "Thursday"
 .asciz "Friday"
 .asciz "Saturday"
sf_mon_full:
 .asciz "January"
 .asciz "February"
 .asciz "March"
 .asciz "April"
 .asciz "May"
 .asciz "June"
 .asciz "July"
 .asciz "August"
 .asciz "September"
 .asciz "October"
 .asciz "November"
 .asciz "December"
sf_wday_abbr:
 .ascii "Sun\0Mon\0Tue\0Wed\0Thu\0Fri\0Sat\0"
sf_mon_abbr:
 .ascii "Jan\0Feb\0Mar\0Apr\0May\0Jun\0Jul\0Aug\0Sep\0Oct\0Nov\0Dec\0"
sf_ampm_am: .asciz "AM"
sf_ampm_pm: .asciz "PM"

/* Helper: index into NUL-separated string list (rcx=base, edx=index) -> rcx */
sf_nth_str:
 test edx,edx
 jz 2f
1:
 cmp byte ptr [rcx],0
 lea rcx,[rcx+1]
 jne 1b
 dec edx
 jnz 1b
2:
 ret

/* --------------------------------------------------------------------------
 * Common formatter: sf_common(dst=rcx, max=rdx, fmt=r8, tm=r9, wide=[rsp+0x28])
 *   struct tm offsets:
 *     +0  tm_sec   (0..60)
 *     +4  tm_min   (0..59)
 *     +8  tm_hour  (0..23)
 *     +12 tm_mday  (1..31)
 *     +16 tm_mon   (0..11)
 *     +20 tm_year  (years since 1900)
 *     +24 tm_wday  (0..6, Sun=0)
 *     +28 tm_yday  (0..365)
 *     +32 tm_isdst
 * -------------------------------------------------------------------------- */
sf_common:
 test rcx,rcx
 jz sf_einval
 test rdx,rdx
 jz sf_zero
 test r8,r8
 jz sf_einval
 test r9,r9
 jz sf_einval
 push rbx
 push rsi
 push rdi
 push r12
 push r13
 push r14
 push r15
 mov rdi,rcx         /* dst */
 mov rsi,rdx         /* max */
 mov r14,r8          /* fmt */
 mov r15,r9          /* tm */
 mov r12b,al         /* wide flag (0=char, 1=wchar_t) passed in al */
 xor ebx,ebx         /* pos = 0 */
sf_loop:
 test r12b,r12b
 jnz 1f
 movzx eax,byte ptr [r14]
 inc r14
 jmp 2f
1:
 movzx eax,word ptr [r14]
 add r14,2
 cmp eax,0x7f
 ja sf_bad
2:
 test eax,eax
 jz sf_done
 cmp eax,'%'
 je sf_pct
 call sf_emit
 jc sf_trunc
 jmp sf_loop
sf_pct:
 test r12b,r12b
 jnz 1f
 movzx eax,byte ptr [r14]
 inc r14
 jmp 2f
1:
 movzx eax,word ptr [r14]
 add r14,2
 cmp eax,0x7f
 ja sf_bad
2:
 test eax,eax
 jz sf_bad
 cmp eax,'%'
 je sf_lit
 cmp eax,'n'
 jne 1f
 mov al,10
 jmp sf_lit
1:
 cmp eax,'t'
 jne 1f
 mov al,9
 jmp sf_lit
1:
 cmp eax,'Y'
 jne sf_chk_y
 mov ecx,[r15+20]
 add ecx,1900
 mov r8d,4
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_y:
 cmp eax,'y'
 jne sf_chk_m
 mov eax,[r15+20]
 add eax,1900
 xor edx,edx
 mov ecx,100
 div ecx
 mov ecx,edx
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_m:
 cmp eax,'m'
 jne sf_chk_d
 mov ecx,[r15+16]
 inc ecx
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_d:
 cmp eax,'d'
 jne sf_chk_H
 mov ecx,[r15+12]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_H:
 cmp eax,'H'
 jne sf_chk_I
 mov ecx,[r15+8]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_I:
 cmp eax,'I'
 jne sf_chk_M
 mov eax,[r15+8]
 xor edx,edx
 mov ecx,12
 div ecx
 test edx,edx
 jnz 1f
 mov edx,12
1:
 mov ecx,edx
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_M:
 cmp eax,'M'
 jne sf_chk_S
 mov ecx,[r15+4]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_S:
 cmp eax,'S'
 jne sf_chk_p
 mov ecx,[r15+0]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_p:
 cmp eax,'p'
 jne sf_chk_w
 cmp dword ptr [r15+8],12
 lea rcx,[rip+sf_ampm_am]
 jb 1f
 lea rcx,[rip+sf_ampm_pm]
1:
 call sf_emit_str
 jc sf_trunc
 jmp sf_loop
sf_chk_w:
 cmp eax,'w'
 jne sf_chk_j
 mov ecx,[r15+24]
 cmp ecx,6
 ja sf_bad
 mov r8d,1
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_j:
 cmp eax,'j'
 jne sf_chk_a
 mov ecx,[r15+28]
 inc ecx
 mov r8d,3
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_a:
 cmp eax,'a'
 jne sf_chk_A
 mov edx,[r15+24]
 cmp edx,6
 ja sf_bad
 lea rcx,[rip+sf_wday_abbr]
 shl edx,2
 add rcx,rdx
 call sf_emit_str
 jc sf_trunc
 jmp sf_loop
sf_chk_A:
 cmp eax,'A'
 jne sf_chk_b
 mov edx,[r15+24]
 cmp edx,6
 ja sf_bad
 lea rcx,[rip+sf_wday_full]
 call sf_nth_str
 call sf_emit_str
 jc sf_trunc
 jmp sf_loop
sf_chk_b:
 cmp eax,'b'
 jne sf_chk_B
 mov edx,[r15+16]
 cmp edx,11
 ja sf_bad
 lea rcx,[rip+sf_mon_abbr]
 shl edx,2
 add rcx,rdx
 call sf_emit_str
 jc sf_trunc
 jmp sf_loop
sf_chk_B:
 cmp eax,'B'
 jne sf_chk_F
 mov edx,[r15+16]
 cmp edx,11
 ja sf_bad
 lea rcx,[rip+sf_mon_full]
 call sf_nth_str
 call sf_emit_str
 jc sf_trunc
 jmp sf_loop
sf_chk_F:
 cmp eax,'F'
 jne sf_chk_T
 mov ecx,[r15+20]
 add ecx,1900
 mov r8d,4
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 mov al,'-'
 call sf_emit
 jc sf_trunc
 mov ecx,[r15+16]
 inc ecx
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 mov al,'-'
 call sf_emit
 jc sf_trunc
 mov ecx,[r15+12]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_chk_T:
 cmp eax,'T'
 jne sf_bad
 mov ecx,[r15+8]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 mov al,':'
 call sf_emit
 jc sf_trunc
 mov ecx,[r15+4]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 mov al,':'
 call sf_emit
 jc sf_trunc
 mov ecx,[r15+0]
 mov r8d,2
 mov al,'0'
 call sf_emit_u
 jc sf_trunc
 jmp sf_loop
sf_lit:
 call sf_emit
 jc sf_trunc
 jmp sf_loop
sf_done:
 test r12b,r12b
 jnz 1f
 mov byte ptr [rdi+rbx],0
 jmp 2f
1:
 mov word ptr [rdi+rbx*2],0
2:
 mov rax,rbx
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
sf_bad:
 mov dword ptr [rip+state],22 /* EINVAL */
sf_trunc:
 test r12b,r12b
 jnz 1f
 mov byte ptr [rdi],0
 jmp 2f
1:
 mov word ptr [rdi],0
2:
 xor eax,eax
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
sf_einval:
 mov dword ptr [rip+state],22
sf_zero:
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x700: strftime(char* dst, size_t max, const char* fmt, const struct tm* tm)
 * -------------------------------------------------------------------------- */
.org 0x960
p19_strftime:
 xor eax,eax
 jmp sf_common

/* --------------------------------------------------------------------------
 * 0x710: wcsftime(wchar_t* dst, size_t max, const wchar_t* fmt, const struct tm* tm)
 * -------------------------------------------------------------------------- */
.org 0x970
p19_wcsftime:
 mov al,1
 jmp sf_common

/* --------------------------------------------------------------------------
 * Phase 19 Win32 Dynamic DLL Loader / Module / Mapping / Async I/O / Registry
 * thin syscall-backed stubs (ring-3 DllMain invocation for LoadLibrary/FreeLibrary!)
 * Syscall numbers:
 *   102 = LOAD_LIBRARY            (pathA, flags, is_wide, out_init_info*)
 *   103 = FREE_LIBRARY            (hmodule)
 *   104 = GET_MODULE_HANDLE_EX    (flags, name_or_addr, out_hmodule*, is_wide)
 *   105 = GET_MODULE_FILE_NAME    (hmodule, buf, count, is_wide)
 *   106 = GET_PROC_ADDRESS_EX     (hmodule, name_or_ord)
 *   107 = DISABLE_THREAD_LIB_CALLS(hmodule)
 *   108 = CREATE_FILE_MAPPING     (hFile, protect, maxSize64, nameA_or_W)
 *   109 = MAP_VIEW_OF_FILE        (hMap, access, offset64, bytes)
 *   110 = UNMAP_VIEW_OF_FILE      (base)
 *   111 = FLUSH_VIEW_OF_FILE      (base, bytes)
 *   112 = OPEN_FILE_MAPPING       (access, name, is_wide)
 *   113 = GET_OVERLAPPED_RESULT   (hFile, overlapped, lpBytes, bWait)
 *   114 = REG_OPEN_OR_CREATE      (hKey, subKey, flags, out_hKey*)
 *   115 = REG_QUERY_VALUE         (hKey, valName, out_type*, out_data*, inout_size*)
 *   116 = REG_SET_VALUE           (hKey, valName, type, data*)
 *   117 = REG_DELETE_VALUE        (hKey, valName, is_wide)
 *   118 = REG_ENUM                (hKey, index, is_value, req_ptr*)
 * -------------------------------------------------------------------------- */

/* 0x740: LoadLibraryA(lpLibFileName) */
.org 0x980
p19_load_library_a:
 xor edx,edx
 xor r8d,r8d
 jmp p19_load_library_ex_a

/* 0x750: LoadLibraryW(lpLibFileName) */
.org 0x990
p19_load_library_w:
 xor edx,edx
 xor r8d,r8d
 jmp p19_load_library_ex_w

/* 0x760: LoadLibraryExA(name, hFile, dwFlags) */
.org 0x9a0
p19_load_library_ex_a:
 test rdx,rdx
 jnz llex_bad
 xor r9d,r9d         /* is_wide = 0 */
 jmp llex_common
/* 0x780: LoadLibraryExW(name, hFile, dwFlags) */
.org 0x9b0
p19_load_library_ex_w:
 test rdx,rdx
 jnz llex_bad
 mov r9d,1           /* is_wide = 1 */
llex_common:
 test rcx,rcx
 jz llex_bad
 push rbx
 push rsi
 sub rsp,0x88
 /* init_info struct on stack at [rsp+0x20]:
  *   +0x00 uint64_t hmodule
  *   +0x08 uint64_t entry_va (0 if no DllMain or already initialized)
  *   +0x10 uint64_t tls_cb_count (0..4)
  *   +0x18 uint64_t tls_cbs[4]
  */
 mov qword ptr [rsp+0x20],0
 mov qword ptr [rsp+0x28],0
 mov qword ptr [rsp+0x30],0
 mov rdx,r8          /* dwFlags */
 mov r8,r9           /* is_wide */
 lea r9,[rsp+0x20]   /* out_init_info */
 mov eax,102         /* HEARTOS_SYSCALL_LOAD_LIBRARY */
 call p19_syscall
 test rax,rax
 js llex_sys_err
 mov rbx,[rsp+0x20]  /* hmodule */
 /* Invoke any TLS callbacks in ring 3 first */
 xor esi,esi
1:
 cmp rsi,[rsp+0x30]
 jae 2f
 mov rax,[rsp+0x38+rsi*8]
 test rax,rax
 jz 3f
 mov rcx,rbx
 mov edx,1           /* DLL_PROCESS_ATTACH */
 xor r8d,r8d
 call rax
3:
 inc rsi
 jmp 1b
2:
 /* Invoke DllMain(hmodule, DLL_PROCESS_ATTACH, NULL) in ring 3 if present */
 mov rax,[rsp+0x28]
 test rax,rax
 jz llex_ok
 mov rcx,rbx
 mov edx,1           /* DLL_PROCESS_ATTACH */
 xor r8d,r8d
 call rax
 test eax,eax
 jnz llex_ok
 /* DllMain returned FALSE -> roll back via FREE_LIBRARY */
 mov rcx,rbx
 xor edx,edx
 xor r8d,r8d
 xor r9d,r9d
 mov eax,103
 call p19_syscall
 mov ecx,1114        /* ERROR_DLL_INIT_FAILED */
 .ifdef NATIVE_TEST
 mov [rip+state+4],ecx
 .else
 call set_last_error
 .endif
 xor eax,eax
 add rsp,0x88
 pop rsi
 pop rbx
 ret
llex_ok:
 mov rax,rbx
 add rsp,0x88
 pop rsi
 pop rbx
 ret
llex_sys_err:
 call p19_err_set
 add rsp,0x88
 pop rsi
 pop rbx
 ret
llex_bad:
 mov eax,-22
 jmp p19_err_set

/* 0x860: FreeLibrary(hModule) -> BOOL */
.org 0xaa0
p19_free_library:
 test rcx,rcx
 jz fl_bad
 push rbx
 sub rsp,0x30
 mov rbx,rcx
 /* First query with flag=0x80000000? Kernel returns entry_va if ref_count==1 via rdx out ptr */
 mov qword ptr [rsp+0x20],0 /* out_detach_entry */
 lea rdx,[rsp+0x20]
 mov r8d,1           /* phase=1: query detach if last ref */
 xor r9d,r9d
 mov eax,103         /* HEARTOS_SYSCALL_FREE_LIBRARY */
 call p19_syscall
 test rax,rax
 js fl_err
 mov rax,[rsp+0x20]
 test rax,rax
 jz fl_unmap
 /* Run DllMain(hModule, DLL_PROCESS_DETACH, NULL) in ring 3 */
 mov rcx,rbx
 xor edx,edx         /* DLL_PROCESS_DETACH */
 xor r8d,r8d
 call rax
fl_unmap:
 mov rcx,rbx
 xor edx,edx
 xor r8d,r8d         /* phase=0: actually decrement/unmap */
 xor r9d,r9d
 mov eax,103
 call p19_syscall
 test rax,rax
 js fl_err
 mov eax,1
 add rsp,0x30
 pop rbx
 ret
fl_err:
 call p19_err_set
 add rsp,0x30
 pop rbx
 ret
fl_bad:
 mov eax,-6
 jmp p19_err_set

/* 0x8F0: GetModuleHandleExA(dwFlags, lpModuleName, phModule) -> BOOL */
.org 0xb30
p19_gmhe_a:
 xor r9d,r9d
 jmp gmhe_common
/* 0x900: GetModuleHandleExW(dwFlags, lpModuleName, phModule) -> BOOL */
.org 0xb40
p19_gmhe_w:
 mov r9d,1
gmhe_common:
 sub rsp,0x28
 mov eax,104         /* HEARTOS_SYSCALL_GET_MODULE_HANDLE_EX */
 call p19_syscall
 test rax,rax
 js 1f
 mov eax,1
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0x930: DisableThreadLibraryCalls(hModule) -> BOOL */
.org 0xb70
p19_disable_tlc:
 sub rsp,0x28
 xor edx,edx
 xor r8d,r8d
 xor r9d,r9d
 mov eax,107         /* HEARTOS_SYSCALL_DISABLE_THREAD_LIB_CALLS */
 call p19_syscall
 test rax,rax
 js 1f
 mov eax,1
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0x960: GetProcAddressEx(hModule, lpProcName) -> FARPROC (supports DLLs + ordinals!) */
.org 0xba0
p19_get_proc_addr:
 sub rsp,0x28
 xor r8d,r8d
 xor r9d,r9d
 mov eax,106         /* HEARTOS_SYSCALL_GET_PROC_ADDRESS_EX */
 call p19_syscall
 test rax,rax
 js 1f
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0x990: CreateFileMappingA(hFile, lpAttr, flProtect, maxH, maxL, lpName) */
.org 0xbd0
p19_create_fm_a:
 xor r10d,r10d
 jmp cfm_common
/* 0x9A0: CreateFileMappingW(hFile, lpAttr, flProtect, maxH, maxL, lpName) */
.org 0xbe0
p19_create_fm_w:
 mov r10d,1
cfm_common:
 sub rsp,0x38
 mov eax,[rsp+0x60]  /* maxSizeLow (5th arg) */
 shl r9,32           /* maxSizeHigh << 32 */
 or r9,rax           /* r9 = uint64_t maxSize */
 mov rdx,r8          /* flProtect */
 mov r8,r9           /* maxSize64 */
 mov r9,[rsp+0x68]   /* lpName (6th arg) */
 mov eax,108         /* HEARTOS_SYSCALL_CREATE_FILE_MAPPING (name wide bit in r10 not needed if ASCII/reject) */
 test r10d,r10d
 jz 1f
 /* Reject non-null wide name unsupported for now or encode flag via high bit? Use r10 in kernel? Better: stack/r10 unused -> pass 0 */
 test r9,r9
 jnz cfm_einval
1:
 call p19_syscall
 test rax,rax
 js cfm_err
 add rsp,0x38
 ret
cfm_einval:
 mov eax,-22
cfm_err:
 call p19_err_set
 add rsp,0x38
 ret

/* 0xA00: OpenFileMappingA(dwAccess, bInherit, lpName) */
.org 0xc30
p19_open_fm_a:
 sub rsp,0x28
 xor r9d,r9d         /* is_wide = 0 */
 mov eax,112         /* HEARTOS_SYSCALL_OPEN_FILE_MAPPING */
 call p19_syscall
 test rax,rax
 js 1f
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0xA30: OpenFileMappingW(dwAccess, bInherit, lpName) */
.org 0xc60
p19_open_fm_w:
 sub rsp,0x28
 mov r9d,1           /* is_wide = 1 */
 mov eax,112
 call p19_syscall
 test rax,rax
 js 1f
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0xA60: MapViewOfFile(hMap, dwAccess, offH, offL, bytes) */
.org 0xc90
p19_map_view:
 sub rsp,0x28
 mov eax,r9d         /* offL */
 shl r8,32           /* offH << 32 */
 or r8,rax           /* r8 = offset64 */
 mov r9,[rsp+0x50]   /* bytes (5th arg) */
 mov eax,109         /* HEARTOS_SYSCALL_MAP_VIEW_OF_FILE */
 call p19_syscall
 test rax,rax
 js 1f
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0xAA0: MapViewOfFileEx(hMap, dwAccess, offH, offL, bytes, lpBase) */
.org 0xcd0
p19_map_view_ex:
 cmp qword ptr [rsp+0x30],0
 je p19_map_view
 mov eax,-22         /* explicit base address unsupported */
 jmp p19_err_set

/* 0xAC0: UnmapViewOfFile(lpBase) -> BOOL */
.org 0xcf0
p19_unmap_view:
 sub rsp,0x28
 xor edx,edx
 xor r8d,r8d
 xor r9d,r9d
 mov eax,110         /* HEARTOS_SYSCALL_UNMAP_VIEW_OF_FILE */
 call p19_syscall
 test rax,rax
 js 1f
 mov eax,1
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0xAF0: FlushViewOfFile(lpBase, bytes) -> BOOL */
.org 0xd20
p19_flush_view:
 sub rsp,0x28
 xor r8d,r8d
 xor r9d,r9d
 mov eax,111         /* HEARTOS_SYSCALL_FLUSH_VIEW_OF_FILE */
 call p19_syscall
 test rax,rax
 js 1f
 mov eax,1
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0xB20: GetOverlappedResult(hFile, lpOverlapped, lpBytes, bWait) -> BOOL */
.org 0xd50
p19_get_overlapped:
 sub rsp,0x28
 mov eax,113         /* HEARTOS_SYSCALL_GET_OVERLAPPED_RESULT */
 call p19_syscall
 test rax,rax
 js 1f
 mov eax,1
 add rsp,0x28
 ret
1:
 call p19_err_set
 add rsp,0x28
 ret

/* 0xD80: CancelIo(hFile) -> BOOL (truthful sync-only: no pending async ops on valid handle) */
.org 0xd80
p19_cancel_io:
 xor edx,edx
 jmp p19_cancel_io_ex
/* 0xD90: CancelIoEx(hFile, lpOverlapped) -> BOOL */
.org 0xd90
p19_cancel_io_ex:
 test rcx,rcx
 jz 1f
 cmp rcx,-1
 je 1f
 mov eax,1
 ret
1:
 mov eax,-6
 jmp p19_err_set

/* 0xB80: RegOpenKeyExA(hKey, lpSubKey, ulOptions, samDesired, phkResult) */
.org 0xdb0
p19_reg_open_a:
 sub rsp,0x28
 xor r8d,r8d         /* flags = 0 (open, ASCII) */
 mov r9,[rsp+0x50]   /* phkResult (5th arg) */
 mov eax,114         /* HEARTOS_SYSCALL_REG_OPEN_OR_CREATE */
 call p19_syscall
 neg eax             /* returns LSTATUS (0 or Win32 error code) */
 add rsp,0x28
 ret

/* 0xBB0: RegCreateKeyExA(hKey, lpSubKey, rsv, lpClass, dwOpts, sam, lpSec, phk, lpdwDisp) */
.org 0xdd0
p19_reg_create_a:
 sub rsp,0x28
 mov r8d,1           /* flags = 1 (create, ASCII) */
 mov r9,[rsp+0x68]   /* phkResult (8th arg) */
 mov eax,114
 call p19_syscall
 neg eax
 add rsp,0x28
 ret

/* 0xBE0: RegQueryValueExA(hKey, lpValName, lpRsv, lpType, lpData, lpcbData) */
.org 0xdf0
p19_reg_query_a:
 sub rsp,0x38
 mov r8,r9           /* lpType (4th arg) */
 mov rax,[rsp+0x60]  /* lpData (5th arg) */
 mov r10,[rsp+0x68]  /* lpcbData (6th arg) */
 mov [rsp+0x20],rax
 mov [rsp+0x28],r10
 lea r9,[rsp+0x20]   /* struct { lpData, lpcbData } */
 mov eax,115         /* HEARTOS_SYSCALL_REG_QUERY_VALUE */
 call p19_syscall
 neg eax
 add rsp,0x38
 ret

/* 0xC20: RegSetValueExA(hKey, lpValName, rsv, dwType, lpData, cbData) */
.org 0xe30
p19_reg_set_a:
 sub rsp,0x38
 mov r8,r9           /* dwType (4th arg) */
 mov rax,[rsp+0x60]  /* lpData (5th arg) */
 mov r10d,[rsp+0x68] /* cbData (6th arg) */
 mov [rsp+0x20],rax
 mov [rsp+0x28],r10
 lea r9,[rsp+0x20]   /* struct { lpData, cbData } */
 mov eax,116         /* HEARTOS_SYSCALL_REG_SET_VALUE */
 call p19_syscall
 neg eax
 add rsp,0x38
 ret

/* 0xC60: RegDeleteValueA(hKey, lpValName) */
.org 0xe70
p19_reg_delete_a:
 sub rsp,0x28
 xor r8d,r8d
 xor r9d,r9d
 mov eax,117         /* HEARTOS_SYSCALL_REG_DELETE_VALUE */
 call p19_syscall
 neg eax
 add rsp,0x28
 ret

/* 0xC90: RegCloseKey(hKey) */
.org 0xe90
p19_reg_close:
 sub rsp,0x28
 mov edx,1           /* flags=close (reuse syscall 117? No, use syscall 11 -> CLOSE_FILE or flag in 114!) */
 mov r8d,2           /* flags = 2 (close) */
 xor r9d,r9d
 mov eax,114
 call p19_syscall
 neg eax
 add rsp,0x28
 ret

/* 0xCC0: RegEnumKeyExA(hKey, dwIdx, lpName, lpcchName, lpRsv, lpCls, lpcchCls, lpFT) */
.org 0xec0
p19_reg_enum_key_a:
 sub rsp,0x38
 mov [rsp+0x20],r8   /* lpName */
 mov [rsp+0x28],r9   /* lpcchName */
 xor r8d,r8d         /* is_value = 0 */
 lea r9,[rsp+0x20]
 mov eax,118         /* HEARTOS_SYSCALL_REG_ENUM */
 call p19_syscall
 neg eax
 add rsp,0x38
 ret

/* 0xEF0: RegEnumValueA(hKey, dwIdx, lpName, lpcchName, lpRsv, lpType, lpData, lpcbData) */
.org 0xef0
p19_reg_enum_val_a:
 sub rsp,0x48
 mov [rsp+0x20],r8   /* lpName */
 mov [rsp+0x28],r9   /* lpcchName */
 mov rax,[rsp+0x78]  /* lpType (6th arg: entry_rsp+0x30) */
 mov [rsp+0x30],rax
 mov rax,[rsp+0x80]  /* lpData (7th arg: entry_rsp+0x38) */
 mov [rsp+0x38],rax
 mov rax,[rsp+0x88]  /* lpcbData (8th arg: entry_rsp+0x40) */
 mov [rsp+0x40],rax
 mov r8d,1           /* is_value = 1 */
 lea r9,[rsp+0x20]
 mov eax,118
 call p19_syscall
 neg eax
 add rsp,0x48
 ret

/* Explicit zero-pad to exact 4096 bytes so ELF64 and COFF64 match. */
.org 0xffc
.long 0
