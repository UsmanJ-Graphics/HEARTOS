/* MSVCRT Phase 17-A.14/A.15 extension. RX CRT code2 page at stub_base + 0x8000.
 * Preserves all existing stub offsets on stub_base+0x0000 and +0x7000.
 *
 * Relative layout:
 *   stub_page = base - 0x8000 (ExitProcess at +0x100)
 *   state     = base - 0x2000 (process-local RW state page)
 *   code1     = base - 0x1000 (existing CRT RX page: fail/syscall/lseeki64/fflush)
 *
 * Newly allocated state fields in crt_state (0xE20..0xF47; 0xE00..0xE0F reserved
 * for native test hooks in crt_file_host_test.cpp):
 *   state + 0xE20: uint32_t exit_in_progress
 *   state + 0xE24: uint32_t app_type (0=unknown, 1=console, 2=GUI)
 *   state + 0xE28: uint32_t onexit_count (0..32)
 *   state + 0xE2C: uint32_t reserved
 *   state + 0xE30: uint64_t user_matherr
 *   state + 0xE40: uint64_t onexit_table[32] (256 bytes, ends at 0xF40)
 *   state + 0xF40: uint64_t native_exit_hook (NATIVE_TEST only)
 */
.intel_syntax noprefix
.text
base:
.set stub_page, base - 0x8000
.set state,     base - 0x2000
.set code1,     base - 0x1000

.set exit_process, stub_page + 0x100
.set fail,         code1 + 0x365
.set syscall,      code1 + 0xb40
.set lseeki64,     code1 + 0xfa8
.set fflush_fn,    code1 + 0xfc0

.set lconv_base,      state + 0xb10
.set lconv_strings,   state + 0xb68
.set exit_flag,       state + 0xe20
.set app_type,        state + 0xe24
.set onexit_count,    state + 0xe28
.set user_matherr,    state + 0xe30
.set onexit_table,    state + 0xe40
.set native_exit_ptr, state + 0xf40

.set ONEXIT_MAX, 32

/* --------------------------------------------------------------------------
 * 0x000: _onexit(int (*fn)(void)) -> fn or NULL
 * -------------------------------------------------------------------------- */
.org 0x000
crt_onexit:
 test rcx,rcx
 jz onexit_fail
 cmp dword ptr [rip+exit_flag],0
 jne onexit_fail
 mov eax,[rip+onexit_count]
 cmp eax,ONEXIT_MAX
 jae onexit_fail
 lea rdx,[rip+onexit_table]
 mov [rdx+rax*8],rcx
 inc eax
 mov [rip+onexit_count],eax
 mov rax,rcx
 ret
onexit_fail:
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x040: atexit(void (*fn)(void)) -> 0 on success, -1 on failure
 * -------------------------------------------------------------------------- */
.org 0x040
crt_atexit:
 call crt_onexit
 test rax,rax
 jz atexit_fail
 xor eax,eax
 ret
atexit_fail:
 mov eax,-1
 ret

/* --------------------------------------------------------------------------
 * 0x080: _cexit(void)
 * Guarded against reentrancy. Executes registered callbacks in strict LIFO
 * order in ring 3, clearing each slot before calling so it runs at most once.
 * Calls fflush(NULL) afterward.
 * -------------------------------------------------------------------------- */
.org 0x080
crt_cexit:
 cmp dword ptr [rip+exit_flag],0
 jne cexit_reent
 mov dword ptr [rip+exit_flag],1
 sub rsp,0x28
cexit_loop:
 mov eax,[rip+onexit_count]
 test eax,eax
 jz cexit_flush
 dec eax
 mov [rip+onexit_count],eax
 lea rdx,[rip+onexit_table]
 mov rcx,[rdx+rax*8]
 mov qword ptr [rdx+rax*8],0
 test rcx,rcx
 jz cexit_loop
 call rcx
 jmp cexit_loop
cexit_flush:
 xor ecx,ecx
 call fflush_fn
 mov dword ptr [rip+exit_flag],0
 add rsp,0x28
cexit_reent:
 ret

/* --------------------------------------------------------------------------
 * 0x0E0: exit(int status) -> does not return
 * Runs _cexit() once (reentrancy-guarded), then ExitProcess(status).
 * -------------------------------------------------------------------------- */
.org 0x0e0
crt_exit:
 push rbx
 sub rsp,0x20
 mov ebx,ecx
 call crt_cexit
 mov ecx,ebx
 call do_exit_process
 add rsp,0x20
 pop rbx
 ret

/* --------------------------------------------------------------------------
 * 0x110: _exit(int status) -> immediate ExitProcess(status), no callbacks
 * -------------------------------------------------------------------------- */
.org 0x110
crt_underscore_exit:
 sub rsp,0x28
 call do_exit_process
 add rsp,0x28
 ret

/* --------------------------------------------------------------------------
 * 0x120: abort(void) -> abnormal termination, ExitProcess(3), no callbacks
 * -------------------------------------------------------------------------- */
.org 0x130
crt_abort:
 mov ecx,3
 sub rsp,0x28
 call do_exit_process
 add rsp,0x28
 ret

/* --------------------------------------------------------------------------
 * 0x150: _amsg_exit(int rterrnum) -> abnormal runtime exit, no callbacks
 * Nonzero rterrnum is passed through; zero maps to 255.
 * -------------------------------------------------------------------------- */
.org 0x150
crt_amsg_exit:
 test ecx,ecx
 jnz amsg_go
 mov ecx,255
amsg_go:
 sub rsp,0x28
 call do_exit_process
 add rsp,0x28
 ret

/* Helper: ExitProcess(ecx) (mockable in NATIVE_TEST). */
.org 0x170
do_exit_process:
 .ifdef NATIVE_TEST
 sub rsp,0x28
 call qword ptr [rip+native_exit_ptr]
 add rsp,0x28
 ret
 .else
 jmp exit_process
 .endif

/* --------------------------------------------------------------------------
 * 0x190: __set_app_type(int at) -> records 0/1/2 in process-local CRT state
 * -------------------------------------------------------------------------- */
.org 0x190
crt_set_app_type:
 cmp ecx,2
 ja set_app_type_done
 mov [rip+app_type],ecx
set_app_type_done:
 ret

/* --------------------------------------------------------------------------
 * 0x1a0: __setusermatherr(int (*pf)(void*)) -> records pointer in CRT state
 * -------------------------------------------------------------------------- */
.org 0x1a0
crt_setusermatherr:
 mov [rip+user_matherr],rcx
 ret

/* --------------------------------------------------------------------------
 * 0x1b0: __lconv_init(void) -> restores fixed C-locale lconv, returns 0
 * -------------------------------------------------------------------------- */
.org 0x1b0
crt_lconv_init:
 lea rdx,[rip+lconv_strings]
 mov byte ptr [rdx],'.'
 mov byte ptr [rdx+1],0
 mov byte ptr [rdx+2],0
 lea rax,[rip+lconv_base]
 mov [rax],rdx
 lea rcx,[rdx+2]
 mov edx,1
lconv_ptr_loop:
 mov [rax+rdx*8],rcx
 inc edx
 cmp edx,10
 jb lconv_ptr_loop
 mov rcx,0x7f7f7f7f7f7f7f7f
 mov [rax+80],rcx
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x200: _fstat64(int fd, struct __stat64* buf) -> 0 or -1
 * Win64 struct __stat64 is 56 bytes:
 *   +0  st_dev(4), +4 st_ino(2), +6 st_mode(2), +8 st_nlink(2),
 *   +10 st_uid(2), +12 st_gid(2), +16 st_rdev(4), +24 st_size(8),
 *   +32 st_atime(8), +40 st_mtime(8), +48 st_ctime(8).
 * Timestamps/UID/GID/dev are 0 (not modeled by HeartOS VFS).
 * -------------------------------------------------------------------------- */
.org 0x200
crt_fstat64:
 test rdx,rdx
 jz fstat_einval
 sub rsp,0x38
 mov [rsp+0x20],rdx /* buf */
 mov ecx,ecx
 cmp ecx,2
 jbe fstat_chr
 mov [rsp+0x28],ecx
 lea rdx,[rsp+0x30] /* &size */
 xor r8d,r8d
 mov eax,39         /* GET_FILE_SIZE */
 call syscall
 test rax,rax
 js fstat_err
 mov rdx,[rsp+0x20]
 mov r8,[rsp+0x30]  /* size */
 mov r9w,0x81b6     /* _S_IFREG | 0666 */
 jmp fstat_fill
fstat_chr:
 mov rdx,[rsp+0x20]
 xor r8d,r8d
 mov r9w,0x21b6     /* _S_IFCHR | 0666 */
fstat_fill:
 xor eax,eax
 mov [rdx],rax
 mov [rdx+8],rax
 mov [rdx+16],rax
 mov [rdx+24],r8
 mov [rdx+32],rax
 mov [rdx+40],rax
 mov [rdx+48],rax
 mov word ptr [rdx+6],r9w
 mov word ptr [rdx+8],1
 add rsp,0x38
 ret
fstat_err:
 call fail
 add rsp,0x38
 ret
fstat_einval:
 mov eax,-22
 jmp fail

/* --------------------------------------------------------------------------
 * 0x270: _eof(int fd) -> 1 at/past EOF, 0 before EOF, -1 on error
 * -------------------------------------------------------------------------- */
.org 0x2a0
crt_eof:
 sub rsp,0x38
 mov ecx,ecx
 mov [rsp+0x20],ecx
 lea rdx,[rsp+0x28] /* &size */
 xor r8d,r8d
 mov eax,39         /* GET_FILE_SIZE */
 call syscall
 test rax,rax
 js eof_err
 mov ecx,[rsp+0x20]
 xor edx,edx
 mov r8d,1          /* SEEK_CUR */
 call lseeki64
 test rax,rax
 js eof_fail_ret
 cmp rax,[rsp+0x28]
 setge al
 movzx eax,al
 add rsp,0x38
 ret
eof_err:
 call fail
eof_fail_ret:
 mov eax,-1
 add rsp,0x38
 ret

/* --------------------------------------------------------------------------
 * 0x2D0: _telli64(int fd) -> int64_t position or -1
 * -------------------------------------------------------------------------- */
.org 0x310
crt_telli64:
 xor edx,edx
 mov r8d,1          /* SEEK_CUR */
 jmp lseeki64

/* --------------------------------------------------------------------------
 * 0x2E0: _tell(int fd) -> 32-bit position or -1 (EINVAL if > INT32_MAX)
 * -------------------------------------------------------------------------- */
.org 0x320
crt_tell:
 sub rsp,0x28
 call crt_telli64
 test rax,rax
 js tell32_ret
 cmp rax,0x7fffffff
 ja tell32_overflow
 add rsp,0x28
 ret
tell32_overflow:
 mov eax,-22
 call fail
tell32_ret:
 add rsp,0x28
 ret

/* --------------------------------------------------------------------------
 * 0x320: _lseek(int fd, long offset, int origin) -> 32-bit pos or -1
 * On Win64, long is 32-bit signed.
 * -------------------------------------------------------------------------- */
.org 0x360
crt_lseek:
 sub rsp,0x28
 movsxd rdx,edx
 call lseeki64
 test rax,rax
 js lseek32_ret
 cmp rax,0x7fffffff
 ja lseek32_overflow
 add rsp,0x28
 ret
lseek32_overflow:
 mov eax,-22
 call fail
lseek32_ret:
 add rsp,0x28
 ret

/* --------------------------------------------------------------------------
 * 0x360: _setmode(int fd, int mode) -> previous mode or -1
 * Console fds 0..2: only _O_TEXT (0x4000).
 * Regular file fds >= 3: validated via GET_FILE_SIZE, only _O_BINARY (0x8000).
 * -------------------------------------------------------------------------- */
.org 0x3a0
crt_setmode:
 mov ecx,ecx
 cmp ecx,2
 ja setmode_file
 cmp edx,0x4000
 jne setmode_einval
 mov eax,0x4000
 ret
setmode_file:
 sub rsp,0x38
 mov [rsp+0x20],edx
 lea rdx,[rsp+0x28]
 xor r8d,r8d
 mov eax,39         /* GET_FILE_SIZE */
 call syscall
 test rax,rax
 js setmode_err
 mov edx,[rsp+0x20]
 cmp edx,0x8000
 jne setmode_file_einval
 mov eax,0x8000
 add rsp,0x38
 ret
setmode_file_einval:
 mov eax,-22
setmode_err:
 call fail
 add rsp,0x38
 ret
setmode_einval:
 mov eax,-22
 jmp fail

/* --------------------------------------------------------------------------
 * 0x3D0: strerror(int errnum) -> immutable C-locale error string pointer
 * -------------------------------------------------------------------------- */
.org 0x410
crt_strerror:
 test ecx,ecx
 jz err_0
 cmp ecx,2
 je err_2
 cmp ecx,5
 je err_5
 cmp ecx,9
 je err_9
 cmp ecx,12
 je err_12
 cmp ecx,13
 je err_13
 cmp ecx,14
 je err_14
 cmp ecx,22
 je err_22
 cmp ecx,24
 je err_24
 cmp ecx,34
 je err_34
 lea rax,[rip+msg_unknown]
 ret
err_0:  lea rax,[rip+msg_0]
 ret
err_2:  lea rax,[rip+msg_2]
 ret
err_5:  lea rax,[rip+msg_5]
 ret
err_9:  lea rax,[rip+msg_9]
 ret
err_12: lea rax,[rip+msg_12]
 ret
err_13: lea rax,[rip+msg_13]
 ret
err_14: lea rax,[rip+msg_14]
 ret
err_22: lea rax,[rip+msg_22]
 ret
err_24: lea rax,[rip+msg_24]
 ret
err_34: lea rax,[rip+msg_34]
 ret

/* --------------------------------------------------------------------------
 * 0x450: strnlen(const char* s, size_t maxlen) -> bounded length
 * -------------------------------------------------------------------------- */
.org 0x4c0
crt_strnlen:
 xor eax,eax
strnlen_loop:
 cmp rax,rdx
 jae strnlen_done
 cmp byte ptr [rcx+rax],0
 je strnlen_done
 inc rax
 jmp strnlen_loop
strnlen_done:
 ret

/* --------------------------------------------------------------------------
 * 0x470: strchr(const char* s, int c) -> pointer to first match or NULL
 * Matches terminating NUL when (char)c == 0.
 * -------------------------------------------------------------------------- */
.org 0x4e0
crt_strchr:
 movzx edx,dl
strchr_loop:
 movzx eax,byte ptr [rcx]
 cmp eax,edx
 je strchr_found
 test eax,eax
 jz strchr_null
 inc rcx
 jmp strchr_loop
strchr_found:
 mov rax,rcx
 ret
strchr_null:
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x4A0: strrchr(const char* s, int c) -> pointer to last match or NULL
 * Matches terminating NUL when (char)c == 0.
 * -------------------------------------------------------------------------- */
.org 0x510
crt_strrchr:
 movzx edx,dl
 xor eax,eax
strrchr_loop:
 movzx r8d,byte ptr [rcx]
 cmp r8d,edx
 cmove rax,rcx
 test r8d,r8d
 jz strrchr_done
 inc rcx
 jmp strrchr_loop
strrchr_done:
 ret

/* --------------------------------------------------------------------------
 * 0x4D0: strncpy(char* dst, const char* src, size_t n) -> dst
 * Copies up to n bytes, NUL-pads remainder.
 * -------------------------------------------------------------------------- */
.org 0x540
crt_strncpy:
 mov rax,rcx
 test r8,r8
 jz strncpy_done
strncpy_copy:
 mov r9b,[rdx]
 mov [rcx],r9b
 inc rcx
 dec r8
 jz strncpy_done
 test r9b,r9b
 jz strncpy_pad
 inc rdx
 jmp strncpy_copy
strncpy_pad:
 mov byte ptr [rcx],0
 inc rcx
 dec r8
 jnz strncpy_pad
strncpy_done:
 ret

/* --------------------------------------------------------------------------
 * 0x510: Character classification & case helpers (fixed ASCII C locale)
 *   0x510: isdigit(int)
 *   0x528: isalpha(int)
 *   0x548: isalnum(int)
 *   0x570: isxdigit(int)
 *   0x5A0: toupper(int)
 *   0x5C0: tolower(int)
 * -------------------------------------------------------------------------- */
.org 0x580
crt_isdigit:
 sub ecx,'0'
 cmp ecx,9
 setbe al
 movzx eax,al
 ret

.org 0x598
crt_isalpha:
 or ecx,0x20
 sub ecx,'a'
 cmp ecx,25
 setbe al
 movzx eax,al
 ret

.org 0x5b8
crt_isalnum:
 lea eax,[rcx-'0']
 cmp eax,9
 jbe isalnum_yes
 or ecx,0x20
 sub ecx,'a'
 cmp ecx,25
 setbe al
 movzx eax,al
 ret
isalnum_yes:
 mov eax,1
 ret

.org 0x5e0
crt_isxdigit:
 lea eax,[rcx-'0']
 cmp eax,9
 jbe isxdig_yes
 or ecx,0x20
 sub ecx,'a'
 cmp ecx,5
 setbe al
 movzx eax,al
 ret
isxdig_yes:
 mov eax,1
 ret

.org 0x610
crt_toupper:
 lea eax,[rcx-'a']
 cmp eax,25
 mov eax,ecx
 ja toupper_done
 sub eax,0x20
toupper_done:
 ret

.org 0x630
crt_tolower:
 lea eax,[rcx-'A']
 cmp eax,25
 mov eax,ecx
 ja tolower_done
 add eax,0x20
tolower_done:
 ret

/* --------------------------------------------------------------------------
 * 0x5E0: Bounded C-locale numeric conversion
 *   0x5E0: _strtoull_core (internal: rcx=nptr, rdx=endptr, r8d=base, r9d=is_signed_neg_out_unused)
 *          Actually clean helper:
 *          parse_u64(rcx=nptr, rdx=endptr, r8d=base) -> rax=mag, r9d=neg(0/1), r10d=overflow(0/1)
 *   0x700: strtoull(const char*, char**, int)
 *   0x730: strtoll(const char*, char**, int)
 *   0x790: strtoul(const char*, char**, int)  [Win64 32-bit unsigned long]
 *   0x7D0: strtol(const char*, char**, int)   [Win64 32-bit signed long]
 *   0x830: atoi(const char*)
 *   0x840: atol(const char*)
 *   0x850: _atoi64(const char*)
 * -------------------------------------------------------------------------- */
.org 0x650
parse_u64:
 /* Preserve callee-saved regs we use: rbx, rdi, rsi, r12, r13 */
 push rbx
 push rdi
 push rsi
 push r12
 push r13
 mov r12,rcx        /* original nptr */
 mov rdi,rdx        /* endptr */
 mov r13d,r8d       /* base */
 /* Validate base: 0 or 2..36 */
 test r13d,r13d
 jz pu_base_ok
 cmp r13d,2
 jb pu_bad_base
 cmp r13d,36
 jbe pu_base_ok
pu_bad_base:
 mov dword ptr [rip+state],22 /* EINVAL */
 test rdi,rdi
 jz pu_bad_base_ret
 mov [rdi],r12
pu_bad_base_ret:
 xor eax,eax
 xor r9d,r9d
 xor r10d,r10d
 pop r13
 pop r12
 pop rsi
 pop rdi
 pop rbx
 ret
pu_base_ok:
 mov rsi,r12        /* cursor */
pu_ws:
 movzx eax,byte ptr [rsi]
 cmp eax,' '
 je pu_ws_next
 lea edx,[rax-9]
 cmp edx,4
 ja pu_sign
pu_ws_next:
 inc rsi
 jmp pu_ws
pu_sign:
 xor r9d,r9d        /* neg flag */
 cmp eax,'-'
 jne pu_plus
 mov r9d,1
 inc rsi
 jmp pu_prefix
pu_plus:
 cmp eax,'+'
 jne pu_prefix
 inc rsi
pu_prefix:
 movzx eax,byte ptr [rsi]
 test r13d,r13d
 jne pu_check_hex_explicit
 /* Auto-detect base */
 cmp eax,'0'
 jne pu_base_10
 movzx edx,byte ptr [rsi+1]
 or edx,0x20
 cmp edx,'x'
 jne pu_base_8
 /* Require valid hex digit after 0x */
 movzx edx,byte ptr [rsi+2]
 call digit_val
 cmp eax,16
 jb pu_take_hex_prefix
 mov r13d,10
 jmp pu_digits_start
pu_take_hex_prefix:
 add rsi,2
 mov r13d,16
 jmp pu_digits_start
pu_base_8:
 mov r13d,8
 jmp pu_digits_start
pu_base_10:
 mov r13d,10
 jmp pu_digits_start
pu_check_hex_explicit:
 cmp r13d,16
 jne pu_digits_start
 cmp eax,'0'
 jne pu_digits_start
 movzx edx,byte ptr [rsi+1]
 or edx,0x20
 cmp edx,'x'
 jne pu_digits_start
 movzx edx,byte ptr [rsi+2]
 call digit_val
 cmp eax,16
 jae pu_digits_start
 add rsi,2
pu_digits_start:
 xor ebx,ebx        /* accumulator */
 xor r10d,r10d      /* overflow flag */
 xor r11d,r11d      /* any digit consumed */
 mov ecx,r13d       /* divisor = base */
pu_digit_loop:
 movzx edx,byte ptr [rsi]
 call digit_val
 cmp eax,r13d
 jae pu_digits_done
 mov r11d,1
 inc rsi
 test r10d,r10d
 jnz pu_digit_loop
 /* Overflow check: acc > (UINT64_MAX - digit) / base */
 mov r8d,eax        /* digit */
 mov rax,-1
 sub rax,r8
 xor edx,edx
 div rcx            /* rax = (UINT64_MAX - digit) / base */
 cmp rbx,rax
 jbe pu_no_ovf
 mov r10d,1
 jmp pu_digit_loop
pu_no_ovf:
 imul rbx,rcx
 add rbx,r8
 jmp pu_digit_loop
pu_digits_done:
 test rdi,rdi
 jz pu_ret
 test r11d,r11d
 cmovz rsi,r12
 mov [rdi],rsi
pu_ret:
 mov rax,rbx
 test r11d,r11d
 jnz pu_ret_ok
 xor r9d,r9d        /* no digits: clear sign */
pu_ret_ok:
 pop r13
 pop r12
 pop rsi
 pop rdi
 pop rbx
 ret

/* Helper: edx = byte, returns eax = 0..35 or 99 if not alphanumeric */
digit_val:
 lea eax,[rdx-'0']
 cmp eax,9
 jbe dv_done
 or edx,0x20
 lea eax,[rdx-'a']
 cmp eax,25
 ja dv_bad
 add eax,10
dv_done:
 ret
dv_bad:
 mov eax,99
 ret

/* 0x7E0: strtoull(const char*, char**, int) -> uint64_t */
.org 0x800
crt_strtoull:
 sub rsp,0x28
 call parse_u64
 test r10d,r10d
 jz stoull_no_ovf
 mov dword ptr [rip+state],34 /* ERANGE */
 mov rax,-1
 add rsp,0x28
 ret
stoull_no_ovf:
 test r9d,r9d
 jz stoull_done
 neg rax
stoull_done:
 add rsp,0x28
 ret

/* 0x820: strtoll(const char*, char**, int) -> int64_t */
.org 0x840
crt_strtoll:
 sub rsp,0x28
 call parse_u64
 mov rcx,0x7fffffffffffffff
 test r9d,r9d
 jz stoll_pos
 mov rdx,0x8000000000000000
 test r10d,r10d
 jnz stoll_neg_ovf
 cmp rax,rdx
 ja stoll_neg_ovf
 neg rax
 add rsp,0x28
 ret
stoll_neg_ovf:
 mov dword ptr [rip+state],34 /* ERANGE */
 mov rax,rdx
 add rsp,0x28
 ret
stoll_pos:
 test r10d,r10d
 jnz stoll_pos_ovf
 cmp rax,rcx
 ja stoll_pos_ovf
 add rsp,0x28
 ret
stoll_pos_ovf:
 mov dword ptr [rip+state],34 /* ERANGE */
 mov rax,rcx
 add rsp,0x28
 ret

/* 0x880: strtoul(const char*, char**, int) -> Win64 uint32_t */
.org 0x8c0
crt_strtoul:
 sub rsp,0x28
 call parse_u64
 mov ecx,0xffffffff
 test r10d,r10d
 jnz stoul_ovf
 cmp rax,rcx
 ja stoul_ovf
 test r9d,r9d
 jz stoul_done
 neg eax
stoul_done:
 mov eax,eax
 add rsp,0x28
 ret
stoul_ovf:
 mov dword ptr [rip+state],34 /* ERANGE */
 mov eax,ecx
 add rsp,0x28
 ret

/* 0x8C0: strtol(const char*, char**, int) -> Win64 int32_t */
.org 0x900
crt_strtol:
 sub rsp,0x28
 call parse_u64
 test r9d,r9d
 jz stol_pos
 mov edx,0x80000000
 test r10d,r10d
 jnz stol_neg_ovf
 cmp rax,rdx
 ja stol_neg_ovf
 neg eax
 add rsp,0x28
 ret
stol_neg_ovf:
 mov dword ptr [rip+state],34 /* ERANGE */
 mov eax,0x80000000
 add rsp,0x28
 ret
stol_pos:
 test r10d,r10d
 jnz stol_pos_ovf
 cmp rax,0x7fffffff
 ja stol_pos_ovf
 add rsp,0x28
 ret
stol_pos_ovf:
 mov dword ptr [rip+state],34 /* ERANGE */
 mov eax,0x7fffffff
 add rsp,0x28
 ret

/* 0x920: atoi / atol / _atoi64 */
.org 0x960
crt_atoi:
 xor edx,edx
 mov r8d,10
 jmp crt_strtol

.org 0x970
crt_atol:
 xor edx,edx
 mov r8d,10
 jmp crt_strtol

.org 0x980
crt_atoi64:
 xor edx,edx
 mov r8d,10
 jmp crt_strtoll

/* --------------------------------------------------------------------------
 * 0x960: Immutable C-locale strerror string table
 * -------------------------------------------------------------------------- */
.org 0x9a0
msg_0:       .asciz "No error"
msg_2:       .asciz "No such file or directory"
msg_5:       .asciz "Input/output error"
msg_9:       .asciz "Bad file descriptor"
msg_12:      .asciz "Not enough space"
msg_13:      .asciz "Permission denied"
msg_14:      .asciz "Bad address"
msg_22:      .asciz "Invalid argument"
msg_24:      .asciz "Too many open files"
msg_34:      .asciz "Result too large"
msg_unknown: .asciz "Unknown error"

/* Explicit zero-pad to exact 4096 bytes so ELF64 and COFF64 agree. */
.org 0xffc
.long 0
