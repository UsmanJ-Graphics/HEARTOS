/* Phase 18 Windows x64 runtime stubs. RX page at stub_base + 0x9000.
 * Preserves ALL existing offsets on stub_base+0x0000, +0x6000, +0x7000, +0x8000.
 *
 * Relative layout:
 *   stub_page = base - 0x9000 (WinAPI legacy page; ExitProcess=+0x100, SetLastError=+0x680)
 *   state     = base - 0x3000 (process-local CRT RW state page)
 *     state + 0x000: errno (int32_t)
 *     state + 0x004: doserrno (uint32_t)
 *     state + 0xF48: unhandled_exception_filter (uint64_t)
 *     state + 0xF50: signal_handlers[23] (23 * 8 = 184 bytes, ends at 0x1008 -> WAIT: 0xF50 + 23*8 = 0x1008!
 *                    Too big! Put signal_handlers at state + 0xD80..0xE00? NO, 0xE00 is native hook.
 *                    Use PEB page + 0x800..0x900 (process-local RW runtime metadata)!
 *   peb_page  = base + 0x1000 (process-local RW PEB + runtime metadata)
 *     peb_page + 0x800: uint64_t unhandled_exception_filter
 *     peb_page + 0x808: uint64_t signal_handlers[23] (ends at 0x8C0, well inside page!)
 *     peb_page + 0x8C0: uint64_t native_syscall_hook (NATIVE_TEST only)
 *     peb_page + 0x8C8: uint64_t native_exit_hook (NATIVE_TEST only)
 *     peb_page + 0x900: RuntimeFunction64 scratch (12 bytes) for RaiseException/RtlUnwindEx
 */
.intel_syntax noprefix
.text
base:
.set stub_page,      base - 0x9000
.set state,          base - 0x3000
.set peb_page,       base + 0x1000

.set exit_process,   stub_page + 0x100
.set set_last_error, stub_page + 0x680
.set set_errno_tail, stub_page + 0x6c0

.set uef_slot,       peb_page + 0x800
.set sig_table,      peb_page + 0x808
.set nat_sys_hook,   peb_page + 0x8c0
.set nat_exit_hook,  peb_page + 0x8c8

/* Syscall ABI helper: RCX=a1, RDX=a2, R8=a3, R9=a4, EAX=num -> RAX=result */
.org 0x000
p18_syscall:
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
 /* R9 stays in R9; syscall dispatcher reads saved_rcx/r8/r9/rdi/rsi/rdx */
 int 0x80
 pop rsi
 pop rdi
 ret
 .endif

/* Helper: set last error from negative errno in EAX, return 0 */
.org 0x030
p18_err_ret0:
 neg eax
 mov ecx,87          /* ERROR_INVALID_PARAMETER */
 cmp eax,22
 je p18_set_err
 mov ecx,6           /* ERROR_INVALID_HANDLE */
 cmp eax,9
 je p18_set_err
 mov ecx,998         /* ERROR_NOACCESS */
 cmp eax,14
 je p18_set_err
 mov ecx,13          /* ERROR_INVALID_DATA */
 cmp eax,5
 je p18_set_err
 mov ecx,8           /* ERROR_NOT_ENOUGH_MEMORY */
 cmp eax,12
 je p18_set_err
 mov ecx,31          /* ERROR_GEN_FAILURE */
p18_set_err:
 sub rsp,0x28
 call p18_call_set_last_error
 add rsp,0x28
 xor eax,eax
 ret

/* Helper: ExitProcess(ecx) */
p18_call_exit:
 .ifdef NATIVE_TEST
 sub rsp,0x28
 call qword ptr [rip+nat_exit_hook]
 add rsp,0x28
 ret
 .else
 jmp exit_process
 .endif

p18_call_set_last_error:
 .ifdef NATIVE_TEST
 /* Store directly into GS-free state+4 (doserrno) for host test inspection. */
 mov [rip+state+4],ecx
 ret
 .else
 jmp set_last_error
 .endif

/* --------------------------------------------------------------------------
 * 0x090: CreateThread(lpAttrs, dwStackSize, lpStart, lpParam, dwFlags, lpTid)
 * Returns HANDLE or NULL on failure.
 * -------------------------------------------------------------------------- */
.org 0x0b0
p18_create_thread:
 test r8,r8
 jz ct_invalid
 sub rsp,0x48
 mov rax,[rsp+0x78]  /* lpThreadId (6th arg) */
 mov [rsp+0x20],rax  /* save lpTid */
 mov qword ptr [rsp+0x28],0 /* out_handle */
 mov qword ptr [rsp+0x30],0 /* out_tid */
 mov rcx,r8          /* entry */
 mov rdx,r9          /* arg */
 lea r8,[rsp+0x28]   /* &out_handle */
 lea r9,[rsp+0x30]   /* &out_tid */
 mov eax,88          /* CREATE_USER_THREAD */
 call p18_syscall
 test rax,rax
 js ct_fail
 mov r10,[rsp+0x20]
 test r10,r10
 jz ct_no_tid
 mov r11d,[rsp+0x30]
 mov [r10],r11d
ct_no_tid:
 mov rax,[rsp+0x28]
 add rsp,0x48
 ret
ct_fail:
 add rsp,0x48
 jmp p18_err_ret0
ct_invalid:
 mov eax,-22
 jmp p18_err_ret0

/* --------------------------------------------------------------------------
 * 0x100: _beginthreadex(sec, stack_size, start_addr, arglist, initflag, thrdaddr)
 * Returns uintptr_t HANDLE (0 on failure, sets errno).
 * Rejects nonzero initflag (CREATE_SUSPENDED handled via separate path if needed).
 * -------------------------------------------------------------------------- */
.org 0x130
p18_beginthreadex:
 test r8,r8
 jz btx_invalid
 mov eax,[rsp+0x28]  /* initflag (5th arg) */
 test eax,eax
 jnz btx_invalid
 sub rsp,0x48
 mov rax,[rsp+0x78]  /* thrdaddr (6th arg) */
 mov [rsp+0x20],rax
 mov qword ptr [rsp+0x28],0
 mov qword ptr [rsp+0x30],0
 mov rcx,r8
 mov rdx,r9
 lea r8,[rsp+0x28]
 lea r9,[rsp+0x30]
 mov eax,88          /* CREATE_USER_THREAD */
 call p18_syscall
 test rax,rax
 js btx_fail
 mov r10,[rsp+0x20]
 test r10,r10
 jz btx_no_tid
 mov r11d,[rsp+0x30]
 mov [r10],r11d
btx_no_tid:
 mov rax,[rsp+0x28]
 add rsp,0x48
 ret
btx_fail:
 neg eax
 mov [rip+state],eax
 add rsp,0x48
 xor eax,eax
 ret
btx_invalid:
 mov dword ptr [rip+state],22 /* EINVAL */
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x170: ExitThread(DWORD dwExitCode)
 * 0x188: _endthreadex(unsigned retval)
 * -------------------------------------------------------------------------- */
.org 0x200
p18_exit_thread:
 mov ecx,ecx
 mov eax,89          /* EXIT_USER_THREAD */
 sub rsp,0x28
 call p18_syscall
 add rsp,0x28
 ret

.org 0x220
p18_endthreadex:
 jmp p18_exit_thread

/* --------------------------------------------------------------------------
 * 0x1A0: GetExitCodeThread(HANDLE hThread, LPDWORD lpExitCode) -> BOOL
 * -------------------------------------------------------------------------- */
.org 0x230
p18_get_exit_code_thread:
 test rdx,rdx
 jz gect_invalid
 sub rsp,0x28
 mov ecx,ecx
 mov eax,90          /* GET_EXIT_CODE_THREAD */
 call p18_syscall
 test rax,rax
 js gect_fail
 mov eax,1
 add rsp,0x28
 ret
gect_fail:
 add rsp,0x28
 jmp p18_err_ret0
gect_invalid:
 mov eax,-22
 jmp p18_err_ret0

/* --------------------------------------------------------------------------
 * 0x1E0: SuspendThread(HANDLE hThread) -> DWORD prev_count or (DWORD)-1
 * -------------------------------------------------------------------------- */
.org 0x270
p18_suspend_thread:
 sub rsp,0x38
 mov ecx,ecx
 lea rdx,[rsp+0x20]
 mov dword ptr [rsp+0x20],0
 mov eax,91          /* SUSPEND_THREAD */
 call p18_syscall
 test rax,rax
 js sr_fail
 mov eax,[rsp+0x20]
 add rsp,0x38
 ret
sr_fail:
 call p18_err_ret0
 mov eax,-1
 add rsp,0x38
 ret

/* --------------------------------------------------------------------------
 * 0x220: ResumeThread(HANDLE hThread) -> DWORD prev_count or (DWORD)-1
 * -------------------------------------------------------------------------- */
.org 0x2b0
p18_resume_thread:
 sub rsp,0x38
 mov ecx,ecx
 lea rdx,[rsp+0x20]
 mov dword ptr [rsp+0x20],0
 mov eax,92          /* RESUME_THREAD */
 call p18_syscall
 test rax,rax
 js sr_fail
 mov eax,[rsp+0x20]
 add rsp,0x38
 ret

/* --------------------------------------------------------------------------
 * 0x250: SetThreadPriority(HANDLE hThread, int nPriority) -> BOOL
 * -------------------------------------------------------------------------- */
.org 0x2f0
p18_set_thread_priority:
 sub rsp,0x28
 mov ecx,ecx
 movsxd rdx,edx
 mov eax,93          /* SET_THREAD_PRIORITY */
 call p18_syscall
 test rax,rax
 js stp_fail
 mov eax,1
 add rsp,0x28
 ret
stp_fail:
 add rsp,0x28
 jmp p18_err_ret0

/* --------------------------------------------------------------------------
 * 0x280: GetThreadContext(HANDLE hThread, LPCONTEXT lpContext) -> BOOL
 * -------------------------------------------------------------------------- */
.org 0x330
p18_get_thread_context:
 test rdx,rdx
 jz ctx_invalid
 sub rsp,0x28
 mov ecx,ecx
 mov eax,94          /* GET_THREAD_CONTEXT */
 call p18_syscall
 test rax,rax
 js ctx_fail
 mov eax,1
 add rsp,0x28
 ret
ctx_fail:
 add rsp,0x28
 jmp p18_err_ret0
ctx_invalid:
 mov eax,-22
 jmp p18_err_ret0

/* --------------------------------------------------------------------------
 * 0x2C0: SetThreadContext(HANDLE hThread, const CONTEXT* lpContext) -> BOOL
 * -------------------------------------------------------------------------- */
.org 0x370
p18_set_thread_context:
 test rdx,rdx
 jz ctx_invalid
 sub rsp,0x28
 mov ecx,ecx
 mov eax,95          /* SET_THREAD_CONTEXT */
 call p18_syscall
 test rax,rax
 js ctx_fail
 mov eax,1
 add rsp,0x28
 ret

/* --------------------------------------------------------------------------
 * 0x2F0: _lock(int locknum) / 0x310: _unlock(int locknum)
 * -------------------------------------------------------------------------- */
.org 0x3b0
p18_lock:
 sub rsp,0x28
 movsxd rcx,ecx
 mov eax,96          /* CRT_LOCK */
 call p18_syscall
 add rsp,0x28
 ret

.org 0x3d0
p18_unlock:
 sub rsp,0x28
 movsxd rcx,ecx
 mov eax,97          /* CRT_UNLOCK */
 call p18_syscall
 add rsp,0x28
 ret

/* --------------------------------------------------------------------------
 * 0x330: RtlCaptureContext(PCONTEXT ContextRecord)
 * Pure ring-3 capture of caller's Win64 register state into 1232-byte CONTEXT.
 * -------------------------------------------------------------------------- */
.org 0x3f0
p18_rtl_capture_context:
 test rcx,rcx
 jz rcc_ret
 mov dword ptr [rcx+0x30],0x00100003 /* CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER */
 stmxcsr [rcx+0x34]
 mov word ptr [rcx+0x38],0x33        /* user CS (matches canonical ring-3 layout) */
 mov word ptr [rcx+0x42],0x2b        /* user SS */
 pushfq
 pop rax
 mov [rcx+0x44],eax
 mov [rcx+0x78],rax                  /* placeholder replaced below */
 mov [rcx+0x80],rcx
 mov [rcx+0x88],rdx
 mov [rcx+0x90],rbx
 lea rax,[rsp+8]                     /* caller RSP prior to CALL */
 mov [rcx+0x98],rax
 mov [rcx+0xa0],rbp
 mov [rcx+0xa8],rsi
 mov [rcx+0xb0],rdi
 mov [rcx+0xb8],r8
 mov [rcx+0xc0],r9
 mov [rcx+0xc8],r10
 mov [rcx+0xd0],r11
 mov [rcx+0xd8],r12
 mov [rcx+0xe0],r13
 mov [rcx+0xe8],r14
 mov [rcx+0xf0],r15
 mov rax,[rsp]                       /* caller RIP */
 mov [rcx+0xf8],rax
 mov qword ptr [rcx+0x78],0          /* Rax = 0 */
rcc_ret:
 ret

/* --------------------------------------------------------------------------
 * 0x3C0: RtlLookupFunctionEntry(ControlPc, ImageBase, HistoryTable) -> PRUNTIME_FUNCTION
 * Uses caller-supplied stack scratch? No! Must return a stable pointer, so we
 * write into peb_page+0x900 (process-local RW runtime scratch) and return it.
 * -------------------------------------------------------------------------- */
.org 0x4c0
p18_rtl_lookup_fe:
 test rdx,rdx
 jz rlfe_fail
 sub rsp,0x38
 lea r8,[rip+peb_page+0x900] /* out RuntimeFunction64 */
 mov eax,98          /* RTL_LOOKUP_FUNCTION_ENTRY */
 call p18_syscall
 test rax,rax
 js rlfe_none
 lea rax,[rip+peb_page+0x900]
 add rsp,0x38
 ret
rlfe_none:
 xor eax,eax
 add rsp,0x38
 ret
rlfe_fail:
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x410: RtlAddFunctionTable(FunctionTable, EntryCount, BaseAddress) -> BOOLEAN
 * -------------------------------------------------------------------------- */
.org 0x510
p18_rtl_add_ft:
 test rcx,rcx
 jz raft_fail
 test edx,edx
 jz raft_fail
 sub rsp,0x28
 mov edx,edx
 mov eax,101         /* RTL_ADD_FUNCTION_TABLE */
 call p18_syscall
 test rax,rax
 js raft_fail2
 mov eax,1
 add rsp,0x28
 ret
raft_fail2:
 add rsp,0x28
raft_fail:
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x450: RtlVirtualUnwind(HandlerType, ImageBase, ControlPc, FunctionEntry,
 *                         ContextRecord, HandlerData, EstablisherFrame, ContextPointers)
 * Syscall 100 takes:
 *   RCX = handler_type
 *   RDX = image_base
 *   R8  = control_pc
 *   R9  = &bundle { entry, ctx, out[3] }
 * Returns language handler VA (or NULL on failure / no handler).
 * -------------------------------------------------------------------------- */
.org 0x550
p18_rtl_virtual_unwind:
 push rbx
 push rsi
 push rdi
 sub rsp,0x50
 mov rsi,[rsp+0x90]  /* ContextRecord (5th arg) */
 mov rdi,[rsp+0x98]  /* HandlerData*  (6th arg) */
 mov rbx,[rsp+0xa0]  /* EstablisherFrame* (7th arg) */
 test r9,r9
 jz rvu_fail
 test rsi,rsi
 jz rvu_fail
 mov [rsp+0x20],r9   /* entry ptr */
 mov [rsp+0x28],rsi  /* ctx ptr */
 mov qword ptr [rsp+0x30],0 /* out[0] = handler */
 mov qword ptr [rsp+0x38],0 /* out[1] = handler_data */
 mov qword ptr [rsp+0x40],0 /* out[2] = establisher_frame */
 lea r9,[rsp+0x20]
 mov eax,100         /* RTL_VIRTUAL_UNWIND */
 call p18_syscall
 test rax,rax
 js rvu_fail
 test rdi,rdi
 jz rvu_no_hd
 mov r10,[rsp+0x38]
 mov [rdi],r10
rvu_no_hd:
 test rbx,rbx
 jz rvu_no_ef
 mov r10,[rsp+0x40]
 mov [rbx],r10
rvu_no_ef:
 mov rax,[rsp+0x30]  /* handler VA */
 add rsp,0x50
 pop rdi
 pop rsi
 pop rbx
 ret
rvu_fail:
 xor eax,eax
 add rsp,0x50
 pop rdi
 pop rsi
 pop rbx
 ret

/* --------------------------------------------------------------------------
 * 0x4E0: SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER filter)
 * Returns previous filter.
 * -------------------------------------------------------------------------- */
.org 0x5f0
p18_set_uef:
 mov rax,[rip+uef_slot]
 mov [rip+uef_slot],rcx
 ret

/* --------------------------------------------------------------------------
 * 0x500: UnhandledExceptionFilter(EXCEPTION_POINTERS* info)
 * Calls registered filter in ring 3 (if non-null), otherwise returns
 * EXCEPTION_EXECUTE_HANDLER (1).
 * -------------------------------------------------------------------------- */
.org 0x610
p18_uef:
 mov rax,[rip+uef_slot]
 test rax,rax
 jz uef_default
 jmp rax
uef_default:
 mov eax,1
 ret

/* --------------------------------------------------------------------------
 * 0x520: __C_specific_handler(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)
 * Implements Windows x64 SCOPE_TABLE dispatch in ring 3.
 * -------------------------------------------------------------------------- */
.org 0x630
p18_c_specific_handler:
 push rbx
 push rsi
 push rdi
 push r12
 push r13
 push r14
 push r15
 sub rsp,0x30
 mov r12,rcx         /* ExceptionRecord */
 mov r13,rdx         /* EstablisherFrame */
 mov r14,r8          /* ContextRecord */
 mov r15,r9          /* DispatcherContext */
 mov rsi,[r15+0x38]  /* HandlerData -> SCOPE_TABLE { uint32 Count; ScopeRecord[Count]; } */
 test rsi,rsi
 jz csh_search
 mov ebx,[rsi]       /* Count */
 cmp ebx,256
 ja csh_search       /* bound scope entries */
 mov edi,[r15+0x48]  /* ScopeIndex */
 mov r10,[r15+0x00]  /* ControlPc */
 sub r10,[r15+0x08]  /* ControlRva = ControlPc - ImageBase */
 mov [rsp+0x20],r10  /* save ControlRva */
 mov eax,[r12+0x04]  /* ExceptionFlags */
 test eax,0x66       /* EXCEPTION_UNWIND = 0x2|0x4|0x20|0x40 */
 jnz csh_unwind
csh_exc_loop:
 cmp edi,ebx
 jae csh_search
 mov r11d,edi
 shl r11d,4
 lea r11,[rsi+4+r11] /* &ScopeRecord[edi] */
 mov r10,[rsp+0x20]
 cmp r10d,[r11+0]    /* ControlRva < BeginAddress */
 jb csh_exc_next
 cmp r10d,[r11+4]    /* ControlRva >= EndAddress */
 jae csh_exc_next
 mov eax,[r11+12]    /* JumpTarget */
 test eax,eax
 jz csh_exc_next     /* __finally entry ignored during search pass */
 mov eax,[r11+8]     /* HandlerAddress */
 cmp eax,1
 je csh_take_handler /* EXCEPTION_EXECUTE_HANDLER constant filter */
 /* Call filter(EXCEPTION_POINTERS*, EstablisherFrame) in ring 3 */
 add rax,[r15+0x08]
 push r14
 push r12
 mov rcx,rsp
 mov rdx,r13
 sub rsp,0x20
 call rax
 add rsp,0x30
 test eax,eax
 jz csh_exc_next
 js csh_cont_exec
csh_take_handler:
 mov r11d,edi
 shl r11d,4
 lea r11,[rsi+4+r11]
 mov eax,[r11+12]    /* JumpTarget RVA */
 add rax,[r15+0x08]  /* TargetIp */
 mov [r15+0x20],rax  /* DispatcherContext->TargetIp */
 inc edi
 mov [r15+0x48],edi  /* ScopeIndex */
 mov rcx,r13
 mov rdx,rax
 mov r8,r12
 mov r9d,[r12+0x00]
 sub rsp,0x30
 mov [rsp+0x20],r14
 mov qword ptr [rsp+0x28],0
 call p18_rtl_unwind_ex
 add rsp,0x30
 jmp csh_search
csh_exc_next:
 inc edi
 jmp csh_exc_loop
csh_cont_exec:
 xor eax,eax         /* ExceptionContinueExecution */
 jmp csh_done
csh_unwind:
 mov r10,[r15+0x20]  /* TargetIp */
 sub r10,[r15+0x08]  /* TargetRva */
 mov [rsp+0x28],r10
csh_unw_loop:
 cmp edi,ebx
 jae csh_search
 mov r11d,edi
 shl r11d,4
 lea r11,[rsi+4+r11]
 mov r10,[rsp+0x20]
 cmp r10d,[r11+0]
 jb csh_unw_next
 cmp r10d,[r11+4]
 jae csh_unw_next
 cmp dword ptr [r11+12],0 /* JumpTarget == 0 means __finally */
 jne csh_unw_next
 /* Skip __finally if TargetRva is still inside the same protected block. */
 mov r10,[rsp+0x28]
 cmp r10d,[r11+0]
 jb csh_run_finally
 cmp r10d,[r11+4]
 jb csh_unw_next
csh_run_finally:
 mov eax,[r11+8]
 add rax,[r15+0x08]
 mov ecx,1           /* AbnormalTermination = TRUE */
 mov rdx,r13         /* EstablisherFrame */
 sub rsp,0x20
 call rax
 add rsp,0x20
csh_unw_next:
 inc edi
 jmp csh_unw_loop
csh_search:
 mov eax,1           /* ExceptionContinueSearch */
csh_done:
 add rsp,0x30
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret

/* --------------------------------------------------------------------------
 * 0x670: _setjmp(buf, frame) -> 0
 * Saves verified Win64 _JUMP_BUFFER (256 bytes, 16-byte aligned).
 * -------------------------------------------------------------------------- */
.org 0x7e0
p18_setjmp:
 mov [rcx+0x00],rdx  /* Frame */
 mov [rcx+0x08],rbx
 lea rax,[rsp+8]     /* caller RSP */
 mov [rcx+0x10],rax
 mov [rcx+0x18],rbp
 mov [rcx+0x20],rsi
 mov [rcx+0x28],rdi
 mov [rcx+0x30],r12
 mov [rcx+0x38],r13
 mov [rcx+0x40],r14
 mov [rcx+0x48],r15
 mov rax,[rsp]       /* caller RIP */
 mov [rcx+0x50],rax
 stmxcsr [rcx+0x58]
 fnstcw  [rcx+0x5c]
 movups [rcx+0x60],xmm6
 movups [rcx+0x70],xmm7
 movups [rcx+0x80],xmm8
 movups [rcx+0x90],xmm9
 movups [rcx+0xa0],xmm10
 movups [rcx+0xb0],xmm11
 movups [rcx+0xc0],xmm12
 movups [rcx+0xd0],xmm13
 movups [rcx+0xe0],xmm14
 movups [rcx+0xf0],xmm15
 xor eax,eax
 ret

/* --------------------------------------------------------------------------
 * 0x700: longjmp(buf, val) -> does not return (returns val ? val : 1)
 * -------------------------------------------------------------------------- */
.org 0x8a0
p18_longjmp:
 mov eax,edx
 test eax,eax
 jnz lj_nonzero
 mov eax,1
lj_nonzero:
 mov rbx,[rcx+0x08]
 mov rsp,[rcx+0x10]
 mov rbp,[rcx+0x18]
 mov rsi,[rcx+0x20]
 mov rdi,[rcx+0x28]
 mov r12,[rcx+0x30]
 mov r13,[rcx+0x38]
 mov r14,[rcx+0x40]
 mov r15,[rcx+0x48]
 ldmxcsr [rcx+0x58]
 fldcw   [rcx+0x5c]
 movups xmm6,[rcx+0x60]
 movups xmm7,[rcx+0x70]
 movups xmm8,[rcx+0x80]
 movups xmm9,[rcx+0x90]
 movups xmm10,[rcx+0xa0]
 movups xmm11,[rcx+0xb0]
 movups xmm12,[rcx+0xc0]
 movups xmm13,[rcx+0xd0]
 movups xmm14,[rcx+0xe0]
 movups xmm15,[rcx+0xf0]
 jmp qword ptr [rcx+0x50]

/* --------------------------------------------------------------------------
 * 0x790: signal(int sig, void (*func)(int)) -> prev handler or SIG_ERR (-1)
 * Supports SIGINT(2), SIGILL(4), SIGFPE(8), SIGSEGV(11), SIGTERM(15), SIGABRT(22).
 * -------------------------------------------------------------------------- */
.org 0x960
p18_signal:
 cmp ecx,2
 je sig_ok
 cmp ecx,4
 je sig_ok
 cmp ecx,8
 je sig_ok
 cmp ecx,11
 je sig_ok
 cmp ecx,15
 je sig_ok
 cmp ecx,22
 je sig_ok
 mov dword ptr [rip+state],22 /* EINVAL */
 mov rax,-1                   /* SIG_ERR */
 ret
sig_ok:
 lea r8,[rip+sig_table]
 movsxd r9,ecx
 mov rax,[r8+r9*8]
 mov [r8+r9*8],rdx
 ret

/* --------------------------------------------------------------------------
 * 0x7E0: RtlUnwindEx(TargetFrame, TargetIp, ExceptionRecord, ReturnValue,
 *                    ContextRecord, HistoryTable)
 * Unwinds frames in ring 3 using RtlLookupFunctionEntry + RtlVirtualUnwind,
 * calling unwind language handlers (EXCEPTION_UNWINDING) in ring 3, then
 * restores the target Context64 with Rax = ReturnValue and jumps to TargetIp.
 * -------------------------------------------------------------------------- */
.org 0x9b0
p18_rtl_unwind_ex:
 push rbx
 push rsi
 push rdi
 push r12
 push r13
 push r14
 push r15
 sub rsp,0x80
 mov r12,rcx         /* TargetFrame */
 mov r13,rdx         /* TargetIp */
 mov r14,r8          /* ExceptionRecord */
 mov r15,r9          /* ReturnValue */
 mov rbx,[rsp+0xe0]  /* ContextRecord (5th arg) */
 test r14,r14
 jz uwx_no_rec
 or dword ptr [r14+4],0x2
uwx_no_rec:
 mov esi,32
uwx_loop:
 test esi,esi
 jz uwx_restore
 dec esi
 mov rcx,[rbx+0xf8]  /* ControlPc = ctx->Rip */
 lea rdx,[rsp+0x20]  /* &image_base */
 xor r8d,r8d
 call p18_rtl_lookup_fe
 test rax,rax
 jz uwx_restore
 mov rdi,rax         /* rf */
 mov ecx,2           /* UNW_HANDLER_UNWIND */
 mov rdx,[rsp+0x20]  /* image_base */
 mov r8,[rbx+0xf8]   /* control_pc */
 mov r9,rdi          /* function_entry */
 sub rsp,0x40
 mov [rsp+0x20],rbx  /* arg5: ContextRecord */
 lea rax,[rsp+0x70]  /* arg6: &handler_data ([old_rsp+0x30]) */
 mov [rsp+0x28],rax
 lea rax,[rsp+0x80]  /* arg7: &establisher_frame ([old_rsp+0x40]) */
 mov [rsp+0x30],rax
 mov qword ptr [rsp+0x38],0
 call p18_rtl_virtual_unwind
 add rsp,0x40
 test rax,rax
 jz uwx_check_target
 /* Build DISPATCHER_CONTEXT (80 bytes) safely in fresh aligned stack frame. */
 mov rcx,r14
 mov rdx,[rsp+0x40]  /* establisher_frame */
 mov r8,rbx          /* ContextRecord */
 sub rsp,0x80
 mov r9,rsp
 mov r10,[rsp+0x80+0x20]
 mov qword ptr [r9+0x00],0
 mov [r9+0x08],r10
 mov [r9+0x10],rdi
 mov [r9+0x18],rdx
 mov [r9+0x20],r13
 mov [r9+0x28],rbx
 mov [r9+0x30],rax
 mov r10,[rsp+0x80+0x30]
 mov [r9+0x38],r10
 mov qword ptr [r9+0x40],0
 mov qword ptr [r9+0x48],0
 call rax
 add rsp,0x80
uwx_check_target:
 test r12,r12
 jz uwx_loop
 cmp [rsp+0x40],r12
 je uwx_restore
 jmp uwx_loop
uwx_restore:
 test r13,r13
 jz uwx_keep_rip
 mov [rbx+0xf8],r13
uwx_keep_rip:
 mov [rbx+0x78],r15
 mov rcx,rbx
 mov rdx,r15
 jmp p18_restore_ctx_jmp

/* --------------------------------------------------------------------------
 * 0x920: RaiseException(dwExceptionCode, dwExceptionFlags, nNumberOfArguments, lpArguments)
 * -------------------------------------------------------------------------- */
.org 0xb20
p18_raise_exception:
 push rbp
 mov rbp,rsp
 push rbx
 push rsi
 push rdi
 push r12
 push r13
 push r14
 push r15
 sub rsp,0x5a0
 and rsp,-16
 lea r12,[rsp+0x4e0] /* EXCEPTION_RECORD (152 bytes) */
 mov [r12+0x00],ecx
 mov [r12+0x04],edx
 mov qword ptr [r12+0x08],0
 mov rax,[rbp+8]     /* exact caller return address */
 mov [r12+0x10],rax
 cmp r8d,15
 jbe re_nargs_ok
 mov r8d,15
re_nargs_ok:
 test r9,r9
 jnz re_copy_args
 xor r8d,r8d
re_copy_args:
 mov [r12+0x18],r8d
 mov dword ptr [r12+0x1c],0
 xor edi,edi
re_arg_loop:
 cmp edi,r8d
 jae re_args_done
 mov rax,[r9+rdi*8]
 mov [r12+0x20+rdi*8],rax
 inc edi
 jmp re_arg_loop
re_args_done:
 mov rcx,rsp
 call p18_rtl_capture_context
 mov r13,rsp         /* ContextRecord (1232 bytes at [rsp+0x00..0x4CF]) */
 mov rax,[rbp+8]     /* caller return address (frame where RaiseException was called) */
 mov [r13+0xf8],rax  /* Rip = caller Rip */
 lea rax,[rbp+16]    /* caller Rsp before call RaiseException */
 mov [r13+0x98],rax  /* Rsp = caller Rsp */
 mov r14,16
re_walk:
 test r14,r14
 jz re_unhandled
 dec r14
 mov rcx,[r13+0xf8]
 mov [rsp+0x598],rcx /* preserve current frame's ControlPc before unwind */
 lea rdx,[rsp+0x580] /* &image_base */
 xor r8d,r8d
 call p18_rtl_lookup_fe
 test rax,rax
 jz re_unhandled
 mov r15,rax
 mov ecx,1           /* UNW_HANDLER_EXCEPTION */
 mov rdx,[rsp+0x580]
 mov r8,[rsp+0x598]  /* current frame's ControlPc */
 mov r9,r15
 sub rsp,0x40
 mov [rsp+0x20],r13
 lea rax,[rsp+0x5c8] /* [old_rsp+0x588] &handler_data */
 mov [rsp+0x28],rax
 lea rax,[rsp+0x5d0] /* [old_rsp+0x590] &establisher_frame */
 mov [rsp+0x30],rax
 mov qword ptr [rsp+0x38],0
 call p18_rtl_virtual_unwind
 add rsp,0x40
 test rax,rax
 jz re_walk
 sub rsp,0x80        /* DISPATCHER_CONTEXT(80) + shadow(32) + pad */
 mov r9,rsp
 mov r10,[rsp+0x80+0x598] /* original frame ControlPc */
 mov [r9+0x00],r10
 mov r10,[rsp+0x80+0x580]
 mov [r9+0x08],r10
 mov [r9+0x10],r15
 mov r10,[rsp+0x80+0x590]
 mov [r9+0x18],r10
 mov qword ptr [r9+0x20],0
 mov [r9+0x28],r13
 mov [r9+0x30],rax
 mov r10,[rsp+0x80+0x588]
 mov [r9+0x38],r10
 mov qword ptr [r9+0x40],0
 mov qword ptr [r9+0x48],0
 mov rcx,r12
 mov rdx,[rsp+0x80+0x590]
 mov r8,r13
 sub rsp,0x20
 call rax
 add rsp,0xa0
 test eax,eax
 jz re_resume
 jmp re_walk
re_unhandled:
 sub rsp,0x30
 mov [rsp+0x20],r12
 mov [rsp+0x28],r13
 lea rcx,[rsp+0x20]
 call p18_uef
 add rsp,0x30
 mov ecx,[r12+0x00]
 call p18_call_exit
 jmp re_spin
re_resume:
 mov rcx,r13
 mov rdx,[r13+0x78]
 jmp p18_restore_ctx_jmp
re_spin:
 jmp re_spin

/* --------------------------------------------------------------------------
 * 0xAB0: restore_ctx_jmp(const Context64* ctx, uint64_t rax_value)
 * Restores GP regs, RSP, and jumps to RIP in ring 3.
 * -------------------------------------------------------------------------- */
.org 0xd40
p18_restore_ctx_jmp:
 mov rax,rdx
 mov rbx,[rcx+0x90]
 mov rbp,[rcx+0xa0]
 mov rsi,[rcx+0xa8]
 mov rdi,[rcx+0xb0]
 mov r8, [rcx+0xb8]
 mov r9, [rcx+0xc0]
 mov r10,[rcx+0xc8]
 mov r11,[rcx+0xd0]
 mov r12,[rcx+0xd8]
 mov r13,[rcx+0xe0]
 mov r14,[rcx+0xe8]
 mov r15,[rcx+0xf0]
 mov rdx,[rcx+0x88]
 mov rsp,[rcx+0x98]
 push qword ptr [rcx+0xf8] /* Rip */
 mov rcx,[rcx+0x80]
 ret

/* Explicit zero-pad to exact 4096 bytes so ELF64 and COFF64 match. */
.org 0xffc
.long 0
