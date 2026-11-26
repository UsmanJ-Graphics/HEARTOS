BITS 64

global heartos_enter_user_mode
global heartos_user_mode_returned

section .text

extern heartos_user_mode_test_kernel_rsp

heartos_enter_user_mode:
    pushfq
    cli
    pop rax
    mov [rel heartos_user_mode_test_kernel_rflags], rax
    ; Keep the caller's kernel stack so the DPL3 exit syscall can return here.
    mov [rel heartos_user_mode_test_kernel_rsp], rsp
    mov [rel heartos_user_mode_test_kernel_rbx], rbx
    mov [rel heartos_user_mode_test_kernel_rbp], rbp
    mov [rel heartos_user_mode_test_kernel_r12], r12
    mov [rel heartos_user_mode_test_kernel_r13], r13
    mov [rel heartos_user_mode_test_kernel_r14], r14
    mov [rel heartos_user_mode_test_kernel_r15], r15
    ; Build an IRETQ frame for ring 3 (user data, RSP, RFLAGS, CS, RIP).
    push qword 0x23
    push rsi
    push qword 0x202
    push qword 0x1B
    push rdi
    iretq

heartos_user_mode_returned:
    mov rsp, [rel heartos_user_mode_test_kernel_rsp]
    mov rbx, [rel heartos_user_mode_test_kernel_rbx]
    mov rbp, [rel heartos_user_mode_test_kernel_rbp]
    mov r12, [rel heartos_user_mode_test_kernel_r12]
    mov r13, [rel heartos_user_mode_test_kernel_r13]
    mov r14, [rel heartos_user_mode_test_kernel_r14]
    mov r15, [rel heartos_user_mode_test_kernel_r15]
    ; int 0x80 enters through an interrupt gate and clears IF. Restore the
    ; caller's interrupt state; STI's interrupt shadow lets RET run first.
    test qword [rel heartos_user_mode_test_kernel_rflags], 0x200
    jz .return_with_interrupts_disabled
    sti
.return_with_interrupts_disabled:
    ret

section .bss
align 8
heartos_user_mode_test_kernel_rsp:
    resq 1
heartos_user_mode_test_kernel_rflags:
    resq 1
heartos_user_mode_test_kernel_rbx:
    resq 1
heartos_user_mode_test_kernel_rbp:
    resq 1
heartos_user_mode_test_kernel_r12:
    resq 1
heartos_user_mode_test_kernel_r13:
    resq 1
heartos_user_mode_test_kernel_r14:
    resq 1
heartos_user_mode_test_kernel_r15:
    resq 1
