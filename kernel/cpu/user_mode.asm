BITS 64

global heartos_enter_user_mode_test
global heartos_user_mode_test_returned

section .text

extern heartos_user_mode_test_kernel_rsp

heartos_enter_user_mode_test:
    ; Keep the caller's kernel stack so the DPL3 test gate can return here.
    mov [rel heartos_user_mode_test_kernel_rsp], rsp
    mov [rel heartos_user_mode_test_kernel_rbx], rbx
    mov [rel heartos_user_mode_test_kernel_rbp], rbp
    mov [rel heartos_user_mode_test_kernel_r12], r12
    mov [rel heartos_user_mode_test_kernel_r13], r13
    mov [rel heartos_user_mode_test_kernel_r14], r14
    mov [rel heartos_user_mode_test_kernel_r15], r15
    cli

    ; Build an IRETQ frame for ring 3 (user data, RSP, RFLAGS, CS, RIP).
    push qword 0x23
    push rsi
    push qword 0x02
    push qword 0x1B
    push rdi
    iretq

heartos_user_mode_test_returned:
    mov rsp, [rel heartos_user_mode_test_kernel_rsp]
    mov rbx, [rel heartos_user_mode_test_kernel_rbx]
    mov rbp, [rel heartos_user_mode_test_kernel_rbp]
    mov r12, [rel heartos_user_mode_test_kernel_r12]
    mov r13, [rel heartos_user_mode_test_kernel_r13]
    mov r14, [rel heartos_user_mode_test_kernel_r14]
    mov r15, [rel heartos_user_mode_test_kernel_r15]
    ret

section .bss
align 8
heartos_user_mode_test_kernel_rsp:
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
