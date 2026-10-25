BITS 64

global heartos_enter_user_mode_test
global heartos_user_mode_test_returned

section .text

extern heartos_user_mode_test_kernel_rsp

heartos_enter_user_mode_test:
    ; Keep the caller's kernel stack so the DPL3 test gate can return here.
    mov [rel heartos_user_mode_test_kernel_rsp], rsp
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
    ret

section .bss
align 8
heartos_user_mode_test_kernel_rsp:
    resq 1
