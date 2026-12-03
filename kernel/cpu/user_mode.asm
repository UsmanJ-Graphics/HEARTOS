BITS 64

global heartos_enter_user_mode
global heartos_user_mode_returned

section .text

extern heartos_user_mode_context_current

heartos_enter_user_mode:
    ; Save the kernel continuation in this thread's TCB for safe preemption.
    mov [rdx + 0], rsp
    pushfq
    cli
    pop rax
    mov [rdx + 8], rax
    mov [rdx + 16], rbx
    mov [rdx + 24], rbp
    mov [rdx + 32], r12
    mov [rdx + 40], r13
    mov [rdx + 48], r14
    mov [rdx + 56], r15
    ; Build an IRETQ frame for ring 3 (user data, RSP, RFLAGS, CS, RIP).
    push qword 0x23
    push rsi
    push qword 0x202
    push qword 0x1B
    push rdi
    ; Start every ring-3 image with clean registers. In particular, don't
    ; expose kernel pointers left in the syscall/scheduler setup registers.
    xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    xor ebp, ebp
    xor esi, esi
    xor edi, edi
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor r12d, r12d
    xor r13d, r13d
    xor r14d, r14d
    xor r15d, r15d
    iretq

heartos_user_mode_returned:
    ; Look up the current thread's continuation on its TSS kernel stack.
    and rsp, -16
    call heartos_user_mode_context_current
    mov rdx, rax
    test rdx, rdx
    jz .halt
    mov rsp, [rdx + 0]
    mov rbx, [rdx + 16]
    mov rbp, [rdx + 24]
    mov r12, [rdx + 32]
    mov r13, [rdx + 40]
    mov r14, [rdx + 48]
    mov r15, [rdx + 56]
    ; int 0x80 enters through an interrupt gate and clears IF. Restore the
    ; caller's interrupt state; STI's interrupt shadow lets RET run first.
    test qword [rdx + 8], 0x200
    jz .return_with_interrupts_disabled
    sti
.return_with_interrupts_disabled:
    ret
.halt:
    cli
    hlt
    jmp .halt
