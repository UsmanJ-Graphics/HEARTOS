BITS 64

extern exception_dispatch
extern irq_dispatch
extern heartos_syscall_dispatch
extern heartos_user_mode_returned
extern msi_dispatch
global isr_stub_table
global isr_255
global irq_stub_table
global user_syscall_interrupt_stub
global isr_msi_ahci
global lapic_spurious_stub

section .text

%macro ISR_NO_ERROR 1
global isr_%1
isr_%1:
    push qword 0
    push qword %1
    jmp near isr_common
%endmacro

%macro ISR_ERROR 1
global isr_%1
isr_%1:
    ; The CPU already pushed the error code for this exception.
    push qword %1
    jmp near isr_common
%endmacro

ISR_NO_ERROR 0
ISR_NO_ERROR 1
ISR_NO_ERROR 2
ISR_NO_ERROR 3
ISR_NO_ERROR 4
ISR_NO_ERROR 5
ISR_NO_ERROR 6
ISR_NO_ERROR 7
ISR_ERROR    8
ISR_NO_ERROR 9
ISR_ERROR    10
ISR_ERROR    11
ISR_ERROR    12
ISR_ERROR    13
ISR_ERROR    14
ISR_NO_ERROR 15
ISR_NO_ERROR 16
ISR_ERROR    17
ISR_NO_ERROR 18
ISR_NO_ERROR 19
ISR_NO_ERROR 20
ISR_ERROR    21
ISR_NO_ERROR 22
ISR_NO_ERROR 23
ISR_NO_ERROR 24
ISR_NO_ERROR 25
ISR_NO_ERROR 26
ISR_NO_ERROR 27
ISR_NO_ERROR 28
ISR_ERROR    29
ISR_ERROR    30
ISR_NO_ERROR 31

; Dedicated DPL3 software-interrupt path for user syscalls.
user_syscall_interrupt_stub:
    push qword 0
    push qword 128
    jmp near user_syscall_common

; Used for vectors without a dedicated handler, including unexpected IRQs.
ISR_NO_ERROR 255

%macro IRQ_NO_ERROR 1
global irq_%1
irq_%1:
    push qword 0
    push qword (32 + %1)
    jmp near irq_common
%endmacro

IRQ_NO_ERROR 0
IRQ_NO_ERROR 1
IRQ_NO_ERROR 2
IRQ_NO_ERROR 3
IRQ_NO_ERROR 4
IRQ_NO_ERROR 5
IRQ_NO_ERROR 6
IRQ_NO_ERROR 7
IRQ_NO_ERROR 8
IRQ_NO_ERROR 9
IRQ_NO_ERROR 10
IRQ_NO_ERROR 11
IRQ_NO_ERROR 12
IRQ_NO_ERROR 13
IRQ_NO_ERROR 14
IRQ_NO_ERROR 15

; Dedicated local-APIC vectors. They are NOT PIC interrupts: the handler
; issues a LAPIC EOI (in msi_dispatch) and must never touch the 8259 PICs.
; 0x50 must match Interrupts::AHCI_MSI_VECTOR in interrupts.cpp.
isr_msi_ahci:
    push qword 0
    push qword 0x50
    jmp near msi_common

; A spurious LAPIC interrupt is returned from without an EOI, as the
; architecture requires. It touches no registers. 0xEF is the vector
; programmed into the LAPIC spurious-interrupt vector register.
lapic_spurious_stub:
    iretq

irq_common:
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    ; Preserve the saved-register stack while aligning the C call stack.
    mov r12, rsp
    lea rdi, [rsp + 15 * 8]
    and rsp, -16
    call irq_dispatch
    mov rsp, r12

    test al, al
    jnz .irq_user_exit

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

.irq_user_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    jmp near heartos_user_mode_returned

; Same saved-register layout and frame pointer as irq_common, but the C++
; side returns nothing and execution always resumes at the interrupted code.
msi_common:
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov r12, rsp
    lea rdi, [rsp + 15 * 8]
    and rsp, -16
    call msi_dispatch
    mov rsp, r12

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

user_syscall_common:
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov r12, rsp
    lea rdi, [rsp + 15 * 8]
    and rsp, -16
    call heartos_syscall_dispatch
    mov rsp, r12

    test al, al
    jnz .syscall_exit

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq

.syscall_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    ; EXIT and the private test-completion call leave ring 3 here. Discard the
    ; privilege-change frame in the kernel trampoline.
    jmp near heartos_user_mode_returned

isr_common:
    cld
    push rax
    push rbx
    push rcx
    push rdx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    ; The normalized frame follows the 15 saved general-purpose registers.
    mov r12, rsp
    lea rdi, [rsp + 15 * 8]
    and rsp, -16
    call exception_dispatch
    mov rsp, r12

    ; 2 retries a resolved demand-zero page fault; 1 exits a faulted user task.
    cmp al, 2
    je .user_fault_retry
    test al, al
    jnz .user_fault_exit

.halt:
    cli
    hlt
    jmp .halt

.user_fault_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ; Drop the vector and error code (real or dummy) pushed by the stub.
    add rsp, 16
    jmp near heartos_user_mode_returned

.user_fault_retry:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ; Drop vector/error and return to the faulting ring-3 instruction.
    add rsp, 16
    iretq

section .rodata
align 8
isr_stub_table:
    dq isr_0,  isr_1,  isr_2,  isr_3,  isr_4,  isr_5,  isr_6,  isr_7
    dq isr_8,  isr_9,  isr_10, isr_11, isr_12, isr_13, isr_14, isr_15
    dq isr_16, isr_17, isr_18, isr_19, isr_20, isr_21, isr_22, isr_23
    dq isr_24, isr_25, isr_26, isr_27, isr_28, isr_29, isr_30, isr_31
align 8
irq_stub_table:
    dq irq_0,  irq_1,  irq_2,  irq_3,  irq_4,  irq_5,  irq_6,  irq_7
    dq irq_8,  irq_9,  irq_10, irq_11, irq_12, irq_13, irq_14, irq_15
