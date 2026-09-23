; ============================================================
; Protected Mode -> Long Mode
; ============================================================

BITS 16

protected_mode_entry:
    BITS 32

    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    call setup_paging

    ; PAE
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax

    ; CR3 = PML4
    mov eax, 0x2000
    mov cr3, eax

    ; IA32_EFER.LME = 1
    mov ecx, 0xC0000080
    rdmsr
    or eax, 1 << 8
    wrmsr

    ; Enable paging + keep protected mode enabled.
    mov eax, cr0
    or eax, (1 << 31) | 1
    mov cr0, eax

    lgdt [gdt64_descriptor]

    ; Far jump reloads CS and enters 64-bit code segment.
    jmp 0x08:long_mode_entry


BITS 64

long_mode_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax

    mov rsp, 0x1F0000
    mov rbp, rsp

    ; VGA text buffer is identity-mapped at 0xB8000.
    mov rdi, 0xB8000
    mov rsi, long_mode_msg
    mov ah, 0x0F

.print:
    lodsb
    test al, al
    jz .done
    mov [rdi], al
    mov [rdi+1], ah
    add rdi, 2
    jmp .print

.done:
    ; Kernel entry is physically 0x10000.
    mov rax, 0x10000
    jmp rax

align 8
long_mode_msg db 'HeartOS Long Mode online. Starting HeartKernel...', 0
