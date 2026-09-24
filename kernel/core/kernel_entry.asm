BITS 64

global _start
extern kmain
extern heartos_bios_boot_info

section .text

_start:
    ; ---- TEMPORARY diagnostic breadcrumb --------------------------------
    ; Confirms (via -serial stdio) that execution actually reached the
    ; kernel's physical entry point at all. Only touches dx/al, so it's
    ; safe to run before rdi (the boot-info pointer) is examined below.
    ; Remove once the UEFI handoff is confirmed working.
    mov dx, 0x3FD
.wait_thre_entry:
    in al, dx
    test al, 0x20
    jz .wait_thre_entry
    mov dx, 0x3F8
    mov al, 'Z'
    out dx, al
    ; ----------------------------------------------------------------------

    cli
    ; Establish HeartOS-owned flat long-mode descriptors for either loader.
    lea rax, [rel gdt64]
    mov [rel gdt64_pointer + 2], rax
    lgdt [rel gdt64_pointer]
    push qword 0x08
    lea rax, [rel .gdt_ready]
    push rax
    retfq
.gdt_ready:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax

    ; Both loaders enter this shared kernel entry. UEFI supplies its own
    ; allocated stack in HeartOSBootInfo; BIOS keeps the established stack.
    test rdi, rdi
    jz .bios_stack
    mov rax, 0x4845415254424F54
    cmp [rdi], rax
    jne .bios_stack
    cmp dword [rdi + 8], 2
    jb .bios_stack
    mov rax, [rdi + 168]      ; stack_size
    test rax, rax
    jz .bios_stack
    cmp rax, 0x1000000         ; reject an implausibly large boot stack
    ja .bios_stack
    mov rsp, [rdi + 160]      ; stack_base
    test rsp, rsp
    jz .bios_stack
    add rsp, rax
    jc .bios_stack
    jmp .stack_ready
.bios_stack:
    lea rdi, [rel heartos_bios_boot_info]
    mov rsp, 0x1F0000
.stack_ready:
    and rsp, -16
    mov rbp, rsp

    call kmain

.hang:
    hlt
    jmp .hang

section .rodata
align 8
gdt64:
    dq 0
    dq 0x00AF9A000000FFFF ; 64-bit code
    dq 0x00CF92000000FFFF ; flat data
gdt64_end:

section .data
align 8
gdt64_pointer:
    dw gdt64_end - gdt64 - 1
    dq 0
