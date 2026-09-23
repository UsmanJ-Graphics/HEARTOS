BITS 64

global _start
extern kmain

section .text

_start:
    cli
    mov rsp, 0x1F0000
    mov rbp, rsp

    call kmain

.hang:
    hlt
    jmp .hang
