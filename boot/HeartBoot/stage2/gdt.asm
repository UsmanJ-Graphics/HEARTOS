; ============================================================
; GDT definitions used by Stage 2
; ============================================================

align 8

gdt32_start:
    dq 0x0000000000000000        ; null
    dq 0x00CF9A000000FFFF        ; 32-bit code
    dq 0x00CF92000000FFFF        ; 32-bit data
gdt32_end:

gdt32_descriptor:
    dw gdt32_end - gdt32_start - 1
    dd gdt32_start

align 8

gdt64_start:
    dq 0x0000000000000000        ; null
    dq 0x00AF9A000000FFFF        ; 64-bit code, L=1
    dq 0x00CF92000000FFFF        ; 64-bit data
gdt64_end:

gdt64_descriptor:
    dw gdt64_end - gdt64_start - 1
    dq gdt64_start
