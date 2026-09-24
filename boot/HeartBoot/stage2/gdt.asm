align 8
gdt32_start:
 dq 0
 dq 0x00CF9A000000FFFF
 dq 0x00CF92000000FFFF
gdt32_end:
gdt32_descriptor:
 dw gdt32_end-gdt32_start-1
 dd gdt32_start
align 8
gdt64_start:
 dq 0
 dq 0x00AF9A000000FFFF
 dq 0x00CF92000000FFFF
gdt64_end:
gdt64_descriptor:
 dw gdt64_end-gdt64_start-1
 dd gdt64_start
