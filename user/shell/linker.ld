ENTRY(_start)
SECTIONS
{
    . = 0x4000000000;
    .text : ALIGN(16) { KEEP(*(.text.entry)) *(.text*) }
    .rodata : ALIGN(16) { *(.rodata*) }
    .data : ALIGN(16) { *(.data*) *(.got*) }
    .bss : ALIGN(16) { *(.bss*) *(COMMON) }
    /* Keep the flattened embedded image sized through the zero-fill region. */
    .user_image_end : ALIGN(16) { BYTE(0) }
    /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }
}
