ENTRY(_start)
SECTIONS
{
    /* Keep the UEFI image above the low-memory area reserved by firmware. */
    . = 0x100000;
    .text : ALIGN(16) { *(.text*) }
    .rodata : ALIGN(16) { *(.rodata*) }
    .data : ALIGN(16) { *(.data*) }
    .bss : ALIGN(16) { *(COMMON) *(.bss*) }
    /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }
}
