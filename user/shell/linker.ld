ENTRY(_start)
SECTIONS
{
    . = 0x4000000000;
    .image_header : ALIGN(16)
    {
        __shell_image_start = .;
        LONG(0x534F4848) /* HHOS */
        LONG(1)
        LONG(__shell_code_start - __shell_image_start)
        LONG(__shell_code_end - __shell_image_start)
        LONG(__shell_writable_start - __shell_image_start)
        LONG(__shell_image_end - __shell_image_start)
    }
    .text : ALIGN(0x1000)
    {
        __shell_code_start = .;
        KEEP(*(.text.entry)) *(.text*)
        __shell_code_end = .;
    }
    .rodata : ALIGN(0x1000) { *(.rodata*) }
    .data : ALIGN(0x1000)
    {
        __shell_writable_start = .;
        *(.data*) *(.got*)
    }
    .bss : ALIGN(16)
    {
        *(.bss*) *(COMMON)
    }
    /* Keep the flattened embedded image sized through the zero-fill region. */
    .user_image_end : ALIGN(16)
    {
        BYTE(0)
        __shell_image_end = .;
    }
    /DISCARD/ : { *(.comment*) *(.eh_frame*) *(.note*) }
}
