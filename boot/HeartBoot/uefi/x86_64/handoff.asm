bits 64

global handoff_to_kernel

section .text

; void handoff_to_kernel(EFI_PHYSICAL_ADDRESS pml4_address,
;                         UINT64 kernel_entry,
;                         HeartOSBootInfo* boot);
;
; Standard SysV x86_64 ABI (the default on this GCC/Linux target, matching
; how loader.c calls it): rdi = pml4_address, rsi = kernel_entry,
; rdx = boot info pointer.
;
; This used to be a GCC "naked" function with an inline asm body. Every
; other critical mode/paging transition in this project (kernel_entry.asm,
; long_mode.asm) is hand-written NASM rather than relying on the compiler to
; honor `naked` perfectly for x86_64 - doing the same here removes any doubt
; about compiler-inserted prologue/epilogue bytes around this asm block.
handoff_to_kernel:
    cli
    mov cr3, rdi

    ; ---- TEMPORARY diagnostic breadcrumb --------------------------------
    ; Confirms (via -serial stdio) that the CR3 switch completed and we are
    ; about to jump into the kernel. Writes 'H' to COM1 without depending on
    ; anything but raw I/O ports. Remove this block once the handoff is
    ; confirmed working.
    push rdx
    push rsi
    mov dx, 0x3FD
.wait_thre:
    in al, dx
    test al, 0x20
    jz .wait_thre
    mov dx, 0x3F8
    mov al, 'H'
    out dx, al
    pop rsi
    pop rdx
    ; ----------------------------------------------------------------------

    mov rdi, rdx        ; kernel_entry.asm expects the boot-info pointer in rdi
    jmp rsi
