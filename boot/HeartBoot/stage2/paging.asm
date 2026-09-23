; ============================================================
; Minimal 4-level identity paging
;
; Tables:
;   PML4 @ 0x2000
;   PDPT @ 0x3000
;   PD   @ 0x4000
;
; The first Page Directory entry maps the first 2 MiB with a
; single 2-MiB huge page. This covers:
;   stage2  0x8000
;   kernel  0x10000
;   VGA     0xB8000
;   stack   0x1F0000
; ============================================================

BITS 32

setup_paging:
    ; Clear three 4 KiB tables.
    xor eax, eax
    mov edi, 0x2000
    mov ecx, 0xC00             ; 0x3000 dwords = 12 KiB
    rep stosd

    ; PML4[0] -> PDPT
    mov dword [0x2000], 0x3003

    ; PDPT[0] -> Page Directory
    mov dword [0x3000], 0x4003

    ; PD[0] -> first 2 MiB, present + writable + PS
    mov dword [0x4000], 0x00800083

    ret
