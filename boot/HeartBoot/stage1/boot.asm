; ============================================================
; HeartBoot Stage 1 - robust BIOS disk loader
; Loaded by BIOS at physical 0x7C00.
;
; Features:
;   * Initializes DS/ES/SS before using our variables.
;   * Preserves BIOS boot drive DL.
;   * Detects INT 13h Extensions (EDD).
;   * Uses EDD/LBA when available.
;   * Falls back to legacy CHS when EDD is unavailable.
;   * Retries failed disk reads.
;   * Prints the BIOS disk status code (AH) on failure.
;
; Stage 2 is 778 bytes in the current HeartOS build, so two
; 512-byte sectors are sufficient to load it.  The complete
; Stage-2 area remains padded to 32 sectors because Stage 2
; expects the kernel at LBA 33.
; ============================================================

BITS 16
ORG 0x7C00

STAGE2_SEG        EQU 0x0800
STAGE2_SECTORS    EQU 2
BOOT_DRIVE_ADDR   EQU 0x0500

start:
    cli

    ; IMPORTANT: DL comes from the BIOS.  Establish a known data
    ; segment first, then store DL.  The old Stage 1 wrote
    ; [boot_drive] before DS was initialized.
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00

    mov [boot_drive], dl
    mov [BOOT_DRIVE_ADDR], dl

    sti

    mov si, msg
    call puts

    mov al, [boot_drive]
    call hex8
    call nl

    ; INT 13h Extensions / EDD check.
    call edd
    jc chs_path

    mov si, eddmsg
    call puts
    call read_edd
    jnc loaded
    jmp fail

chs_path:
    mov si, chsmsg
    call puts
    call read_chs
    jnc loaded

fail:
    mov si, errmsg
    call puts
    mov al, [status]
    call hex8
    call nl

    cli
.hang:
    hlt
    jmp .hang

loaded:
    mov si, okmsg
    call puts

    ; Stage 2 is loaded at physical 0x8000.
    jmp STAGE2_SEG:0

; ------------------------------------------------------------
; INT 13h Extensions check
; CF=0 => EDD supported
; CF=1 => use CHS fallback
; ------------------------------------------------------------
edd:
    mov dl, [boot_drive]
    mov bx, 0x55AA
    mov ah, 0x41
    int 0x13
    jc .no

    cmp bx, 0xAA55
    jne .no

    test cx, 1
    jz .no

    clc
    ret
.no:
    stc
    ret

; ------------------------------------------------------------
; EDD/LBA read
; Read Stage 2: LBA 1..2 -> 0x0800:0000.
; ------------------------------------------------------------
read_edd:
    mov word [dap.count], STAGE2_SECTORS
    mov word [dap.offset], 0
    mov word [dap.segment], STAGE2_SEG
    mov dword [dap.lba_low], 1
    mov dword [dap.lba_high], 0

    mov byte [tries], 3
.retry:
    mov dl, [boot_drive]
    mov si, dap
    mov ah, 0x42
    int 0x13
    jnc .ok

    mov [status], ah
    call reset_disk
    dec byte [tries]
    jnz .retry

    stc
    ret
.ok:
    clc
    ret

; ------------------------------------------------------------
; Legacy CHS fallback
; Read sectors 2-3 of cylinder 0, head 0.
; Two sectors are guaranteed to stay within the first track for
; normal BIOS disk geometries, and the request is far below the
; 64 KiB transfer boundary.
; ------------------------------------------------------------
read_chs:
    mov byte [tries], 3
.retry:
    mov dl, [boot_drive]

    ; AH=02, AL=02 sectors, CH=0, CL=2 (sector 2), DH=0.
    mov ax, 0x0202
    xor bx, bx
    mov es, bx
    mov bx, 0x8000
    xor cx, cx
    mov cl, 2
    xor dx, dx
    mov dl, [boot_drive]

    int 0x13
    jnc .ok

    mov [status], ah
    call reset_disk
    dec byte [tries]
    jnz .retry

    stc
    ret
.ok:
    clc
    ret

reset_disk:
    mov dl, [boot_drive]
    xor ah, ah
    int 0x13
    ret

; ------------------------------------------------------------
; BIOS text helpers
; ------------------------------------------------------------
puts:
    cld
.next:
    lodsb
    test al, al
    jz .done
    mov ah, 0x0E
    mov bh, 0
    int 0x10
    jmp .next
.done:
    ret

nl:
    mov si, nlmsg
    jmp puts

; Print AL as two hexadecimal digits.
hex8:
    push ax
    push bx
    mov bl, al
    mov al, bl
    shr al, 4
    call hex_nibble
    mov al, bl
    call hex_nibble
    pop bx
    pop ax
    ret

hex_nibble:
    and al, 0x0F
    add al, '0'
    cmp al, '9'
    jbe .out
    add al, 7
.out:
    mov ah, 0x0E
    mov bh, 0
    int 0x10
    ret

boot_drive db 0
status     db 0
tries      db 0

msg     db 13,10, 'HeartBoot Stage 1', 13,10, 'Boot drive 0x', 0
eddmsg  db 'EDD: YES', 13,10, 'Reading Stage 2...', 13,10, 0
chsmsg  db 'EDD: NO', 13,10, 'CHS fallback...', 13,10, 0
okmsg   db 'Stage 2 loaded!', 13,10, 0
errmsg  db 'DISK ERROR AH=0x', 0
nlmsg   db 13,10, 0

align 2
dap:
    db 0x10, 0
.count:
    dw 0
.offset:
    dw 0
.segment:
    dw 0
.lba_low:
    dd 0
.lba_high:
    dd 0

times 510 - ($ - $$) db 0
dw 0xAA55
