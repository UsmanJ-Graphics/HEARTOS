; ============================================================
; HeartBoot Stage 1
; BIOS boot sector / MBR
; Loaded by BIOS at physical 0x7C00
; ============================================================

BITS 16
ORG 0x7C00

STAGE2_SEG       EQU 0x0800
STAGE2_SECTORS   EQU 32
BOOT_DRIVE_ADDR  EQU 0x0500

start:
    cli

    ; Preserve the BIOS boot drive in low conventional memory so
    ; Stage 2 can retrieve it after BIOS calls / mode setup.
    mov [boot_drive], dl
    mov [BOOT_DRIVE_ADDR], dl

    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00

    sti

    mov si, msg
    call print_string

    ; BIOS Extended Disk Read (INT 13h AH=42h)
    ; Load Stage 2 from LBA 1 (sector 2) to 0x0800:0000 = 0x8000.
    mov word [dap.count], STAGE2_SECTORS
    mov word [dap.offset], 0
    mov word [dap.segment], STAGE2_SEG
    mov dword [dap.lba_low], 1
    mov dword [dap.lba_high], 0

    mov dl, [boot_drive]
    mov si, dap
    mov ah, 0x42
    int 0x13
    jc disk_error

    ; Jump to Stage 2 at physical 0x8000.
    jmp STAGE2_SEG:0x0000

print_string:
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

disk_error:
    mov si, error_msg
    call print_string
    cli
.hang:
    hlt
    jmp .hang

boot_drive db 0

msg db 13,10, 'HeartBoot Stage 1', 13,10, 'Loading Stage 2...', 13,10, 0
error_msg db 13,10, 'HeartBoot: Stage 2 disk read failed.', 13,10, 0

; Disk Address Packet: 16 bytes
dap:
    db 0x10
    db 0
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
