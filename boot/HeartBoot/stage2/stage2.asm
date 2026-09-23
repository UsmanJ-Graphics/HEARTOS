; ============================================================
; HeartBoot Stage 2
; Starts at physical 0x8000.
;
; Responsibilities:
;   1. establish a known real-mode environment
;   2. enable A20
;   3. verify CPUID + Long Mode support
;   4. load the 64-bit kernel using BIOS INT 13h extensions
;   5. enter 32-bit Protected Mode
;   6. build 4-level paging
;   7. enable Long Mode
;   8. jump to long_mode_entry
; ============================================================

BITS 16
ORG 0x8000

KERNEL_SEG      EQU 0x1000
KERNEL_LBA      EQU 33          ; first kernel sector (zero-based LBA)
BOOT_DRIVE_ADDR EQU 0x0500

stage2_start:
    cli

    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00

    ; Stage 1 saved the original BIOS drive here.
    mov dl, [BOOT_DRIVE_ADDR]
    mov [boot_drive], dl

    sti

    mov si, stage2_msg
    call print_string

    ; A20 first.
    call enable_a20

    ; Long Mode requires CPUID.
    call check_long_mode

    ; Load 16 KiB kernel as two 16-sector BIOS extended reads.
    ; This is deliberately split for broader BIOS compatibility.

    ; First 8 KiB: LBA 33..48 -> physical 0x10000.
    mov word [kernel_dap.count], 16
    mov word [kernel_dap.offset], 0
    mov word [kernel_dap.segment], KERNEL_SEG
    mov dword [kernel_dap.lba_low], KERNEL_LBA
    mov dword [kernel_dap.lba_high], 0
    call read_kernel_chunk
    jc kernel_disk_error

    ; Second 8 KiB: LBA 49..64 -> physical 0x12000.
    mov word [kernel_dap.count], 16
    mov word [kernel_dap.offset], 0x2000
    mov word [kernel_dap.segment], KERNEL_SEG
    mov dword [kernel_dap.lba_low], KERNEL_LBA + 16
    mov dword [kernel_dap.lba_high], 0
    call read_kernel_chunk
    jc kernel_disk_error

    mov si, kernel_ok_msg
    call print_string

    ; Enter 32-bit Protected Mode.
    cli
    lgdt [gdt32_descriptor]

    mov eax, cr0
    or eax, 1
    mov cr0, eax

    jmp 0x08:protected_mode_entry

; ------------------------------------------------------------
; BIOS kernel read helper
; ------------------------------------------------------------
read_kernel_chunk:
    mov dl, [boot_drive]
    mov si, kernel_dap
    mov ah, 0x42
    int 0x13
    ret

; ------------------------------------------------------------
; A20
; ------------------------------------------------------------
enable_a20:
    in al, 0x92
    or al, 00000010b
    and al, 11111110b
    out 0x92, al
    ret

; ------------------------------------------------------------
; CPUID / Long Mode detection
; ------------------------------------------------------------
check_long_mode:
    pushfd
    pop eax
    mov ecx, eax
    xor eax, 0x200000
    push eax
    popfd
    pushfd
    pop eax
    xor eax, ecx
    test eax, 0x200000
    jz no_cpuid

    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000001
    jb no_long_mode

    mov eax, 0x80000001
    cpuid
    test edx, 1 << 29
    jz no_long_mode

    ret

no_cpuid:
    mov si, no_cpuid_msg
    call print_string
    jmp $

no_long_mode:
    mov si, no_long_mode_msg
    call print_string
    jmp $

; ------------------------------------------------------------
; 16-bit text output
; ------------------------------------------------------------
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

kernel_disk_error:
    mov si, kernel_error_msg
    call print_string
    cli
.hang:
    hlt
    jmp .hang

boot_drive db 0

stage2_msg db 13,10, 'HeartBoot Stage 2', 13,10, 'A20 + CPU checks...', 13,10, 0
kernel_ok_msg db 'Kernel loaded. Entering Protected Mode...', 13,10, 0
kernel_error_msg db 13,10, 'HeartBoot: kernel read failed.', 13,10, 0
no_cpuid_msg db 'ERROR: CPUID unavailable.', 13,10, 0
no_long_mode_msg db 'ERROR: x86-64 Long Mode unavailable.', 13,10, 0

kernel_dap:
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

%include "gdt.asm"
%include "paging.asm"
%include "long_mode.asm"
