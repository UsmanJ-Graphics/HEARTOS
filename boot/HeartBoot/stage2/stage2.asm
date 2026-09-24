BITS 16
ORG 0x8000

KERNEL_SEG EQU 0x1000
KERNEL_LBA EQU 33
KERNEL_SECTORS EQU 32
BOOT_DRIVE_ADDR EQU 0x0500

stage2_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    mov dl, [BOOT_DRIVE_ADDR]
    mov [boot_drive], dl
    sti

    mov si, stage2_msg
    call print_string

    call enable_a20
    call check_long_mode
    call check_edd
    jc .legacy_kernel_read

    mov si, edd_msg
    call print_string

    call read_kernel_edd
    jnc .kernel_loaded

    mov si, edd_failed_msg
    call print_string

.legacy_kernel_read:
    mov si, chs_msg
    call print_string
    call read_kernel_chs
    jc kernel_disk_error

.kernel_loaded:
    mov si, kernel_ok_msg
    call print_string

    cli
    lgdt [gdt32_descriptor]

    mov eax, cr0
    or eax, 1
    mov cr0, eax

    jmp 0x08:protected_mode_entry

; ------------------------------------------------------------
; BIOS EDD support
; ------------------------------------------------------------
check_edd:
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

read_kernel_edd:
    ; First 16 sectors: LBA 33..48 -> 0x10000
    mov word [kernel_dap.count], 16
    mov word [kernel_dap.offset], 0
    mov word [kernel_dap.segment], KERNEL_SEG
    mov dword [kernel_dap.lba_low], KERNEL_LBA
    mov dword [kernel_dap.lba_high], 0
    call read_kernel_chunk_edd
    jc .fail

    ; Second 16 sectors: LBA 49..64 -> 0x12000
    mov word [kernel_dap.count], 16
    mov word [kernel_dap.offset], 0x2000
    mov word [kernel_dap.segment], KERNEL_SEG
    mov dword [kernel_dap.lba_low], KERNEL_LBA + 16
    mov dword [kernel_dap.lba_high], 0
    call read_kernel_chunk_edd
    jc .fail

    clc
    ret
.fail:
    stc
    ret

read_kernel_chunk_edd:
    mov byte [tries], 3
.retry:
    mov dl, [boot_drive]
    mov si, kernel_dap
    mov ah, 0x42
    int 0x13
    jnc .ok

    mov [disk_status], ah
    call reset_disk
    dec byte [tries]
    jnz .retry

    stc
    ret
.ok:
    clc
    ret

; ------------------------------------------------------------
; Legacy CHS fallback for BIOSes that lack EDD
; Reads one sector at a time using BIOS geometry.
; ------------------------------------------------------------
read_kernel_chs:
    ; Get BIOS drive geometry.
    mov dl, [boot_drive]
    mov ah, 0x08
    int 0x13
    jc .fail

    ; CL bits 0..5 = sectors per track.
    mov al, cl
    and al, 0x3F
    xor ah, ah
    test ax, ax
    jz .fail
    mov [sectors_per_track], ax

    ; DH = maximum head number, so heads = DH + 1.
    xor ax, ax
    mov al, dh
    inc ax
    mov [heads], ax

    xor si, si

.next_sector:
    cmp si, KERNEL_SECTORS
    jae .ok

    ; Current LBA = KERNEL_LBA + SI.
    mov ax, KERNEL_LBA
    add ax, si
    mov [current_lba], ax

    ; sector_index = LBA % sectors_per_track
    xor dx, dx
    div word [sectors_per_track]
    ; AX = LBA / SPT, DX = LBA % SPT
    inc dx
    mov [chs_sector], dl

    ; head = (LBA / SPT) % heads
    xor dx, dx
    div word [heads]
    ; AX = cylinder, DX = head
    mov [chs_head], dl
    mov [chs_cylinder], ax

    ; Convert cylinder to CH and CL.
    mov ax, [chs_cylinder]
    mov ch, al
    mov cl, ah
    and cl, 0x03
    shl cl, 6
    or cl, [chs_sector]

    mov dh, [chs_head]
    mov dl, [boot_drive]

    ; Destination = KERNEL_SEG:offset, offset increases 512 bytes.
    mov ax, si
    mov bx, 512
    mul bx
    mov bx, ax
    mov ax, KERNEL_SEG
    mov es, ax

    mov byte [tries], 3
.retry:
    mov ah, 0x02
    mov al, 1
    int 0x13
    jnc .sector_ok

    mov [disk_status], ah
    call reset_disk
    dec byte [tries]
    jnz .retry
    jmp .fail

.sector_ok:
    inc si
    jmp .next_sector

.ok:
    clc
    ret
.fail:
    stc
    ret

; ------------------------------------------------------------
; Helpers
; ------------------------------------------------------------
enable_a20:
    in al, 0x92
    or al, 00000010b
    and al, 11111110b
    out 0x92, al
    ret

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

reset_disk:
    mov dl, [boot_drive]
    xor ah, ah
    int 0x13
    ret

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
    mov al, [disk_status]
    call hex8
    mov si, nlmsg
    call print_string
    cli
.hang:
    hlt
    jmp .hang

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
status db 0
tries db 0
disk_status db 0
sectors_per_track dw 0
heads dw 0
current_lba dw 0
chs_sector db 0
chs_head db 0
chs_cylinder dw 0

stage2_msg db 13,10,'HeartBoot Stage 2',13,10,'A20 + CPU checks...',13,10,0
edd_msg db 'EDD: YES',13,10,'Reading HeartKernel...',13,10,0
edd_failed_msg db 'EDD read failed; trying CHS...',13,10,0
chs_msg db 'Legacy CHS kernel read...',13,10,0
kernel_ok_msg db 'Kernel loaded. Entering Protected Mode...',13,10,0
kernel_error_msg db 13,10,'HeartBoot: kernel read failed AH=0x',0
no_cpuid_msg db 'ERROR: CPUID unavailable.',13,10,0
no_long_mode_msg db 'ERROR: x86-64 Long Mode unavailable.',13,10,0
nlmsg db 13,10,0


kernel_dap:
    db 0x10, 0
.count dw 0
.offset dw 0
.segment dw 0
.lba_low dd 0
.lba_high dd 0

%include 'gdt.asm'
%include 'paging.asm'
%include 'long_mode.asm'
