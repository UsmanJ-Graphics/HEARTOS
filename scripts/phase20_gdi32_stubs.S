.intel_syntax noprefix
.text

/* HeartOS Phase 20 — GDI32.dll Win64-ABI ring-3 compatibility stubs.
 * Exact 4096 bytes, zero relocations, mapped RX at stub_base + 0xF000.
 * Syscall 121 = HEARTOS_SYSCALL_GUI_GDI32 (rdi=op, rsi=a1, rdx=a2, rbx=a3, r8=a4).
 */

.org 0x000
g32_call:
    mov eax, 121
    int 0x80
    ret

/* 0x020: CreateCompatibleDC(hdc) */
.org 0x020
g32_create_compat_dc:
    push rdi
    push rsi
    push rbx
    mov edi, 5
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x050: DeleteDC(hdc) */
.org 0x050
g32_delete_dc:
    push rdi
    push rsi
    push rbx
    mov edi, 6
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x080: CreateCompatibleBitmap(hdc, cx, cy) */
.org 0x080
g32_create_compat_bmp:
    push rdi
    push rsi
    push rbx
    mov edi, 7
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x0B0: CreateSolidBrush(COLORREF) */
.org 0x0B0
g32_create_solid_brush:
    push rdi
    push rsi
    push rbx
    mov edi, 8
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x0E0: CreatePen(style, width, color) */
.org 0x0E0
g32_create_pen:
    push rdi
    push rsi
    push rbx
    mov edi, 9
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x110: CreateFontA/W(...) */
.org 0x110
g32_create_font:
    push rdi
    push rsi
    push rbx
    mov edi, 10
    mov rsi, rcx            /* height */
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x140: CreateFontIndirectA/W(LOGFONT*) */
.org 0x140
g32_create_font_indirect:
    push rdi
    push rsi
    push rbx
    mov edi, 10
    test rcx, rcx
    jz 1f
    mov esi, [rcx]          /* lfHeight */
    jmp 2f
1:
    mov esi, 8
2:
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x180: SelectObject(hdc, hobj) */
.org 0x180
g32_select_object:
    push rdi
    push rsi
    push rbx
    mov edi, 11
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x1B0: DeleteObject(hobj) */
.org 0x1B0
g32_delete_object:
    push rdi
    push rsi
    push rbx
    mov edi, 12
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x1E0: GetStockObject(id) */
.org 0x1E0
g32_get_stock_object:
    push rdi
    push rsi
    push rbx
    mov edi, 13
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x210: MoveToEx(hdc, x, y, lppt) */
.org 0x210
g32_move_to_ex:
    push rdi
    push rsi
    push rbx
    mov edi, 14
    mov rsi, rcx
    mov rbx, r8
    mov r8, r9
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x240: LineTo(hdc, x, y) */
.org 0x240
g32_line_to:
    push rdi
    push rsi
    push rbx
    mov edi, 15
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x270: Rectangle(hdc, l, t, r, b) */
.org 0x270
g32_rectangle:
    mov r10d, 16
    jmp g32_box_common

/* 0x280: Ellipse(hdc, l, t, r, b) */
.org 0x280
g32_ellipse:
    mov r10d, 18

g32_box_common:
    push rdi
    push rsi
    push rbx
    sub rsp, 0x40
    mov [rsp], rcx          /* hdc */
    mov [rsp + 0x08], edx   /* l */
    mov [rsp + 0x0C], r8d   /* t */
    mov [rsp + 0x10], r9d   /* r */
    mov eax, [rsp + 0x80]   /* b (arg5) */
    mov [rsp + 0x14], eax
    mov edi, r10d
    mov rsi, rsp
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    add rsp, 0x40
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x2F0: SetPixel(hdc, x, y, color) */
.org 0x2F0
g32_set_pixel:
    push rdi
    push rsi
    push rbx
    mov edi, 19
    mov rsi, rcx
    mov rbx, r8
    mov r8, r9
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x320: GetPixel(hdc, x, y) */
.org 0x320
g32_get_pixel:
    push rdi
    push rsi
    push rbx
    mov edi, 20
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x350: BitBlt(hdc, x, y, cx, cy, src, sx, sy, rop) */
.org 0x350
g32_bit_blt:
    push rdi
    push rsi
    push rbx
    sub rsp, 0x40
    mov [rsp], rcx          /* dst hdc */
    mov [rsp + 0x08], edx   /* x */
    mov [rsp + 0x0C], r8d   /* y */
    mov [rsp + 0x10], r9d   /* w */
    mov eax, [rsp + 0x80]   /* arg5 = h */
    mov [rsp + 0x14], eax
    mov rax, [rsp + 0x88]   /* arg6 = src hdc */
    mov [rsp + 0x18], rax
    mov eax, [rsp + 0x90]   /* arg7 = sx */
    mov [rsp + 0x20], eax
    mov eax, [rsp + 0x98]   /* arg8 = sy */
    mov [rsp + 0x24], eax
    mov eax, [rsp + 0xA0]   /* arg9 = rop */
    mov [rsp + 0x30], eax
    mov edi, 21
    mov rsi, rsp
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    add rsp, 0x40
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x3E0: StretchBlt(dst, x, y, w, h, src, sx, sy, sw, sh, rop) */
.org 0x3E0
g32_stretch_blt:
    push rdi
    push rsi
    push rbx
    sub rsp, 0x40
    mov [rsp], rcx
    mov [rsp + 0x08], edx
    mov [rsp + 0x0C], r8d
    mov [rsp + 0x10], r9d
    mov eax, [rsp + 0x80]   /* arg5 = h */
    mov [rsp + 0x14], eax
    mov rax, [rsp + 0x88]   /* arg6 = src */
    mov [rsp + 0x18], rax
    mov eax, [rsp + 0x90]   /* arg7 = sx */
    mov [rsp + 0x20], eax
    mov eax, [rsp + 0x98]   /* arg8 = sy */
    mov [rsp + 0x24], eax
    mov eax, [rsp + 0xA0]   /* arg9 = sw */
    mov [rsp + 0x28], eax
    mov eax, [rsp + 0xA8]   /* arg10 = sh */
    mov [rsp + 0x2C], eax
    mov eax, [rsp + 0xB0]   /* arg11 = rop */
    mov [rsp + 0x30], eax
    mov edi, 22
    mov rsi, rsp
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    add rsp, 0x40
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x480: PatBlt(hdc, x, y, w, h, rop) */
.org 0x480
g32_pat_blt:
    push rdi
    push rsi
    push rbx
    mov edi, 23
    mov rsi, rcx
    mov eax, edx            /* x */
    shl r8, 32
    or rax, r8              /* y<<32 | x */
    mov rdx, rax
    mov eax, r9d            /* w */
    mov r10d, [rsp + 0x40]  /* h */
    shl r10, 32
    or rax, r10
    mov rbx, rax
    mov r8d, [rsp + 0x48]   /* rop */
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x4D0: SetBkMode(hdc, mode) */
.org 0x4D0
g32_set_bk_mode:
    push rdi
    push rsi
    push rbx
    mov edi, 24
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x500: SetTextColor(hdc, color) */
.org 0x500
g32_set_text_color:
    push rdi
    push rsi
    push rbx
    mov edi, 25
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x530: SetBkColor(hdc, color) */
.org 0x530
g32_set_bk_color:
    push rdi
    push rsi
    push rbx
    mov edi, 26
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x560: TextOutA(hdc, x, y, str, count) */
.org 0x560
g32_text_out_a:
    xor r10d, r10d
    jmp g32_text_out_common

/* 0x570: TextOutW(hdc, x, y, str, count) */
.org 0x570
g32_text_out_w:
    mov r10d, 1

g32_text_out_common:
    push rdi
    push rsi
    push rbx
    sub rsp, 0x40
    mov [rsp], rcx          /* hdc */
    mov [rsp + 0x08], edx   /* x */
    mov [rsp + 0x0C], r8d   /* y */
    mov eax, [rsp + 0x80]   /* count (arg5) */
    mov [rsp + 0x10], eax
    mov [rsp + 0x34], r10d  /* is_wide */
    mov [rsp + 0x38], r9    /* str */
    mov edi, 27
    mov rsi, rsp
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    add rsp, 0x40
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x5E0: GetTextMetricsA/W(hdc, lptm) */
.org 0x5E0
g32_get_text_metrics:
    push rdi
    push rsi
    push rbx
    mov edi, 29
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x610: GetTextExtentPoint32A(hdc, str, len, lpsz) */
.org 0x610
g32_get_text_extent_a:
    push rdi
    push rsi
    push rbx
    mov edi, 30
    mov rsi, rcx
    mov rbx, r8
    mov r8, r9
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x640: GetTextExtentPoint32W(hdc, str, len, lpsz) */
.org 0x640
g32_get_text_extent_w:
    push rdi
    push rsi
    push rbx
    mov edi, 30
    mov rsi, rcx
    mov ebx, r8d
    mov r10, 0x100000000
    or rbx, r10
    mov r8, r9
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x680: CreateDCA/W(...) -> return memory DC */
.org 0x680
g32_create_dc:
    push rdi
    push rsi
    push rbx
    mov edi, 5
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call g32_call
    pop rbx
    pop rsi
    pop rdi
    ret

.org 0xFFC
    .long 0
