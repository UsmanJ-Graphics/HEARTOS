.intel_syntax noprefix
.text

/* HeartOS Phase 20 — USER32.dll Win64-ABI ring-3 compatibility stubs.
 * Exact 4096 bytes, zero relocations, mapped RX at stub_base + 0xE000.
 * Syscall 120 = HEARTOS_SYSCALL_GUI_USER32 (rdi=op, rsi=a1, rdx=a2, rbx=a3, r8=a4).
 * Syscall 121 = HEARTOS_SYSCALL_GUI_GDI32.
 * All WndProc callbacks execute strictly in ring 3.
 */

/* Helper: invoke syscall 120 preserving Win64 nonvolatile rdi/rsi/rbx.
 * Caller passes: edi=op, rsi=a1, rdx=a2, rbx=a3, r8=a4.
 */
.org 0x000
u32_call:
    mov eax, 120
    int 0x80
    ret

/* Helper: invoke syscall 121 (GDI32). */
.org 0x010
u32_gdi_call:
    mov eax, 121
    int 0x80
    ret

/* Helper macro-like trampoline pattern:
 * Preserve rdi/rsi/rbx, marshal rcx/rdx/r8/r9 -> rsi/rdx/rbx/r8, set edi=op, int 0x80.
 */

/* 0x020: RegisterClassA(const WNDCLASSA* wc) */
.org 0x020
u32_register_class_a:
    push rdi
    push rsi
    push rbx
    mov edi, 1
    mov rsi, rcx
    xor edx, edx            /* is_ex = 0 */
    xor ebx, ebx            /* is_wide = 0 */
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x050: RegisterClassW(const WNDCLASSW* wc) */
.org 0x050
u32_register_class_w:
    push rdi
    push rsi
    push rbx
    mov edi, 1
    mov rsi, rcx
    xor edx, edx
    mov ebx, 1
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x080: RegisterClassExA(const WNDCLASSEXA* wcx) */
.org 0x080
u32_register_class_ex_a:
    push rdi
    push rsi
    push rbx
    mov edi, 1
    mov rsi, rcx
    mov edx, 1
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x0B0: RegisterClassExW(const WNDCLASSEXW* wcx) */
.org 0x0B0
u32_register_class_ex_w:
    push rdi
    push rsi
    push rbx
    mov edi, 1
    mov rsi, rcx
    mov edx, 1
    mov ebx, 1
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x0E0: UnregisterClassA(name, hInst) */
.org 0x0E0
u32_unregister_class_a:
    push rdi
    push rsi
    push rbx
    mov edi, 2
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x110: UnregisterClassW(name, hInst) */
.org 0x110
u32_unregister_class_w:
    push rdi
    push rsi
    push rbx
    mov edi, 2
    mov rsi, rcx
    mov edx, 1
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x140: CreateWindowExA(exStyle, cls, title, style, x, y, w, h, parent, menu, hInst, lp) */
.org 0x140
u32_create_window_ex_a:
    xor r10d, r10d          /* is_wide = 0 */
    jmp u32_create_window_common

/* 0x150: CreateWindowExW(...) */
.org 0x150
u32_create_window_ex_w:
    mov r10d, 1             /* is_wide = 1 */
    /* fall through */

u32_create_window_common:
    push rbx
    push rsi
    push rdi
    push r12
    sub rsp, 0x78           /* 32B shadow + 88B CreateWindowArgs64 (aligned 16) */
    /* Caller stack args sit at rsp + 0x78 + 0x20 (4 pushed) + 0x08 (ret) = rsp + 0xA0
     * arg5 (x)      = [rsp + 0xC0]  (entry_rsp + 0x28)
     * arg6 (y)      = [rsp + 0xC8]
     * arg7 (w)      = [rsp + 0xD0]
     * arg8 (h)      = [rsp + 0xD8]
     * arg9 (parent) = [rsp + 0xE0]
     * arg10 (menu)  = [rsp + 0xE8]
     * arg11 (hInst) = [rsp + 0xF0]
     * arg12 (lp)    = [rsp + 0xF8]
     */
    mov [rsp + 0x20], ecx   /* ex_style */
    mov [rsp + 0x24], r9d   /* style */
    mov [rsp + 0x28], rdx   /* class_name_ptr */
    mov [rsp + 0x30], r8    /* window_name_ptr */
    mov eax, [rsp + 0xC0]
    mov [rsp + 0x38], eax   /* x */
    mov eax, [rsp + 0xC8]
    mov [rsp + 0x3C], eax   /* y */
    mov eax, [rsp + 0xD0]
    mov [rsp + 0x40], eax   /* width */
    mov eax, [rsp + 0xD8]
    mov [rsp + 0x44], eax   /* height */
    mov rax, [rsp + 0xE0]
    mov [rsp + 0x48], rax   /* parent_hwnd */
    mov rax, [rsp + 0xE8]
    mov [rsp + 0x50], rax   /* menu_or_id */
    mov rax, [rsp + 0xF0]
    mov [rsp + 0x58], rax   /* hinstance */
    mov rax, [rsp + 0xF8]
    mov [rsp + 0x60], rax   /* lparam */
    mov [rsp + 0x68], r10d  /* is_wide */
    xor eax, eax
    mov [rsp + 0x6C], eax
    mov [rsp + 0x70], rax   /* out_wndproc */
    lea rsi, [rsp + 0x20]
    mov edi, 3              /* U32_CREATE_WINDOW */
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    test rax, rax
    jz 1f
    mov r12, rax            /* save hwnd */
    mov r10, [rsp + 0x70]   /* out_wndproc */
    test r10, r10
    jz 2f
    mov rcx, r12            /* hwnd */
    mov edx, 1              /* WM_CREATE */
    xor r8d, r8d
    xor r9d, r9d
    call r10                /* ring-3 WndProc(hwnd, WM_CREATE, 0, 0) */
2:
    mov rax, r12
1:
    add rsp, 0x78
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

/* 0x270: IsWindow(hwnd) */
.org 0x270
u32_is_window:
    push rdi
    push rsi
    push rbx
    mov edi, 5
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x2A0: ShowWindow(hwnd, cmd) */
.org 0x2A0
u32_show_window:
    push rdi
    push rsi
    push rbx
    mov edi, 6
    mov rsi, rcx
    /* rdx already = cmd */
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x2D0: UpdateWindow(hwnd) */
.org 0x2D0
u32_update_window:
    push rdi
    push rsi
    push rbx
    mov edi, 7
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x300: MoveWindow(hwnd, x, y, w, h, repaint) */
.org 0x300
u32_move_window:
    push rdi
    push rsi
    push rbx
    mov edi, 8
    mov rsi, rcx            /* hwnd */
    mov eax, edx            /* x */
    shl r8, 32
    or rax, r8              /* y<<32 | x */
    mov rdx, rax
    mov eax, r9d            /* w */
    mov r10d, [rsp + 0x40]  /* h (rsp+0x18 pushed + 0x08 ret + 0x20 shadow) */
    shl r10, 32
    or rax, r10
    mov rbx, rax            /* h<<32 | w */
    mov r8d, [rsp + 0x48]   /* repaint */
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x350: SetWindowPos(hwnd, after, x, y, cx, cy, flags) */
.org 0x350
u32_set_window_pos:
    push rdi
    push rsi
    push rbx
    mov edi, 9
    mov rsi, rcx
    mov eax, r8d            /* x */
    shl r9, 32
    or rax, r9              /* y<<32 | x */
    mov rdx, rax
    mov eax, [rsp + 0x40]   /* cx */
    mov r10d, [rsp + 0x48]  /* cy */
    shl r10, 32
    or rax, r10
    mov rbx, rax            /* cy<<32 | cx */
    mov r8d, [rsp + 0x50]   /* flags */
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x3A0: GetWindowRect(hwnd, rect) */
.org 0x3A0
u32_get_window_rect:
    push rdi
    push rsi
    push rbx
    mov edi, 10
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x3D0: GetClientRect(hwnd, rect) */
.org 0x3D0
u32_get_client_rect:
    push rdi
    push rsi
    push rbx
    mov edi, 11
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x400: GetWindowTextA(hwnd, buf, max) */
.org 0x400
u32_get_window_text_a:
    push rdi
    push rsi
    push rbx
    mov edi, 12
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d            /* is_wide = 0 */
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x430: GetWindowTextW(hwnd, buf, max) */
.org 0x430
u32_get_window_text_w:
    push rdi
    push rsi
    push rbx
    mov edi, 12
    mov rsi, rcx
    mov rbx, r8
    mov r8d, 1              /* is_wide = 1 */
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x460: SetWindowTextA(hwnd, text) */
.org 0x460
u32_set_window_text_a:
    push rdi
    push rsi
    push rbx
    mov edi, 13
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x490: SetWindowTextW(hwnd, text) */
.org 0x490
u32_set_window_text_w:
    push rdi
    push rsi
    push rbx
    mov edi, 13
    mov rsi, rcx
    mov ebx, 1
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x4C0: GetParent(hwnd) */
.org 0x4C0
u32_get_parent:
    push rdi
    push rsi
    push rbx
    mov edi, 14
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x4F0: SetParent(hwnd, parent) */
.org 0x4F0
u32_set_parent:
    push rdi
    push rsi
    push rbx
    mov edi, 15
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x520: EnableWindow(hwnd, enable) */
.org 0x520
u32_enable_window:
    push rdi
    push rsi
    push rbx
    mov edi, 16
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x550: IsWindowEnabled(hwnd) */
.org 0x550
u32_is_window_enabled:
    push rdi
    push rsi
    push rbx
    mov edi, 17
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x580: IsWindowVisible(hwnd) */
.org 0x580
u32_is_window_visible:
    push rdi
    push rsi
    push rbx
    mov edi, 18
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x5B0: GetMessageA/W(lpMsg, hwnd, min, max) */
.org 0x5B0
u32_get_message:
    push rdi
    push rsi
    push rbx
    mov edi, 19
    mov rsi, rcx            /* lpMsg */
    /* rdx = hwnd */
    mov eax, r8d            /* min */
    shl r9, 32
    or rax, r9              /* max<<32 | min */
    mov rbx, rax
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x5F0: PeekMessageA/W(lpMsg, hwnd, min, max, remove) */
.org 0x5F0
u32_peek_message:
    push rdi
    push rsi
    push rbx
    mov edi, 20
    mov rsi, rcx
    mov eax, r8d
    shl r9, 32
    or rax, r9
    mov rbx, rax
    mov r8d, [rsp + 0x40]   /* remove */
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x630: PostMessageA/W(hwnd, msg, wParam, lParam) */
.org 0x630
u32_post_message:
    push rdi
    push rsi
    push rbx
    mov edi, 21
    mov rsi, rcx
    mov rbx, r8
    mov r8, r9
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x660: PostQuitMessage(exitCode) */
.org 0x660
u32_post_quit_message:
    push rdi
    push rsi
    push rbx
    mov edi, 22
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x690: DefWindowProcA/W(hwnd, msg, wParam, lParam) */
.org 0x690
u32_def_window_proc:
    cmp edx, 0x10           /* WM_CLOSE: route through DestroyWindow so
                               WM_DESTROY reaches the ring-3 WndProc */
    jne 1f
    jmp u32_destroy_window
1:
    push rdi
    push rsi
    push rbx
    mov edi, 44
    mov rsi, rcx
    mov rbx, r8
    mov r8, r9
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x6C0: DispatchMessageA/W(const MSG* msg) — ring-3 WndProc call! */
.org 0x6C0
u32_dispatch_message:
    push rbx
    push rsi
    push rdi
    sub rsp, 0x30           /* 32B shadow + 8B lpMsg save; 16-byte aligned */
    mov [rsp + 0x20], rcx   /* save lpMsg */
    test rcx, rcx
    jz 1f
    mov rsi, [rcx]          /* hwnd */
    test rsi, rsi
    jz 1f
    mov edi, 41             /* U32_GET_WNDPROC */
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    mov rbx, [rsp + 0x20]   /* restore lpMsg */
    test rax, rax
    jz 1f
    mov rcx, [rbx]          /* hwnd */
    mov edx, [rbx + 0x08]   /* message */
    mov r8,  [rbx + 0x10]   /* wParam */
    mov r9,  [rbx + 0x18]   /* lParam */
    call rax                /* ring-3 WndProc */
    jmp 2f
1:
    xor eax, eax
2:
    add rsp, 0x30
    pop rdi
    pop rsi
    pop rbx
    ret

/* 0x730: SendMessageA/W(hwnd, msg, wParam, lParam) — ring-3 WndProc call! */
.org 0x730
u32_send_message:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    sub rsp, 0x28           /* 32B shadow + 8B hwnd save; 16-byte aligned */
    mov [rsp + 0x20], rcx   /* save hwnd */
    mov r12d, edx           /* msg */
    mov r13, r8             /* wParam */
    mov r14, r9             /* lParam */
    mov edi, 41             /* U32_GET_WNDPROC */
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    mov rbx, [rsp + 0x20]   /* restore hwnd */
    test rax, rax
    jz 1f
    mov rcx, rbx
    mov edx, r12d
    mov r8, r13
    mov r9, r14
    call rax                /* ring-3 WndProc */
    jmp 2f
1:
    mov rcx, rbx
    mov edx, r12d
    mov r8, r13
    mov r9, r14
    call u32_def_window_proc
2:
    add rsp, 0x28
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

/* 0x7B0: TranslateMessage(const MSG* msg) */
.org 0x7B0
u32_translate_message:
    xor eax, eax
    ret

/* 0x7C0: RegisterWindowMessageA(name) */
.org 0x7C0
u32_register_wm_a:
    push rdi
    push rsi
    push rbx
    mov edi, 23
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x7F0: RegisterWindowMessageW(name) */
.org 0x7F0
u32_register_wm_w:
    push rdi
    push rsi
    push rbx
    mov edi, 23
    mov rsi, rcx
    mov edx, 1
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x820: SetFocus(hwnd) */
.org 0x820
u32_set_focus:
    push rdi
    push rsi
    push rbx
    mov edi, 24
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x850: GetFocus() */
.org 0x850
u32_get_focus:
    push rdi
    push rsi
    push rbx
    mov edi, 25
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x880: SetCapture(hwnd) */
.org 0x880
u32_set_capture:
    push rdi
    push rsi
    push rbx
    mov edi, 26
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x8B0: ReleaseCapture() */
.org 0x8B0
u32_release_capture:
    push rdi
    push rsi
    push rbx
    mov edi, 27
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x8E0: GetCapture() */
.org 0x8E0
u32_get_capture:
    push rdi
    push rsi
    push rbx
    mov edi, 28
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x910: SetActiveWindow(hwnd) */
.org 0x910
u32_set_active_window:
    push rdi
    push rsi
    push rbx
    mov edi, 29
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x940: GetActiveWindow() */
.org 0x940
u32_get_active_window:
    push rdi
    push rsi
    push rbx
    mov edi, 30
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x970: GetForegroundWindow() */
.org 0x970
u32_get_foreground_window:
    push rdi
    push rsi
    push rbx
    mov edi, 31
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x9A0: GetKeyState(vk) / GetAsyncKeyState(vk) */
.org 0x9A0
u32_get_key_state:
    push rdi
    push rsi
    push rbx
    mov edi, 32
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0x9D0: GetSystemMetrics(index) */
.org 0x9D0
u32_get_system_metrics:
    push rdi
    push rsi
    push rbx
    mov edi, 33
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xA00: InvalidateRect(hwnd, rect, erase) */
.org 0xA00
u32_invalidate_rect:
    push rdi
    push rsi
    push rbx
    mov edi, 34
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xA30: OpenClipboard(hwnd) */
.org 0xA30
u32_open_clipboard:
    push rdi
    push rsi
    push rbx
    mov edi, 35
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xA60: CloseClipboard() */
.org 0xA60
u32_close_clipboard:
    push rdi
    push rsi
    push rbx
    mov edi, 36
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xA90: EmptyClipboard() */
.org 0xA90
u32_empty_clipboard:
    push rdi
    push rsi
    push rbx
    mov edi, 37
    xor esi, esi
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xAC0: SetClipboardData(fmt, hMemPtr) */
.org 0xAC0
u32_set_clipboard_data:
    push rdi
    push rsi
    push rbx
    mov edi, 38
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xAF0: GetClipboardData(fmt) */
.org 0xAF0
u32_get_clipboard_data:
    push rdi
    push rsi
    push rbx
    mov edi, 39
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xB20: IsClipboardFormatAvailable(fmt) */
.org 0xB20
u32_is_clip_avail:
    push rdi
    push rsi
    push rbx
    mov edi, 40
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xB50: SetTimer(hwnd, id, elapseMs, proc) */
.org 0xB50
u32_set_timer:
    push rdi
    push rsi
    push rbx
    mov edi, 42
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xB80: KillTimer(hwnd, id) */
.org 0xB80
u32_kill_timer:
    push rdi
    push rsi
    push rbx
    mov edi, 43
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xBB0: SetWindowLongPtrA/W(hwnd, idx, val) */
.org 0xBB0
u32_set_window_long_ptr:
    push rdi
    push rsi
    push rbx
    mov edi, 46
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xBE0: GetWindowLongPtrA/W(hwnd, idx) */
.org 0xBE0
u32_get_window_long_ptr:
    push rdi
    push rsi
    push rbx
    mov edi, 47
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xC10: GetDlgItem(hwnd, id) */
.org 0xC10
u32_get_dlg_item:
    push rdi
    push rsi
    push rbx
    mov edi, 48
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xC40: MessageBoxA(hwnd, text, caption, type) */
.org 0xC40
u32_message_box_a:
    xor r10d, r10d
    jmp u32_message_box_common

/* 0xC50: MessageBoxW(hwnd, text, caption, type) */
.org 0xC50
u32_message_box_w:
    mov r10d, 1

u32_message_box_common:
    push rbx
    push rsi
    push rdi
    push r12
    sub rsp, 8              /* 4 pushes -> 8 mod 16; align before syscalls */
    mov rdi, 49             /* U32_MSGBOX_CREATE */
    mov rsi, rdx            /* text */
    mov rdx, r8             /* caption */
    mov rbx, r9             /* flags */
    mov r8d, r10d           /* is_wide */
    call u32_call
    test rax, rax
    jz 1f
    mov r12, rax            /* modal hwnd */
2:
    mov edi, 50             /* U32_MSGBOX_CHECK */
    mov rsi, r12
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    test rax, rax
    jz 2b
1:
    add rsp, 8
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

/* 0xCB0: GetDC(hwnd) -> GDI32 op 1 */
.org 0xCB0
u32_get_dc:
    push rdi
    push rsi
    push rbx
    mov edi, 1
    mov rsi, rcx
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_gdi_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xCE0: ReleaseDC(hwnd, hdc) -> GDI32 op 2 */
.org 0xCE0
u32_release_dc:
    push rdi
    push rsi
    push rbx
    mov edi, 2
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_gdi_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xD10: BeginPaint(hwnd, lpPaint) -> GDI32 op 3 */
.org 0xD10
u32_begin_paint:
    push rdi
    push rsi
    push rbx
    mov edi, 3
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_gdi_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xD40: EndPaint(hwnd, lpPaint) -> GDI32 op 4 */
.org 0xD40
u32_end_paint:
    push rdi
    push rsi
    push rbx
    mov edi, 4
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_gdi_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xD70: FillRect(hdc, lpRect, hbr) -> GDI32 op 17 */
.org 0xD70
u32_fill_rect:
    push rdi
    push rsi
    push rbx
    mov edi, 17
    mov rsi, rcx
    mov rbx, r8
    xor r8d, r8d
    call u32_gdi_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xDA0: DrawTextA(hdc, text, count, lpRect, format) -> GDI32 op 28 */
.org 0xDA0
u32_draw_text_a:
    xor r10d, r10d
    jmp u32_draw_text_common

/* 0xDB0: DrawTextW(hdc, text, count, lpRect, format) -> GDI32 op 28 */
.org 0xDB0
u32_draw_text_w:
    mov r10d, 1

u32_draw_text_common:
    push rdi
    push rsi
    push rbx
    sub rsp, 0x40           /* GdiDrawArgs64 (64B), 16B aligned */
    mov [rsp], rcx          /* hdc */
    xor eax, eax
    mov [rsp + 0x08], rax   /* x, y */
    mov [rsp + 0x10], r8d   /* w = count */
    mov [rsp + 0x14], eax   /* h */
    mov [rsp + 0x18], rax   /* src_hdc */
    mov [rsp + 0x20], rax
    mov [rsp + 0x28], rax
    mov eax, [rsp + 0x80]   /* arg5 = format (0x40 + 0x18 pushed + 0x08 ret + 0x20 shadow) */
    mov [rsp + 0x30], eax   /* rop_or_flags */
    mov [rsp + 0x34], r10d  /* extra = is_wide */
    mov [rsp + 0x38], rdx   /* ptr = text */
    mov edi, 28
    mov rsi, rsp            /* args bundle */
    mov rdx, r9             /* lpRect */
    xor ebx, ebx
    xor r8d, r8d
    call u32_gdi_call
    add rsp, 0x40
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xE20: LoadCursorA/W(hInstance, lpCursorName) -> bounded stock cursor handle */
.org 0xE20
u32_load_cursor:
    push rdi
    push rsi
    push rbx
    mov edi, 51             /* U32_LOAD_CURSOR */
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xE50: LoadIconA/W(hInstance, lpIconName) -> bounded stock icon handle */
.org 0xE50
u32_load_icon:
    push rdi
    push rsi
    push rbx
    mov edi, 52             /* U32_LOAD_ICON */
    mov rsi, rcx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rbx
    pop rsi
    pop rdi
    ret

/* 0xE70: DestroyWindow(hwnd) - deliver WM_DESTROY to ring-3 WndProc first */
.org 0xE70
u32_destroy_window:
    push rbx
    push rsi
    push rdi
    mov rsi, rcx            /* save hwnd */
    mov edi, 41             /* U32_GET_WNDPROC */
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    test rax, rax
    jz 1f
    mov rcx, rsi            /* hwnd */
    mov edx, 2              /* WM_DESTROY */
    xor r8d, r8d
    xor r9d, r9d
    call rax                /* ring-3 WndProc(hwnd, WM_DESTROY, 0, 0) */
1:
    mov edi, 4              /* U32_DESTROY_WINDOW */
    xor edx, edx
    xor ebx, ebx
    xor r8d, r8d
    call u32_call
    pop rdi
    pop rsi
    pop rbx
    ret

.org 0xFFC
    .long 0
