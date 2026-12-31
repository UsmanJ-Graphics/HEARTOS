#include "kernel/process/pe64.hpp"
#include "kernel/process/win64_gui.hpp"
#include "kernel/process/win64_gui_abi.hpp"
#include "kernel/process/winapi_compat.hpp"
#include "include/heartos_keyboard.h"
#include "include/heartos_mouse.h"
#include "include/heartos_syscall.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <vector>

using namespace Process::Win64::Gui;

namespace
{
    int g_failures = 0;

    void check(bool cond, const char* expr, int line)
    {
        if (!cond)
        {
            std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
            ++g_failures;
        }
    }

#define CHECK(expr) check((expr), #expr, __LINE__)

    /* Simulated physical page allocator with leak tracking. */
    std::unordered_map<uint64_t, std::vector<uint8_t>> g_pages;
    uint64_t g_next_phys = 0x1000000ULL;
    uint64_t g_alloc_count = 0;
    uint64_t g_free_count = 0;
    uint64_t g_pid = 1;
    uint64_t g_ticks = 0;

    uint64_t sim_alloc_page()
    {
        const uint64_t p = g_next_phys;
        g_next_phys += 0x1000ULL;
        g_pages[p].assign(4096, 0);
        ++g_alloc_count;
        return p;
    }

    bool sim_free_page(uint64_t phys)
    {
        auto it = g_pages.find(phys);
        if (it == g_pages.end())
        {
            std::fprintf(stderr, "FAIL: double/invalid free phys=0x%llx\n",
                         static_cast<unsigned long long>(phys));
            ++g_failures;
            return false;
        }
        g_pages.erase(it);
        ++g_free_count;
        return true;
    }

    uint8_t* sim_phys_to_ptr(uint64_t phys)
    {
        auto it = g_pages.find(phys);
        return it == g_pages.end() ? nullptr : it->second.data();
    }

    /* Host pointers stand in for ring-3 virtual addresses in unit tests. */
    bool sim_copy_from_user(void* dst, uint64_t src_va, size_t len)
    {
        if (!dst || (!src_va && len)) return false;
        if (len) std::memcpy(dst, reinterpret_cast<const void*>(static_cast<uintptr_t>(src_va)), len);
        return true;
    }

    bool sim_copy_to_user(uint64_t dst_va, const void* src, size_t len)
    {
        if (!src || (!dst_va && len)) return false;
        if (len) std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(dst_va)), src, len);
        return true;
    }

    bool sim_user_writable(uint64_t va, size_t len)
    {
        (void)len;
        return va != 0;
    }

    uint64_t sim_current_pid() { return g_pid; }
    uint64_t sim_get_ticks() { return g_ticks; }

    /* Virtual 800x600 GOP framebuffer capturing gui_blit_row calls. */
    constexpr uint32_t FB_W = 800;
    constexpr uint32_t FB_H = 600;
    std::vector<uint32_t> g_fb(FB_W * FB_H, 0x00111111u);
    uint32_t g_max_blit_run = 0;
    uint32_t g_blit_calls = 0;
    bool g_restore_called = false;
    uint32_t g_background_capture_calls = 0;
    uint32_t g_background_restore_calls = 0;
    uint32_t g_background_release_calls = 0;
    uint32_t g_ptr_x = 0, g_ptr_y = 0, g_ptr_btn = 0;

    bool sim_get_display_size(uint32_t* w, uint32_t* h)
    {
        *w = FB_W;
        *h = FB_H;
        return true;
    }

    bool sim_blit_row(uint32_t x, uint32_t y, uint32_t count, const uint32_t* rgb)
    {
        if (count > HEARTOS_GUI_MAX_BLIT_ROW_PIXELS)
        {
            std::fprintf(stderr, "FAIL: blit_row exceeded max (%u)\n", count);
            ++g_failures;
            return false;
        }
        if (y >= FB_H || x > FB_W || count > FB_W - x) return false;
        if (count > g_max_blit_run) g_max_blit_run = count;
        ++g_blit_calls;
        for (uint32_t i = 0; i < count; ++i)
            g_fb[y * FB_W + x + i] = rgb[i];
        return true;
    }

    bool sim_set_pointer(uint32_t x, uint32_t y, uint32_t buttons)
    {
        g_ptr_x = x;
        g_ptr_y = y;
        g_ptr_btn = buttons;
        return true;
    }

    bool sim_capture_background() { ++g_background_capture_calls; return true; }
    bool sim_restore_background() { ++g_background_restore_calls; return true; }
    void sim_release_background() { ++g_background_release_calls; }
    void sim_restore_console() { g_restore_called = true; }

    /* Input event queues. */
    std::vector<uint16_t> g_keys;
    std::vector<uint64_t> g_mouse;
    int32_t g_sim_mx = 160, g_sim_my = 120;

    bool sim_read_key(uint16_t* key)
    {
        if (g_keys.empty()) return false;
        *key = g_keys.front();
        g_keys.erase(g_keys.begin());
        return true;
    }

    bool sim_read_mouse(uint64_t* event)
    {
        if (g_mouse.empty()) return false;
        *event = g_mouse.front();
        g_mouse.erase(g_mouse.begin());
        return true;
    }

    void sim_flush_mouse() { g_mouse.clear(); }

    void push_mouse_abs(int32_t x, int32_t y, uint32_t buttons)
    {
        const int16_t dx = static_cast<int16_t>(x - g_sim_mx);
        const int16_t dy = static_cast<int16_t>(g_sim_my - y);
        g_sim_mx = x;
        g_sim_my = y;
        const uint64_t ev = HEARTOS_MOUSE_EVENT_VALID |
                            (static_cast<uint64_t>(buttons & 0x7u) << 32) |
                            (static_cast<uint64_t>(static_cast<uint16_t>(dy)) << 16) |
                            static_cast<uint16_t>(dx);
        g_mouse.push_back(ev);
    }

    void install_sim_hooks()
    {
        HostHooks h{};
        h.alloc_page = sim_alloc_page;
        h.free_page = sim_free_page;
        h.phys_to_ptr = sim_phys_to_ptr;
        h.copy_from_user = sim_copy_from_user;
        h.copy_to_user = sim_copy_to_user;
        h.user_writable = sim_user_writable;
        h.current_pid = sim_current_pid;
        h.get_ticks = sim_get_ticks;
        h.get_display_size = sim_get_display_size;
        h.blit_row = sim_blit_row;
        h.capture_background = sim_capture_background;
        h.restore_background = sim_restore_background;
        h.release_background = sim_release_background;
        h.set_pointer = sim_set_pointer;
        h.restore_console = sim_restore_console;
        h.read_key = sim_read_key;
        h.read_mouse_event = sim_read_mouse;
        h.flush_mouse_events = sim_flush_mouse;
        install_hooks(h);
    }

    uint64_t va_of(const void* p)
    {
        return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
    }

    uint64_t pack_i32(int32_t lo, int32_t hi)
    {
        return (static_cast<uint64_t>(static_cast<uint32_t>(hi)) << 32) |
               static_cast<uint32_t>(lo);
    }

    void test_export_parity_and_isolation()
    {
        using namespace Process::WinAPI;
        constexpr uint64_t STUB_BASE = 0x500000ULL;

        const char* user32_exports[] = {
            "RegisterClassA", "RegisterClassW", "RegisterClassExA", "RegisterClassExW",
            "UnregisterClassA", "UnregisterClassW",
            "CreateWindowExA", "CreateWindowExW", "DestroyWindow", "IsWindow",
            "ShowWindow", "UpdateWindow", "MoveWindow", "SetWindowPos",
            "GetWindowRect", "GetClientRect", "GetWindowTextA", "GetWindowTextW",
            "SetWindowTextA", "SetWindowTextW", "GetParent", "SetParent",
            "EnableWindow", "IsWindowEnabled", "IsWindowVisible",
            "GetMessageA", "GetMessageW", "PeekMessageA", "PeekMessageW",
            "PostMessageA", "PostMessageW", "PostQuitMessage",
            "DefWindowProcA", "DefWindowProcW", "DispatchMessageA", "DispatchMessageW",
            "SendMessageA", "SendMessageW", "TranslateMessage",
            "RegisterWindowMessageA", "RegisterWindowMessageW",
            "SetFocus", "GetFocus", "SetCapture", "ReleaseCapture", "GetCapture",
            "SetActiveWindow", "GetActiveWindow", "GetForegroundWindow",
            "GetKeyState", "GetAsyncKeyState", "GetSystemMetrics", "InvalidateRect",
            "OpenClipboard", "CloseClipboard", "EmptyClipboard",
            "SetClipboardData", "GetClipboardData", "IsClipboardFormatAvailable",
            "SetTimer", "KillTimer",
            "SetWindowLongPtrA", "SetWindowLongPtrW",
            "GetWindowLongPtrA", "GetWindowLongPtrW", "GetDlgItem",
            "MessageBoxA", "MessageBoxW",
            "GetDC", "ReleaseDC", "BeginPaint", "EndPaint", "FillRect",
            "DrawTextA", "DrawTextW",
            "SendNotifyMessageA", "SendNotifyMessageW",
            "GetWindowLongA", "GetWindowLongW",
            "SetWindowLongA", "SetWindowLongW",
            "LoadCursorA", "LoadCursorW", "LoadIconA", "LoadIconW"
        };
        const char* gdi32_exports[] = {
            "CreateCompatibleDC", "DeleteDC", "CreateCompatibleBitmap",
            "CreateSolidBrush", "CreatePen", "CreateFontA", "CreateFontW",
            "CreateFontIndirectA", "CreateFontIndirectW",
            "SelectObject", "DeleteObject", "GetStockObject",
            "MoveToEx", "LineTo", "Rectangle", "Ellipse", "SetPixel", "GetPixel",
            "BitBlt", "StretchBlt", "PatBlt",
            "SetBkMode", "SetTextColor", "SetBkColor",
            "TextOutA", "TextOutW", "GetTextMetricsA", "GetTextMetricsW",
            "GetTextExtentPoint32A", "GetTextExtentPoint32W",
            "CreateDCA", "CreateDCW"
        };

        for (const char* sym : user32_exports)
        {
            Process::PE64::ImportModule mod{};
            Process::PE64::Import imp{};
            std::strcpy(mod.name, "USER32.dll");
            std::strcpy(imp.name, sym);
            uint64_t a_static = 0, a_dyn = 0, a_bad = 0;
            Error e = Error::None;
            CHECK(resolve_import(mod, imp, STUB_BASE, &a_static, &e));
            CHECK(resolve_export("USER32.dll", sym, STUB_BASE, &a_dyn, &e));
            CHECK(a_static == a_dyn);
            CHECK(a_static >= STUB_BASE + PHASE20_USER32_OFFSET &&
                  a_static < STUB_BASE + PHASE20_USER32_OFFSET + STUB_PAGE_SIZE);
            /* Must reject on GDI32.dll and KERNEL32.dll. */
            CHECK(!resolve_export("GDI32.dll", sym, STUB_BASE, &a_bad, &e));
            CHECK(e == Error::UnsupportedImport);
            CHECK(!resolve_export("KERNEL32.dll", sym, STUB_BASE, &a_bad, &e));
        }

        for (const char* sym : gdi32_exports)
        {
            Process::PE64::ImportModule mod{};
            Process::PE64::Import imp{};
            std::strcpy(mod.name, "GDI32.dll");
            std::strcpy(imp.name, sym);
            uint64_t a_static = 0, a_dyn = 0, a_bad = 0;
            Error e = Error::None;
            CHECK(resolve_import(mod, imp, STUB_BASE, &a_static, &e));
            CHECK(resolve_export("GDI32.dll", sym, STUB_BASE, &a_dyn, &e));
            CHECK(a_static == a_dyn);
            CHECK(a_static >= STUB_BASE + PHASE20_GDI32_OFFSET &&
                  a_static < STUB_BASE + PHASE20_GDI32_OFFSET + STUB_PAGE_SIZE);
            CHECK(!resolve_export("USER32.dll", sym, STUB_BASE, &a_bad, &e));
            CHECK(e == Error::UnsupportedImport);
            CHECK(!resolve_export("MSVCRT.dll", sym, STUB_BASE, &a_bad, &e));
        }

        /* Ordinal imports must be rejected. */
        {
            Process::PE64::ImportModule mod{};
            Process::PE64::Import imp{};
            std::strcpy(mod.name, "USER32.dll");
            imp.by_ordinal = true;
            imp.ordinal = 1;
            uint64_t addr = 0;
            Error e = Error::None;
            CHECK(!resolve_import(mod, imp, STUB_BASE, &addr, &e));
            CHECK(e == Error::UnsupportedOrdinal);
        }

        /* Built-in module handle round-trip for USER32 and GDI32. */
        const uint64_t hu = builtin_module_handle(7, BuiltinModule::User32);
        const uint64_t hg = builtin_module_handle(7, BuiltinModule::Gdi32);
        BuiltinModule out_m{};
        CHECK(hu != 0 && hg != 0 && hu != hg);
        CHECK(builtin_module_from_handle(7, hu, &out_m) && out_m == BuiltinModule::User32);
        CHECK(builtin_module_from_handle(7, hg, &out_m) && out_m == BuiltinModule::Gdi32);
        CHECK(!builtin_module_from_handle(8, hu, &out_m));
        char name_buf[32]{};
        CHECK(builtin_module_name(BuiltinModule::User32, name_buf, sizeof(name_buf)) &&
              std::strcmp(name_buf, "USER32.dll") == 0);
        CHECK(builtin_module_name(BuiltinModule::Gdi32, name_buf, sizeof(name_buf)) &&
              std::strcmp(name_buf, "GDI32.dll") == 0);

        /* Stub page builders produce exact 4 KiB images. */
        uint8_t u_page[STUB_PAGE_SIZE]{}, g_page[STUB_PAGE_SIZE]{};
        CHECK(build_phase20_user32_page(u_page, sizeof(u_page)));
        CHECK(build_phase20_gdi32_page(g_page, sizeof(g_page)));
        CHECK(u_page[0] == 0xB8 && u_page[1] == 120); /* mov eax, 120 */
        CHECK(g_page[0] == 0xB8 && g_page[1] == 121); /* mov eax, 121 */
        std::printf("PASS: Phase 20 export parity (%zu USER32 + %zu GDI32 + strict rejections)\n",
                    sizeof(user32_exports) / sizeof(user32_exports[0]),
                    sizeof(gdi32_exports) / sizeof(gdi32_exports[0]));
    }

    uint32_t create_test_window(const char* cls, const char* title,
                                uint32_t style, int32_t x, int32_t y,
                                int32_t w, int32_t h, uint32_t parent,
                                uint64_t id, uint64_t* out_wndproc = nullptr)
    {
        CreateWindowArgs64 args{};
        args.style = style;
        args.class_name_ptr = va_of(cls);
        args.window_name_ptr = va_of(title);
        args.x = x;
        args.y = y;
        args.width = w;
        args.height = h;
        args.parent_hwnd = parent;
        args.menu_or_id = id;
        const uint32_t hwnd = static_cast<uint32_t>(
            dispatch_user32(U32_CREATE_WINDOW, va_of(&args), 0, 0, 0));
        if (out_wndproc) *out_wndproc = args.out_wndproc;
        return hwnd;
    }

    void test_windows_messages_controls_and_isolation()
    {
        reset_all();
        g_sim_mx = 160; g_sim_my = 120;
        g_keys.clear(); g_mouse.clear();
        g_pid = 1;
        g_ticks = 10;
        CHECK(g_alloc_count == g_free_count);

        /* Non-GUI process allocates 0 pages. */
        CHECK(!process_has_windows(99));
        CHECK(g_alloc_count == g_free_count);

        /* Bounded stock cursor/icon pseudo-handles are typed and distinct. */
        CHECK(dispatch_user32(U32_LOAD_CURSOR, 0, 0, 0, 0) == HCURSOR_STOCK);
        CHECK(dispatch_user32(U32_LOAD_ICON, 0, 0, 0, 0) == HICON_STOCK);
        CHECK(HCURSOR_STOCK != HICON_STOCK);

        const char* cls_name = "HeartTestWnd";
        const char* cls_dup = "hearttestwnd";
        WndClass64 wc{};
        wc.style = 3;
        wc.lpfnWndProc = 0x140001234ULL;
        wc.hbrBackground = 6; /* COLOR_WINDOW+1 */
        wc.lpszClassName = va_of(cls_name);
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wc), 0, 0, 0) != 0);
        /* Duplicate class name (case-insensitive) fails. */
        WndClass64 wc2 = wc;
        wc2.lpszClassName = va_of(cls_dup);
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wc2), 0, 0, 0) == 0);

        /* Register wide class via WNDCLASSEXW. */
        const uint16_t wcls[] = {'W','i','d','e','C','l','s',0};
        WndClassEx64 wcx{};
        wcx.cbSize = sizeof(wcx);
        wcx.lpfnWndProc = 0x140005678ULL;
        wcx.lpszClassName = va_of(wcls);
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wcx), 1, 1, 0) != 0);

        /* Create main overlapped window. */
        uint64_t got_proc = 0;
        const uint32_t hwnd = create_test_window(
            cls_name, "Hello GUI", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            40, 30, 320, 240, 0, 0, &got_proc);
        CHECK(hwnd != 0);
        CHECK(got_proc == 0x140001234ULL);
        CHECK(process_has_windows(1));
        CHECK(dispatch_user32(U32_IS_WINDOW, hwnd, 0, 0, 0) == 1);
        CHECK(dispatch_user32(U32_IS_WINDOW_VISIBLE, hwnd, 0, 0, 0) == 1);
        CHECK(dispatch_user32(U32_IS_WINDOW_ENABLED, hwnd, 0, 0, 0) == 1);

        /* Rects, text A/W, SetWindowLongPtr, MoveWindow. */
        Rect64 wr{}, cr{};
        CHECK(dispatch_user32(U32_GET_WINDOW_RECT, hwnd, va_of(&wr), 0, 0) == 1);
        CHECK(wr.left == 40 && wr.top == 30 && wr.right == 360 && wr.bottom == 270);
        CHECK(dispatch_user32(U32_GET_CLIENT_RECT, hwnd, va_of(&cr), 0, 0) == 1);
        CHECK(cr.left == 0 && cr.top == 0 && cr.right > 0 && cr.bottom > 0 && cr.bottom < 240);

        char tbuf[64]{};
        CHECK(dispatch_user32(U32_GET_WINDOW_TEXT, hwnd, va_of(tbuf), sizeof(tbuf), 0) == 9);
        CHECK(std::strcmp(tbuf, "Hello GUI") == 0);
        const uint16_t new_wtitle[] = {'H','i',' ','W',0};
        CHECK(dispatch_user32(U32_SET_WINDOW_TEXT, hwnd, va_of(new_wtitle), 1, 0) == 1);
        uint16_t wbuf[32]{};
        CHECK(dispatch_user32(U32_GET_WINDOW_TEXT, hwnd, va_of(wbuf), 32, 1) == 4);
        CHECK(wbuf[0] == 'H' && wbuf[3] == 'W' && wbuf[4] == 0);

        CHECK(dispatch_user32(U32_SET_WINDOW_LONG, hwnd, static_cast<uint64_t>(-21), 0xCAFEBABEULL, 0) == 0);
        CHECK(dispatch_user32(U32_GET_WINDOW_LONG, hwnd, static_cast<uint64_t>(-21), 0, 0) == 0xCAFEBABEULL);

        CHECK(dispatch_user32(U32_MOVE_WINDOW, hwnd, pack_i32(60, 50), pack_i32(340, 250), 1) == 1);
        CHECK(dispatch_user32(U32_GET_WINDOW_RECT, hwnd, va_of(&wr), 0, 0) == 1);
        CHECK(wr.left == 60 && wr.top == 50 && wr.right == 400 && wr.bottom == 300);

        /* Cross-process isolation: PID 2 cannot inspect, mutate, or destroy PID 1's window. */
        g_pid = 2;
        CHECK(dispatch_user32(U32_IS_WINDOW, hwnd, 0, 0, 0) == 0);
        CHECK(dispatch_user32(U32_DESTROY_WINDOW, hwnd, 0, 0, 0) == 0);
        CHECK(dispatch_user32(U32_SET_WINDOW_TEXT, hwnd, va_of("hack"), 0, 0) == 0);
        g_pid = 1;
        CHECK(dispatch_user32(U32_IS_WINDOW, hwnd, 0, 0, 0) == 1);

        /* Built-in controls: BUTTON (id 101), EDIT (id 102), STATIC (id 103). */
        const uint32_t btn = create_test_window(
            "BUTTON", "Click", WS_CHILD | WS_VISIBLE, 10, 10, 80, 26, hwnd, 101);
        const uint32_t edt = create_test_window(
            "EDIT", "A", WS_CHILD | WS_VISIBLE, 10, 46, 120, 24, hwnd, 102);
        const uint32_t lbl = create_test_window(
            "STATIC", "Label", WS_CHILD | WS_VISIBLE, 10, 80, 120, 20, hwnd, 103);
        CHECK(btn != 0 && edt != 0 && lbl != 0);
        CHECK(dispatch_user32(U32_GET_PARENT, btn, 0, 0, 0) == hwnd);
        CHECK(dispatch_user32(U32_GET_DLG_ITEM, hwnd, 101, 0, 0) == btn);
        CHECK(dispatch_user32(U32_GET_DLG_ITEM, hwnd, 102, 0, 0) == edt);

        /* Drain initial WM_SIZE / WM_MOVE / etc. */
        Msg64 m{};
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}

        /* Focus EDIT and type 'B', 'C', Backspace via poll_input -> EN_CHANGE & text check. */
        dispatch_user32(U32_SET_FOCUS, edt, 0, 0, 0);
        CHECK(dispatch_user32(U32_GET_FOCUS, 0, 0, 0, 0) == edt);
        g_keys.push_back('B');
        g_keys.push_back('C');
        g_keys.push_back('\b');
        poll_input(0);
        CHECK(dispatch_user32(U32_GET_WINDOW_TEXT, edt, va_of(tbuf), sizeof(tbuf), 0) == 2);
        CHECK(std::strcmp(tbuf, "AB") == 0);
        bool saw_en_change = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
        {
            if (m.message == WM_COMMAND && (m.wParam & 0xFFFFu) == 102 &&
                ((m.wParam >> 16) & 0xFFFFu) == EN_CHANGE)
                saw_en_change = true;
        }
        CHECK(saw_en_change);

        const int32_t cap_h = static_cast<int32_t>(dispatch_user32(U32_GET_SYSTEM_METRICS, SM_CYCAPTION, 0, 0, 0));
        const int32_t bdr_w = static_cast<int32_t>(dispatch_user32(U32_GET_SYSTEM_METRICS, SM_CXBORDER, 0, 0, 0));
        /* Multiline EDIT text is top-aligned, advances one line per LF, and
           accepts Enter as a real line break (not a silently discarded key). */
        const uint32_t multi_edt = create_test_window(
            "EDIT", "A\nB", WS_CHILD | WS_VISIBLE | WS_BORDER | 0x0004u,
            150, 46, 120, 70, hwnd, 104);
        CHECK(multi_edt != 0);
        dispatch_user32(U32_SET_FOCUS, multi_edt, 0, 0, 0);
        CHECK(present_desktop());
        CHECK(g_background_capture_calls == 1);
        CHECK(g_background_restore_calls >= 1);
        const uint32_t restores_before_repeat = g_background_restore_calls;
        CHECK(present_desktop());
        CHECK(g_background_capture_calls == 1);
        CHECK(g_background_restore_calls == restores_before_repeat + 1);
        const int32_t text_px = 60 + bdr_w + 150 + 4;
        const int32_t text_py = 50 + cap_h + 46 + 4;
        bool first_line_ink = false, second_line_ink = false;
        for (int32_t yy = text_py; yy < text_py + 7; ++yy)
            for (int32_t xx = text_px; xx < text_px + 6; ++xx)
                if (g_fb[static_cast<size_t>(yy) * FB_W + xx] == 0) first_line_ink = true;
        for (int32_t yy = text_py + 8; yy < text_py + 15; ++yy)
            for (int32_t xx = text_px; xx < text_px + 6; ++xx)
                if (g_fb[static_cast<size_t>(yy) * FB_W + xx] == 0) second_line_ink = true;
        CHECK(first_line_ink && second_line_ink);
        g_keys.push_back('C');
        g_keys.push_back('\r');
        poll_input(0);
        CHECK(dispatch_user32(U32_GET_WINDOW_TEXT, multi_edt, va_of(tbuf), sizeof(tbuf), 0) == 5);
        CHECK(std::strcmp(tbuf, "A\nBC\n") == 0);

        /* STATIC control must clear its background on repaint so changing
           text (e.g. WinPad character count) does not leave stale glyphs. */
        const uint32_t dyn_lbl = create_test_window(
            "STATIC", "WWWWWW", WS_CHILD | WS_VISIBLE,
            10, 120, 120, 18, hwnd, 105);
        CHECK(dyn_lbl != 0);
        CHECK(present_desktop());
        dispatch_user32(U32_SET_WINDOW_TEXT, dyn_lbl, va_of("."), 0, 0);
        CHECK(present_desktop());
        const int32_t lbl_x = 60 + bdr_w + 10 + 18; /* inside 4th 'W', past '.' */
        const int32_t lbl_y = 50 + cap_h + 120 + 2;
        bool stale_static_ink = false;
        for (int32_t yy = lbl_y; yy < lbl_y + 7; ++yy)
            for (int32_t xx = lbl_x; xx < lbl_x + 30; ++xx)
                if (g_fb[static_cast<size_t>(yy) * FB_W + xx] == 0) stale_static_ink = true;
        CHECK(!stale_static_ink);

        /* Click BUTTON via PS/2 mouse -> BN_CLICKED WM_COMMAND on parent. */
        const int32_t bx = 60 + bdr_w + 10 + 15;
        const int32_t by = 50 + cap_h + 10 + 10;
        push_mouse_abs(bx, by, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(bx, by, 0);
        poll_input(0);
        bool saw_bn_clicked = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
        {
            if (m.message == WM_COMMAND && (m.wParam & 0xFFFFu) == 101 &&
                ((m.wParam >> 16) & 0xFFFFu) == BN_CLICKED)
                saw_bn_clicked = true;
        }
        CHECK(saw_bn_clicked);

        /* Mouse capture: releasing outside a child button must clear its
           pressed state without activating it, and the next click must work. */
        push_mouse_abs(bx, by, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(500, 500, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(500, 500, 0);
        poll_input(0);
        bool clicked_after_outside_release = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.message == WM_COMMAND && (m.wParam & 0xFFFFu) == 101 &&
                ((m.wParam >> 16) & 0xFFFFu) == BN_CLICKED)
                clicked_after_outside_release = true;
        CHECK(!clicked_after_outside_release);
        push_mouse_abs(bx, by, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(bx, by, 0);
        poll_input(0);
        bool clicked_after_recovery = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.message == WM_COMMAND && (m.wParam & 0xFFFFu) == 101 &&
                ((m.wParam >> 16) & 0xFFFFu) == BN_CLICKED)
                clicked_after_recovery = true;
        CHECK(clicked_after_recovery);

        /* Mouse movement is delivered in client coordinates to the active
           window, including the caption/border offset. */
        push_mouse_abs(150, 150, 0);
        poll_input(0);
        bool saw_mouse_move = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.hwnd == hwnd && m.message == WM_MOUSEMOVE)
                saw_mouse_move = true;
        CHECK(saw_mouse_move);

        /* Right-button transitions remain paired when released outside. */
        push_mouse_abs(150, 150, HEARTOS_MOUSE_BUTTON_RIGHT);
        push_mouse_abs(500, 500, HEARTOS_MOUSE_BUTTON_RIGHT);
        push_mouse_abs(500, 500, 0);
        poll_input(0);
        bool saw_right_down = false, saw_right_up = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
        {
            if (m.hwnd == hwnd && m.message == WM_RBUTTONDOWN) saw_right_down = true;
            if (m.hwnd == hwnd && m.message == WM_RBUTTONUP) saw_right_up = true;
        }
        CHECK(saw_right_down && saw_right_up);

        /* Titlebar drag moves window by (+20, +15). */
        push_mouse_abs(120, 50 + 8, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(140, 50 + 23, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(140, 50 + 23, 0);
        poll_input(0);
        CHECK(dispatch_user32(U32_GET_WINDOW_RECT, hwnd, va_of(&wr), 0, 0) == 1);
        CHECK(wr.left == 80 && wr.top == 65);

        /* Titlebar close button posts WM_CLOSE. */
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}
        push_mouse_abs(wr.right - 10, wr.top + 8, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(wr.right - 10, wr.top + 8, 0);
        poll_input(0);
        bool saw_close = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.hwnd == hwnd && m.message == WM_CLOSE) saw_close = true;
        CHECK(saw_close);

        /* Timer delivery & KillTimer. */
        CHECK(dispatch_user32(U32_SET_TIMER, hwnd, 7, 50, 0) == 7);
        g_ticks += 6; /* 60ms >= 50ms */
        CHECK(dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), hwnd, pack_i32(WM_TIMER, WM_TIMER), PM_REMOVE) != 0);
        CHECK(m.message == WM_TIMER && m.wParam == 7);
        CHECK(dispatch_user32(U32_KILL_TIMER, hwnd, 7, 0, 0) == 1);

        /* RegisterWindowMessageA/W parity. */
        const uint32_t wm1 = static_cast<uint32_t>(dispatch_user32(U32_REGISTER_WM, va_of("HeartCustomMsg"), 0, 0, 0));
        const uint16_t wm_w[] = {'H','e','a','r','t','C','u','s','t','o','m','M','s','g',0};
        const uint32_t wm2 = static_cast<uint32_t>(dispatch_user32(U32_REGISTER_WM, va_of(wm_w), 1, 0, 0));
        CHECK(wm1 >= 0xC000 && wm1 == wm2);

        /* Modal MessageBoxA + click OK returns IDOK. */
        const uint32_t mb = static_cast<uint32_t>(
            dispatch_user32(U32_MSGBOX_CREATE, va_of("Proceed?"), va_of("Confirm"), MB_OKCANCEL, 0));
        CHECK(mb != 0);
        push_mouse_abs(220 + bdr_w + 72 + 20, 180 + cap_h + 68 + 10, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(220 + bdr_w + 72 + 20, 180 + cap_h + 68 + 10, 0);
        const uint64_t mb_res = dispatch_user32(U32_MSGBOX_CHECK, mb, 0, 0, 0);
        CHECK(mb_res == IDOK);

        /* GetMessage must never wait for PIT ticks inside syscall 0x80:
           the interrupt gate clears IF, so a timed kernel spin cannot make
           progress.  With a frozen host tick counter, an empty queue returns
           WM_NULL promptly; a subsequent fresh mouse event is still pumped. */
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}
        CHECK(dispatch_user32(U32_GET_MESSAGE, va_of(&m), 0, 0, 0) == 1);
        CHECK(m.message == WM_NULL);
        const int32_t fresh_button_x = wr.left + bdr_w + 10 + 15;
        const int32_t fresh_button_y = wr.top + cap_h + 10 + 10;
        push_mouse_abs(fresh_button_x, fresh_button_y, HEARTOS_MOUSE_BUTTON_LEFT);
        CHECK(dispatch_user32(U32_GET_MESSAGE, va_of(&m), 0, 0, 0) == 1);
        CHECK(m.message == WM_LBUTTONDOWN);
        push_mouse_abs(fresh_button_x, fresh_button_y, 0);
        poll_input(0);

        /* PostQuitMessage -> GetMessage returns 0 with WM_QUIT. */
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}
        dispatch_user32(U32_POST_QUIT_MESSAGE, 42, 0, 0, 0);
        CHECK(dispatch_user32(U32_GET_MESSAGE, va_of(&m), 0, 0, 0) == 0);
        CHECK(m.message == WM_QUIT && m.wParam == 42);

        /* DestroyWindow invalidates stale handle; UnregisterClass succeeds. */
        CHECK(dispatch_user32(U32_DESTROY_WINDOW, hwnd, 0, 0, 0) == 1);
        CHECK(dispatch_user32(U32_IS_WINDOW, hwnd, 0, 0, 0) == 0);
        CHECK(dispatch_user32(U32_IS_WINDOW, btn, 0, 0, 0) == 0);
        CHECK(dispatch_user32(U32_UNREGISTER_CLASS, va_of(cls_name), 0, 0, 0) == 1);

        std::printf("PASS: Phase 20 windows, messages, controls, input, timers, MessageBox, isolation\n");
    }

    void test_desktop_pointer_handoff_and_stale_input_flush()
    {
        reset_all();
        g_sim_mx = 160; g_sim_my = 120;
        g_keys.clear(); g_mouse.clear();
        g_pid = 1;
        g_ticks = 20;
        g_fb.assign(FB_W * FB_H, 0x00111111u);
        g_blit_calls = 0;
        g_max_blit_run = 0;

        /* Events queued for the Win64 ring while HDesktop owns the screen. */
        push_mouse_abs(430, 310, 0);
        push_mouse_abs(440, 320, HEARTOS_MOUSE_BUTTON_LEFT);
        CHECK(g_mouse.size() == 2);

        /* HDesktop moves its cursor via GUI_SET_POINTER while no Win64
         * window exists; the compositor must mirror that absolute position. */
        set_pointer_position(420, 300, 0);

        WndClass64 wc{};
        wc.lpfnWndProc = 0x140001000ULL;
        wc.lpszClassName = va_of("HandoffTest");
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wc), 0, 0, 0) != 0);
        const uint32_t hwnd = create_test_window(
            "HandoffTest", "Handoff", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            400, 250, 220, 180, 0, 0);
        CHECK(hwnd != 0);
        /* Starting the first Win64 GUI session discarded stale desktop-era
         * events instead of delivering a phantom click into the new app. */
        CHECK(g_mouse.empty());

        CHECK(present_desktop());
        CHECK(g_ptr_x == 420 && g_ptr_y == 300 && g_ptr_btn == 0);

        Msg64 m{};
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}

        /* A real click at the handoff position must hit the new window. */
        g_sim_mx = 420; g_sim_my = 300;
        push_mouse_abs(420, 300, HEARTOS_MOUSE_BUTTON_LEFT);
        poll_input(0);
        push_mouse_abs(420, 300, 0);
        poll_input(0);
        bool saw_down = false, saw_up = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
        {
            if (m.hwnd == hwnd && m.message == WM_LBUTTONDOWN) saw_down = true;
            if (m.hwnd == hwnd && m.message == WM_LBUTTONUP) saw_up = true;
        }
        CHECK(saw_down && saw_up);

        /* Movement is relative and must remain coherent after the flush. */
        push_mouse_abs(430, 310, 0);
        poll_input(0);
        bool saw_move = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
        {
            if (m.hwnd == hwnd && m.message == WM_MOUSEMOVE) saw_move = true;
        }
        CHECK(saw_move);
        CHECK(present_desktop());
        CHECK(g_ptr_x == 430 && g_ptr_y == 310);

        cleanup_process(1);
        CHECK(g_alloc_count == g_free_count);
        CHECK(g_pages.empty());
        std::printf("PASS: desktop pointer handoff, stale GUI-event flush, click routing\n");
    }

    void test_gdi_compositor_and_clipboard()
    {
        reset_all();
        g_sim_mx = 160; g_sim_my = 120;
        g_keys.clear(); g_mouse.clear();
        g_pid = 1;
        g_fb.assign(FB_W * FB_H, 0x00111111u);
        g_blit_calls = 0;
        g_max_blit_run = 0;

        WndClass64 wc{};
        wc.lpfnWndProc = 0x140001000ULL;
        wc.lpszClassName = va_of("GdiTest");
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wc), 0, 0, 0) != 0);
        const uint32_t hwnd = create_test_window(
            "GdiTest", "Canvas", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, 260, 200, 0, 0);
        CHECK(hwnd != 0);

        const uint32_t hdc = static_cast<uint32_t>(dispatch_gdi32(G32_GET_DC, hwnd, 0, 0, 0));
        CHECK(hdc != 0);

        /* SetPixel / GetPixel with COLORREF 0x00BBGGRR (unpacked a2=x, a3=y, a4=color). */
        const uint32_t red_cr = 0x000000FFu;
        const uint32_t green_cr = 0x0000FF00u;
        const uint32_t blue_cr = 0x00FF0000u;
        dispatch_gdi32(G32_SET_PIXEL, hdc, 5, 6, red_cr);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 5, 6, 0) == red_cr);

        /* Brush + FillRect + Pen + Rectangle + MoveToEx/LineTo + Ellipse. */
        const uint32_t br = static_cast<uint32_t>(dispatch_gdi32(G32_CREATE_SOLID_BRUSH, green_cr, 0, 0, 0));
        const uint32_t pen = static_cast<uint32_t>(dispatch_gdi32(G32_CREATE_PEN, PS_SOLID, 1, blue_cr, 0));
        CHECK(br != 0 && pen != 0);
        Rect64 rc{10, 10, 60, 50};
        CHECK(dispatch_gdi32(G32_FILL_RECT, hdc, va_of(&rc), br, 0) == 1);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 20, 20, 0) == green_cr);

        const uint32_t old_br = static_cast<uint32_t>(dispatch_gdi32(G32_SELECT_OBJECT, hdc, br, 0, 0));
        const uint32_t old_pen = static_cast<uint32_t>(dispatch_gdi32(G32_SELECT_OBJECT, hdc, pen, 0, 0));
        CHECK(old_br != 0 && old_pen != 0);
        GdiDrawArgs64 box{};
        box.hdc = hdc; box.x = 70; box.y = 10; box.w = 110; box.h = 50;
        CHECK(dispatch_gdi32(G32_RECTANGLE, va_of(&box), 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 70, 10, 0) == blue_cr);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 85, 25, 0) == green_cr);

        CHECK(dispatch_gdi32(G32_MOVE_TO_EX, hdc, 0, 80, 0) == 1);
        CHECK(dispatch_gdi32(G32_LINE_TO, hdc, 40, 80, 0) == 1);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 20, 80, 0) == blue_cr);

        GdiDrawArgs64 ell{};
        ell.hdc = hdc; ell.x = 120; ell.y = 10; ell.w = 160; ell.h = 50;
        CHECK(dispatch_gdi32(G32_ELLIPSE, va_of(&ell), 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 140, 30, 0) == green_cr);

        /* Memory DC + Compatible Bitmap + BitBlt + StretchBlt. */
        const uint32_t mdc = static_cast<uint32_t>(dispatch_gdi32(G32_CREATE_COMPAT_DC, hdc, 0, 0, 0));
        const uint32_t bmp = static_cast<uint32_t>(dispatch_gdi32(G32_CREATE_COMPAT_BMP, hdc, 16, 16, 0));
        CHECK(mdc != 0 && bmp != 0);
        CHECK(dispatch_gdi32(G32_SELECT_OBJECT, mdc, bmp, 0, 0) != 0);
        dispatch_gdi32(G32_SET_PIXEL, mdc, 2, 2, red_cr);
        GdiDrawArgs64 blt{};
        blt.hdc = hdc; blt.x = 10; blt.y = 100; blt.w = 16; blt.h = 16;
        blt.src_hdc = mdc; blt.sx = 0; blt.sy = 0; blt.rop_or_flags = SRCCOPY;
        CHECK(dispatch_gdi32(G32_BIT_BLT, va_of(&blt), 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 12, 102, 0) == red_cr);

        blt.x = 40; blt.y = 100; blt.w = 32; blt.h = 32; blt.sw = 16; blt.sh = 16;
        CHECK(dispatch_gdi32(G32_STRETCH_BLT, va_of(&blt), 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_GET_PIXEL, hdc, 44, 104, 0) == red_cr);

        /* TextOut + TextMetrics + TextExtent. */
        GdiDrawArgs64 txt{};
        txt.hdc = hdc; txt.x = 10; txt.y = 140; txt.w = 5;
        txt.ptr = va_of("HEART");
        CHECK(dispatch_gdi32(G32_SET_TEXT_COLOR, hdc, 0x00000000u, 0, 0) != 0xFFFFFFFFu);
        CHECK(dispatch_gdi32(G32_TEXT_OUT, va_of(&txt), 0, 0, 0) == 1);
        TextMetricA64 tm{};
        CHECK(dispatch_gdi32(G32_GET_TEXT_METRICS, hdc, va_of(&tm), 0, 0) == 1);
        CHECK(tm.tmHeight == static_cast<int32_t>(FONT_CELL_H));
        Size64 sz{};
        CHECK(dispatch_gdi32(G32_GET_TEXT_EXTENT, hdc, va_of("HEART"), 5, va_of(&sz)) == 1);
        CHECK(sz.cx == static_cast<int32_t>(5 * FONT_CELL_W) && sz.cy == static_cast<int32_t>(FONT_CELL_H));

        /* ReleaseDC + DeleteObject/DeleteDC. */
        CHECK(dispatch_gdi32(G32_RELEASE_DC, hwnd, hdc, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_DELETE_DC, mdc, 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_DELETE_OBJECT, bmp, 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_DELETE_OBJECT, br, 0, 0, 0) == 1);
        CHECK(dispatch_gdi32(G32_DELETE_OBJECT, pen, 0, 0, 0) == 1);

        /* Compositor emits rows within max width and draws actual green client pixel. */
        CHECK(present_desktop());
        CHECK(g_blit_calls > 0 && g_max_blit_run <= HEARTOS_GUI_MAX_BLIT_ROW_PIXELS);
        const int32_t cap_h = static_cast<int32_t>(dispatch_user32(U32_GET_SYSTEM_METRICS, SM_CYCAPTION, 0, 0, 0));
        const int32_t bdr_w = static_cast<int32_t>(dispatch_user32(U32_GET_SYSTEM_METRICS, SM_CXBORDER, 0, 0, 0));
        const uint32_t fb_px = g_fb[(20 + cap_h + 20) * FB_W + (20 + bdr_w + 20)];
        CHECK(fb_px == 0x0000FF00u); /* RGB green */

        /* Clipboard CF_TEXT and CF_UNICODETEXT round-trip. */
        CHECK(dispatch_user32(U32_OPEN_CLIPBOARD, hwnd, 0, 0, 0) == 1);
        CHECK(dispatch_user32(U32_EMPTY_CLIPBOARD, 0, 0, 0, 0) == 1);
        CHECK(dispatch_user32(U32_SET_CLIPBOARD_DATA, CF_TEXT, va_of("ClipOK"), 0, 0) != 0);
        CHECK(dispatch_user32(U32_IS_CLIP_AVAIL, CF_TEXT, 0, 0, 0) == 1);
        char cbuf[32]{};
        CHECK(dispatch_user32(U32_GET_CLIPBOARD_DATA, CF_TEXT, va_of(cbuf), sizeof(cbuf), 0) != 0);
        CHECK(std::strcmp(cbuf, "ClipOK") == 0);
        const uint16_t wclip[] = {'W','O','K',0};
        CHECK(dispatch_user32(U32_SET_CLIPBOARD_DATA, CF_UNICODETEXT, va_of(wclip), 0, 0) != 0);
        uint16_t wcbuf[16]{};
        CHECK(dispatch_user32(U32_GET_CLIPBOARD_DATA, CF_UNICODETEXT, va_of(wcbuf), sizeof(wcbuf), 0) != 0);
        CHECK(wcbuf[0] == 'W' && wcbuf[1] == 'O' && wcbuf[2] == 'K' && wcbuf[3] == 0);
        CHECK(dispatch_user32(U32_CLOSE_CLIPBOARD, 0, 0, 0, 0) == 1);

        /* Clean up processes and verify zero physical page leaks! */
        cleanup_process(1);
        cleanup_process(2);
        CHECK(g_alloc_count == g_free_count);
        CHECK(g_pages.empty());
        CHECK(!process_has_windows(1));
        CHECK(g_restore_called);
        std::printf("PASS: Phase 20 GDI32, compositor (%u blits, max run %u), clipboard, 0 page leaks\n",
                    g_blit_calls, g_max_blit_run);
    }

    void test_taskbar_minimize_restore_and_background_release()
    {
        reset_all();
        g_sim_mx = 160; g_sim_my = 120;
        g_keys.clear(); g_mouse.clear();
        g_pid = 1;
        g_ticks = 100;
        g_fb.assign(FB_W * FB_H, 0x00111111u);
        g_background_capture_calls = 0;
        g_background_restore_calls = 0;
        g_background_release_calls = 0;

        WndClass64 wc{};
        wc.lpfnWndProc = 0x140001000ULL;
        wc.lpszClassName = va_of("TaskbarTest");
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wc), 0, 0, 0) != 0);

        /* Window overlapping the bottom 24px (y=400..595) must still receive
           clicks when NO window is minimized. */
        const uint32_t hwnd = create_test_window(
            "TaskbarTest", "WinPad",
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            40, 400, 300, 195, 0, 0);
        CHECK(hwnd != 0);
        CHECK(present_desktop());
        CHECK(g_background_capture_calls == 1);
        CHECK(g_background_release_calls == 0);

        Msg64 m{};
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}
        push_mouse_abs(120, FB_H - 10, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(120, FB_H - 10, 0);
        poll_input(0);
        bool saw_bottom_click = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.hwnd == hwnd && m.message == WM_LBUTTONDOWN) saw_bottom_click = true;
        CHECK(saw_bottom_click);

        /* Minimize via titlebar minimize button (x in [w-44, w-24)). */
        const int32_t min_x = 40 + 300 - 34;
        const int32_t min_y = 400 + 8;
        push_mouse_abs(min_x, min_y, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(min_x, min_y, 0);
        poll_input(0);
        CHECK(present_desktop());

        /* Taskbar button text at bar_y+8..bar_y+14 must render white glyph
           pixels across multiple distinct rows (not one repeated row). */
        const uint32_t bar_y = FB_H - 24;
        bool saw_text_pixel = false;
        bool rows_differ = false;
        std::vector<uint32_t> first_row(140, 0);
        for (uint32_t r = 0; r < 7; ++r)
        {
            const uint32_t y = bar_y + 8 + r;
            for (uint32_t x = 0; x < 140; ++x)
            {
                const uint32_t px = g_fb[static_cast<size_t>(y) * FB_W + (4 + x)];
                if (px == 0x00FFFFFFu) saw_text_pixel = true;
                if (r == 0) first_row[x] = px;
                else if (px != first_row[x]) rows_differ = true;
            }
        }
        CHECK(saw_text_pixel);
        CHECK(rows_differ);

        /* Clicking empty taskbar area past the button must not restore it. */
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0) {}
        push_mouse_abs(500, bar_y + 12, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(500, bar_y + 12, 0);
        poll_input(0);
        bool restored_by_empty_area = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.hwnd == hwnd && m.message == WM_PAINT) restored_by_empty_area = true;
        CHECK(!restored_by_empty_area);

        /* Clicking the taskbar button restores the window and posts WM_PAINT. */
        push_mouse_abs(40, bar_y + 12, HEARTOS_MOUSE_BUTTON_LEFT);
        push_mouse_abs(40, bar_y + 12, 0);
        poll_input(0);
        bool restored_paint = false;
        while (dispatch_user32(U32_PEEK_MESSAGE, va_of(&m), 0, 0, PM_REMOVE) != 0)
            if (m.hwnd == hwnd && m.message == WM_PAINT) restored_paint = true;
        CHECK(restored_paint);

        /* cleanup_process() on last visible GUI window must release the
           saved background and clear the capture flag for the next session. */
        cleanup_process(1);
        CHECK(g_background_release_calls >= 1);
        CHECK(g_alloc_count == g_free_count);
        CHECK(g_pages.empty());

        const uint32_t captures_before = g_background_capture_calls;
        g_pid = 2;
        CHECK(dispatch_user32(U32_REGISTER_CLASS, va_of(&wc), 0, 0, 0) != 0);
        const uint32_t hwnd2 = create_test_window(
            "TaskbarTest", "Second",
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            50, 50, 200, 150, 0, 0);
        CHECK(hwnd2 != 0);
        CHECK(present_desktop());
        CHECK(g_background_capture_calls == captures_before + 1);
        cleanup_process(2);
        CHECK(g_alloc_count == g_free_count);
        CHECK(g_pages.empty());
        std::printf("PASS: taskbar bottom click, text rows, minimize/restore, background release\n");
    }
}

int main()
{
    install_sim_hooks();
    test_export_parity_and_isolation();
    test_windows_messages_controls_and_isolation();
    test_desktop_pointer_handoff_and_stale_input_flush();
    test_gdi_compositor_and_clipboard();
    test_taskbar_minimize_restore_and_background_release();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "FAILED: %d assertion(s)\n", g_failures);
        return 1;
    }
    std::printf("PASS: Phase 20 GUI host test suite complete\n");
    return 0;
}
