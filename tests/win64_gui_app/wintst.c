/* HeartOS Phase 20 fixture: window/class lifecycle, styles, geometry, long pointers.
 * Build: x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -mwindows -nostdlib \
 *        -Wl,--entry=WinMain -Ikernel/... tests/win64_gui_app/wintst.c \
 *        -lkernel32 -luser32 -lgdi32 -o WINTST.EXE
 * Auto-exits: exit code 0 on pass, 10 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;
static int g_ticks = 0;

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_TIMER)
    {
        ++g_ticks;
        if (g_ticks == P20_AUTO_CLOSE_TICKS)
        {
            RECT r;
            p20_zero(&r, sizeof(r));
            P20_CHECK(GetWindowRect(hwnd, &r) != 0);
            P20_CHECK(r.right > r.left && r.bottom > r.top);
            P20_CHECK(IsWindowVisible(hwnd) != 0);
            DestroyWindow(hwnd);
        }
        return 0;
    }
    if (msg == WM_DESTROY)
    {
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show)
{
    (void)hPrev;
    (void)cmd;
    (void)show;

    HCURSOR cur = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    HICON icon = LoadIconA(NULL, (LPCSTR)IDI_APPLICATION);
    P20_CHECK(cur != NULL);
    P20_CHECK(icon != NULL);
    P20_CHECK(cur != icon);

    WNDCLASSEXA wc;
    p20_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hIcon = icon;
    wc.hCursor = cur;
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_WINDOW + 1);
    wc.lpszClassName = "HeartOSWinTest";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    HWND hwnd = CreateWindowExA(0, "HeartOSWinTest", "WinTst Initial",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                60, 50, 360, 240, NULL, NULL, hInst, NULL);
    P20_CHECK(hwnd != NULL);
    if (!hwnd)
        ExitProcess(10);

    P20_CHECK(IsWindow(hwnd) != 0);

    char buf[64];
    p20_copy(buf, sizeof(buf), "WinTst Title");
    SetWindowTextA(hwnd, buf);
    p20_zero(buf, sizeof(buf));
    P20_CHECK(GetWindowTextA(hwnd, buf, (int)sizeof(buf)) > 0);
    P20_CHECK(buf[0] == 'W' && buf[7] == 'T');

    const wchar_t wtitle[] = L"Wide Title";
    wchar_t wbuf[64];
    p20_zero(wbuf, sizeof(wbuf));
    SetWindowTextW(hwnd, wtitle);
    P20_CHECK(GetWindowTextW(hwnd, wbuf, 64) > 0);
    P20_CHECK(wbuf[0] == L'W' && wbuf[3] == L'e');

    LONG_PTR old_user = SetWindowLongPtrA(hwnd, GWLP_USERDATA, (LONG_PTR)0x12345678);
    P20_CHECK(old_user == 0);
    P20_CHECK(GetWindowLongPtrA(hwnd, GWLP_USERDATA) == (LONG_PTR)0x12345678);
    LONG_PTR old_user2 = SetWindowLongA(hwnd, GWLP_USERDATA, (LONG_PTR)0x2468);
    P20_CHECK(old_user2 == (LONG_PTR)0x12345678);
    P20_CHECK(GetWindowLongA(hwnd, GWLP_USERDATA) == (LONG_PTR)0x2468);

    LONG_PTR style = GetWindowLongPtrA(hwnd, GWL_STYLE);
    P20_CHECK((style & WS_VISIBLE) != 0);
    SetWindowLongPtrA(hwnd, GWL_STYLE, (LONG_PTR)(WS_OVERLAPPEDWINDOW | WS_VISIBLE));

    LONG_PTR old_style = SetWindowLongW(hwnd, GWL_STYLE, (LONG_PTR)(WS_OVERLAPPEDWINDOW | WS_VISIBLE));
    P20_CHECK((old_style & WS_VISIBLE) != 0);
    P20_CHECK((GetWindowLongW(hwnd, GWL_STYLE) & WS_VISIBLE) != 0);

    RECT cr;
    p20_zero(&cr, sizeof(cr));
    P20_CHECK(GetClientRect(hwnd, &cr) != 0);
    P20_CHECK(cr.right > 0 && cr.bottom > 0);

    ShowWindow(hwnd, SW_HIDE);
    P20_CHECK(IsWindowVisible(hwnd) == 0);
    ShowWindow(hwnd, SW_SHOW);
    P20_CHECK(IsWindowVisible(hwnd) != 0);

    EnableWindow(hwnd, FALSE);
    P20_CHECK(IsWindowEnabled(hwnd) == 0);
    EnableWindow(hwnd, TRUE);
    P20_CHECK(IsWindowEnabled(hwnd) != 0);

    MoveWindow(hwnd, 110, 90, 380, 250, TRUE);
    RECT wr;
    p20_zero(&wr, sizeof(wr));
    P20_CHECK(GetWindowRect(hwnd, &wr) != 0);
    P20_CHECK(wr.left == 110 && wr.top == 90);
    P20_CHECK(wr.right - wr.left >= 200 && wr.bottom - wr.top >= 120);

    SetWindowPos(hwnd, NULL, 120, 100, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE);
    p20_zero(&wr, sizeof(wr));
    P20_CHECK(GetWindowRect(hwnd, &wr) != 0);
    P20_CHECK(wr.left == 120 && wr.top == 100);

    UpdateWindow(hwnd);
    P20_CHECK(SetTimer(hwnd, 1, 40, NULL) != 0);

    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    P20_CHECK(IsWindow(hwnd) == 0);
    ExitProcess(g_fail ? 10 : 0);
    return 0;
}
