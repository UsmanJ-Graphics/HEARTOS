/* HeartOS Phase 20 fixture: focus, capture, active/foreground window, key
 * state, system metrics, and queued input message payloads. Also renders a
 * live input status panel for manual QEMU keyboard/mouse checks.
 * Auto-exits: exit code 0 on pass, 12 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;
static int g_ticks = 0;
static unsigned g_keydown = 0;
static unsigned g_keyup = 0;
static unsigned g_char = 0;
static unsigned g_mmove = 0;
static unsigned g_ldown = 0;
static unsigned g_lup = 0;
static unsigned g_rdown = 0;
static unsigned g_rup = 0;
static unsigned g_wheel = 0;
static int g_last_x = 0;
static int g_last_y = 0;
static int g_saw_exact_pos = 0;

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_KEYDOWN: ++g_keydown; return 0;
    case WM_KEYUP: ++g_keyup; return 0;
    case WM_CHAR: ++g_char; return 0;
    case WM_MOUSEMOVE:
        ++g_mmove;
        g_last_x = (short)LOWORD(lp);
        g_last_y = (short)HIWORD(lp);
        if (g_last_x == 123 && g_last_y == 77)
            g_saw_exact_pos = 1;
        return 0;
    case WM_LBUTTONDOWN: ++g_ldown; return 0;
    case WM_LBUTTONUP: ++g_lup; return 0;
    case WM_RBUTTONDOWN: ++g_rdown; return 0;
    case WM_RBUTTONUP: ++g_rup; return 0;
    case WM_MOUSEWHEEL: ++g_wheel; return 0;
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        if (hdc)
        {
            RECT r = {8, 8, 300, 180};
            HBRUSH bg = CreateSolidBrush(RGB(235, 240, 250));
            FillRect(hdc, &r, bg);
            DeleteObject(bg);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(10, 30, 60));
            TextOutA(hdc, 16, 16, "Input test - press keys / click mouse", 37);
            TextOutA(hdc, 16, 40, "mouse", 5);
            char line[64];
            line[0] = 'K'; line[1] = ':';
            line[2] = (char)('0' + (g_keydown % 10));
            line[3] = ' '; line[4] = 'C'; line[5] = ':';
            line[6] = (char)('0' + (g_char % 10));
            line[7] = ' '; line[8] = 'L'; line[9] = ':';
            line[10] = (char)('0' + (g_ldown % 10));
            line[11] = '\0';
            TextOutA(hdc, 16, 68, line, 11);
            EndPaint(hwnd, &ps);
        }
        return 0;
    }
    case WM_TIMER:
        ++g_ticks;
        if (g_ticks == P20_AUTO_CLOSE_TICKS)
        {
            P20_CHECK(g_keydown >= 1 && g_keyup >= 1 && g_char >= 1);
            P20_CHECK(g_mmove >= 1 && g_ldown >= 1 && g_lup >= 1);
            P20_CHECK(g_rdown >= 1 && g_rup >= 1 && g_wheel >= 1);
            P20_CHECK(g_saw_exact_pos != 0);
            P20_CHECK(GetCapture() == NULL || GetCapture() == hwnd);
            ReleaseCapture();
            P20_CHECK(GetCapture() == NULL);
            DestroyWindow(hwnd);
        }
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcA(hwnd, msg, wp, lp);
    }
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show)
{
    (void)hPrev;
    (void)cmd;
    (void)show;

    WNDCLASSEXA wc;
    p20_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_WINDOW + 1);
    wc.lpszClassName = "HeartOSInputGui";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    HWND hwnd = CreateWindowExA(0, "HeartOSInputGui", "InputGui",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                80, 70, 340, 230, NULL, NULL, hInst, NULL);
    P20_CHECK(hwnd != NULL);
    if (!hwnd)
        ExitProcess(12);

    P20_CHECK(GetSystemMetrics(SM_CXSCREEN) > 0);
    P20_CHECK(GetSystemMetrics(SM_CYSCREEN) > 0);
    P20_CHECK(GetSystemMetrics(SM_CYCAPTION) > 0);
    P20_CHECK(GetSystemMetrics(SM_CXBORDER) >= 0);

    P20_CHECK(SetFocus(hwnd) != (HWND)-1);
    P20_CHECK(GetFocus() == hwnd);
    P20_CHECK(SetCapture(hwnd) == NULL);
    P20_CHECK(GetCapture() == hwnd);
    P20_CHECK(SetActiveWindow(hwnd) != hwnd || GetActiveWindow() == hwnd);
    P20_CHECK(GetActiveWindow() == hwnd);
    P20_CHECK(GetForegroundWindow() == hwnd);
    P20_CHECK(GetKeyState(VK_SHIFT) == 0);
    P20_CHECK(GetAsyncKeyState(VK_LBUTTON) == 0);

    P20_CHECK(PostMessageA(hwnd, WM_KEYDOWN, VK_RETURN, 0) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_CHAR, 'A', 0) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_KEYUP, VK_RETURN, 0) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_MOUSEMOVE, 0, MAKELPARAM(123, 77)) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(123, 77)) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_LBUTTONUP, 0, MAKELPARAM(123, 77)) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_RBUTTONDOWN, MK_RBUTTON, MAKELPARAM(123, 77)) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_RBUTTONUP, 0, MAKELPARAM(123, 77)) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_MOUSEWHEEL, MAKEWPARAM(0, 120), MAKELPARAM(123, 77)) != 0);

    P20_CHECK(SetTimer(hwnd, 1, 40, NULL) != 0);
    UpdateWindow(hwnd);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    ExitProcess(g_fail ? 12 : 0);
    return 0;
}
