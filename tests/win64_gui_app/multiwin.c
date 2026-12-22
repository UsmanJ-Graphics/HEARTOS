/* HeartOS Phase 20 fixture: two top-level windows with children, active window
 * switching, focus transfer, geometry/title independence and recursive destroy.
 * Auto-exits: exit code 0 on pass, 18 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;
static int g_ticks = 0;
static HWND g_w1 = NULL;
static HWND g_w2 = NULL;
static HWND g_c1 = NULL;
static HWND g_c2 = NULL;

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_TIMER)
    {
        ++g_ticks;
        if (g_ticks == P20_AUTO_CLOSE_TICKS)
        {
            char t1[32], t2[32];
            p20_zero(t1, sizeof(t1));
            p20_zero(t2, sizeof(t2));
            P20_CHECK(GetWindowTextA(g_w1, t1, (int)sizeof(t1)) > 0);
            P20_CHECK(GetWindowTextA(g_w2, t2, (int)sizeof(t2)) > 0);
            P20_CHECK(t1[0] == 'O' && t2[0] == 'T');
            RECT r1, r2;
            p20_zero(&r1, sizeof(r1));
            p20_zero(&r2, sizeof(r2));
            P20_CHECK(GetWindowRect(g_w1, &r1) != 0);
            P20_CHECK(GetWindowRect(g_w2, &r2) != 0);
            P20_CHECK(r1.left != r2.left && r1.top != r2.top);
            P20_CHECK(IsWindow(g_w1) != 0 && IsWindow(g_w2) != 0);
            P20_CHECK(IsWindow(g_c1) != 0 && IsWindow(g_c2) != 0);
            DestroyWindow(g_w1);
            P20_CHECK(IsWindow(g_w1) == 0);
            P20_CHECK(IsWindow(g_c1) == 0);
            P20_CHECK(IsWindow(g_w2) != 0);
            P20_CHECK(IsWindow(g_c2) != 0);
            DestroyWindow(g_w2);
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

    WNDCLASSEXA wc;
    p20_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_WINDOW + 1);
    wc.lpszClassName = "HeartOSMultiWin";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    g_w1 = CreateWindowExA(0, "HeartOSMultiWin", "One",
                           WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                           40, 40, 280, 180, NULL, NULL, hInst, NULL);
    g_w2 = CreateWindowExA(0, "HeartOSMultiWin", "Two",
                           WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                           200, 140, 300, 200, NULL, NULL, hInst, NULL);
    P20_CHECK(g_w1 != NULL && g_w2 != NULL && g_w1 != g_w2);
    if (!g_w1 || !g_w2)
        ExitProcess(18);

    g_c1 = CreateWindowExA(0, "STATIC", "Child one",
                           WS_CHILD | WS_VISIBLE, 8, 8, 120, 20,
                           g_w1, (HMENU)(UINT_PTR)401, hInst, NULL);
    g_c2 = CreateWindowExA(0, "BUTTON", "Child two",
                           WS_CHILD | WS_VISIBLE, 8, 8, 100, 28,
                           g_w2, (HMENU)(UINT_PTR)402, hInst, NULL);
    P20_CHECK(g_c1 != NULL && g_c2 != NULL);
    P20_CHECK(GetParent(g_c1) == g_w1);
    P20_CHECK(GetParent(g_c2) == g_w2);
    P20_CHECK(GetDlgItem(g_w1, 401) == g_c1);
    P20_CHECK(GetDlgItem(g_w2, 402) == g_c2);

    P20_CHECK(SetActiveWindow(g_w1) != g_w1 || GetActiveWindow() == g_w1);
    P20_CHECK(GetActiveWindow() == g_w1);
    P20_CHECK(SetActiveWindow(g_w2) == g_w1);
    P20_CHECK(GetActiveWindow() == g_w2);
    P20_CHECK(GetForegroundWindow() == g_w2);

    SetFocus(g_w1);
    P20_CHECK(GetFocus() == g_w1);
    SetFocus(g_w2);
    P20_CHECK(GetFocus() == g_w2);

    SetWindowTextA(g_w1, "One");
    SetWindowTextA(g_w2, "Two");
    MoveWindow(g_w2, 220, 150, 320, 210, TRUE);
    RECT r;
    p20_zero(&r, sizeof(r));
    P20_CHECK(GetWindowRect(g_w2, &r) != 0);
    P20_CHECK(r.left == 220 && r.top == 150);
    p20_zero(&r, sizeof(r));
    P20_CHECK(GetWindowRect(g_w1, &r) != 0);
    P20_CHECK(r.left == 40 && r.top == 40);

    P20_CHECK(SetTimer(g_w1, 1, 40, NULL) != 0);
    UpdateWindow(g_w1);
    UpdateWindow(g_w2);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    P20_CHECK(IsWindow(g_w1) == 0 && IsWindow(g_w2) == 0);
    P20_CHECK(IsWindow(g_c1) == 0 && IsWindow(g_c2) == 0);
    ExitProcess(g_fail ? 18 : 0);
    return 0;
}
