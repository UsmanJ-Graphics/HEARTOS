/* HeartOS Phase 20 fixture: message queue, SendMessage, PostMessage,
 * PeekMessage, registered window messages, SendNotifyMessage alias.
 * Auto-exits: exit code 0 on pass, 11 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;
static int g_ticks = 0;
static unsigned g_app1 = 0;
static unsigned g_user5 = 0;
static unsigned g_reg = 0;
static unsigned g_notify = 0;
static UINT g_reg_id = 0;

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_APP + 1) { ++g_app1; return (LRESULT)(wp + (WPARAM)lp); }
    if (msg == WM_USER + 5) { ++g_user5; return (LRESULT)(wp * 10u + (WPARAM)lp); }
    if (msg == WM_APP + 2) { ++g_notify; return 0; }
    if (g_reg_id && msg == g_reg_id) { ++g_reg; return 7; }

    if (msg == WM_TIMER)
    {
        ++g_ticks;
        if (g_ticks == P20_AUTO_CLOSE_TICKS)
        {
            P20_CHECK(g_app1 >= 2);
            P20_CHECK(g_user5 >= 1);
            P20_CHECK(g_reg >= 1);
            P20_CHECK(g_notify >= 1);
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

    WNDCLASSEXA wc;
    p20_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_WINDOW + 1);
    wc.lpszClassName = "HeartOSMsgTest";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    HWND hwnd = CreateWindowExA(0, "HeartOSMsgTest", "MsgTest",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                70, 60, 320, 200, NULL, NULL, hInst, NULL);
    P20_CHECK(hwnd != NULL);
    if (!hwnd)
        ExitProcess(11);

    g_reg_id = RegisterWindowMessageA("HeartOS.MsgTest.Custom");
    P20_CHECK(g_reg_id != 0);
    P20_CHECK(RegisterWindowMessageA("heartos.msgtest.custom") == g_reg_id);
    P20_CHECK(RegisterWindowMessageW(L"HeartOS.MsgTest.Custom") == g_reg_id);
    P20_CHECK(RegisterWindowMessageA("HeartOS.MsgTest.Other") != g_reg_id);

    LRESULT r = SendMessageA(hwnd, WM_APP + 1, 11, 22);
    P20_CHECK(r == 33);
    r = SendMessageA(hwnd, WM_USER + 5, 3, 4);
    P20_CHECK(r == 34);
    r = SendMessageA(hwnd, g_reg_id, 0, 0);
    P20_CHECK(r == 7);
    P20_CHECK(g_app1 == 1 && g_user5 == 1 && g_reg == 1);

    P20_CHECK(PostMessageA(hwnd, WM_USER + 5, 5, 6) != 0);
    MSG msg;
    p20_zero(&msg, sizeof(msg));
    P20_CHECK(PeekMessageA(&msg, hwnd, WM_USER + 5, WM_USER + 5, PM_REMOVE) != 0);
    P20_CHECK(msg.message == WM_USER + 5);
    P20_CHECK(msg.wParam == 5 && msg.lParam == 6);

    P20_CHECK(SendNotifyMessageA(hwnd, WM_APP + 2, 1, 2) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_APP + 1, 100, 1) != 0);

    P20_CHECK(SetTimer(hwnd, 1, 40, NULL) != 0);
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    P20_CHECK(g_app1 >= 2);
    P20_CHECK(g_notify >= 1);
    ExitProcess(g_fail ? 11 : 0);
    return 0;
}
