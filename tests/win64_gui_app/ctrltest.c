/* HeartOS Phase 20 fixture: built-in controls, child relationships, dialog
 * item lookup, control text, enable/visibility state and WM_COMMAND dispatch.
 * Auto-exits: exit code 0 on pass, 15 on failed assertion. */
#include "p20_fixture.h"

#define ID_LABEL 201
#define ID_EDIT  202
#define ID_BTN1  203
#define ID_BTN2  204

static int g_fail = 0;
static int g_ticks = 0;
static int g_cmd_btn = 0;
static int g_cmd_edit = 0;

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_COMMAND)
    {
        const WORD id = LOWORD(wp);
        const WORD code = HIWORD(wp);
        if (id == ID_BTN1 && code == BN_CLICKED)
        {
            ++g_cmd_btn;
            P20_CHECK(IsWindow((HWND)lp) != 0);
            return 0;
        }
        if (id == ID_EDIT && code == EN_CHANGE)
        {
            ++g_cmd_edit;
            P20_CHECK(IsWindow((HWND)lp) != 0);
            return 0;
        }
        return 0;
    }
    if (msg == WM_TIMER)
    {
        ++g_ticks;
        if (g_ticks == P20_AUTO_CLOSE_TICKS)
        {
            P20_CHECK(g_cmd_btn >= 1);
            P20_CHECK(g_cmd_edit >= 1);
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
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "HeartOSCtrlTest";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    HWND hwnd = CreateWindowExA(0, "HeartOSCtrlTest", "CtrlTest",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                80, 60, 380, 240, NULL, NULL, hInst, NULL);
    P20_CHECK(hwnd != NULL);
    if (!hwnd)
        ExitProcess(15);

    HWND label = CreateWindowExA(0, "STATIC", "Status: ready",
                                 WS_CHILD | WS_VISIBLE, 12, 10, 220, 20,
                                 hwnd, (HMENU)(UINT_PTR)ID_LABEL, hInst, NULL);
    HWND edit = CreateWindowExA(0, "EDIT", "initial",
                                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                                12, 36, 220, 26,
                                hwnd, (HMENU)(UINT_PTR)ID_EDIT, hInst, NULL);
    HWND btn1 = CreateWindowExA(0, "BUTTON", "Click",
                                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                12, 74, 100, 30,
                                hwnd, (HMENU)(UINT_PTR)ID_BTN1, hInst, NULL);
    HWND btn2 = CreateWindowExA(0, "BUTTON", "Disabled",
                                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                122, 74, 110, 30,
                                hwnd, (HMENU)(UINT_PTR)ID_BTN2, hInst, NULL);
    P20_CHECK(label != NULL && edit != NULL && btn1 != NULL && btn2 != NULL);
    P20_CHECK(GetDlgItem(hwnd, ID_LABEL) == label);
    P20_CHECK(GetDlgItem(hwnd, ID_EDIT) == edit);
    P20_CHECK(GetDlgItem(hwnd, ID_BTN1) == btn1);
    P20_CHECK(GetDlgItem(hwnd, ID_BTN2) == btn2);
    P20_CHECK(GetDlgItem(hwnd, 999) == NULL);
    P20_CHECK(GetParent(edit) == hwnd);
    P20_CHECK(GetParent(btn1) == hwnd);
    P20_CHECK(GetParent(hwnd) == NULL);

    char text[64];
    p20_zero(text, sizeof(text));
    P20_CHECK(GetWindowTextA(edit, text, (int)sizeof(text)) > 0);
    P20_CHECK(text[0] == 'i');
    SetWindowTextA(edit, "HeartOS");
    p20_zero(text, sizeof(text));
    P20_CHECK(GetWindowTextA(edit, text, (int)sizeof(text)) == 7);
    P20_CHECK(text[0] == 'H' && text[6] == 'S');
    SetWindowTextW(edit, L"Wide Edit");
    wchar_t wtext[64];
    p20_zero(wtext, sizeof(wtext));
    P20_CHECK(GetWindowTextW(edit, wtext, 64) > 0);
    P20_CHECK(wtext[0] == L'W');
    SetWindowTextW(label, L"Status: active");
    P20_CHECK(GetWindowTextW(label, wtext, 64) > 0);

    EnableWindow(btn2, FALSE);
    P20_CHECK(IsWindowEnabled(btn2) == 0);
    P20_CHECK(IsWindowEnabled(btn1) != 0);
    EnableWindow(btn2, TRUE);
    P20_CHECK(IsWindowEnabled(btn2) != 0);

    ShowWindow(label, SW_HIDE);
    P20_CHECK(IsWindowVisible(label) == 0);
    ShowWindow(label, SW_SHOW);
    P20_CHECK(IsWindowVisible(label) != 0);
    P20_CHECK(IsWindowVisible(hwnd) != 0);

    SetFocus(edit);
    P20_CHECK(GetFocus() == edit);
    SetFocus(hwnd);
    P20_CHECK(GetFocus() == hwnd);

    P20_CHECK(PostMessageA(hwnd, WM_COMMAND,
                           MAKEWPARAM(ID_BTN1, BN_CLICKED), (LPARAM)btn1) != 0);
    P20_CHECK(PostMessageA(hwnd, WM_COMMAND,
                           MAKEWPARAM(ID_EDIT, EN_CHANGE), (LPARAM)edit) != 0);

    P20_CHECK(SetTimer(hwnd, 1, 40, NULL) != 0);
    UpdateWindow(hwnd);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    P20_CHECK(IsWindow(hwnd) == 0);
    P20_CHECK(IsWindow(edit) == 0);
    P20_CHECK(IsWindow(btn1) == 0);
    P20_CHECK(IsWindow(btn2) == 0);
    P20_CHECK(IsWindow(label) == 0);
    ExitProcess(g_fail ? 15 : 0);
    return 0;
}
