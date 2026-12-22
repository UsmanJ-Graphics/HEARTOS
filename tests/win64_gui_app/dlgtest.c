/* HeartOS Phase 20 fixture: dialog-style popup window with EDIT/BUTTON controls,
 * dialog item lookup, focus, IDOK/IDCANCEL command flow and modal-pattern close.
 * DialogBoxParamA/W and EndDialog are documented unsupported; this fixture
 * exercises the supported pattern of a popup top-level window plus WM_COMMAND.
 * Auto-exits: exit code 0 on pass, 16 on failed assertion. */
#include "p20_fixture.h"

#define ID_PROMPT 301
#define ID_INPUT  302

static int g_fail = 0;
static int g_ticks = 0;
static int g_ok = 0;
static int g_cancel = 0;
static HWND g_dialog = NULL;
static HWND g_cancel_btn = NULL;

static LRESULT CALLBACK dlg_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_COMMAND)
    {
        const WORD id = LOWORD(wp);
        if (id == IDOK)
        {
            ++g_ok;
            return 0;
        }
        if (id == IDCANCEL)
        {
            ++g_cancel;
            DestroyWindow(hwnd);
            return 0;
        }
        return 0;
    }
    if (msg == WM_TIMER)
    {
        ++g_ticks;
        if (g_ticks == 2)
        {
            P20_CHECK(PostMessageA(g_dialog, WM_COMMAND,
                                   MAKEWPARAM(IDOK, BN_CLICKED), 0) != 0);
        }
        if (g_ticks == 4)
        {
            P20_CHECK(GetDlgItem(g_dialog, ID_INPUT) != NULL);
            P20_CHECK(PostMessageA(g_dialog, WM_COMMAND,
                                   MAKEWPARAM(IDCANCEL, BN_CLICKED),
                                   (LPARAM)g_cancel_btn) != 0);
        }
        return 0;
    }
    if (msg == WM_CLOSE)
    {
        DestroyWindow(hwnd);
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
    wc.lpfnWndProc = dlg_proc;
    wc.hInstance = hInst;
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "HeartOSDlgTest";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    g_dialog = CreateWindowExA(0, "HeartOSDlgTest", "DlgTest",
                               WS_POPUP | WS_CAPTION | WS_VISIBLE,
                               140, 120, 320, 180, NULL, NULL, hInst, NULL);
    P20_CHECK(g_dialog != NULL);
    if (!g_dialog)
        ExitProcess(16);
    P20_CHECK(IsWindowVisible(g_dialog) != 0);

    HWND prompt = CreateWindowExA(0, "STATIC", "Enter a name:",
                                  WS_CHILD | WS_VISIBLE, 14, 12, 200, 20,
                                  g_dialog, (HMENU)(UINT_PTR)ID_PROMPT, hInst, NULL);
    HWND input = CreateWindowExA(0, "EDIT", "Dialog input",
                                 WS_CHILD | WS_VISIBLE | WS_BORDER,
                                 14, 38, 280, 26,
                                 g_dialog, (HMENU)(UINT_PTR)ID_INPUT, hInst, NULL);
    HWND ok_btn = CreateWindowExA(0, "BUTTON", "OK",
                                  WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                  80, 80, 90, 30,
                                  g_dialog, (HMENU)(UINT_PTR)IDOK, hInst, NULL);
    g_cancel_btn = CreateWindowExA(0, "BUTTON", "Cancel",
                                   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                   180, 80, 90, 30,
                                   g_dialog, (HMENU)(UINT_PTR)IDCANCEL, hInst, NULL);
    P20_CHECK(prompt != NULL && input != NULL && ok_btn != NULL && g_cancel_btn != NULL);
    P20_CHECK(GetDlgItem(g_dialog, ID_PROMPT) == prompt);
    P20_CHECK(GetDlgItem(g_dialog, ID_INPUT) == input);
    P20_CHECK(GetDlgItem(g_dialog, IDOK) == ok_btn);
    P20_CHECK(GetDlgItem(g_dialog, IDCANCEL) == g_cancel_btn);
    P20_CHECK(GetParent(input) == g_dialog);
    P20_CHECK(GetParent(ok_btn) == g_dialog);

    char text[64];
    p20_zero(text, sizeof(text));
    P20_CHECK(GetWindowTextA(input, text, (int)sizeof(text)) > 0);
    SetWindowTextA(input, "HeartOS Dialog");
    p20_zero(text, sizeof(text));
    P20_CHECK(GetWindowTextA(input, text, (int)sizeof(text)) == 14);

    SetFocus(input);
    P20_CHECK(GetFocus() == input);
    MoveWindow(input, 14, 40, 280, 28, TRUE);
    RECT ir;
    p20_zero(&ir, sizeof(ir));
    P20_CHECK(GetWindowRect(input, &ir) != 0);
    P20_CHECK(ir.left > 0 && ir.top > 0);

    P20_CHECK(SetTimer(g_dialog, 1, 40, NULL) != 0);
    UpdateWindow(g_dialog);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    P20_CHECK(g_ok == 1);
    P20_CHECK(g_cancel == 1);
    P20_CHECK(IsWindow(g_dialog) == 0);
    P20_CHECK(IsWindow(input) == 0);
    ExitProcess(g_fail ? 16 : 0);
    return 0;
}
