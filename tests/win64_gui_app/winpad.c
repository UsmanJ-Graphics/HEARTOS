/* HeartOS Phase 20 fixture: interactive notepad-style application ("WinPad").
 * Multi-line EDIT, Copy/Clear/Close buttons, live character count status bar,
 * mouse-resizable layout with WM_SIZE, clipboard copy and keyboard close.
 * Interactive (close via Close button, Alt+F4-style WM_CLOSE, or Escape when
 * the frame has focus). */
#include "p20_fixture.h"

#define ID_EDIT   501
#define ID_COPY   502
#define ID_CLEAR  503
#define ID_CLOSE  504
#define ID_STATUS 505

static HWND g_edit = NULL;
static HWND g_copy = NULL;
static HWND g_clear = NULL;
static HWND g_close = NULL;
static HWND g_status = NULL;
static char g_text[1024];

static void update_status(void)
{
    if (!g_edit || !g_status)
        return;
    p20_zero(g_text, sizeof(g_text));
    int n = GetWindowTextA(g_edit, g_text, (int)sizeof(g_text));
    if (n < 0)
        n = 0;
    char msg[64];
    p20_copy(msg, 20, "Characters: ");
    char digits[16];
    int d = 0;
    unsigned v = (unsigned)n;
    if (v == 0)
        digits[d++] = '0';
    while (v > 0 && d < 15)
    {
        digits[d++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    unsigned pos = p20_strlen(msg);
    for (int i = d - 1; i >= 0 && pos + 1u < sizeof(msg); --i)
        msg[pos++] = digits[i];
    msg[pos] = '\0';
    SetWindowTextA(g_status, msg);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        g_edit = CreateWindowExA(0, "EDIT",
                                 "HeartOS WinPad\r\nType here, then press Copy.",
                                 WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL |
                                     WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL |
                                     ES_AUTOHSCROLL,
                                 8, 8, 420, 220,
                                 hwnd, (HMENU)(UINT_PTR)ID_EDIT, NULL, NULL);
        g_copy = CreateWindowExA(0, "BUTTON", "Copy",
                                 WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                 8, 236, 90, 28,
                                 hwnd, (HMENU)(UINT_PTR)ID_COPY, NULL, NULL);
        g_clear = CreateWindowExA(0, "BUTTON", "Clear",
                                  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                  104, 236, 90, 28,
                                  hwnd, (HMENU)(UINT_PTR)ID_CLEAR, NULL, NULL);
        g_close = CreateWindowExA(0, "BUTTON", "Close",
                                  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                  200, 236, 90, 28,
                                  hwnd, (HMENU)(UINT_PTR)ID_CLOSE, NULL, NULL);
        g_status = CreateWindowExA(0, "STATIC", "Characters: 0",
                                   WS_CHILD | WS_VISIBLE,
                                   8, 270, 300, 20,
                                   hwnd, (HMENU)(UINT_PTR)ID_STATUS, NULL, NULL);
        if (!g_edit || !g_copy || !g_clear || !g_close || !g_status)
            return -1;
        update_status();
        return 0;
    }
    case WM_SIZE:
    {
        const int w = (int)LOWORD(lp);
        const int h = (int)HIWORD(lp);
        if (w > 120 && h > 120)
        {
            MoveWindow(g_edit, 8, 8, w - 16, h - 104, TRUE);
            MoveWindow(g_close, 200, h - 72, 90, 28, TRUE);
            MoveWindow(g_clear, 104, h - 72, 90, 28, TRUE);
            MoveWindow(g_copy, 8, h - 72, 90, 28, TRUE);
            MoveWindow(g_status, 8, h - 38, w - 16, 20, TRUE);
        }
        return 0;
    }
    case WM_SETFOCUS:
        if (g_edit)
            SetFocus(g_edit);
        return 0;
    case WM_COMMAND:
    {
        const WORD id = LOWORD(wp);
        if (id == ID_EDIT && HIWORD(wp) == EN_CHANGE)
        {
            update_status();
            return 0;
        }
        if (id == ID_COPY)
        {
            p20_zero(g_text, sizeof(g_text));
            int n = GetWindowTextA(g_edit, g_text, (int)sizeof(g_text));
            if (n >= 0 && OpenClipboard(hwnd))
            {
                EmptyClipboard();
                SetClipboardData(CF_TEXT, (HANDLE)g_text);
                CloseClipboard();
                SetWindowTextA(g_status, "Copied text to clipboard");
            }
            return 0;
        }
        if (id == ID_CLEAR)
        {
            SetWindowTextA(g_edit, "");
            SetFocus(g_edit);
            update_status();
            return 0;
        }
        if (id == ID_CLOSE)
        {
            DestroyWindow(hwnd);
            return 0;
        }
        return 0;
    }
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE)
        {
            DestroyWindow(hwnd);
            return 0;
        }
        return DefWindowProcA(hwnd, msg, wp, lp);
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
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

    WNDCLASSEXA wc;
    p20_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(UINT_PTR)(COLOR_WINDOW + 1);
    wc.lpszClassName = "HeartOSWinPad";
    if (!RegisterClassExA(&wc))
        ExitProcess(1);

    HWND hwnd = CreateWindowExA(0, "HeartOSWinPad", "HeartOS WinPad",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                100, 80, 480, 360,
                                NULL, NULL, hInst, NULL);
    if (!hwnd)
        ExitProcess(2);
    ShowWindow(hwnd, show ? show : SW_SHOW);
    SetFocus(g_edit);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    ExitProcess((UINT)msg.wParam);
    return 0;
}
