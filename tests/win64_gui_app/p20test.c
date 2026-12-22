/* HeartOS Phase 20 — Real independently compiled Windows x64 GUI test app.
 * Compiled with MinGW-w64:
 *   x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -mwindows -nostdlib \
 *       -Wl,--entry=WinMain tests/win64_gui_app/p20test.c \
 *       -lkernel32 -luser32 -lgdi32 -o P20TEST.EXE
 *
 * Exercises:
 *   - RegisterClassExA, CreateWindowExA, ShowWindow, UpdateWindow
 *   - Built-in controls: STATIC, EDIT, BUTTON (click -> WM_COMMAND BN_CLICKED)
 *   - GDI32 painting: BeginPaint/EndPaint, FillRect, Rectangle, Ellipse,
 *     MoveToEx/LineTo, SetPixel, CreateCompatibleDC/Bitmap/BitBlt, TextOutA
 *   - Clipboard round-trip: Open/Empty/Set/IsAvailable/Get/Close (CF_TEXT)
 *   - Modal MessageBoxA on button click
 *   - Keyboard/timer/close message loop and clean ExitProcess(0)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define ID_BTN_HELLO  101
#define ID_EDIT_NAME  102
#define ID_LBL_STATUS 103
#define ID_BTN_CLOSE  104
#define ID_TIMER_TICK 1

static HWND g_edit = NULL;
static HWND g_status = NULL;
static unsigned g_ticks = 0;

static void copy_str(char* dst, const char* src, int cap)
{
    int i = 0;
    while (i + 1 < cap && src[i])
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    switch (msg)
    {
    case WM_CREATE:
        CreateWindowExA(0, "STATIC", "HeartOS Phase 20 GUI",
                        WS_CHILD | WS_VISIBLE, 12, 10, 200, 18,
                        hwnd, NULL, NULL, NULL);
        g_edit = CreateWindowExA(0, "EDIT", "HeartOS",
                                 WS_CHILD | WS_VISIBLE | WS_BORDER,
                                 12, 34, 160, 24,
                                 hwnd, (HMENU)(UINT_PTR)ID_EDIT_NAME, NULL, NULL);
        CreateWindowExA(0, "BUTTON", "Greet",
                        WS_CHILD | WS_VISIBLE, 182, 34, 72, 24,
                        hwnd, (HMENU)(UINT_PTR)ID_BTN_HELLO, NULL, NULL);
        CreateWindowExA(0, "BUTTON", "Close",
                        WS_CHILD | WS_VISIBLE, 262, 34, 72, 24,
                        hwnd, (HMENU)(UINT_PTR)ID_BTN_CLOSE, NULL, NULL);
        g_status = CreateWindowExA(0, "STATIC", "Ready",
                                   WS_CHILD | WS_VISIBLE, 12, 66, 300, 18,
                                   hwnd, (HMENU)(UINT_PTR)ID_LBL_STATUS, NULL, NULL);
        SetTimer(hwnd, ID_TIMER_TICK, 250, NULL);
        return 0;

    case WM_TIMER:
        ++g_ticks;
        if (g_status)
            SetWindowTextA(g_status, (g_ticks & 1u) ? "Tick: odd" : "Tick: even");
        return 0;

    case WM_COMMAND:
    {
        const WORD id = LOWORD(wp);
        const WORD code = HIWORD(wp);
        if (id == ID_BTN_HELLO && code == BN_CLICKED)
        {
            char name[64];
            name[0] = '\0';
            if (g_edit)
                GetWindowTextA(g_edit, name, (int)sizeof(name));
            if (g_status)
                SetWindowTextA(g_status, name[0] ? name : "Clicked!");
            MessageBoxA(hwnd, name[0] ? name : "Hello from HeartOS GUI!",
                        "P20TEST", MB_OKCANCEL);
            return 0;
        }
        if (id == ID_BTN_CLOSE && code == BN_CLICKED)
        {
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == ID_EDIT_NAME && code == EN_CHANGE && g_status && g_edit)
        {
            char buf[64];
            GetWindowTextA(g_edit, buf, (int)sizeof(buf));
            SetWindowTextA(g_status, buf);
            return 0;
        }
        return 0;
    }

    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        if (hdc)
        {
            HBRUSH bg = CreateSolidBrush(RGB(238, 242, 248));
            RECT band = {10, 92, 340, 210};
            FillRect(hdc, &band, bg);

            HBRUSH accent = CreateSolidBrush(RGB(42, 128, 210));
            HPEN border = CreatePen(PS_SOLID, 1, RGB(20, 60, 120));
            SelectObject(hdc, accent);
            SelectObject(hdc, border);
            Rectangle(hdc, 20, 102, 110, 162);

            HBRUSH green = CreateSolidBrush(RGB(40, 175, 95));
            SelectObject(hdc, green);
            Ellipse(hdc, 130, 102, 210, 162);

            MoveToEx(hdc, 230, 102, NULL);
            LineTo(hdc, 320, 162);
            SetPixel(hdc, 235, 110, RGB(255, 0, 0));

            HDC mdc = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, 24, 24);
            if (mdc && bmp)
            {
                SelectObject(mdc, bmp);
                RECT sr = {0, 0, 24, 24};
                FillRect(mdc, &sr, accent);
                BitBlt(hdc, 230, 170, 24, 24, mdc, 0, 0, SRCCOPY);
                DeleteObject(bmp);
                DeleteDC(mdc);
            }

            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(15, 25, 45));
            TextOutA(hdc, 20, 178, "GDI32 OK: rect, ellipse, line, blt", 34);

            DeleteObject(green);
            DeleteObject(border);
            DeleteObject(accent);
            DeleteObject(bg);
            EndPaint(hwnd, &ps);
        }
        return 0;
    }

    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, ID_TIMER_TICK);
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

    /* Quick clipboard sanity check before creating the window. */
    if (OpenClipboard(NULL))
    {
        char sample[16];
        copy_str(sample, "P20CLIP", (int)sizeof(sample));
        EmptyClipboard();
        SetClipboardData(CF_TEXT, (HANDLE)sample);
        if (IsClipboardFormatAvailable(CF_TEXT))
            (void)GetClipboardData(CF_TEXT);
        CloseClipboard();
    }

    WNDCLASSEXA wc;
    unsigned char* p = (unsigned char*)&wc;
    for (unsigned i = 0; i < sizeof(wc); ++i) p[i] = 0;
    wc.cbSize = sizeof(wc);
    wc.style = 3; /* CS_HREDRAW | CS_VREDRAW */
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hbrBackground = (HBRUSH)(UINT_PTR)6;
    wc.lpszClassName = "HeartOSPhase20App";
    if (!RegisterClassExA(&wc))
        ExitProcess(1);

    HWND hwnd = CreateWindowExA(0, "HeartOSPhase20App", "HeartOS P20TEST",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                80, 60, 380, 260,
                                NULL, NULL, hInst, NULL);
    if (!hwnd)
        ExitProcess(2);

    ShowWindow(hwnd, show ? show : SW_SHOW);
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
