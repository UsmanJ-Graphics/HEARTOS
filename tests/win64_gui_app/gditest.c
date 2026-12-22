/* HeartOS Phase 20 fixture: full GDI32 surface (stock objects, brushes, pens,
 * rectangles, ellipses, lines, pixels, memory DC/bitmap, blits, text metrics,
 * TextOut, DrawText, font object) plus WM_PAINT repaint cycle.
 * Auto-exits: exit code 0 on pass, 13 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;
static int g_ticks = 0;
static int g_paints = 0;

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT)
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        if (!hdc)
        {
            g_fail = 1;
            return 0;
        }
        ++g_paints;

        P20_CHECK(SetPixel(hdc, 5, 5, RGB(0x12, 0x34, 0x56)) != CLR_INVALID);
        P20_CHECK(GetPixel(hdc, 5, 5) == RGB(0x12, 0x34, 0x56));

        HBRUSH stock_brush = (HBRUSH)GetStockObject(WHITE_BRUSH);
        HPEN stock_pen = (HPEN)GetStockObject(BLACK_PEN);
        P20_CHECK(stock_brush != NULL);
        P20_CHECK(stock_pen != NULL);

        HBRUSH bg = CreateSolidBrush(RGB(235, 240, 250));
        HBRUSH accent = CreateSolidBrush(RGB(40, 120, 200));
        HPEN pen = CreatePen(PS_SOLID, 2, RGB(20, 40, 90));
        P20_CHECK(bg != NULL && accent != NULL && pen != NULL);

        RECT band = {20, 20, 260, 140};
        P20_CHECK(FillRect(hdc, &band, bg) != 0);

        HGDIOBJ old_brush = SelectObject(hdc, accent);
        HGDIOBJ old_pen = SelectObject(hdc, pen);
        P20_CHECK(old_brush != NULL && old_pen != NULL);
        P20_CHECK(Rectangle(hdc, 30, 30, 140, 120) != 0);
        P20_CHECK(Ellipse(hdc, 150, 30, 250, 120) != 0);
        P20_CHECK(MoveToEx(hdc, 30, 130, NULL) != 0);
        P20_CHECK(LineTo(hdc, 250, 130) != 0);
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);

        HDC mdc = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, 32, 32);
        P20_CHECK(mdc != NULL && bmp != NULL);
        if (mdc && bmp)
        {
            HGDIOBJ old_bmp = SelectObject(mdc, bmp);
            P20_CHECK(old_bmp != NULL);
            P20_CHECK(PatBlt(mdc, 0, 0, 32, 32, PATCOPY) != 0);
            P20_CHECK(BitBlt(hdc, 280, 40, 32, 32, mdc, 0, 0, SRCCOPY) != 0);
            P20_CHECK(StretchBlt(hdc, 280, 80, 48, 48, mdc, 0, 0, 32, 32, SRCCOPY) != 0);
            SelectObject(mdc, old_bmp);
            DeleteObject(bmp);
            DeleteDC(mdc);
        }

        TEXTMETRICA tm;
        p20_zero(&tm, sizeof(tm));
        P20_CHECK(GetTextMetricsA(hdc, &tm) != 0);
        P20_CHECK(tm.tmHeight > 0 && tm.tmAscent > 0);
        SIZE sz;
        p20_zero(&sz, sizeof(sz));
        P20_CHECK(GetTextExtentPoint32A(hdc, "GDI32", 5, &sz) != 0);
        P20_CHECK(sz.cx > 0 && sz.cy > 0);

        LOGFONTA lf;
        p20_zero(&lf, sizeof(lf));
        lf.lfHeight = -18;
        lf.lfWeight = FW_BOLD;
        lf.lfCharSet = DEFAULT_CHARSET;
        p20_copy(lf.lfFaceName, 32, "Segoe UI");
        HFONT font = CreateFontIndirectA(&lf);
        P20_CHECK(font != NULL);
        HGDIOBJ old_font = NULL;
        if (font)
            old_font = SelectObject(hdc, font);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(15, 25, 45));
        SetBkColor(hdc, RGB(235, 240, 250));
        P20_CHECK(TextOutA(hdc, 24, 150, "HeartOS GDI32", 13) != 0);
        P20_CHECK(TextOutW(hdc, 160, 150, L"Wide GDI", 8) != 0);

        RECT tr = {20, 175, 300, 205};
        P20_CHECK(DrawTextA(hdc, "DrawTextA centered", -1, &tr,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE) != 0);
        RECT tr2 = {20, 205, 300, 235};
        P20_CHECK(DrawTextW(hdc, L"DrawTextW right", -1, &tr2,
                            DT_RIGHT | DT_VCENTER | DT_SINGLELINE) != 0);

        if (font)
        {
            SelectObject(hdc, old_font);
            DeleteObject(font);
        }
        DeleteObject(pen);
        DeleteObject(accent);
        DeleteObject(bg);
        P20_CHECK(SelectObject(hdc, stock_brush) != NULL);
        P20_CHECK(SelectObject(hdc, stock_pen) != NULL);
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_TIMER)
    {
        ++g_ticks;
        if (g_ticks == 2)
            InvalidateRect(hwnd, NULL, TRUE);
        if (g_ticks == P20_AUTO_CLOSE_TICKS)
        {
            P20_CHECK(g_paints >= 2);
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
    wc.lpszClassName = "HeartOSGdiTest";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    HWND hwnd = CreateWindowExA(0, "HeartOSGdiTest", "GdiTest",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                80, 60, 400, 320, NULL, NULL, hInst, NULL);
    P20_CHECK(hwnd != NULL);
    if (!hwnd)
        ExitProcess(13);

    P20_CHECK(SetTimer(hwnd, 1, 40, NULL) != 0);
    UpdateWindow(hwnd);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    P20_CHECK(g_paints >= 1);
    ExitProcess(g_fail ? 13 : 0);
    return 0;
}
