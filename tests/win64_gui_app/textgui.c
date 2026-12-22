/* HeartOS Phase 20 fixture: font creation (A/W indirect and direct), metrics,
 * extents, colors/background modes, DrawText and TextOut A/W rendering.
 * Auto-exits: exit code 0 on pass, 14 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;
static int g_ticks = 0;
static int g_paints = 0;

static void copy_wide(wchar_t* dst, unsigned cap, const wchar_t* src)
{
    unsigned i = 0;
    while (i + 1u < cap && src && src[i])
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = L'\0';
}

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

        HGDIOBJ stock_font = GetStockObject(DEFAULT_GUI_FONT);
        P20_CHECK(stock_font != NULL);
        HGDIOBJ old_font = SelectObject(hdc, stock_font);
        P20_CHECK(old_font != NULL);

        LOGFONTA lfa;
        p20_zero(&lfa, sizeof(lfa));
        lfa.lfHeight = -22;
        lfa.lfWeight = FW_BOLD;
        lfa.lfCharSet = DEFAULT_CHARSET;
        p20_copy(lfa.lfFaceName, 32, "Segoe UI");
        HFONT font_a = CreateFontIndirectA(&lfa);
        P20_CHECK(font_a != NULL);

        HFONT font_direct = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0,
                                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                        CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                        DEFAULT_PITCH | FF_DONTCARE, "Consolas");
        P20_CHECK(font_direct != NULL);

        LOGFONTW lfw;
        p20_zero(&lfw, sizeof(lfw));
        lfw.lfHeight = -20;
        lfw.lfWeight = FW_NORMAL;
        lfw.lfCharSet = DEFAULT_CHARSET;
        copy_wide(lfw.lfFaceName, 32, L"Segoe UI");
        HFONT font_w = CreateFontIndirectW(&lfw);
        P20_CHECK(font_w != NULL);

        if (font_a) SelectObject(hdc, font_a);
        TEXTMETRICA tma;
        p20_zero(&tma, sizeof(tma));
        P20_CHECK(GetTextMetricsA(hdc, &tma) != 0);
        P20_CHECK(tma.tmHeight > 0 && tma.tmMaxCharWidth > 0);
        SIZE sza;
        p20_zero(&sza, sizeof(sza));
        P20_CHECK(GetTextExtentPoint32A(hdc, "Typography", 10, &sza) != 0);
        P20_CHECK(sza.cx > 0 && sza.cy > 0);

        if (font_direct) SelectObject(hdc, font_direct);
        SIZE szd;
        p20_zero(&szd, sizeof(szd));
        P20_CHECK(GetTextExtentPoint32A(hdc, "Monospace", 9, &szd) != 0);
        P20_CHECK(szd.cx > 0 && szd.cy > 0);

        if (font_w) SelectObject(hdc, font_w);
        TEXTMETRICW tmw;
        p20_zero(&tmw, sizeof(tmw));
        P20_CHECK(GetTextMetricsW(hdc, &tmw) != 0);
        P20_CHECK(tmw.tmHeight > 0);
        SIZE szw;
        p20_zero(&szw, sizeof(szw));
        P20_CHECK(GetTextExtentPoint32W(hdc, L"Wide Text", 9, &szw) != 0);
        P20_CHECK(szw.cx > 0 && szw.cy > 0);

        RECT bg = {10, 10, 460, 260};
        HBRUSH brush = CreateSolidBrush(RGB(250, 246, 236));
        P20_CHECK(brush != NULL);
        P20_CHECK(FillRect(hdc, &bg, brush) != 0);
        DeleteObject(brush);

        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, RGB(230, 220, 200));
        SetTextColor(hdc, RGB(40, 20, 10));
        P20_CHECK(TextOutA(hdc, 20, 20, "A: TextOutA with opaque background", 34) != 0);

        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(10, 70, 140));
        if (font_a && font_direct)
        {
            RECT r1 = {20, 60, 440, 130};
            P20_CHECK(DrawTextA(hdc, "DrawTextA two-line centered caption",
                                35, &r1, DT_CENTER | DT_WORDBREAK) != 0);
        }
        SetTextColor(hdc, RGB(140, 30, 30));
        RECT r2 = {20, 140, 440, 210};
        P20_CHECK(DrawTextW(hdc, L"DrawTextW right-aligned unicode",
                            31, &r2, DT_RIGHT | DT_VCENTER | DT_SINGLELINE) != 0);
        P20_CHECK(TextOutW(hdc, 20, 220, L"TextOutW: HeartOS fonts", 23) != 0);

        SelectObject(hdc, old_font);
        if (font_a) DeleteObject(font_a);
        if (font_direct) DeleteObject(font_direct);
        if (font_w) DeleteObject(font_w);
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
    wc.lpszClassName = "HeartOSTextGui";
    P20_CHECK(RegisterClassExA(&wc) != 0);

    HWND hwnd = CreateWindowExA(0, "HeartOSTextGui", "TextGui",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                90, 70, 520, 340, NULL, NULL, hInst, NULL);
    P20_CHECK(hwnd != NULL);
    if (!hwnd)
        ExitProcess(14);

    P20_CHECK(SetTimer(hwnd, 1, 40, NULL) != 0);
    UpdateWindow(hwnd);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    P20_CHECK(g_paints >= 1);
    ExitProcess(g_fail ? 14 : 0);
    return 0;
}
