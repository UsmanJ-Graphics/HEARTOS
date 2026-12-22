/* HeartOS Phase 20 fixture: clipboard open/close ownership rules, empty,
 * CF_TEXT and CF_UNICODETEXT round-trips, availability and invalid formats.
 * Windowless GUI process; auto-exits 0 on pass, 17 on failed assertion. */
#include "p20_fixture.h"

static int g_fail = 0;

static int is_text_like(int v) { return v != 0; }

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmd, int show)
{
    (void)hInst;
    (void)hPrev;
    (void)cmd;
    (void)show;

    P20_CHECK(OpenClipboard(NULL) != 0);
    P20_CHECK(OpenClipboard(NULL) != 0);
    P20_CHECK(EmptyClipboard() != 0);
    P20_CHECK(IsClipboardFormatAvailable(CF_TEXT) == 0);
    P20_CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) == 0);
    P20_CHECK(SetClipboardData(CF_TEXT, (HANDLE)"HeartOS Clip") != 0);
    P20_CHECK(is_text_like(IsClipboardFormatAvailable(CF_TEXT)));
    P20_CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) != 0);
    P20_CHECK(GetClipboardData(CF_TEXT) == (HANDLE)13);
    P20_CHECK(GetClipboardData(CF_UNICODETEXT) == (HANDLE)13);
    P20_CHECK(SetClipboardData(17, (HANDLE)"bad format") == 0);
    P20_CHECK(SetClipboardData(CF_TEXT, NULL) == 0);
    P20_CHECK(CloseClipboard() != 0);
    P20_CHECK(CloseClipboard() == 0);
    P20_CHECK(GetClipboardData(CF_TEXT) == 0);
    P20_CHECK(IsClipboardFormatAvailable(CF_TEXT) != 0);

    P20_CHECK(OpenClipboard(NULL) != 0);
    P20_CHECK(EmptyClipboard() != 0);
    P20_CHECK(SetClipboardData(CF_UNICODETEXT, (HANDLE)L"WideClip") != 0);
    P20_CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) != 0);
    P20_CHECK(GetClipboardData(CF_UNICODETEXT) == (HANDLE)9);
    P20_CHECK(CloseClipboard() != 0);

    P20_CHECK(OpenClipboard(NULL) != 0);
    P20_CHECK(EmptyClipboard() != 0);
    P20_CHECK(IsClipboardFormatAvailable(CF_TEXT) == 0);
    P20_CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT) == 0);
    P20_CHECK(CloseClipboard() != 0);

    ExitProcess(g_fail ? 17 : 0);
    return 0;
}
