#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace Win64
{
namespace Gui
{
    /* ---- Phase 20 Resource Bounds ---- */
    constexpr size_t MAX_GUI_CLASSES = 16;
    constexpr size_t MAX_GUI_WINDOWS = 16;          /* per process (top-level + controls) */
    constexpr size_t MAX_DESKTOP_WINDOWS = 16;      /* total across all processes */
    constexpr size_t MAX_GUI_MESSAGES = 64;         /* per process FIFO queue */
    constexpr size_t MAX_GUI_TIMERS = 8;            /* per process */
    constexpr size_t MAX_GUI_REGISTERED_MSGS = 16;  /* per process */
    constexpr size_t MAX_GUI_DCS = 16;              /* per process */
    constexpr size_t MAX_GUI_OBJECTS = 64;          /* per process pens/brushes/fonts/bitmaps */
    constexpr size_t MAX_CLASS_NAME_LEN = 48;
    constexpr size_t MAX_TITLE_LEN = 64;
    constexpr size_t MAX_CTRL_TEXT_LEN = 128;
    constexpr size_t MAX_CLIPBOARD_BYTES = 1024;
    constexpr int32_t MAX_SURFACE_WIDTH = 640;
    constexpr int32_t MAX_SURFACE_HEIGHT = 480;
    constexpr size_t MAX_SURFACE_PAGES =
        (static_cast<size_t>(MAX_SURFACE_WIDTH) *
         static_cast<size_t>(MAX_SURFACE_HEIGHT) * 4u + 4095u) / 4096u; /* 300 */
    constexpr int32_t TITLEBAR_HEIGHT = 22;
    constexpr int32_t BORDER_WIDTH = 2;
    constexpr uint32_t MIN_WIN_WIDTH = 48;
    constexpr uint32_t MIN_WIN_HEIGHT = 32;

    /* ---- Handle Encoding (typed + generation, non-zero) ---- */
    constexpr uint32_t HWND_BASE_TAG = 0x00010000u;
    constexpr uint32_t HDC_BASE_TAG  = 0x00020000u;
    constexpr uint32_t HOBJ_BASE_TAG = 0x00030000u;
    constexpr uint32_t HCLIP_HANDLE  = 0x00040001u;
    constexpr uint32_t HCURSOR_STOCK = 0x00050001u;
    constexpr uint32_t HICON_STOCK   = 0x00050002u;

    /* ---- Win64 Window Messages ---- */
    constexpr uint32_t WM_NULL           = 0x0000;
    constexpr uint32_t WM_CREATE         = 0x0001;
    constexpr uint32_t WM_DESTROY        = 0x0002;
    constexpr uint32_t WM_MOVE           = 0x0003;
    constexpr uint32_t WM_SIZE           = 0x0005;
    constexpr uint32_t WM_ACTIVATE       = 0x0006;
    constexpr uint32_t WM_SETFOCUS       = 0x0007;
    constexpr uint32_t WM_KILLFOCUS      = 0x0008;
    constexpr uint32_t WM_ENABLE         = 0x000A;
    constexpr uint32_t WM_SETTEXT        = 0x000C;
    constexpr uint32_t WM_GETTEXT        = 0x000D;
    constexpr uint32_t WM_GETTEXTLENGTH  = 0x000E;
    constexpr uint32_t WM_PAINT          = 0x000F;
    constexpr uint32_t WM_CLOSE          = 0x0010;
    constexpr uint32_t WM_QUIT           = 0x0012;
    constexpr uint32_t WM_ERASEBKGND     = 0x0014;
    constexpr uint32_t WM_SHOWWINDOW     = 0x0018;
    constexpr uint32_t WM_KEYDOWN        = 0x0100;
    constexpr uint32_t WM_KEYUP          = 0x0101;
    constexpr uint32_t WM_CHAR           = 0x0102;
    constexpr uint32_t WM_COMMAND        = 0x0111;
    constexpr uint32_t WM_TIMER          = 0x0113;
    constexpr uint32_t WM_MOUSEMOVE      = 0x0200;
    constexpr uint32_t WM_LBUTTONDOWN    = 0x0201;
    constexpr uint32_t WM_LBUTTONUP      = 0x0202;
    constexpr uint32_t WM_RBUTTONDOWN    = 0x0204;
    constexpr uint32_t WM_RBUTTONUP      = 0x0205;
    constexpr uint32_t WM_MOUSEWHEEL     = 0x020A;
    constexpr uint32_t WM_USER_REG_BASE  = 0xC000;

    /* ---- Window Styles ---- */
    constexpr uint32_t WS_OVERLAPPED     = 0x00000000u;
    constexpr uint32_t WS_POPUP          = 0x80000000u;
    constexpr uint32_t WS_CHILD          = 0x40000000u;
    constexpr uint32_t WS_MINIMIZE       = 0x20000000u;
    constexpr uint32_t WS_VISIBLE        = 0x10000000u;
    constexpr uint32_t WS_DISABLED       = 0x08000000u;
    constexpr uint32_t WS_CAPTION        = 0x00C00000u;
    constexpr uint32_t WS_BORDER         = 0x00800000u;
    constexpr uint32_t WS_SYSMENU        = 0x00080000u;
    constexpr uint32_t WS_THICKFRAME     = 0x00040000u;
    constexpr uint32_t WS_MINIMIZEBOX    = 0x00020000u;
    constexpr uint32_t WS_MAXIMIZEBOX    = 0x00010000u;
    constexpr uint32_t WS_OVERLAPPEDWINDOW = 0x00CF0000u;
    constexpr int32_t  CW_USEDEFAULT     = static_cast<int32_t>(0x80000000u);

    /* ---- ShowWindow Commands ---- */
    constexpr int32_t SW_HIDE            = 0;
    constexpr int32_t SW_SHOWNORMAL      = 1;
    constexpr int32_t SW_SHOWMINIMIZED   = 2;
    constexpr int32_t SW_SHOWMAXIMIZED   = 3;
    constexpr int32_t SW_SHOW            = 5;
    constexpr int32_t SW_MINIMIZE        = 6;
    constexpr int32_t SW_RESTORE         = 9;

    /* ---- PeekMessage Flags ---- */
    constexpr uint32_t PM_NOREMOVE       = 0x0000;
    constexpr uint32_t PM_REMOVE         = 0x0001;

    /* ---- SetWindowPos Flags ---- */
    constexpr uint32_t SWP_NOSIZE        = 0x0001;
    constexpr uint32_t SWP_NOMOVE        = 0x0002;
    constexpr uint32_t SWP_NOZORDER      = 0x0004;
    constexpr uint32_t SWP_SHOWWINDOW    = 0x0040;
    constexpr uint32_t SWP_HIDEWINDOW    = 0x0080;

    /* ---- Control Notifications ---- */
    constexpr uint16_t BN_CLICKED        = 0;
    constexpr uint16_t EN_CHANGE         = 0x0300;

    /* ---- MessageBox Flags & Return IDs ---- */
    constexpr uint32_t MB_OK             = 0x0;
    constexpr uint32_t MB_OKCANCEL       = 0x1;
    constexpr uint32_t MB_YESNO          = 0x4;
    constexpr int32_t  IDOK              = 1;
    constexpr int32_t  IDCANCEL          = 2;
    constexpr int32_t  IDYES             = 6;
    constexpr int32_t  IDNO              = 7;

    /* ---- Clipboard Formats ---- */
    constexpr uint32_t CF_TEXT           = 1;
    constexpr uint32_t CF_UNICODETEXT    = 13;

    /* ---- Virtual Key Codes ---- */
    constexpr uint32_t VK_BACK           = 0x08;
    constexpr uint32_t VK_TAB            = 0x09;
    constexpr uint32_t VK_RETURN         = 0x0D;
    constexpr uint32_t VK_SHIFT          = 0x10;
    constexpr uint32_t VK_CONTROL        = 0x11;
    constexpr uint32_t VK_MENU           = 0x12;
    constexpr uint32_t VK_ESCAPE         = 0x1B;
    constexpr uint32_t VK_SPACE          = 0x20;
    constexpr uint32_t VK_PRIOR          = 0x21;
    constexpr uint32_t VK_NEXT           = 0x22;
    constexpr uint32_t VK_LEFT           = 0x25;
    constexpr uint32_t VK_UP             = 0x26;
    constexpr uint32_t VK_RIGHT          = 0x27;
    constexpr uint32_t VK_DOWN           = 0x28;
    constexpr uint32_t VK_DELETE         = 0x2E;

    /* ---- GDI Constants ---- */
    constexpr uint32_t TRANSPARENT       = 1;
    constexpr uint32_t OPAQUE            = 2;
    constexpr uint32_t SRCCOPY           = 0x00CC0020u;
    constexpr uint32_t PATCOPY           = 0x00F00021u;
    constexpr uint32_t BLACKNESS         = 0x00000042u;
    constexpr uint32_t WHITENESS         = 0x00FF0062u;
    constexpr uint32_t PS_SOLID          = 0;
    constexpr uint32_t PS_NULL           = 5;
    constexpr uint32_t CLR_INVALID       = 0xFFFFFFFFu;
    constexpr uint32_t DT_LEFT           = 0x0000;
    constexpr uint32_t DT_CENTER         = 0x0001;
    constexpr uint32_t DT_RIGHT          = 0x0002;
    constexpr uint32_t DT_VCENTER        = 0x0004;
    constexpr uint32_t DT_SINGLELINE     = 0x0020;

    /* ---- Stock Object IDs ---- */
    constexpr uint32_t WHITE_BRUSH       = 0;
    constexpr uint32_t LTGRAY_BRUSH      = 1;
    constexpr uint32_t GRAY_BRUSH        = 2;
    constexpr uint32_t DKGRAY_BRUSH      = 3;
    constexpr uint32_t BLACK_BRUSH       = 4;
    constexpr uint32_t NULL_BRUSH        = 5;
    constexpr uint32_t WHITE_PEN         = 6;
    constexpr uint32_t BLACK_PEN         = 7;
    constexpr uint32_t NULL_PEN          = 8;
    constexpr uint32_t DEFAULT_GUI_FONT  = 17;
    constexpr uint32_t STOCK_OBJ_BASE    = 0x00038000u;

    /* ---- System Metrics ---- */
    constexpr int32_t SM_CXSCREEN        = 0;
    constexpr int32_t SM_CYSCREEN        = 1;
    constexpr int32_t SM_CYCAPTION       = 4;
    constexpr int32_t SM_CXBORDER        = 5;
    constexpr int32_t SM_CYBORDER        = 6;
    constexpr int32_t SM_CXFRAME         = 32;
    constexpr int32_t SM_CYFRAME         = 33;

    /* ---- Verified Win64 Struct Layouts ---- */
    struct Point64 { int32_t x; int32_t y; };
    static_assert(sizeof(Point64) == 8, "POINT size");

    struct Size64 { int32_t cx; int32_t cy; };
    static_assert(sizeof(Size64) == 8, "SIZE size");

    struct Rect64 { int32_t left; int32_t top; int32_t right; int32_t bottom; };
    static_assert(sizeof(Rect64) == 16, "RECT size");

    struct Msg64
    {
        uint64_t hwnd;
        uint32_t message;
        uint32_t _pad0;
        uint64_t wParam;
        int64_t  lParam;
        uint32_t time;
        Point64  pt;
        uint32_t _pad1;
    };
    static_assert(sizeof(Msg64) == 48, "MSG x64 size");
    static_assert(offsetof(Msg64, message) == 0x08, "MSG.message");
    static_assert(offsetof(Msg64, wParam) == 0x10, "MSG.wParam");
    static_assert(offsetof(Msg64, lParam) == 0x18, "MSG.lParam");
    static_assert(offsetof(Msg64, time) == 0x20, "MSG.time");
    static_assert(offsetof(Msg64, pt) == 0x24, "MSG.pt");

    struct PaintStruct64
    {
        uint64_t hdc;
        int32_t  fErase;
        Rect64   rcPaint;
        int32_t  fRestore;
        int32_t  fIncUpdate;
        uint8_t  rgbReserved[32];
        uint32_t _pad;
    };
    static_assert(sizeof(PaintStruct64) == 72, "PAINTSTRUCT x64 size");
    static_assert(offsetof(PaintStruct64, hdc) == 0x00, "PS.hdc");
    static_assert(offsetof(PaintStruct64, fErase) == 0x08, "PS.fErase");
    static_assert(offsetof(PaintStruct64, rcPaint) == 0x0C, "PS.rcPaint");

    struct TextMetricA64
    {
        int32_t tmHeight;
        int32_t tmAscent;
        int32_t tmDescent;
        int32_t tmInternalLeading;
        int32_t tmExternalLeading;
        int32_t tmAveCharWidth;
        int32_t tmMaxCharWidth;
        int32_t tmWeight;
        int32_t tmOverhang;
        int32_t tmDigitizedAspectX;
        int32_t tmDigitizedAspectY;
        uint8_t tmFirstChar;
        uint8_t tmLastChar;
        uint8_t tmDefaultChar;
        uint8_t tmBreakChar;
        uint8_t tmItalic;
        uint8_t tmUnderlined;
        uint8_t tmStruckOut;
        uint8_t tmPitchAndFamily;
        uint8_t tmCharSet;
        uint8_t _pad[3];
    };
    static_assert(sizeof(TextMetricA64) == 56, "TEXTMETRICA x64 size");

    /* WNDCLASSA/W (72 bytes) */
    struct WndClass64
    {
        uint32_t style;
        uint32_t _pad0;
        uint64_t lpfnWndProc;
        int32_t  cbClsExtra;
        int32_t  cbWndExtra;
        uint64_t hInstance;
        uint64_t hIcon;
        uint64_t hCursor;
        uint64_t hbrBackground;
        uint64_t lpszMenuName;
        uint64_t lpszClassName;
    };
    static_assert(sizeof(WndClass64) == 72, "WNDCLASS x64 size");

    /* WNDCLASSEXA/W (80 bytes) */
    struct WndClassEx64
    {
        uint32_t cbSize;
        uint32_t style;
        uint64_t lpfnWndProc;
        int32_t  cbClsExtra;
        int32_t  cbWndExtra;
        uint64_t hInstance;
        uint64_t hIcon;
        uint64_t hCursor;
        uint64_t hbrBackground;
        uint64_t lpszMenuName;
        uint64_t lpszClassName;
        uint64_t hIconSm;
    };
    static_assert(sizeof(WndClassEx64) == 80, "WNDCLASSEX x64 size");

    /* Syscall 120 (USER32) opcodes */
    enum User32Op : uint32_t
    {
        U32_REGISTER_CLASS     = 1,
        U32_UNREGISTER_CLASS   = 2,
        U32_CREATE_WINDOW      = 3,
        U32_DESTROY_WINDOW     = 4,
        U32_IS_WINDOW          = 5,
        U32_SHOW_WINDOW        = 6,
        U32_UPDATE_WINDOW      = 7,
        U32_MOVE_WINDOW        = 8,
        U32_SET_WINDOW_POS     = 9,
        U32_GET_WINDOW_RECT    = 10,
        U32_GET_CLIENT_RECT    = 11,
        U32_GET_WINDOW_TEXT    = 12,
        U32_SET_WINDOW_TEXT    = 13,
        U32_GET_PARENT         = 14,
        U32_SET_PARENT         = 15,
        U32_ENABLE_WINDOW      = 16,
        U32_IS_WINDOW_ENABLED  = 17,
        U32_IS_WINDOW_VISIBLE  = 18,
        U32_GET_MESSAGE        = 19,
        U32_PEEK_MESSAGE       = 20,
        U32_POST_MESSAGE       = 21,
        U32_POST_QUIT_MESSAGE  = 22,
        U32_REGISTER_WM        = 23,
        U32_SET_FOCUS          = 24,
        U32_GET_FOCUS          = 25,
        U32_SET_CAPTURE        = 26,
        U32_RELEASE_CAPTURE    = 27,
        U32_GET_CAPTURE        = 28,
        U32_SET_ACTIVE_WINDOW  = 29,
        U32_GET_ACTIVE_WINDOW  = 30,
        U32_GET_FOREGROUND     = 31,
        U32_GET_KEY_STATE      = 32,
        U32_GET_SYSTEM_METRICS = 33,
        U32_INVALIDATE_RECT    = 34,
        U32_OPEN_CLIPBOARD     = 35,
        U32_CLOSE_CLIPBOARD    = 36,
        U32_EMPTY_CLIPBOARD    = 37,
        U32_SET_CLIPBOARD_DATA = 38,
        U32_GET_CLIPBOARD_DATA = 39,
        U32_IS_CLIP_AVAIL      = 40,
        U32_GET_WNDPROC        = 41,
        U32_SET_TIMER          = 42,
        U32_KILL_TIMER         = 43,
        U32_DEF_WINDOW_PROC    = 44,
        U32_TRANSLATE_MESSAGE  = 45,
        U32_SET_WINDOW_LONG    = 46,
        U32_GET_WINDOW_LONG    = 47,
        U32_GET_DLG_ITEM       = 48,
        U32_MSGBOX_CREATE      = 49,
        U32_MSGBOX_CHECK       = 50,
        U32_LOAD_CURSOR        = 51,
        U32_LOAD_ICON          = 52,
    };

    /* Syscall 121 (GDI32) opcodes */
    enum Gdi32Op : uint32_t
    {
        G32_GET_DC             = 1,
        G32_RELEASE_DC         = 2,
        G32_BEGIN_PAINT        = 3,
        G32_END_PAINT          = 4,
        G32_CREATE_COMPAT_DC   = 5,
        G32_DELETE_DC          = 6,
        G32_CREATE_COMPAT_BMP  = 7,
        G32_CREATE_SOLID_BRUSH = 8,
        G32_CREATE_PEN         = 9,
        G32_CREATE_FONT        = 10,
        G32_SELECT_OBJECT      = 11,
        G32_DELETE_OBJECT      = 12,
        G32_GET_STOCK_OBJECT   = 13,
        G32_MOVE_TO_EX         = 14,
        G32_LINE_TO            = 15,
        G32_RECTANGLE          = 16,
        G32_FILL_RECT          = 17,
        G32_ELLIPSE            = 18,
        G32_SET_PIXEL          = 19,
        G32_GET_PIXEL          = 20,
        G32_BIT_BLT            = 21,
        G32_STRETCH_BLT        = 22,
        G32_PAT_BLT            = 23,
        G32_SET_BK_MODE        = 24,
        G32_SET_TEXT_COLOR     = 25,
        G32_SET_BK_COLOR       = 26,
        G32_TEXT_OUT           = 27,
        G32_DRAW_TEXT          = 28,
        G32_GET_TEXT_METRICS   = 29,
        G32_GET_TEXT_EXTENT    = 30,
        G32_GET_DC_WND         = 31,
    };

    /* CreateWindow request bundle passed from ring-3 stub -> syscall 120. */
    struct CreateWindowArgs64
    {
        uint32_t ex_style;
        uint32_t style;
        uint64_t class_name_ptr;
        uint64_t window_name_ptr;
        int32_t  x;
        int32_t  y;
        int32_t  width;
        int32_t  height;
        uint64_t parent_hwnd;
        uint64_t menu_or_id;
        uint64_t hinstance;
        uint64_t lparam;
        uint32_t is_wide;
        uint32_t _pad;
        uint64_t out_wndproc;
    };

    /* Text/Draw/Blt request bundle passed from ring-3 stub -> syscall 121. */
    struct GdiDrawArgs64
    {
        uint64_t hdc;
        int32_t  x;
        int32_t  y;
        int32_t  w;
        int32_t  h;
        uint64_t src_hdc;
        int32_t  sx;
        int32_t  sy;
        int32_t  sw;
        int32_t  sh;
        uint32_t rop_or_flags;
        uint32_t extra;
        uint64_t ptr;
    };

    /* Compact 6x8 bitmap font glyph lookup (ASCII 0x20..0x7E, 5x7 core). */
    constexpr uint32_t FONT_CELL_W = 6;
    constexpr uint32_t FONT_CELL_H = 8;

    inline uint8_t colorref_to_rgb_r(uint32_t cr) { return static_cast<uint8_t>(cr & 0xFFu); }
    inline uint8_t colorref_to_rgb_g(uint32_t cr) { return static_cast<uint8_t>((cr >> 8) & 0xFFu); }
    inline uint8_t colorref_to_rgb_b(uint32_t cr) { return static_cast<uint8_t>((cr >> 16) & 0xFFu); }
    inline uint32_t colorref_to_argb(uint32_t cr)
    {
        /* Win32 COLORREF is 0x00BBGGRR; HeartOS GOP row blit is 0x00RRGGBB. */
        return (static_cast<uint32_t>(colorref_to_rgb_r(cr)) << 16) |
               (static_cast<uint32_t>(colorref_to_rgb_g(cr)) << 8) |
               static_cast<uint32_t>(colorref_to_rgb_b(cr));
    }
    inline uint32_t rgb_to_colorref(uint32_t rgb)
    {
        return ((rgb & 0xFFu) << 16) | (rgb & 0x00FF00u) | ((rgb >> 16) & 0xFFu);
    }

    /* Deterministic 5x7 font table (row-major, bit 4=left .. bit 0=right). */
    const uint8_t* font_glyph_rows(char ch);
}
}
}
