#include "win64_gui.hpp"
#include "../../include/heartos_syscall.h"

#include <stddef.h>
#include <stdint.h>

namespace
{
    using namespace Process::Win64::Gui;

    constexpr size_t MAX_GUI_PROCESSES = 16;
    constexpr uint32_t DEFAULT_BG_COLOR = 0x00181218u;   /* HeartOS subtle dark desktop */
    constexpr uint32_t CHROME_ACTIVE_TITLE = 0x00B31235u;
    constexpr uint32_t CHROME_INACTIVE_TITLE = 0x0032242Bu;
    constexpr uint32_t CHROME_BORDER = 0x0048323Du;
    constexpr uint32_t CHROME_CLOSE_BG = 0x00FF1744u;
    constexpr uint32_t CHROME_MIN_BG = 0x0058444Du;
    constexpr uint32_t CHROME_TEXT = 0x00F8EDF0u;
    constexpr uint32_t CTRL_FACE = 0x00E0E0E0u;
    constexpr uint32_t CTRL_FACE_PRESSED = 0x00C4C4C4u;
    constexpr uint32_t CTRL_HIGHLIGHT = 0x00FFFFFFu;
    constexpr uint32_t CTRL_SHADOW = 0x00606060u;
    constexpr uint32_t CTRL_TEXT = 0x00000000u;
    constexpr uint32_t CTRL_TEXT_DISABLED = 0x00808080u;
    constexpr uint32_t CTRL_EDIT_BG = 0x00FFFFFFu;

    enum ControlKind : uint8_t
    {
        CTRL_NONE   = 0,
        CTRL_BUTTON = 1,
        CTRL_STATIC = 2,
        CTRL_EDIT   = 3,
    };

    enum GdiObjKind : uint8_t
    {
        GOBJ_NONE   = 0,
        GOBJ_BRUSH  = 1,
        GOBJ_PEN    = 2,
        GOBJ_FONT   = 3,
        GOBJ_BITMAP = 4,
    };

    struct SurfaceBuffer
    {
        int32_t width;
        int32_t height;
        uint32_t page_count;
        uint64_t pages_list_phys; /* 1 physical page holding uint64_t page_phys[MAX_SURFACE_PAGES] */
    };

    struct ClassEntry
    {
        bool used;
        uint64_t wndproc;
        uint64_t hbr_bg;
        uint32_t style;
        char name[MAX_CLASS_NAME_LEN];
    };

    struct TimerEntry
    {
        bool used;
        uint32_t hwnd;
        uint64_t id;
        uint64_t interval_ticks;
        uint64_t next_tick;
    };

    struct RegMsgEntry
    {
        bool used;
        uint32_t id;
        char name[MAX_CLASS_NAME_LEN];
    };

    /* Compact global state in .bss (< 3 KiB total!). */
    HostHooks g_hooks{};
    bool g_desktop_active = false;
    bool g_gui_background_captured = false;
    bool g_compositor_dirty = false;
    uint32_t g_foreground_pid_idx = MAX_GUI_PROCESSES;
    int32_t g_mouse_x = 160;
    int32_t g_mouse_y = 120;
    uint8_t g_mouse_buttons = 0;
    /* Hardware capture is global to the compositor: releases must return to
       the control that received the press even after the pointer leaves it. */
    uint32_t g_mouse_capture_pid_idx = MAX_GUI_PROCESSES;
    uint32_t g_mouse_capture_hwnd = 0;
    uint32_t g_mouse_capture_parent_hwnd = 0;
    uint8_t g_mouse_capture_buttons = 0;
    bool g_dragging = false;
    uint32_t g_drag_pid_idx = MAX_GUI_PROCESSES;
    uint32_t g_drag_hwnd = 0;
    int32_t g_drag_off_x = 0;
    int32_t g_drag_off_y = 0;
    uint32_t g_clip_owner_pid = 0;
    uint32_t g_clip_open_pid = 0;
    bool g_clip_has_text = false;
    size_t g_clip_text_len = 0;
    char g_clip_text[MAX_CLIPBOARD_BYTES]{};

    /* ---- Small Freestanding Helpers ---- */
    static void mem_zero(void* p, size_t n)
    {
        volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
        for (size_t i = 0; i < n; ++i) b[i] = 0;
    }

    static char lower_ch(char c)
    {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    static bool str_eq_ci(const char* a, const char* b)
    {
        size_t i = 0;
        while (a[i] && b[i])
        {
            if (lower_ch(a[i]) != lower_ch(b[i])) return false;
            ++i;
        }
        return a[i] == b[i];
    }

    static size_t str_len_bounded(const char* s, size_t max_len)
    {
        size_t n = 0;
        while (n < max_len && s[n]) ++n;
        return n;
    }

    static void str_copy(char* dst, size_t cap, const char* src)
    {
        if (!dst || cap == 0) return;
        size_t i = 0;
        if (src)
        {
            while (i + 1 < cap && src[i])
            {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi)
    {
        if (v < lo) return lo;
        if (v > hi) return hi;
        return v;
    }

    static int32_t iabs(int32_t v) { return v < 0 ? -v : v; }

    static bool copy_user_cstr(char* dst, size_t cap, uint64_t va, bool is_wide)
    {
        if (!dst || cap == 0) return false;
        dst[0] = '\0';
        if (!va || !g_hooks.copy_from_user) return false;
        size_t i = 0;
        while (i + 1 < cap)
        {
            if (is_wide)
            {
                uint16_t wc = 0;
                if (!g_hooks.copy_from_user(&wc, va + i * 2, 2)) return false;
                if (wc == 0) break;
                dst[i++] = (wc < 0x80) ? static_cast<char>(wc) : '?';
            }
            else
            {
                char ch = 0;
                if (!g_hooks.copy_from_user(&ch, va + i, 1)) return false;
                if (ch == '\0') break;
                dst[i++] = ch;
            }
        }
        dst[i] = '\0';
        return true;
    }

    static bool write_user_cstr(uint64_t va, uint32_t max_chars, const char* src,
                                bool is_wide, uint32_t* out_len)
    {
        if (out_len) *out_len = 0;
        if (!va || max_chars == 0 || !g_hooks.copy_to_user) return false;
        const size_t slen = str_len_bounded(src, max_chars - 1);
        for (size_t i = 0; i <= slen; ++i)
        {
            if (is_wide)
            {
                const uint16_t wc = (i < slen)
                    ? static_cast<uint16_t>(static_cast<uint8_t>(src[i])) : 0;
                if (!g_hooks.copy_to_user(va + i * 2, &wc, 2)) return false;
            }
            else
            {
                const char ch = (i < slen) ? src[i] : '\0';
                if (!g_hooks.copy_to_user(va + i, &ch, 1)) return false;
            }
        }
        if (out_len) *out_len = static_cast<uint32_t>(slen);
        return true;
    }

    static uint32_t encode_handle(uint32_t tag, uint32_t idx, uint8_t gen)
    {
        return tag | (static_cast<uint32_t>(gen) << 8) | (idx & 0xFFu);
    }

    static bool decode_handle(uint32_t h, uint32_t tag, size_t max_idx,
                              uint32_t* out_idx, uint8_t* out_gen)
    {
        if ((h & 0xFFFF0000u) != tag) return false;
        const uint32_t idx = h & 0xFFu;
        const uint8_t gen = static_cast<uint8_t>((h >> 8) & 0xFFu);
        if (idx >= max_idx || gen == 0) return false;
        *out_idx = idx;
        *out_gen = gen;
        return true;
    }

    struct SubPageSlot
    {
        bool used;
        uint64_t pid;
        uint32_t focus_hwnd;
        uint32_t capture_hwnd;
        uint32_t active_hwnd;
        bool quit_posted;
        int32_t quit_code;
        uint32_t msg_head;
        uint32_t msg_tail;
        uint32_t msg_count;
        uint32_t next_z;
        uint64_t page_meta;      /* Page 0: classes, timers, reg_msgs, key_state */
        uint64_t page_windows;   /* Page 1: WindowEntry[16] (compact) */
        uint64_t page_messages;  /* Page 2: Msg64[64] */
        uint64_t page_gdi;       /* Page 3: GdiObjEntry[64] + DcEntry[16] */
        uint64_t page_surfaces;  /* Page 4: SurfaceBuffer[MAX_SURFACES] */
    };

    static constexpr size_t MAX_PROC_SURFACES = 24;

    struct MetaPage
    {
        ClassEntry classes[MAX_GUI_CLASSES];           /* ~1280B */
        TimerEntry timers[MAX_GUI_TIMERS];             /* ~256B */
        RegMsgEntry reg_msgs[MAX_GUI_REGISTERED_MSGS]; /* ~896B */
        uint8_t key_state[256];                        /* 256B */
    };
    static_assert(sizeof(MetaPage) <= 4096, "MetaPage must fit in 4 KiB");

    struct CompactWindow
    {
        bool used;
        uint8_t gen;
        uint8_t ctrl_kind;
        uint8_t flags; /* bit0=visible, bit1=enabled, bit2=minimized, bit3=pressed, bit4=dirty, bit5=msgbox, bit6=msgbox_done */
        uint32_t style;
        uint32_t ex_style;
        int16_t x, y, w, h;
        int16_t rx, ry, rw, rh;
        uint32_t parent_hwnd;
        uint32_t ctrl_id;
        uint64_t wndproc;
        uint64_t hbr_bg;
        int64_t userdata;
        uint16_t z_order;
        int16_t surface_id;
        int16_t dx0, dy0, dx1, dy1;
        uint16_t msgbox_flags;
        int16_t msgbox_result;
        char cls_name[32];
        char text[96];
    };
    static_assert(sizeof(CompactWindow) <= 256, "CompactWindow <= 256B");

    struct WindowsPage { CompactWindow w[MAX_GUI_WINDOWS]; };
    static_assert(sizeof(WindowsPage) <= 4096, "WindowsPage must fit in 4 KiB");

    struct MessagesPage { Msg64 m[MAX_GUI_MESSAGES]; };
    static_assert(sizeof(MessagesPage) <= 4096, "MessagesPage must fit in 4 KiB");

    struct CompactGdiObj
    {
        bool used;
        uint8_t gen;
        uint8_t kind;
        uint8_t _pad;
        uint32_t color;
        uint32_t style;
        int16_t width;
        int16_t height;
        int16_t surface_id;
        int16_t _pad2;
    };
    static_assert(sizeof(CompactGdiObj) <= 24, "CompactGdiObj");

    struct CompactDc
    {
        bool used;
        uint8_t gen;
        uint8_t is_memory;
        uint8_t bk_mode;
        uint32_t hwnd;
        int16_t surface_id;
        int16_t cur_x;
        int16_t cur_y;
        uint16_t _pad;
        uint32_t bk_color;
        uint32_t text_color;
        uint32_t sel_brush;
        uint32_t sel_pen;
        uint32_t sel_font;
        uint32_t sel_bitmap;
    };
    static_assert(sizeof(CompactDc) <= 48, "CompactDc");

    struct GdiPage
    {
        CompactGdiObj objs[MAX_GUI_OBJECTS];
        CompactDc dcs[MAX_GUI_DCS];
    };
    static_assert(sizeof(GdiPage) <= 4096, "GdiPage must fit in 4 KiB");

    struct SurfacesPage { SurfaceBuffer s[MAX_PROC_SURFACES]; };
    static_assert(sizeof(SurfacesPage) <= 4096, "SurfacesPage must fit in 4 KiB");

    static constexpr uint8_t WF_VISIBLE     = 1u << 0;
    static constexpr uint8_t WF_ENABLED     = 1u << 1;
    static constexpr uint8_t WF_MINIMIZED   = 1u << 2;
    static constexpr uint8_t WF_PRESSED     = 1u << 3;
    static constexpr uint8_t WF_DIRTY       = 1u << 4;
    static constexpr uint8_t WF_MSGBOX      = 1u << 5;
    static constexpr uint8_t WF_MSGBOX_DONE = 1u << 6;

    /* Total static .bss for entire Phase 20 GUI subsystem: ~2.8 KiB! */
    static SubPageSlot g_slots[MAX_GUI_PROCESSES]{};
    static uint32_t g_row_buf[MAX_SURFACE_WIDTH]{}; /* 2.5 KiB compositor scratch */

    static bool any_visible_windows();

    static uint64_t alloc_zero_page()
    {
        if (!g_hooks.alloc_page || !g_hooks.phys_to_ptr) return 0;
        const uint64_t pa = g_hooks.alloc_page();
        if (!pa) return 0;
        mem_zero(g_hooks.phys_to_ptr(pa), 4096);
        return pa;
    }

    static MetaPage* meta_of(const SubPageSlot* s)
    {
        return (s && s->page_meta)
            ? reinterpret_cast<MetaPage*>(g_hooks.phys_to_ptr(s->page_meta)) : nullptr;
    }
    static WindowsPage* wins_of(const SubPageSlot* s)
    {
        return (s && s->page_windows)
            ? reinterpret_cast<WindowsPage*>(g_hooks.phys_to_ptr(s->page_windows)) : nullptr;
    }
    static MessagesPage* msgs_of(const SubPageSlot* s)
    {
        return (s && s->page_messages)
            ? reinterpret_cast<MessagesPage*>(g_hooks.phys_to_ptr(s->page_messages)) : nullptr;
    }
    static GdiPage* gdi_of(const SubPageSlot* s)
    {
        return (s && s->page_gdi)
            ? reinterpret_cast<GdiPage*>(g_hooks.phys_to_ptr(s->page_gdi)) : nullptr;
    }
    static SurfacesPage* surfs_of(const SubPageSlot* s)
    {
        return (s && s->page_surfaces)
            ? reinterpret_cast<SurfacesPage*>(g_hooks.phys_to_ptr(s->page_surfaces)) : nullptr;
    }

    static void free_surface(SurfaceBuffer* sb)
    {
        if (!sb) return;
        if (sb->pages_list_phys && g_hooks.phys_to_ptr && g_hooks.free_page)
        {
            uint64_t* list = reinterpret_cast<uint64_t*>(
                g_hooks.phys_to_ptr(sb->pages_list_phys));
            for (uint32_t i = 0; i < sb->page_count && i < MAX_SURFACE_PAGES; ++i)
            {
                if (list[i]) g_hooks.free_page(list[i]);
            }
            g_hooks.free_page(sb->pages_list_phys);
        }
        mem_zero(sb, sizeof(*sb));
    }

    static int32_t alloc_surface(SubPageSlot* slot, int32_t w, int32_t h, uint32_t fill_rgb)
    {
        SurfacesPage* sp = surfs_of(slot);
        if (!sp || w <= 0 || h <= 0 || w > MAX_SURFACE_WIDTH || h > MAX_SURFACE_HEIGHT)
            return -1;
        int32_t id = -1;
        for (size_t i = 0; i < MAX_PROC_SURFACES; ++i)
        {
            if (sp->s[i].pages_list_phys == 0) { id = static_cast<int32_t>(i); break; }
        }
        if (id < 0) return -1;
        const size_t total_bytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4u;
        const uint32_t npages = static_cast<uint32_t>((total_bytes + 4095u) / 4096u);
        if (npages == 0 || npages > MAX_SURFACE_PAGES) return -1;
        const uint64_t list_pa = alloc_zero_page();
        if (!list_pa) return -1;
        uint64_t* list = reinterpret_cast<uint64_t*>(g_hooks.phys_to_ptr(list_pa));
        for (uint32_t i = 0; i < npages; ++i)
        {
            const uint64_t pa = g_hooks.alloc_page();
            if (!pa)
            {
                for (uint32_t j = 0; j < i; ++j) g_hooks.free_page(list[j]);
                g_hooks.free_page(list_pa);
                return -1;
            }
            list[i] = pa;
            uint32_t* px = reinterpret_cast<uint32_t*>(g_hooks.phys_to_ptr(pa));
            for (size_t k = 0; k < 1024; ++k) px[k] = fill_rgb;
        }
        sp->s[id] = {w, h, npages, list_pa};
        return id;
    }

    static bool surface_write_px(const SubPageSlot* slot, int32_t sid,
                                 int32_t x, int32_t y, uint32_t rgb)
    {
        SurfacesPage* sp = surfs_of(slot);
        if (!sp || sid < 0 || static_cast<size_t>(sid) >= MAX_PROC_SURFACES) return false;
        const SurfaceBuffer& sb = sp->s[sid];
        if (!sb.pages_list_phys || x < 0 || y < 0 || x >= sb.width || y >= sb.height)
            return false;
        const size_t pix_idx = static_cast<size_t>(y) * static_cast<size_t>(sb.width) +
                               static_cast<size_t>(x);
        const size_t pg = pix_idx / 1024u;
        const size_t off = pix_idx % 1024u;
        if (pg >= sb.page_count) return false;
        const uint64_t* list = reinterpret_cast<const uint64_t*>(
            g_hooks.phys_to_ptr(sb.pages_list_phys));
        uint32_t* px = reinterpret_cast<uint32_t*>(g_hooks.phys_to_ptr(list[pg]));
        px[off] = rgb;
        return true;
    }

    static uint32_t surface_read_px(const SubPageSlot* slot, int32_t sid,
                                    int32_t x, int32_t y, bool* ok = nullptr)
    {
        if (ok) *ok = false;
        SurfacesPage* sp = surfs_of(slot);
        if (!sp || sid < 0 || static_cast<size_t>(sid) >= MAX_PROC_SURFACES) return 0;
        const SurfaceBuffer& sb = sp->s[sid];
        if (!sb.pages_list_phys || x < 0 || y < 0 || x >= sb.width || y >= sb.height)
            return 0;
        const size_t pix_idx = static_cast<size_t>(y) * static_cast<size_t>(sb.width) +
                               static_cast<size_t>(x);
        const size_t pg = pix_idx / 1024u;
        const size_t off = pix_idx % 1024u;
        if (pg >= sb.page_count) return 0;
        const uint64_t* list = reinterpret_cast<const uint64_t*>(
            g_hooks.phys_to_ptr(sb.pages_list_phys));
        const uint32_t* px = reinterpret_cast<const uint32_t*>(
            g_hooks.phys_to_ptr(list[pg]));
        if (ok) *ok = true;
        return px[off];
    }

    static void surface_fill_rect(const SubPageSlot* slot, int32_t sid,
                                  int32_t x, int32_t y, int32_t w, int32_t h,
                                  uint32_t rgb)
    {
        SurfacesPage* sp = surfs_of(slot);
        if (!sp || sid < 0 || static_cast<size_t>(sid) >= MAX_PROC_SURFACES) return;
        const SurfaceBuffer& sb = sp->s[sid];
        if (!sb.pages_list_phys || w <= 0 || h <= 0) return;
        const int32_t x0 = clamp_i32(x, 0, sb.width);
        const int32_t y0 = clamp_i32(y, 0, sb.height);
        const int32_t x1 = clamp_i32(x + w, 0, sb.width);
        const int32_t y1 = clamp_i32(y + h, 0, sb.height);
        for (int32_t py = y0; py < y1; ++py)
            for (int32_t px = x0; px < x1; ++px)
                surface_write_px(slot, sid, px, py, rgb);
    }

    static void surface_draw_line(const SubPageSlot* slot, int32_t sid,
                                  int32_t x0, int32_t y0, int32_t x1, int32_t y1,
                                  uint32_t rgb)
    {
        int32_t dx = iabs(x1 - x0), sx = x0 < x1 ? 1 : -1;
        int32_t dy = -iabs(y1 - y0), sy = y0 < y1 ? 1 : -1;
        int32_t err = dx + dy;
        for (int32_t guard = 0; guard < 2048; ++guard)
        {
            surface_write_px(slot, sid, x0, y0, rgb);
            if (x0 == x1 && y0 == y1) break;
            const int32_t e2 = 2 * err;
            if (e2 >= dy) { err += dy; x0 += sx; }
            if (e2 <= dx) { err += dx; y0 += sy; }
        }
    }

    static void surface_draw_ellipse(const SubPageSlot* slot, int32_t sid,
                                     int32_t left, int32_t top, int32_t right, int32_t bottom,
                                     uint32_t fill_rgb, bool do_fill,
                                     uint32_t pen_rgb, bool do_pen)
    {
        if (right <= left || bottom <= top) return;
        const int64_t cx2 = static_cast<int64_t>(left) + right;
        const int64_t cy2 = static_cast<int64_t>(top) + bottom;
        const int64_t rx = right - left;
        const int64_t ry = bottom - top;
        const int64_t rx2 = rx * rx;
        const int64_t ry2 = ry * ry;
        const int64_t limit = rx2 * ry2;
        for (int32_t y = top; y < bottom; ++y)
        {
            const int64_t dy = (2LL * y + 1 - cy2);
            const int64_t dy_term = dy * dy * rx2;
            for (int32_t x = left; x < right; ++x)
            {
                const int64_t dx = (2LL * x + 1 - cx2);
                const int64_t val = dx * dx * ry2 + dy_term;
                if (val <= limit)
                {
                    if (do_pen && (val >= limit - (rx2 + ry2) * 4))
                        surface_write_px(slot, sid, x, y, pen_rgb);
                    else if (do_fill)
                        surface_write_px(slot, sid, x, y, fill_rgb);
                }
            }
        }
    }

    static void surface_draw_text_clip(const SubPageSlot* slot, int32_t sid,
                                       int32_t x, int32_t y, const char* text,
                                       size_t len, uint32_t fg_rgb,
                                       bool opaque, uint32_t bg_rgb,
                                       int32_t clip_x0, int32_t clip_y0,
                                       int32_t clip_x1, int32_t clip_y1)
    {
        int32_t cx = x;
        for (size_t i = 0; i < len; ++i)
        {
            const char ch = text[i];
            if (ch == '\r') continue;
            if (ch == '\n') { cx = x; y += static_cast<int32_t>(FONT_CELL_H); continue; }
            const uint8_t* rows = font_glyph_rows(ch);
            for (int32_t r = 0; r < 7; ++r)
            {
                const int32_t py = y + r;
                if (py < clip_y0 || py >= clip_y1) continue;
                const uint8_t bits = rows[r];
                for (int32_t c = 0; c < 6; ++c)
                {
                    const int32_t px = cx + c;
                    if (px < clip_x0 || px >= clip_x1) continue;
                    const bool on = (c < 5) && ((bits >> (4 - c)) & 1u);
                    if (on) surface_write_px(slot, sid, px, py, fg_rgb);
                    else if (opaque) surface_write_px(slot, sid, px, py, bg_rgb);
                }
            }
            if (opaque && y + 7 >= clip_y0 && y + 7 < clip_y1)
            {
                for (int32_t c = 0; c < 6; ++c)
                {
                    const int32_t px = cx + c;
                    if (px >= clip_x0 && px < clip_x1)
                        surface_write_px(slot, sid, px, y + 7, bg_rgb);
                }
            }
            cx += static_cast<int32_t>(FONT_CELL_W);
        }
    }

    static SubPageSlot* find_proc_slot(uint64_t pid, uint32_t* out_idx = nullptr)
    {
        if (!pid) return nullptr;
        for (size_t i = 0; i < MAX_GUI_PROCESSES; ++i)
        {
            if (g_slots[i].used && g_slots[i].pid == pid)
            {
                if (out_idx) *out_idx = static_cast<uint32_t>(i);
                return &g_slots[i];
            }
        }
        return nullptr;
    }

    static SubPageSlot* ensure_proc_slot(uint64_t pid, uint32_t* out_idx = nullptr)
    {
        if (SubPageSlot* existing = find_proc_slot(pid, out_idx))
            return existing;
        for (size_t i = 0; i < MAX_GUI_PROCESSES; ++i)
        {
            if (!g_slots[i].used)
            {
                const uint64_t pm = alloc_zero_page();
                const uint64_t pw = alloc_zero_page();
                const uint64_t pmsg = alloc_zero_page();
                const uint64_t pgdi = alloc_zero_page();
                const uint64_t ps = alloc_zero_page();
                if (!pm || !pw || !pmsg || !pgdi || !ps)
                {
                    if (pm) g_hooks.free_page(pm);
                    if (pw) g_hooks.free_page(pw);
                    if (pmsg) g_hooks.free_page(pmsg);
                    if (pgdi) g_hooks.free_page(pgdi);
                    if (ps) g_hooks.free_page(ps);
                    return nullptr;
                }
                g_slots[i] = {};
                g_slots[i].used = true;
                g_slots[i].pid = pid;
                g_slots[i].next_z = 1;
                g_slots[i].page_meta = pm;
                g_slots[i].page_windows = pw;
                g_slots[i].page_messages = pmsg;
                g_slots[i].page_gdi = pgdi;
                g_slots[i].page_surfaces = ps;
                /* A GUI session started from HDesktop inherits no Win64 input
                 * state. Drop events accumulated while only the native desktop
                 * was reading the shell/HDesktop ring, and clear stale button
                 * state before the first GetMessage/PeekMessage poll. */
                if (!any_visible_windows())
                {
                    if (g_hooks.flush_mouse_events)
                        g_hooks.flush_mouse_events();
                    g_mouse_buttons = 0;
                }
                if (out_idx) *out_idx = static_cast<uint32_t>(i);
                return &g_slots[i];
            }
        }
        return nullptr;
    }

    static CompactWindow* lookup_wnd(SubPageSlot* slot, uint32_t hwnd,
                                     uint32_t* out_idx = nullptr)
    {
        uint32_t idx = 0;
        uint8_t gen = 0;
        WindowsPage* wp = wins_of(slot);
        if (!wp || !decode_handle(hwnd, HWND_BASE_TAG, MAX_GUI_WINDOWS, &idx, &gen))
            return nullptr;
        CompactWindow& w = wp->w[idx];
        if (!w.used || w.gen != gen) return nullptr;
        if (out_idx) *out_idx = idx;
        return &w;
    }

    static CompactDc* lookup_dc(SubPageSlot* slot, uint32_t hdc,
                                uint32_t* out_idx = nullptr)
    {
        uint32_t idx = 0;
        uint8_t gen = 0;
        GdiPage* gp = gdi_of(slot);
        if (!gp || !decode_handle(hdc, HDC_BASE_TAG, MAX_GUI_DCS, &idx, &gen))
            return nullptr;
        CompactDc& d = gp->dcs[idx];
        if (!d.used || d.gen != gen) return nullptr;
        if (out_idx) *out_idx = idx;
        return &d;
    }

    static CompactGdiObj* lookup_obj(SubPageSlot* slot, uint32_t hobj,
                                     uint32_t* out_idx = nullptr)
    {
        uint32_t idx = 0;
        uint8_t gen = 0;
        GdiPage* gp = gdi_of(slot);
        if (!gp || !decode_handle(hobj, HOBJ_BASE_TAG, MAX_GUI_OBJECTS, &idx, &gen))
            return nullptr;
        CompactGdiObj& o = gp->objs[idx];
        if (!o.used || o.gen != gen) return nullptr;
        if (out_idx) *out_idx = idx;
        return &o;
    }

    static uint32_t resolve_brush_rgb(SubPageSlot* slot, uint64_t hbr, bool* is_null = nullptr)
    {
        if (is_null) *is_null = false;
        if (hbr == 0 || hbr == STOCK_OBJ_BASE + WHITE_BRUSH) return 0x00FFFFFFu;
        if (hbr == STOCK_OBJ_BASE + LTGRAY_BRUSH) return 0x00C0C0C0u;
        if (hbr == STOCK_OBJ_BASE + GRAY_BRUSH) return 0x00808080u;
        if (hbr == STOCK_OBJ_BASE + DKGRAY_BRUSH) return 0x00404040u;
        if (hbr == STOCK_OBJ_BASE + BLACK_BRUSH) return 0x00000000u;
        if (hbr == STOCK_OBJ_BASE + NULL_BRUSH) { if (is_null) *is_null = true; return 0; }
        /* COLOR_WINDOW+1 etc. standard system colors */
        if (hbr <= 32)
        {
            if (hbr == 16) return 0x00D4D0C8u; /* COLOR_BTNFACE+1 */
            return 0x00FFFFFFu;
        }
        const CompactGdiObj* o = lookup_obj(slot, static_cast<uint32_t>(hbr));
        if (o && o->kind == GOBJ_BRUSH) return colorref_to_argb(o->color);
        return 0x00FFFFFFu;
    }

    static uint32_t resolve_pen_rgb(SubPageSlot* slot, uint64_t hpen, bool* is_null = nullptr)
    {
        if (is_null) *is_null = false;
        if (hpen == 0 || hpen == STOCK_OBJ_BASE + BLACK_PEN) return 0x00000000u;
        if (hpen == STOCK_OBJ_BASE + WHITE_PEN) return 0x00FFFFFFu;
        if (hpen == STOCK_OBJ_BASE + NULL_PEN) { if (is_null) *is_null = true; return 0; }
        const CompactGdiObj* o = lookup_obj(slot, static_cast<uint32_t>(hpen));
        if (o && o->kind == GOBJ_PEN)
        {
            if (o->style == PS_NULL) { if (is_null) *is_null = true; return 0; }
            return colorref_to_argb(o->color);
        }
        return 0x00000000u;
    }

    static void mark_dirty(CompactWindow* w, int32_t x0, int32_t y0, int32_t x1, int32_t y1)
    {
        if (!w) return;
        if (!(w->flags & WF_DIRTY))
        {
            w->dx0 = static_cast<int16_t>(x0);
            w->dy0 = static_cast<int16_t>(y0);
            w->dx1 = static_cast<int16_t>(x1);
            w->dy1 = static_cast<int16_t>(y1);
            w->flags |= WF_DIRTY;
        }
        else
        {
            if (x0 < w->dx0) w->dx0 = static_cast<int16_t>(x0);
            if (y0 < w->dy0) w->dy0 = static_cast<int16_t>(y0);
            if (x1 > w->dx1) w->dx1 = static_cast<int16_t>(x1);
            if (y1 > w->dy1) w->dy1 = static_cast<int16_t>(y1);
        }
    }

    static bool post_msg_internal(SubPageSlot* slot, uint32_t hwnd, uint32_t msg,
                                  uint64_t wp, int64_t lp)
    {
        MessagesPage* mp = msgs_of(slot);
        if (!mp || slot->msg_count >= MAX_GUI_MESSAGES) return false;
        const uint64_t ticks = g_hooks.get_ticks ? g_hooks.get_ticks() : 0;
        Msg64& slot_m = mp->m[slot->msg_head];
        slot_m = {};
        slot_m.hwnd = hwnd;
        slot_m.message = msg;
        slot_m.wParam = wp;
        slot_m.lParam = lp;
        slot_m.time = static_cast<uint32_t>(ticks * 10u);
        slot_m.pt = {g_mouse_x, g_mouse_y};
        slot->msg_head = (slot->msg_head + 1u) % MAX_GUI_MESSAGES;
        ++slot->msg_count;
        return true;
    }

    static bool pop_msg_internal(SubPageSlot* slot, uint32_t filter_hwnd,
                                 uint32_t msg_min, uint32_t msg_max,
                                 bool remove, Msg64* out_msg)
    {
        MessagesPage* mp = msgs_of(slot);
        if (!mp || slot->msg_count == 0) return false;
        for (uint32_t i = 0; i < slot->msg_count; ++i)
        {
            const uint32_t idx = (slot->msg_tail + i) % MAX_GUI_MESSAGES;
            const Msg64& m = mp->m[idx];
            if (filter_hwnd && m.hwnd != filter_hwnd) continue;
            if ((msg_min || msg_max) && (m.message < msg_min || m.message > msg_max)) continue;
            *out_msg = m;
            if (remove)
            {
                for (uint32_t j = i; j + 1 < slot->msg_count; ++j)
                {
                    const uint32_t dst = (slot->msg_tail + j) % MAX_GUI_MESSAGES;
                    const uint32_t src = (slot->msg_tail + j + 1) % MAX_GUI_MESSAGES;
                    mp->m[dst] = mp->m[src];
                }
                slot->msg_head = (slot->msg_head + MAX_GUI_MESSAGES - 1u) % MAX_GUI_MESSAGES;
                --slot->msg_count;
            }
            return true;
        }
        return false;
    }

    static void get_client_dims(const CompactWindow& w, int32_t* cw, int32_t* ch)
    {
        if (w.style & WS_CHILD)
        {
            *cw = w.w;
            *ch = w.h;
            return;
        }
        const int32_t top_chrome = (w.style & WS_CAPTION) ? TITLEBAR_HEIGHT : 0;
        const int32_t bdr = ((w.style & WS_BORDER) || (w.style & WS_CAPTION)) ? BORDER_WIDTH : 0;
        *cw = w.w - bdr * 2;
        *ch = w.h - top_chrome - bdr;
        if (*cw < 0) *cw = 0;
        if (*ch < 0) *ch = 0;
    }

    static void get_client_origin(const CompactWindow& w, int32_t* cx, int32_t* cy)
    {
        if (w.style & WS_CHILD)
        {
            *cx = w.x;
            *cy = w.y;
            return;
        }
        const int32_t top_chrome = (w.style & WS_CAPTION) ? TITLEBAR_HEIGHT : 0;
        const int32_t bdr = ((w.style & WS_BORDER) || (w.style & WS_CAPTION)) ? BORDER_WIDTH : 0;
        *cx = w.x + bdr;
        *cy = w.y + top_chrome;
    }

    static bool any_visible_windows()
    {
        for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
        {
            if (!g_slots[pi].used) continue;
            WindowsPage* wp = wins_of(&g_slots[pi]);
            if (!wp) continue;
            for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
            {
                if (wp->w[wi].used && !(wp->w[wi].style & WS_CHILD) &&
                    (wp->w[wi].flags & WF_VISIBLE))
                    return true;
            }
        }
        return false;
    }

    static uint32_t count_desktop_toplevel_windows()
    {
        uint32_t n = 0;
        for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
        {
            if (!g_slots[pi].used) continue;
            WindowsPage* wp = wins_of(&g_slots[pi]);
            if (!wp) continue;
            for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
            {
                if (wp->w[wi].used && !(wp->w[wi].style & WS_CHILD)) ++n;
            }
        }
        return n;
    }

    static void render_control(SubPageSlot* slot, int32_t parent_sid,
                               uint64_t parent_hbr_bg,
                               const CompactWindow& ctrl, bool focused)
    {
        const bool enabled = (ctrl.flags & WF_ENABLED) != 0;
        const uint32_t fg = enabled ? CTRL_TEXT : CTRL_TEXT_DISABLED;
        const int32_t x0 = ctrl.x, y0 = ctrl.y;
        const int32_t x1 = x0 + ctrl.w, y1 = y0 + ctrl.h;
        const size_t tlen = str_len_bounded(ctrl.text, sizeof(ctrl.text) - 1);
        if (ctrl.ctrl_kind == CTRL_BUTTON)
        {
            const bool pressed = (ctrl.flags & WF_PRESSED) != 0;
            surface_fill_rect(slot, parent_sid, x0, y0, ctrl.w, ctrl.h,
                              pressed ? CTRL_FACE_PRESSED : CTRL_FACE);
            surface_draw_line(slot, parent_sid, x0, y0, x1 - 1, y0,
                              pressed ? CTRL_SHADOW : CTRL_HIGHLIGHT);
            surface_draw_line(slot, parent_sid, x0, y0, x0, y1 - 1,
                              pressed ? CTRL_SHADOW : CTRL_HIGHLIGHT);
            surface_draw_line(slot, parent_sid, x0, y1 - 1, x1 - 1, y1 - 1,
                              pressed ? CTRL_HIGHLIGHT : CTRL_SHADOW);
            surface_draw_line(slot, parent_sid, x1 - 1, y0, x1 - 1, y1 - 1,
                              pressed ? CTRL_HIGHLIGHT : CTRL_SHADOW);
            const int32_t tw = static_cast<int32_t>(tlen * FONT_CELL_W);
            const int32_t tx = x0 + (ctrl.w - tw) / 2 + (pressed ? 1 : 0);
            const int32_t ty = y0 + (ctrl.h - static_cast<int32_t>(FONT_CELL_H)) / 2 +
                               (pressed ? 1 : 0);
            surface_draw_text_clip(slot, parent_sid, tx, ty, ctrl.text, tlen,
                                   fg, false, 0, x0 + 2, y0 + 2, x1 - 2, y1 - 2);
        }
        else if (ctrl.ctrl_kind == CTRL_EDIT)
        {
            surface_fill_rect(slot, parent_sid, x0, y0, ctrl.w, ctrl.h, CTRL_EDIT_BG);
            const uint32_t border = focused ? CHROME_ACTIVE_TITLE : CTRL_SHADOW;
            surface_draw_line(slot, parent_sid, x0, y0, x1 - 1, y0, border);
            surface_draw_line(slot, parent_sid, x0, y0, x0, y1 - 1, border);
            surface_draw_line(slot, parent_sid, x0, y1 - 1, x1 - 1, y1 - 1, border);
            surface_draw_line(slot, parent_sid, x1 - 1, y0, x1 - 1, y1 - 1, border);
            /* A multiline EDIT is a text viewport, not a vertically centred
             * label.  Keep its first line at the top content inset and place
             * the caret on the final line (the old single-line calculation
             * centred every line block and left the caret on line one). */
            constexpr uint32_t ES_MULTILINE_STYLE = 0x0004u;
            const bool multiline = (ctrl.style & ES_MULTILINE_STYLE) != 0;
            const int32_t text_x = x0 + 4;
            int32_t text_y = multiline
                ? y0 + 4
                : y0 + (ctrl.h - static_cast<int32_t>(FONT_CELL_H)) / 2;
            int32_t caret_x = text_x;
            int32_t caret_y = text_y;
            if (multiline)
            {
                size_t line_chars = 0;
                for (size_t i = 0; i < tlen; ++i)
                {
                    if (ctrl.text[i] == '\n')
                    {
                        caret_y += static_cast<int32_t>(FONT_CELL_H);
                        line_chars = 0;
                    }
                    else if (ctrl.text[i] != '\r')
                    {
                        ++line_chars;
                    }
                }
                caret_x += static_cast<int32_t>(line_chars * FONT_CELL_W);
            }
            else
            {
                caret_x += static_cast<int32_t>(tlen * FONT_CELL_W);
            }
            surface_draw_text_clip(slot, parent_sid, text_x, text_y, ctrl.text, tlen,
                                   fg, false, 0, x0 + 2, y0 + 2, x1 - 2, y1 - 2);
            if (focused && caret_x < x1 - 2 && caret_y < y1 - 2)
                surface_draw_line(slot, parent_sid, caret_x, caret_y, caret_x,
                                  caret_y + static_cast<int32_t>(FONT_CELL_H) - 1,
                                  CTRL_TEXT);
        }
        else if (ctrl.ctrl_kind == CTRL_STATIC)
        {
            /* Clear the label bounds with the parent window background before
               repainting so updated text (e.g. WinPad's live character counter
               or P20TEST timer status) never leaves stale glyphs. */
            const uint32_t bg = resolve_brush_rgb(slot, parent_hbr_bg);
            surface_fill_rect(slot, parent_sid, x0, y0, ctrl.w, ctrl.h, bg);
            surface_draw_text_clip(slot, parent_sid, x0, y0 + 2, ctrl.text, tlen,
                                   fg, false, 0, x0, y0, x1, y1);
        }
    }

    static void render_controls_into_parent(SubPageSlot* slot, uint32_t parent_hwnd,
                                            const CompactWindow& parent)
    {
        if (parent.surface_id < 0) return;
        WindowsPage* wp = wins_of(slot);
        if (!wp) return;
        for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
        {
            const CompactWindow& c = wp->w[i];
            if (!c.used || c.parent_hwnd != parent_hwnd || !(c.flags & WF_VISIBLE))
                continue;
            const uint32_t ch = encode_handle(HWND_BASE_TAG, static_cast<uint32_t>(i), c.gen);
            render_control(slot, parent.surface_id, parent.hbr_bg, c, slot->focus_hwnd == ch);
        }
    }

    static void draw_text_in_row(uint32_t* row, int32_t row_w, int32_t y_in_win,
                                 int32_t tx, int32_t ty, const char* text, uint32_t rgb,
                                 int32_t clip_x0, int32_t clip_x1)
    {
        const int32_t r = y_in_win - ty;
        if (r < 0 || r >= 7) return;
        int32_t cx = tx;
        for (size_t i = 0; text[i] && i < MAX_CTRL_TEXT_LEN; ++i)
        {
            const uint8_t bits = font_glyph_rows(text[i])[r];
            for (int32_t c = 0; c < 5; ++c)
            {
                const int32_t px = cx + c;
                if (px >= clip_x0 && px < clip_x1 && px >= 0 && px < row_w &&
                    ((bits >> (4 - c)) & 1u))
                    row[px] = rgb;
            }
            cx += static_cast<int32_t>(FONT_CELL_W);
        }
    }

    static void raise_window(SubPageSlot* slot, uint32_t pid_idx, CompactWindow* w, uint32_t hwnd)
    {
        if (!slot || !w) return;
        if (slot->next_z >= 60000u)
        {
            WindowsPage* wp = wins_of(slot);
            if (wp)
            {
                for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
                    if (wp->w[i].used) wp->w[i].z_order = 1;
            }
            slot->next_z = 2;
        }
        w->z_order = static_cast<uint16_t>(slot->next_z++);
        slot->active_hwnd = hwnd;
        g_foreground_pid_idx = pid_idx;
    }

    static uint32_t allocate_dc(SubPageSlot* slot, bool is_memory, uint32_t hwnd,
                                int32_t surface_id)
    {
        GdiPage* gp = gdi_of(slot);
        if (!gp) return 0;
        for (size_t i = 0; i < MAX_GUI_DCS; ++i)
        {
            if (!gp->dcs[i].used)
            {
                const uint8_t gen = static_cast<uint8_t>((gp->dcs[i].gen % 250u) + 1u);
                gp->dcs[i] = {};
                gp->dcs[i].used = true;
                gp->dcs[i].gen = gen;
                gp->dcs[i].is_memory = is_memory ? 1u : 0u;
                gp->dcs[i].bk_mode = OPAQUE;
                gp->dcs[i].hwnd = hwnd;
                gp->dcs[i].surface_id = static_cast<int16_t>(surface_id);
                gp->dcs[i].bk_color = 0x00FFFFFFu;
                gp->dcs[i].text_color = 0x00000000u;
                gp->dcs[i].sel_brush = STOCK_OBJ_BASE + WHITE_BRUSH;
                gp->dcs[i].sel_pen = STOCK_OBJ_BASE + BLACK_PEN;
                gp->dcs[i].sel_font = STOCK_OBJ_BASE + DEFAULT_GUI_FONT;
                return encode_handle(HDC_BASE_TAG, static_cast<uint32_t>(i), gen);
            }
        }
        return 0;
    }

    static uint32_t allocate_gdi_obj(SubPageSlot* slot, GdiObjKind kind,
                                     uint32_t color, uint32_t style,
                                     int16_t width, int16_t height, int16_t sid)
    {
        GdiPage* gp = gdi_of(slot);
        if (!gp) return 0;
        for (size_t i = 0; i < MAX_GUI_OBJECTS; ++i)
        {
            if (!gp->objs[i].used)
            {
                const uint8_t gen = static_cast<uint8_t>((gp->objs[i].gen % 250u) + 1u);
                gp->objs[i] = {true, gen, static_cast<uint8_t>(kind), 0,
                               color, style, width, height, sid, 0};
                return encode_handle(HOBJ_BASE_TAG, static_cast<uint32_t>(i), gen);
            }
        }
        return 0;
    }

    static void destroy_window_recursive(SubPageSlot* slot, uint32_t hwnd)
    {
        uint32_t idx = 0;
        CompactWindow* w = lookup_wnd(slot, hwnd, &idx);
        if (!w) return;
        WindowsPage* wp = wins_of(slot);
        if (wp)
        {
            for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
            {
                if (wp->w[i].used && wp->w[i].parent_hwnd == hwnd)
                {
                    const uint32_t child = encode_handle(
                        HWND_BASE_TAG, static_cast<uint32_t>(i), wp->w[i].gen);
                    destroy_window_recursive(slot, child);
                }
            }
        }
        if (w->surface_id >= 0)
        {
            if (SurfacesPage* sp = surfs_of(slot))
                free_surface(&sp->s[w->surface_id]);
        }
        if (slot->focus_hwnd == hwnd) slot->focus_hwnd = 0;
        if (slot->capture_hwnd == hwnd) slot->capture_hwnd = 0;
        if (slot->active_hwnd == hwnd) slot->active_hwnd = 0;
        const uint8_t next_gen = static_cast<uint8_t>((w->gen % 250u) + 1u);
        mem_zero(w, sizeof(*w));
        w->gen = next_gen;
    }

    static int32_t translate_heart_key_to_vk(uint16_t key, char* out_char)
    {
        if (out_char) *out_char = '\0';
        switch (key)
        {
        case 0x100: return static_cast<int32_t>(VK_UP);
        case 0x101: return static_cast<int32_t>(VK_DOWN);
        case 0x102: return static_cast<int32_t>(VK_LEFT);
        case 0x103: return static_cast<int32_t>(VK_RIGHT);
        case 0x104: return static_cast<int32_t>(VK_ESCAPE);
        case 0x105: return static_cast<int32_t>(VK_PRIOR);
        case 0x106: return static_cast<int32_t>(VK_NEXT);
        case '\r':
        case '\n': if (out_char) *out_char = '\r'; return static_cast<int32_t>(VK_RETURN);
        case '\b': if (out_char) *out_char = '\b'; return static_cast<int32_t>(VK_BACK);
        case '\t': if (out_char) *out_char = '\t'; return static_cast<int32_t>(VK_TAB);
        case ' ':  if (out_char) *out_char = ' ';  return static_cast<int32_t>(VK_SPACE);
        default:
            if (key >= 0x20 && key <= 0x7E)
            {
                if (out_char) *out_char = static_cast<char>(key);
                if (key >= 'a' && key <= 'z') return static_cast<int32_t>(key - 'a' + 'A');
                return static_cast<int32_t>(key);
            }
            return 0;
        }
    }

    static void handle_mouse_button(bool left_down, bool left_up,
                                    bool right_down, bool right_up)
    {
        /* Find topmost visible top-level window under cursor. */
        uint32_t hit_pi = MAX_GUI_PROCESSES;
        uint32_t hit_hwnd = 0;
        CompactWindow* hit_w = nullptr;
        uint64_t best_key = 0;
        for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
        {
            if (!g_slots[pi].used) continue;
            WindowsPage* wp = wins_of(&g_slots[pi]);
            if (!wp) continue;
            for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
            {
                CompactWindow& w = wp->w[wi];
                if (!w.used || (w.style & WS_CHILD) ||
                    !(w.flags & WF_VISIBLE) || (w.flags & WF_MINIMIZED))
                    continue;
                if (g_mouse_x >= w.x && g_mouse_x < w.x + w.w &&
                    g_mouse_y >= w.y && g_mouse_y < w.y + w.h)
                {
                    const uint64_t zkey =
                        (pi == g_foreground_pid_idx ? (1ULL << 32) : 0ULL) |
                        static_cast<uint64_t>(w.z_order);
                    if (zkey >= best_key)
                    {
                        best_key = zkey;
                        hit_pi = static_cast<uint32_t>(pi);
                        hit_hwnd = encode_handle(HWND_BASE_TAG, static_cast<uint32_t>(wi), w.gen);
                        hit_w = &w;
                    }
                }
            }
        }

        if (left_up && g_dragging)
        {
            g_dragging = false;
            g_drag_hwnd = 0;
        }

        /* A press owns the matching release. Do not re-hit-test the release:
           applications commonly release after dragging outside the client or
           even outside the window. Without capture, child buttons stay pressed
           and edit/control focus becomes inconsistent. */
        if (right_up && g_mouse_capture_pid_idx < MAX_GUI_PROCESSES &&
            (g_mouse_capture_buttons & 2u))
        {
            SubPageSlot* cs = &g_slots[g_mouse_capture_pid_idx];
            CompactWindow* captured = lookup_wnd(cs, g_mouse_capture_hwnd);
            if (captured)
            {
                int32_t ox = 0, oy = 0;
                get_client_origin(*captured, &ox, &oy);
                post_msg_internal(cs, g_mouse_capture_hwnd, WM_RBUTTONUP, 0,
                    (static_cast<int64_t>(g_mouse_y - oy) << 16) |
                        static_cast<uint16_t>(g_mouse_x - ox));
            }
            g_mouse_capture_buttons &= static_cast<uint8_t>(~2u);
            if (!g_mouse_capture_buttons)
            {
                g_mouse_capture_pid_idx = MAX_GUI_PROCESSES;
                g_mouse_capture_hwnd = g_mouse_capture_parent_hwnd = 0;
            }
            return;
        }

        if (left_up && g_mouse_capture_pid_idx < MAX_GUI_PROCESSES &&
            (g_mouse_capture_buttons & 1u))
        {
            const uint32_t cpi = g_mouse_capture_pid_idx;
            SubPageSlot* cs = &g_slots[cpi];
            CompactWindow* parent = lookup_wnd(cs, g_mouse_capture_parent_hwnd);
            CompactWindow* captured = lookup_wnd(cs, g_mouse_capture_hwnd);
            if (parent && captured)
            {
                int32_t ox = 0, oy = 0;
                get_client_origin(*parent, &ox, &oy);
                const int32_t cx = g_mouse_x - ox;
                const int32_t cy = g_mouse_y - oy;
                const bool inside = captured == parent ||
                    (cx >= captured->x && cx < captured->x + captured->w &&
                     cy >= captured->y && cy < captured->y + captured->h);
                if (captured != parent && (captured->flags & WF_PRESSED))
                {
                    captured->flags &= static_cast<uint8_t>(~WF_PRESSED);
                    parent->flags |= WF_DIRTY;
                    if (inside)
                    {
                        if (parent->flags & WF_MSGBOX)
                        {
                            parent->msgbox_result = static_cast<int16_t>(captured->ctrl_id);
                            parent->flags |= WF_MSGBOX_DONE;
                        }
                        else
                        {
                            const uint32_t ch = g_mouse_capture_hwnd;
                            post_msg_internal(cs, g_mouse_capture_parent_hwnd, WM_COMMAND,
                                static_cast<uint64_t>(captured->ctrl_id) |
                                    (static_cast<uint64_t>(BN_CLICKED) << 16),
                                static_cast<int64_t>(ch));
                        }
                    }
                }
                else
                {
                    const int32_t top = (parent->style & WS_CAPTION) ? TITLEBAR_HEIGHT : 0;
                    const int32_t border = ((parent->style & WS_BORDER) ||
                        (parent->style & WS_CAPTION)) ? BORDER_WIDTH : 0;
                    post_msg_internal(cs, g_mouse_capture_hwnd, WM_LBUTTONUP, 0,
                        (static_cast<int64_t>(g_mouse_y - oy) << 16) |
                            static_cast<uint16_t>(g_mouse_x - ox));
                    (void)top; (void)border;
                }
            }
            g_mouse_capture_pid_idx = MAX_GUI_PROCESSES;
            g_mouse_capture_hwnd = g_mouse_capture_parent_hwnd = 0;
            g_mouse_capture_buttons &= static_cast<uint8_t>(~1u);
            return;
        }

        if (left_down)
        {
            /* Minimized windows remain reachable through a compact taskbar
               strip at the bottom of the compositor viewport.  Only swallow
               bottom-strip clicks when a taskbar is actually visible. */
            uint32_t dw = 1280, dh = 800;
            if (g_hooks.get_display_size) g_hooks.get_display_size(&dw, &dh);
            if (g_mouse_y >= static_cast<int32_t>(dh) - 24)
            {
                uint32_t minimized_count = 0;
                for (size_t pidx = 0; pidx < MAX_GUI_PROCESSES; ++pidx)
                {
                    if (!g_slots[pidx].used) continue;
                    WindowsPage* mpage = wins_of(&g_slots[pidx]);
                    if (!mpage) continue;
                    for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
                    {
                        const CompactWindow& mw = mpage->w[wi];
                        if (mw.used && !(mw.style & WS_CHILD) &&
                            (mw.flags & WF_VISIBLE) && (mw.flags & WF_MINIMIZED))
                            ++minimized_count;
                    }
                }
                if (minimized_count > 0)
                {
                    const int32_t task_x = g_mouse_x;
                    if (task_x >= 4)
                    {
                        const uint32_t item = static_cast<uint32_t>((task_x - 4) / 148);
                        uint32_t seen = 0;
                        for (size_t pidx = 0; pidx < MAX_GUI_PROCESSES; ++pidx)
                        {
                            if (!g_slots[pidx].used) continue;
                            WindowsPage* mpage = wins_of(&g_slots[pidx]);
                            if (!mpage) continue;
                            for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
                            {
                                CompactWindow& mw = mpage->w[wi];
                                if (!mw.used || (mw.style & WS_CHILD) ||
                                    !(mw.flags & WF_VISIBLE) || !(mw.flags & WF_MINIMIZED))
                                    continue;
                                if (seen++ == item)
                                {
                                    mw.flags &= static_cast<uint8_t>(~WF_MINIMIZED);
                                    const uint32_t mh = encode_handle(
                                        HWND_BASE_TAG, static_cast<uint32_t>(wi), mw.gen);
                                    raise_window(&g_slots[pidx], static_cast<uint32_t>(pidx), &mw, mh);
                                    post_msg_internal(&g_slots[pidx], mh, WM_PAINT, 0, 0);
                                    present_desktop();
                                    return;
                                }
                            }
                        }
                    }
                    return;
                }
            }
        }
        if (!hit_w || hit_pi >= MAX_GUI_PROCESSES) return;
        SubPageSlot* slot = &g_slots[hit_pi];
        const int32_t top_chrome = (hit_w->style & WS_CAPTION) ? TITLEBAR_HEIGHT : 0;
        const int32_t bdr = ((hit_w->style & WS_BORDER) || (hit_w->style & WS_CAPTION))
            ? BORDER_WIDTH : 0;
        const int32_t lx = g_mouse_x - hit_w->x;
        const int32_t ly = g_mouse_y - hit_w->y;

        if (left_down)
        {
            raise_window(slot, hit_pi, hit_w, hit_hwnd);
            if (top_chrome > 0 && ly < top_chrome)
            {
                /* Close button at right of titlebar */
                if ((hit_w->style & WS_SYSMENU) && lx >= hit_w->w - 22 && lx < hit_w->w - 2)
                {
                    if (hit_w->flags & WF_MSGBOX)
                    {
                        hit_w->msgbox_result = IDCANCEL;
                        hit_w->flags |= WF_MSGBOX_DONE;
                    }
                    else
                    {
                        post_msg_internal(slot, hit_hwnd, WM_CLOSE, 0, 0);
                    }
                    return;
                }
                /* Minimize button */
                if ((hit_w->style & WS_MINIMIZEBOX) && lx >= hit_w->w - 44 && lx < hit_w->w - 24)
                {
                    hit_w->flags |= WF_MINIMIZED;
                    g_compositor_dirty = true;
                    return;
                }
                g_dragging = true;
                g_drag_pid_idx = hit_pi;
                g_drag_hwnd = hit_hwnd;
                g_drag_off_x = lx;
                g_drag_off_y = ly;
                return;
            }
            const int32_t cx = lx - bdr;
            const int32_t cy = ly - top_chrome;
            /* Hit test child controls first */
            if (WindowsPage* wp = wins_of(slot))
            {
                for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
                {
                    CompactWindow& c = wp->w[i];
                    if (!c.used || c.parent_hwnd != hit_hwnd ||
                        !(c.flags & WF_VISIBLE) || !(c.flags & WF_ENABLED))
                        continue;
                    if (cx >= c.x && cx < c.x + c.w && cy >= c.y && cy < c.y + c.h)
                    {
                        const uint32_t ch = encode_handle(
                            HWND_BASE_TAG, static_cast<uint32_t>(i), c.gen);
                        slot->focus_hwnd = ch;
                        g_mouse_capture_pid_idx = hit_pi;
                        g_mouse_capture_hwnd = ch;
                        g_mouse_capture_parent_hwnd = hit_hwnd;
                        g_mouse_capture_buttons |= 1u;
                        if (c.ctrl_kind == CTRL_BUTTON)
                        {
                            c.flags |= WF_PRESSED;
                            hit_w->flags |= WF_DIRTY;
                        }
                        post_msg_internal(slot, ch, WM_LBUTTONDOWN, 1,
                                          (static_cast<int64_t>(cy - c.y) << 16) |
                                              static_cast<uint16_t>(cx - c.x));
                        return;
                    }
                }
            }
            slot->focus_hwnd = hit_hwnd;
            g_mouse_capture_pid_idx = hit_pi;
            g_mouse_capture_hwnd = hit_hwnd;
            g_mouse_capture_parent_hwnd = hit_hwnd;
            g_mouse_capture_buttons |= 1u;
            post_msg_internal(slot, hit_hwnd, WM_LBUTTONDOWN, 1,
                              (static_cast<int64_t>(cy) << 16) | static_cast<uint16_t>(cx));
            return;
        }
        if (left_up)
        {
            const int32_t cx = lx - bdr;
            const int32_t cy = ly - top_chrome;
            if (WindowsPage* wp = wins_of(slot))
            {
                for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
                {
                    CompactWindow& c = wp->w[i];
                    if (!c.used || c.parent_hwnd != hit_hwnd || !(c.flags & WF_PRESSED))
                        continue;
                    c.flags &= static_cast<uint8_t>(~WF_PRESSED);
                    hit_w->flags |= WF_DIRTY;
                    if (cx >= c.x && cx < c.x + c.w && cy >= c.y && cy < c.y + c.h)
                    {
                        if (hit_w->flags & WF_MSGBOX)
                        {
                            hit_w->msgbox_result = static_cast<int16_t>(c.ctrl_id);
                            hit_w->flags |= WF_MSGBOX_DONE;
                        }
                        else
                        {
                            const uint32_t ch = encode_handle(
                                HWND_BASE_TAG, static_cast<uint32_t>(i), c.gen);
                            post_msg_internal(slot, hit_hwnd, WM_COMMAND,
                                              static_cast<uint64_t>(c.ctrl_id) |
                                                  (static_cast<uint64_t>(BN_CLICKED) << 16),
                                              static_cast<int64_t>(ch));
                        }
                    }
                    return;
                }
            }
            post_msg_internal(slot, hit_hwnd, WM_LBUTTONUP, 0,
                              (static_cast<int64_t>(cy) << 16) | static_cast<uint16_t>(cx));
            return;
        }
        if (right_down)
        {
            g_mouse_capture_pid_idx = hit_pi;
            g_mouse_capture_hwnd = hit_hwnd;
            g_mouse_capture_parent_hwnd = hit_hwnd;
            g_mouse_capture_buttons |= 2u;
            post_msg_internal(slot, hit_hwnd, WM_RBUTTONDOWN, 2,
                              (static_cast<int64_t>(ly - top_chrome) << 16) |
                                  static_cast<uint16_t>(lx - bdr));
        }
        if (right_up)
        {
            post_msg_internal(slot, hit_hwnd, WM_RBUTTONUP, 0,
                              (static_cast<int64_t>(ly - top_chrome) << 16) |
                                  static_cast<uint16_t>(lx - bdr));
        }
    }
} // namespace

namespace Process
{
namespace Win64
{
namespace Gui
{
    void install_hooks(const HostHooks& hooks) { g_hooks = hooks; }

    void reset_all()
    {
        for (size_t i = 0; i < MAX_GUI_PROCESSES; ++i)
        {
            if (g_slots[i].used) cleanup_process(g_slots[i].pid);
        }
        g_desktop_active = false;
        g_gui_background_captured = false;
        g_compositor_dirty = false;
        if (g_hooks.release_background) g_hooks.release_background();
        g_foreground_pid_idx = MAX_GUI_PROCESSES;
        g_dragging = false;
        g_mouse_x = 160;
        g_mouse_y = 120;
        g_mouse_buttons = 0;
        g_mouse_capture_pid_idx = MAX_GUI_PROCESSES;
        g_mouse_capture_hwnd = 0;
        g_mouse_capture_parent_hwnd = 0;
        g_mouse_capture_buttons = 0;
        g_clip_has_text = false;
        g_clip_text_len = 0;
        g_clip_open_pid = 0;
        g_clip_owner_pid = 0;
    }

    void cleanup_process(uint64_t process_id)
    {
        uint32_t pi = 0;
        SubPageSlot* slot = find_proc_slot(process_id, &pi);
        if (!slot) return;
        if (SurfacesPage* sp = surfs_of(slot))
        {
            for (size_t i = 0; i < MAX_PROC_SURFACES; ++i)
                free_surface(&sp->s[i]);
        }
        if (g_hooks.free_page)
        {
            if (slot->page_meta) g_hooks.free_page(slot->page_meta);
            if (slot->page_windows) g_hooks.free_page(slot->page_windows);
            if (slot->page_messages) g_hooks.free_page(slot->page_messages);
            if (slot->page_gdi) g_hooks.free_page(slot->page_gdi);
            if (slot->page_surfaces) g_hooks.free_page(slot->page_surfaces);
        }
        if (g_drag_pid_idx == pi) { g_dragging = false; g_drag_hwnd = 0; }
        if (g_mouse_capture_pid_idx == pi)
        {
            g_mouse_capture_pid_idx = MAX_GUI_PROCESSES;
            g_mouse_capture_hwnd = g_mouse_capture_parent_hwnd = 0;
            g_mouse_capture_buttons = 0;
        }
        if (g_foreground_pid_idx == pi) g_foreground_pid_idx = MAX_GUI_PROCESSES;
        if (g_clip_open_pid == process_id) g_clip_open_pid = 0;
        mem_zero(slot, sizeof(*slot));
        if (g_desktop_active && !any_visible_windows())
        {
            g_desktop_active = false;
            g_gui_background_captured = false;
            g_compositor_dirty = false;
            if (g_hooks.release_background) g_hooks.release_background();
            if (g_hooks.restore_console) g_hooks.restore_console();
        }
    }

    bool process_has_windows(uint64_t process_id)
    {
        SubPageSlot* slot = find_proc_slot(process_id);
        if (!slot) return false;
        WindowsPage* wp = wins_of(slot);
        if (!wp) return false;
        for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
            if (wp->w[i].used) return true;
        return false;
    }

    uint32_t poll_input(uint32_t timeout_ms)
    {
        uint32_t events = 0;
        /* GUI syscalls execute through the interrupt gate (0x80), which
         * clears IF on entry.  Waiting here for PIT ticks would deadlock:
         * timer IRQs cannot advance g_hooks.get_ticks until this syscall
         * returns to ring 3.  Input polling must therefore be one bounded,
         * non-blocking pass; GetMessage returns WM_NULL when the queue is
         * empty so the application's user-mode loop can issue another call. */
        (void)timeout_ms;
        uint32_t disp_w = 1280, disp_h = 800;
        if (g_hooks.get_display_size) g_hooks.get_display_size(&disp_w, &disp_h);

        for (;;)
        {
            uint16_t key = 0;
            while (g_hooks.read_key && g_hooks.read_key(&key))
            {
                ++events;
                char ch = '\0';
                const int32_t vk = translate_heart_key_to_vk(key, &ch);
                if (g_foreground_pid_idx >= MAX_GUI_PROCESSES) continue;
                SubPageSlot* slot = &g_slots[g_foreground_pid_idx];
                if (!slot->used) continue;
                const uint32_t target = slot->focus_hwnd ? slot->focus_hwnd : slot->active_hwnd;
                CompactWindow* tw = lookup_wnd(slot, target);
                if (!tw) continue;

                /* Modal MessageBox keyboard shortcuts */
                if (CompactWindow* aw = lookup_wnd(slot, slot->active_hwnd))
                {
                    if (aw->flags & WF_MSGBOX)
                    {
                        if (vk == static_cast<int32_t>(VK_RETURN))
                        {
                            aw->msgbox_result = (aw->msgbox_flags & 0xFu) == MB_YESNO ? IDYES : IDOK;
                            aw->flags |= WF_MSGBOX_DONE;
                            continue;
                        }
                        if (vk == static_cast<int32_t>(VK_ESCAPE))
                        {
                            aw->msgbox_result = (aw->msgbox_flags & 0xFu) == MB_YESNO ? IDNO : IDCANCEL;
                            aw->flags |= WF_MSGBOX_DONE;
                            continue;
                        }
                    }
                }

                if (MetaPage* mp = meta_of(slot))
                {
                    if (vk > 0 && vk < 256) mp->key_state[vk] = 0x80u;
                }
                if (vk)
                {
                    post_msg_internal(slot, target, WM_KEYDOWN, static_cast<uint64_t>(vk), 1);
                    if (ch) post_msg_internal(slot, target, WM_CHAR, static_cast<uint8_t>(ch), 1);
                    /* Built-in EDIT control text handling */
                    if (tw->ctrl_kind == CTRL_EDIT && (tw->flags & WF_ENABLED))
                    {
                        size_t len = str_len_bounded(tw->text, sizeof(tw->text) - 1);
                        bool changed = false;
                        if (ch == '\b' && len > 0)
                        {
                            /* Remove a complete CRLF pair as one visual line break. */
                            if (tw->text[len - 1] == '\n' && len >= 2 &&
                                tw->text[len - 2] == '\r')
                                tw->text[len - 2] = '\0';
                            else
                                tw->text[len - 1] = '\0';
                            changed = true;
                        }
                        else if (ch == '\r' && (tw->style & 0x0004u) &&
                                 len + 1 < sizeof(tw->text))
                        {
                            tw->text[len] = '\n';
                            tw->text[len + 1] = '\0';
                            changed = true;
                        }
                        else if (ch >= 0x20 && ch <= 0x7E && len + 1 < sizeof(tw->text))
                        { tw->text[len] = ch; tw->text[len + 1] = '\0'; changed = true; }
                        if (changed)
                        {
                            if (CompactWindow* p = lookup_wnd(slot, tw->parent_hwnd))
                                p->flags |= WF_DIRTY;
                            post_msg_internal(slot, tw->parent_hwnd, WM_COMMAND,
                                              static_cast<uint64_t>(tw->ctrl_id) |
                                                  (static_cast<uint64_t>(EN_CHANGE) << 16),
                                              static_cast<int64_t>(target));
                        }
                    }
                    post_msg_internal(slot, target, WM_KEYUP, static_cast<uint64_t>(vk), 1);
                    if (MetaPage* mp = meta_of(slot))
                    {
                        if (vk > 0 && vk < 256) mp->key_state[vk] = 0;
                    }
                }
            }

            uint64_t mev = 0;
            while (g_hooks.read_mouse_event && g_hooks.read_mouse_event(&mev))
            {
                if (!(mev & (1ULL << 63))) continue;
                ++events;
                const int16_t dx = static_cast<int16_t>(mev & 0xFFFFu);
                const int16_t dy = static_cast<int16_t>((mev >> 16) & 0xFFFFu);
                const uint8_t btns = static_cast<uint8_t>((mev >> 32) & 0x07u);
                const uint8_t prev = g_mouse_buttons;
                g_mouse_buttons = btns;
                g_mouse_x = clamp_i32(g_mouse_x + dx, 0, static_cast<int32_t>(disp_w) - 1);
                /* PS/2 reports positive Y motion toward the top of the screen;
                 * convert it once to the GUI's top-left origin coordinates. */
                g_mouse_y = clamp_i32(g_mouse_y - dy, 0, static_cast<int32_t>(disp_h) - 1);
                if (g_dragging && g_drag_pid_idx < MAX_GUI_PROCESSES)
                {
                    SubPageSlot* ds = &g_slots[g_drag_pid_idx];
                    if (CompactWindow* dw = lookup_wnd(ds, g_drag_hwnd))
                    {
                        dw->x = static_cast<int16_t>(g_mouse_x - g_drag_off_x);
                        dw->y = static_cast<int16_t>(clamp_i32(g_mouse_y - g_drag_off_y, 0,
                                                               static_cast<int32_t>(disp_h) - 24));
                        g_compositor_dirty = true;
                        post_msg_internal(ds, g_drag_hwnd, WM_MOVE, 0,
                                          (static_cast<int64_t>(dw->y) << 16) |
                                              static_cast<uint16_t>(dw->x));
                    }
                }
                const bool ld = (btns & 1u) && !(prev & 1u);
                const bool lu = !(btns & 1u) && (prev & 1u);
                const bool rd = (btns & 2u) && !(prev & 2u);
                const bool ru = !(btns & 2u) && (prev & 2u);
                if (ld || lu || rd || ru)
                {
                    g_compositor_dirty = true;
                    handle_mouse_button(ld, lu, rd, ru);
                }
                else if (g_mouse_capture_pid_idx < MAX_GUI_PROCESSES ||
                         g_foreground_pid_idx < MAX_GUI_PROCESSES)
                {
                    const uint32_t pi = g_mouse_capture_pid_idx < MAX_GUI_PROCESSES
                        ? g_mouse_capture_pid_idx : g_foreground_pid_idx;
                    SubPageSlot* slot = &g_slots[pi];
                    const uint32_t target = g_mouse_capture_pid_idx < MAX_GUI_PROCESSES
                        ? g_mouse_capture_hwnd
                        : (slot->capture_hwnd ? slot->capture_hwnd : slot->active_hwnd);
                    if (CompactWindow* tw = lookup_wnd(slot, target))
                    {
                        int32_t ox = 0, oy = 0;
                        if (tw->style & WS_CHILD)
                        {
                            if (CompactWindow* parent = lookup_wnd(slot, tw->parent_hwnd))
                            {
                                get_client_origin(*parent, &ox, &oy);
                                ox += tw->x; oy += tw->y;
                            }
                        }
                        else get_client_origin(*tw, &ox, &oy);
                        post_msg_internal(slot, target, WM_MOUSEMOVE, btns,
                                          (static_cast<int64_t>(g_mouse_y - oy) << 16) |
                                              static_cast<uint16_t>(g_mouse_x - ox));
                    }
                }
                if (g_desktop_active && g_hooks.set_pointer)
                    g_hooks.set_pointer(static_cast<uint32_t>(g_mouse_x),
                                        static_cast<uint32_t>(g_mouse_y), btns);
            }

            /* Fire due timers */
            const uint64_t now = g_hooks.get_ticks ? g_hooks.get_ticks() : 0;
            for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
            {
                if (!g_slots[pi].used) continue;
                MetaPage* mp = meta_of(&g_slots[pi]);
                if (!mp) continue;
                for (size_t ti = 0; ti < MAX_GUI_TIMERS; ++ti)
                {
                    TimerEntry& t = mp->timers[ti];
                    if (t.used && now >= t.next_tick)
                    {
                        post_msg_internal(&g_slots[pi], t.hwnd, WM_TIMER, t.id, 0);
                        t.next_tick = now + (t.interval_ticks ? t.interval_ticks : 1u);
                        ++events;
                    }
                }
            }

            /* Exactly one bounded pass per syscall; see the interrupt-gate
             * explanation above.  Returning lets ring 3 re-enter with IF set. */
            break;
        }
        if (g_compositor_dirty && g_desktop_active)
            present_desktop();
        return events;
    }

    void set_pointer_position(int32_t x, int32_t y, uint32_t buttons)
    {
        uint32_t disp_w = 1280, disp_h = 800;
        if (g_hooks.get_display_size)
            g_hooks.get_display_size(&disp_w, &disp_h);
        g_mouse_x = clamp_i32(x, 0, static_cast<int32_t>(disp_w) - 1);
        g_mouse_y = clamp_i32(y, 0, static_cast<int32_t>(disp_h) - 1);
        g_mouse_buttons = static_cast<uint8_t>(buttons & 0x07u);
    }

    bool present_desktop()
    {
        if (!g_hooks.get_display_size || !g_hooks.blit_row) return false;
        uint32_t disp_w = 0, disp_h = 0;
        if (!g_hooks.get_display_size(&disp_w, &disp_h) || disp_w == 0 || disp_h == 0)
            return false;
        if (!any_visible_windows())
        {
            if (g_desktop_active)
            {
                g_desktop_active = false;
                g_gui_background_captured = false;
                g_compositor_dirty = false;
                if (g_hooks.release_background) g_hooks.release_background();
                if (g_hooks.restore_console) g_hooks.restore_console();
            }
            return true;
        }
        g_desktop_active = true;
        g_compositor_dirty = false;
        if (!g_gui_background_captured)
        {
            g_gui_background_captured = g_hooks.capture_background &&
                                        g_hooks.capture_background();
        }
        if (g_gui_background_captured && g_hooks.restore_background)
            (void)g_hooks.restore_background();

        /* Refresh child controls into their parent backing surfaces first. */
        for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
        {
            if (!g_slots[pi].used) continue;
            WindowsPage* wp = wins_of(&g_slots[pi]);
            if (!wp) continue;
            for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
            {
                CompactWindow& w = wp->w[wi];
                if (!w.used || (w.style & WS_CHILD) || !(w.flags & WF_VISIBLE)) continue;
                const uint32_t hwnd = encode_handle(
                    HWND_BASE_TAG, static_cast<uint32_t>(wi), w.gen);
                render_controls_into_parent(&g_slots[pi], hwnd, w);
            }
        }

        /* Collect visible top-level windows sorted by z-order (bottom to top). */
        struct DrawItem { uint32_t pi; uint32_t wi; uint64_t zkey; };
        DrawItem order[MAX_DESKTOP_WINDOWS]{};
        size_t count = 0;
        for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
        {
            if (!g_slots[pi].used) continue;
            WindowsPage* wp = wins_of(&g_slots[pi]);
            if (!wp) continue;
            for (size_t wi = 0; wi < MAX_GUI_WINDOWS && count < MAX_DESKTOP_WINDOWS; ++wi)
            {
                CompactWindow& w = wp->w[wi];
                if (!w.used || (w.style & WS_CHILD) ||
                    !(w.flags & WF_VISIBLE) || (w.flags & WF_MINIMIZED))
                    continue;
                const uint64_t zk =
                    (pi == g_foreground_pid_idx ? (1ULL << 32) : 0ULL) |
                    static_cast<uint64_t>(w.z_order);
                order[count++] = {static_cast<uint32_t>(pi), static_cast<uint32_t>(wi), zk};
            }
        }
        for (size_t i = 0; i < count; ++i)
        {
            for (size_t j = i + 1; j < count; ++j)
            {
                if (order[j].zkey < order[i].zkey)
                {
                    const DrawItem tmp = order[i]; order[i] = order[j]; order[j] = tmp;
                }
            }
        }

        /* Composite each visible window rectangle cleanly row by row (max 512px chunk). */
        const uint32_t chunk_max = HEARTOS_GUI_MAX_BLIT_ROW_PIXELS;
        for (size_t k = 0; k < count; ++k)
        {
            SubPageSlot* slot = &g_slots[order[k].pi];
            WindowsPage* wp = wins_of(slot);
            CompactWindow& w = wp->w[order[k].wi];
            const bool is_active = (order[k].pi == g_foreground_pid_idx) &&
                (slot->active_hwnd == encode_handle(HWND_BASE_TAG, order[k].wi, w.gen));
            const int32_t top_chrome = (w.style & WS_CAPTION) ? TITLEBAR_HEIGHT : 0;
            const int32_t bdr = ((w.style & WS_BORDER) || (w.style & WS_CAPTION)) ? BORDER_WIDTH : 0;
            const int32_t win_w = w.w < MAX_SURFACE_WIDTH ? w.w : MAX_SURFACE_WIDTH;
            const int32_t sx0 = clamp_i32(w.x, 0, static_cast<int32_t>(disp_w));
            const int32_t sx1 = clamp_i32(w.x + win_w, 0, static_cast<int32_t>(disp_w));
            const int32_t sy0 = clamp_i32(w.y, 0, static_cast<int32_t>(disp_h));
            const int32_t sy1 = clamp_i32(w.y + w.h, 0, static_cast<int32_t>(disp_h));
            if (sx1 <= sx0 || sy1 <= sy0) continue;

            for (int32_t sy = sy0; sy < sy1; ++sy)
            {
                const int32_t ly = sy - w.y;
                const int32_t row_len = sx1 - sx0;
                for (int32_t i = 0; i < row_len; ++i)
                {
                    const int32_t lx = (sx0 + i) - w.x;
                    if (ly < top_chrome)
                    {
                        uint32_t col = is_active ? CHROME_ACTIVE_TITLE : CHROME_INACTIVE_TITLE;
                        if (ly < bdr || lx < bdr || lx >= w.w - bdr) col = CHROME_BORDER;
                        else if ((w.style & WS_SYSMENU) && ly >= 3 && ly < top_chrome - 3 &&
                                 lx >= w.w - 22 && lx < w.w - 2)
                            col = CHROME_CLOSE_BG;
                        else if ((w.style & WS_MINIMIZEBOX) && ly >= 3 && ly < top_chrome - 3 &&
                                 lx >= w.w - 44 && lx < w.w - 24)
                            col = CHROME_MIN_BG;
                        g_row_buf[i] = col;
                    }
                    else if (lx < bdr || lx >= w.w - bdr || ly >= w.h - bdr)
                    {
                        g_row_buf[i] = CHROME_BORDER;
                    }
                    else
                    {
                        const int32_t cx = lx - bdr;
                        const int32_t cy = ly - top_chrome;
                        bool ok = false;
                        const uint32_t px = surface_read_px(slot, w.surface_id, cx, cy, &ok);
                        g_row_buf[i] = ok ? px : DEFAULT_BG_COLOR;
                    }
                }
                if (ly < top_chrome)
                {
                    const int32_t off = sx0 - w.x;
                    draw_text_in_row(g_row_buf, row_len, ly, 8 - off, 7,
                                     w.text, CHROME_TEXT, 0,
                                     (w.w - 48) - off);
                    if (w.style & WS_SYSMENU)
                        draw_text_in_row(g_row_buf, row_len, ly, (w.w - 15) - off, 7,
                                         "X", CHROME_TEXT, 0, row_len);
                    if (w.style & WS_MINIMIZEBOX)
                        draw_text_in_row(g_row_buf, row_len, ly, (w.w - 37) - off, 7,
                                         "_", CHROME_TEXT, 0, row_len);
                }
                int32_t sent = 0;
                while (sent < row_len)
                {
                    const uint32_t take = (static_cast<uint32_t>(row_len - sent) < chunk_max)
                        ? static_cast<uint32_t>(row_len - sent) : chunk_max;
                    g_hooks.blit_row(static_cast<uint32_t>(sx0 + sent),
                                     static_cast<uint32_t>(sy), take, g_row_buf + sent);
                    sent += static_cast<int32_t>(take);
                }
            }
            w.flags &= static_cast<uint8_t>(~WF_DIRTY);
        }
        /* Draw taskbar entries for minimized windows so minimizing is
           reversible without requiring an application-specific ShowWindow. */
        uint32_t minimized_count = 0;
        for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
        {
            if (!g_slots[pi].used) continue;
            WindowsPage* wp = wins_of(&g_slots[pi]);
            if (!wp) continue;
            for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
            {
                const CompactWindow& w = wp->w[wi];
                if (w.used && !(w.style & WS_CHILD) &&
                    (w.flags & WF_VISIBLE) && (w.flags & WF_MINIMIZED))
                    ++minimized_count;
            }
        }
        if (minimized_count)
        {
            const uint32_t bar_y = disp_h > 24 ? disp_h - 24 : 0;
            const uint32_t fill_n = disp_w < chunk_max ? disp_w : chunk_max;
            for (uint32_t x = 0; x < fill_n; ++x)
                g_row_buf[x] = 0x001A1018u;
            for (uint32_t y = bar_y; y < disp_h; ++y)
            {
                uint32_t sent = 0;
                while (sent < disp_w)
                {
                    const uint32_t take = (disp_w - sent < chunk_max)
                        ? disp_w - sent : chunk_max;
                    g_hooks.blit_row(sent, y, take, g_row_buf);
                    sent += take;
                }
            }
            uint32_t item = 0;
            for (size_t pi = 0; pi < MAX_GUI_PROCESSES; ++pi)
            {
                if (!g_slots[pi].used) continue;
                WindowsPage* wp = wins_of(&g_slots[pi]);
                if (!wp) continue;
                for (size_t wi = 0; wi < MAX_GUI_WINDOWS; ++wi)
                {
                    const CompactWindow& w = wp->w[wi];
                    if (!w.used || (w.style & WS_CHILD) ||
                        !(w.flags & WF_VISIBLE) || !(w.flags & WF_MINIMIZED))
                        continue;
                    const uint32_t x0 = 4 + item * 148;
                    const uint32_t x1 = x0 + 140 < disp_w ? x0 + 140 : disp_w;
                    if (x0 < disp_w)
                    {
                        const uint32_t btn_w = x1 - x0;
                        for (uint32_t y = bar_y + 3; y < disp_h - 3; ++y)
                        {
                            const uint32_t color = (y == bar_y + 3 || y == disp_h - 4)
                                ? 0x00C02048u : 0x00302028u;
                            for (uint32_t x = 0; x < btn_w; ++x)
                                g_row_buf[x] = color;
                            g_hooks.blit_row(x0, y, btn_w, g_row_buf);
                        }
                        for (int32_t y = 0; y < 7; ++y)
                        {
                            for (uint32_t x = 0; x < btn_w; ++x)
                                g_row_buf[x] = 0x00302028u;
                            draw_text_in_row(g_row_buf, static_cast<int32_t>(btn_w),
                                             y, 6, 0, w.text, 0x00FFFFFFu, 0,
                                             static_cast<int32_t>(btn_w) - 4);
                            g_hooks.blit_row(x0, bar_y + 8 + static_cast<uint32_t>(y),
                                             btn_w, g_row_buf);
                        }
                    }
                    ++item;
                }
            }
        }
        if (g_hooks.set_pointer)
            g_hooks.set_pointer(static_cast<uint32_t>(g_mouse_x),
                                static_cast<uint32_t>(g_mouse_y), g_mouse_buttons);
        return true;
    }

    uint64_t dispatch_user32(uint32_t op, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4)
    {
        const uint64_t pid = g_hooks.current_pid ? g_hooks.current_pid() : 0;
        if (!pid) return 0;
        uint32_t pi = 0;
        SubPageSlot* slot = ensure_proc_slot(pid, &pi);
        if (!slot) return 0;
        MetaPage* mp = meta_of(slot);
        WindowsPage* wp = wins_of(slot);
        if (!mp || !wp) return 0;

        switch (op)
        {
        case U32_REGISTER_CLASS:
        {
            /* a1=ptr to WndClassEx64 (80B) or WndClass64 (72B), a2=is_ex, a3=is_wide */
            if (!a1 || !g_hooks.copy_from_user) return 0;
            uint64_t wndproc = 0, hbr = 0, name_ptr = 0;
            uint32_t style = 0;
            if (a2)
            {
                WndClassEx64 wc{};
                if (!g_hooks.copy_from_user(&wc, a1, sizeof(wc)) || wc.cbSize < sizeof(wc))
                    return 0;
                wndproc = wc.lpfnWndProc; hbr = wc.hbrBackground;
                style = wc.style; name_ptr = wc.lpszClassName;
            }
            else
            {
                WndClass64 wc{};
                if (!g_hooks.copy_from_user(&wc, a1, sizeof(wc))) return 0;
                wndproc = wc.lpfnWndProc; hbr = wc.hbrBackground;
                style = wc.style; name_ptr = wc.lpszClassName;
            }
            char cname[MAX_CLASS_NAME_LEN];
            if (!wndproc || !copy_user_cstr(cname, sizeof(cname), name_ptr, a3 != 0) || !cname[0])
                return 0;
            for (size_t i = 0; i < MAX_GUI_CLASSES; ++i)
            {
                if (mp->classes[i].used && str_eq_ci(mp->classes[i].name, cname))
                    return 0; /* Already registered */
            }
            for (size_t i = 0; i < MAX_GUI_CLASSES; ++i)
            {
                if (!mp->classes[i].used)
                {
                    mp->classes[i].used = true;
                    mp->classes[i].wndproc = wndproc;
                    mp->classes[i].hbr_bg = hbr;
                    mp->classes[i].style = style;
                    str_copy(mp->classes[i].name, sizeof(mp->classes[i].name), cname);
                    return 0xC100u + static_cast<uint64_t>(i); /* ATOM */
                }
            }
            return 0;
        }
        case U32_UNREGISTER_CLASS:
        {
            char cname[MAX_CLASS_NAME_LEN];
            if (!copy_user_cstr(cname, sizeof(cname), a1, a2 != 0)) return 0;
            for (size_t i = 0; i < MAX_GUI_CLASSES; ++i)
            {
                if (mp->classes[i].used && str_eq_ci(mp->classes[i].name, cname))
                {
                    mem_zero(&mp->classes[i], sizeof(mp->classes[i]));
                    return 1;
                }
            }
            return 0;
        }
        case U32_CREATE_WINDOW:
        {
            if (!a1 || !g_hooks.copy_from_user) return 0;
            CreateWindowArgs64 args{};
            if (!g_hooks.copy_from_user(&args, a1, sizeof(args))) return 0;
            char cname[MAX_CLASS_NAME_LEN]{};
            char title[96]{};
            if (!copy_user_cstr(cname, sizeof(cname), args.class_name_ptr, args.is_wide != 0))
                return 0;
            if (args.window_name_ptr)
                copy_user_cstr(title, sizeof(title), args.window_name_ptr, args.is_wide != 0);

            uint8_t ctrl_kind = CTRL_NONE;
            uint64_t wndproc = 0, hbr_bg = STOCK_OBJ_BASE + WHITE_BRUSH;
            if (str_eq_ci(cname, "BUTTON")) ctrl_kind = CTRL_BUTTON;
            else if (str_eq_ci(cname, "STATIC")) ctrl_kind = CTRL_STATIC;
            else if (str_eq_ci(cname, "EDIT")) ctrl_kind = CTRL_EDIT;
            else
            {
                bool found = false;
                for (size_t i = 0; i < MAX_GUI_CLASSES; ++i)
                {
                    if (mp->classes[i].used && str_eq_ci(mp->classes[i].name, cname))
                    {
                        wndproc = mp->classes[i].wndproc;
                        hbr_bg = mp->classes[i].hbr_bg;
                        found = true;
                        break;
                    }
                }
                if (!found) return 0;
            }
            const bool is_child = (args.style & WS_CHILD) != 0;
            if (!is_child && count_desktop_toplevel_windows() >= MAX_DESKTOP_WINDOWS)
                return 0;
            if (is_child && !lookup_wnd(slot, static_cast<uint32_t>(args.parent_hwnd)))
                return 0;

            size_t wi = MAX_GUI_WINDOWS;
            for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
            {
                if (!wp->w[i].used) { wi = i; break; }
            }
            if (wi == MAX_GUI_WINDOWS) return 0;

            uint32_t disp_w = 1280, disp_h = 800;
            if (g_hooks.get_display_size) g_hooks.get_display_size(&disp_w, &disp_h);
            int32_t x = (args.x == CW_USEDEFAULT) ? (80 + static_cast<int32_t>(wi) * 24) : args.x;
            int32_t y = (args.y == CW_USEDEFAULT) ? (60 + static_cast<int32_t>(wi) * 24) : args.y;
            int32_t w = (args.width == CW_USEDEFAULT || args.width <= 0)
                ? (is_child ? 100 : 400) : args.width;
            int32_t h = (args.height == CW_USEDEFAULT || args.height <= 0)
                ? (is_child ? 26 : 300) : args.height;
            if (!is_child)
            {
                w = clamp_i32(w, static_cast<int32_t>(MIN_WIN_WIDTH), MAX_SURFACE_WIDTH);
                h = clamp_i32(h, static_cast<int32_t>(MIN_WIN_HEIGHT), MAX_SURFACE_HEIGHT);
            }

            CompactWindow& win = wp->w[wi];
            const uint8_t next_gen = static_cast<uint8_t>((win.gen % 250u) + 1u);
            mem_zero(&win, sizeof(win));
            win.used = true;
            win.gen = next_gen;
            win.ctrl_kind = ctrl_kind;
            win.flags = ((args.style & WS_VISIBLE) ? WF_VISIBLE : 0) |
                        ((args.style & WS_DISABLED) ? 0 : WF_ENABLED) | WF_DIRTY;
            win.style = args.style;
            win.ex_style = args.ex_style;
            win.x = static_cast<int16_t>(x); win.y = static_cast<int16_t>(y);
            win.w = static_cast<int16_t>(w); win.h = static_cast<int16_t>(h);
            win.rx = win.x; win.ry = win.y; win.rw = win.w; win.rh = win.h;
            win.parent_hwnd = static_cast<uint32_t>(args.parent_hwnd);
            win.ctrl_id = static_cast<uint32_t>(args.menu_or_id);
            win.wndproc = wndproc;
            win.hbr_bg = hbr_bg;
            win.surface_id = -1;
            str_copy(win.cls_name, sizeof(win.cls_name), cname);
            str_copy(win.text, sizeof(win.text), title);

            const uint32_t hwnd = encode_handle(
                HWND_BASE_TAG, static_cast<uint32_t>(wi), win.gen);
            if (!is_child)
            {
                int32_t cw = 0, ch = 0;
                get_client_dims(win, &cw, &ch);
                if (cw > 0 && ch > 0)
                {
                    const uint32_t bg = resolve_brush_rgb(slot, hbr_bg);
                    win.surface_id = static_cast<int16_t>(alloc_surface(slot, cw, ch, bg));
                }
                raise_window(slot, pi, &win, hwnd);
                if (win.flags & WF_VISIBLE)
                {
                    post_msg_internal(slot, hwnd, WM_PAINT, 0, 0);
                    present_desktop();
                }
            }
            if (g_hooks.copy_to_user)
                g_hooks.copy_to_user(a1 + offsetof(CreateWindowArgs64, out_wndproc),
                                     &wndproc, sizeof(wndproc));
            return hwnd;
        }
        case U32_DESTROY_WINDOW:
        {
            if (!lookup_wnd(slot, static_cast<uint32_t>(a1))) return 0;
            destroy_window_recursive(slot, static_cast<uint32_t>(a1));
            if (g_desktop_active) present_desktop();
            return 1;
        }
        case U32_IS_WINDOW:
            return lookup_wnd(slot, static_cast<uint32_t>(a1)) ? 1 : 0;
        case U32_SHOW_WINDOW:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const bool was_vis = (w->flags & WF_VISIBLE) != 0;
            const int32_t cmd = static_cast<int32_t>(a2);
            if (cmd == SW_HIDE) w->flags &= static_cast<uint8_t>(~WF_VISIBLE);
            else if (cmd == SW_MINIMIZE || cmd == SW_SHOWMINIMIZED) w->flags |= WF_MINIMIZED;
            else
            {
                w->flags |= WF_VISIBLE;
                w->flags &= static_cast<uint8_t>(~WF_MINIMIZED);
                if (!(w->style & WS_CHILD))
                {
                    raise_window(slot, pi, w, static_cast<uint32_t>(a1));
                    post_msg_internal(slot, static_cast<uint32_t>(a1), WM_PAINT, 0, 0);
                }
            }
            present_desktop();
            return was_vis ? 1 : 0;
        }
        case U32_UPDATE_WINDOW:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            present_desktop();
            return 1;
        }
        case U32_MOVE_WINDOW:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const int32_t nx = static_cast<int32_t>(a2 & 0xFFFFFFFFu);
            const int32_t ny = static_cast<int32_t>((a2 >> 32) & 0xFFFFFFFFu);
            int32_t nw = static_cast<int32_t>(a3 & 0xFFFFFFFFu);
            int32_t nh = static_cast<int32_t>((a3 >> 32) & 0xFFFFFFFFu);
            if (!(w->style & WS_CHILD))
            {
                nw = clamp_i32(nw, static_cast<int32_t>(MIN_WIN_WIDTH), MAX_SURFACE_WIDTH);
                nh = clamp_i32(nh, static_cast<int32_t>(MIN_WIN_HEIGHT), MAX_SURFACE_HEIGHT);
            }
            const bool resized = (nw != w->w || nh != w->h);
            w->x = static_cast<int16_t>(nx); w->y = static_cast<int16_t>(ny);
            w->w = static_cast<int16_t>(nw); w->h = static_cast<int16_t>(nh);
            if (resized && !(w->style & WS_CHILD))
            {
                if (w->surface_id >= 0)
                    if (SurfacesPage* sp = surfs_of(slot)) free_surface(&sp->s[w->surface_id]);
                int32_t cw = 0, ch = 0; get_client_dims(*w, &cw, &ch);
                w->surface_id = static_cast<int16_t>(
                    alloc_surface(slot, cw, ch, resolve_brush_rgb(slot, w->hbr_bg)));
                post_msg_internal(slot, static_cast<uint32_t>(a1), WM_SIZE, 0,
                                  (static_cast<int64_t>(ch) << 16) | static_cast<uint16_t>(cw));
                post_msg_internal(slot, static_cast<uint32_t>(a1), WM_PAINT, 0, 0);
            }
            post_msg_internal(slot, static_cast<uint32_t>(a1), WM_MOVE, 0,
                              (static_cast<int64_t>(ny) << 16) | static_cast<uint16_t>(nx));
            if (a4) present_desktop();
            return 1;
        }
        case U32_SET_WINDOW_POS:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const uint32_t flags = static_cast<uint32_t>(a4);
            const int32_t nx = (flags & SWP_NOMOVE) ? w->x : static_cast<int32_t>(a2 & 0xFFFFFFFFu);
            const int32_t ny = (flags & SWP_NOMOVE) ? w->y : static_cast<int32_t>((a2 >> 32) & 0xFFFFFFFFu);
            const int32_t nw = (flags & SWP_NOSIZE) ? w->w : static_cast<int32_t>(a3 & 0xFFFFFFFFu);
            const int32_t nh = (flags & SWP_NOSIZE) ? w->h : static_cast<int32_t>((a3 >> 32) & 0xFFFFFFFFu);
            if (flags & SWP_SHOWWINDOW) w->flags |= WF_VISIBLE;
            if (flags & SWP_HIDEWINDOW) w->flags &= static_cast<uint8_t>(~WF_VISIBLE);
            if (!(flags & SWP_NOZORDER) && !(w->style & WS_CHILD))
                raise_window(slot, pi, w, static_cast<uint32_t>(a1));
            return dispatch_user32(U32_MOVE_WINDOW, a1,
                static_cast<uint64_t>(static_cast<uint32_t>(nx)) |
                    (static_cast<uint64_t>(static_cast<uint32_t>(ny)) << 32),
                static_cast<uint64_t>(static_cast<uint32_t>(nw)) |
                    (static_cast<uint64_t>(static_cast<uint32_t>(nh)) << 32), 1);
        }
        case U32_GET_WINDOW_RECT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w || !a2 || !g_hooks.copy_to_user) return 0;
            Rect64 r{w->x, w->y, w->x + w->w, w->y + w->h};
            return g_hooks.copy_to_user(a2, &r, sizeof(r)) ? 1 : 0;
        }
        case U32_GET_CLIENT_RECT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w || !a2 || !g_hooks.copy_to_user) return 0;
            int32_t cw = 0, ch = 0; get_client_dims(*w, &cw, &ch);
            Rect64 r{0, 0, cw, ch};
            return g_hooks.copy_to_user(a2, &r, sizeof(r)) ? 1 : 0;
        }
        case U32_GET_WINDOW_TEXT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            uint32_t out_len = 0;
            if (!write_user_cstr(a2, static_cast<uint32_t>(a3), w->text, a4 != 0, &out_len))
                return 0;
            return out_len;
        }
        case U32_SET_WINDOW_TEXT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            char tmp[sizeof(w->text)]{};
            if (a2 && !copy_user_cstr(tmp, sizeof(tmp), a2, a3 != 0)) return 0;
            str_copy(w->text, sizeof(w->text), tmp);
            w->flags |= WF_DIRTY;
            if (g_desktop_active) present_desktop();
            return 1;
        }
        case U32_GET_PARENT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            return w ? w->parent_hwnd : 0;
        }
        case U32_SET_PARENT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            if (a2 && !lookup_wnd(slot, static_cast<uint32_t>(a2))) return 0;
            const uint32_t old = w->parent_hwnd;
            w->parent_hwnd = static_cast<uint32_t>(a2);
            return old;
        }
        case U32_ENABLE_WINDOW:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const bool was_dis = (w->flags & WF_ENABLED) == 0;
            if (a2) w->flags |= WF_ENABLED;
            else w->flags &= static_cast<uint8_t>(~WF_ENABLED);
            w->flags |= WF_DIRTY;
            if (g_desktop_active) present_desktop();
            return was_dis ? 1 : 0;
        }
        case U32_IS_WINDOW_ENABLED:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            return (w && (w->flags & WF_ENABLED)) ? 1 : 0;
        }
        case U32_IS_WINDOW_VISIBLE:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            return (w && (w->flags & WF_VISIBLE)) ? 1 : 0;
        }
        case U32_GET_MESSAGE:
        {
            if (!a1 || !g_hooks.copy_to_user) return static_cast<uint64_t>(-1);
            Msg64 msg{};
            const uint32_t filter_hwnd = static_cast<uint32_t>(a2);
            const uint32_t filter_min = static_cast<uint32_t>(a3 & 0xFFFFFFFFu);
            const uint32_t filter_max = static_cast<uint32_t>((a3 >> 32) & 0xFFFFFFFFu);
            if (pop_msg_internal(slot, filter_hwnd, filter_min, filter_max,
                                 true, &msg))
            {
                if (!g_hooks.copy_to_user(a1, &msg, sizeof(msg)))
                    return static_cast<uint64_t>(-1);
                return (msg.message == WM_QUIT) ? 0 : 1;
            }
            if (slot->quit_posted)
            {
                slot->quit_posted = false;
                msg = {}; msg.message = WM_QUIT;
                msg.wParam = static_cast<uint64_t>(static_cast<int64_t>(slot->quit_code));
                if (!g_hooks.copy_to_user(a1, &msg, sizeof(msg)))
                    return static_cast<uint64_t>(-1);
                return 0;
            }

            /* Do not wait inside the ring-3 syscall interrupt gate: IF is
             * clear, so timer-driven waits cannot make progress.  Pump one
             * input/timer batch, then re-check the queue before returning. */
            poll_input(0);
            if (pop_msg_internal(slot, filter_hwnd, filter_min, filter_max,
                                 true, &msg))
            {
                if (!g_hooks.copy_to_user(a1, &msg, sizeof(msg)))
                    return static_cast<uint64_t>(-1);
                return (msg.message == WM_QUIT) ? 0 : 1;
            }
            if (slot->quit_posted)
            {
                slot->quit_posted = false;
                msg = {}; msg.message = WM_QUIT;
                msg.wParam = static_cast<uint64_t>(static_cast<int64_t>(slot->quit_code));
                if (!g_hooks.copy_to_user(a1, &msg, sizeof(msg)))
                    return static_cast<uint64_t>(-1);
                return 0;
            }
            /* WM_NULL is a cooperative empty-queue result.  The next
             * user-mode GetMessage call polls again with interrupts enabled
             * between syscalls, allowing PIT and PS/2 IRQs to run. */
            msg = {}; msg.message = WM_NULL;
            if (!g_hooks.copy_to_user(a1, &msg, sizeof(msg)))
                return static_cast<uint64_t>(-1);
            return 1;
        }
        case U32_PEEK_MESSAGE:
        {
            if (!a1 || !g_hooks.copy_to_user) return 0;
            poll_input(0);
            Msg64 msg{};
            const bool found = pop_msg_internal(
                slot, static_cast<uint32_t>(a2),
                static_cast<uint32_t>(a3 & 0xFFFFFFFFu),
                static_cast<uint32_t>((a3 >> 32) & 0xFFFFFFFFu),
                (a4 & PM_REMOVE) != 0, &msg);
            if (!found) return 0;
            return g_hooks.copy_to_user(a1, &msg, sizeof(msg)) ? 1 : 0;
        }
        case U32_POST_MESSAGE:
        {
            const uint32_t hwnd = static_cast<uint32_t>(a1);
            if (hwnd && !lookup_wnd(slot, hwnd)) return 0;
            return post_msg_internal(slot, hwnd, static_cast<uint32_t>(a2),
                                     a3, static_cast<int64_t>(a4)) ? 1 : 0;
        }
        case U32_POST_QUIT_MESSAGE:
            slot->quit_posted = true;
            slot->quit_code = static_cast<int32_t>(a1);
            post_msg_internal(slot, 0, WM_QUIT,
                              static_cast<uint64_t>(static_cast<int64_t>(slot->quit_code)), 0);
            return 0;
        case U32_REGISTER_WM:
        {
            char name[MAX_CLASS_NAME_LEN];
            if (!copy_user_cstr(name, sizeof(name), a1, a2 != 0) || !name[0]) return 0;
            for (size_t i = 0; i < MAX_GUI_REGISTERED_MSGS; ++i)
                if (mp->reg_msgs[i].used && str_eq_ci(mp->reg_msgs[i].name, name))
                    return mp->reg_msgs[i].id;
            for (size_t i = 0; i < MAX_GUI_REGISTERED_MSGS; ++i)
            {
                if (!mp->reg_msgs[i].used)
                {
                    mp->reg_msgs[i].used = true;
                    mp->reg_msgs[i].id = WM_USER_REG_BASE + static_cast<uint32_t>(i);
                    str_copy(mp->reg_msgs[i].name, sizeof(mp->reg_msgs[i].name), name);
                    return mp->reg_msgs[i].id;
                }
            }
            return 0;
        }
        case U32_SET_FOCUS:
        {
            if (a1 && !lookup_wnd(slot, static_cast<uint32_t>(a1))) return 0;
            const uint32_t prev = slot->focus_hwnd;
            slot->focus_hwnd = static_cast<uint32_t>(a1);
            if (prev && prev != slot->focus_hwnd)
                post_msg_internal(slot, prev, WM_KILLFOCUS, slot->focus_hwnd, 0);
            if (slot->focus_hwnd)
                post_msg_internal(slot, slot->focus_hwnd, WM_SETFOCUS, prev, 0);
            return prev;
        }
        case U32_GET_FOCUS: return slot->focus_hwnd;
        case U32_SET_CAPTURE:
        {
            if (!lookup_wnd(slot, static_cast<uint32_t>(a1))) return 0;
            const uint32_t prev = slot->capture_hwnd;
            slot->capture_hwnd = static_cast<uint32_t>(a1);
            return prev;
        }
        case U32_RELEASE_CAPTURE: slot->capture_hwnd = 0; return 1;
        case U32_GET_CAPTURE: return slot->capture_hwnd;
        case U32_SET_ACTIVE_WINDOW:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const uint32_t prev = slot->active_hwnd;
            raise_window(slot, pi, w, static_cast<uint32_t>(a1));
            return prev;
        }
        case U32_GET_ACTIVE_WINDOW: return slot->active_hwnd;
        case U32_GET_FOREGROUND:
            return (g_foreground_pid_idx < MAX_GUI_PROCESSES)
                ? g_slots[g_foreground_pid_idx].active_hwnd : 0;
        case U32_GET_KEY_STATE:
            return (a1 < 256) ? static_cast<uint64_t>(static_cast<int64_t>(
                (mp->key_state[a1] & 0x80u) ? -128 : 0)) : 0;
        case U32_GET_SYSTEM_METRICS:
        {
            uint32_t dw = 1280, dh = 800;
            if (g_hooks.get_display_size) g_hooks.get_display_size(&dw, &dh);
            switch (static_cast<int32_t>(a1))
            {
            case SM_CXSCREEN: return dw;
            case SM_CYSCREEN: return dh;
            case SM_CYCAPTION: return TITLEBAR_HEIGHT;
            case SM_CXBORDER:
            case SM_CYBORDER: return BORDER_WIDTH;
            case SM_CXFRAME:
            case SM_CYFRAME: return BORDER_WIDTH;
            default: return 0;
            }
        }
        case U32_INVALIDATE_RECT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            mark_dirty(w, 0, 0, w->w, w->h);
            post_msg_internal(slot, static_cast<uint32_t>(a1), WM_PAINT, 0, 0);
            return 1;
        }
        case U32_OPEN_CLIPBOARD:
            if (g_clip_open_pid && g_clip_open_pid != pid) return 0;
            g_clip_open_pid = static_cast<uint32_t>(pid);
            return 1;
        case U32_CLOSE_CLIPBOARD:
            if (g_clip_open_pid != pid) return 0;
            g_clip_open_pid = 0;
            return 1;
        case U32_EMPTY_CLIPBOARD:
            if (g_clip_open_pid != pid) return 0;
            g_clip_has_text = false; g_clip_text_len = 0; g_clip_text[0] = '\0';
            g_clip_owner_pid = static_cast<uint32_t>(pid);
            return 1;
        case U32_SET_CLIPBOARD_DATA:
        {
            if (g_clip_open_pid != pid || !a2) return 0;
            if (a1 != CF_TEXT && a1 != CF_UNICODETEXT) return 0;
            if (!copy_user_cstr(g_clip_text, sizeof(g_clip_text), a2, a1 == CF_UNICODETEXT))
                return 0;
            g_clip_text_len = str_len_bounded(g_clip_text, sizeof(g_clip_text) - 1);
            g_clip_has_text = true;
            g_clip_owner_pid = static_cast<uint32_t>(pid);
            return HCLIP_HANDLE;
        }
        case U32_GET_CLIPBOARD_DATA:
            if (g_clip_open_pid != pid || !g_clip_has_text) return 0;
            if (a1 != CF_TEXT && a1 != CF_UNICODETEXT) return 0;
            if (a2)
            {
                uint32_t out_len = 0;
                if (!write_user_cstr(a2, static_cast<uint32_t>(a3), g_clip_text,
                                     a1 == CF_UNICODETEXT, &out_len))
                    return 0;
                return a2;
            }
            return g_clip_text_len + 1;
        case U32_IS_CLIP_AVAIL:
            return (g_clip_has_text && (a1 == CF_TEXT || a1 == CF_UNICODETEXT)) ? 1 : 0;
        case U32_GET_WNDPROC:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            return w ? w->wndproc : 0;
        }
        case U32_SET_TIMER:
        {
            const uint32_t hwnd = static_cast<uint32_t>(a1);
            if (hwnd && !lookup_wnd(slot, hwnd)) return 0;
            const uint64_t now = g_hooks.get_ticks ? g_hooks.get_ticks() : 0;
            const uint64_t ticks = (a3 + 9u) / 10u;
            for (size_t i = 0; i < MAX_GUI_TIMERS; ++i)
            {
                if (mp->timers[i].used && mp->timers[i].hwnd == hwnd && mp->timers[i].id == a2)
                {
                    mp->timers[i].interval_ticks = ticks ? ticks : 1u;
                    mp->timers[i].next_tick = now + mp->timers[i].interval_ticks;
                    return a2 ? a2 : 1;
                }
            }
            for (size_t i = 0; i < MAX_GUI_TIMERS; ++i)
            {
                if (!mp->timers[i].used)
                {
                    mp->timers[i] = {true, hwnd, a2 ? a2 : (i + 1u),
                                     ticks ? ticks : 1u, now + (ticks ? ticks : 1u)};
                    return mp->timers[i].id;
                }
            }
            return 0;
        }
        case U32_KILL_TIMER:
            for (size_t i = 0; i < MAX_GUI_TIMERS; ++i)
            {
                if (mp->timers[i].used && mp->timers[i].hwnd == static_cast<uint32_t>(a1) &&
                    mp->timers[i].id == a2)
                { mp->timers[i] = {}; return 1; }
            }
            return 0;
        case U32_DEF_WINDOW_PROC:
        {
            const uint32_t hwnd = static_cast<uint32_t>(a1);
            const uint32_t msg = static_cast<uint32_t>(a2);
            if (msg == WM_CLOSE) { destroy_window_recursive(slot, hwnd); return 0; }
            if (msg == WM_ERASEBKGND)
            {
                CompactWindow* w = lookup_wnd(slot, hwnd);
                if (w && w->surface_id >= 0)
                    surface_fill_rect(slot, w->surface_id, 0, 0, MAX_SURFACE_WIDTH,
                                      MAX_SURFACE_HEIGHT, resolve_brush_rgb(slot, w->hbr_bg));
                return 1;
            }
            return 0;
        }
        case U32_TRANSLATE_MESSAGE: return 0;
        case U32_SET_WINDOW_LONG:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const int32_t idx = static_cast<int32_t>(a2);
            if (idx == -21) { const int64_t old = w->userdata; w->userdata = static_cast<int64_t>(a3); return static_cast<uint64_t>(old); }
            if (idx == -4) { const uint64_t old = w->wndproc; w->wndproc = a3; return old; }
            if (idx == -16) { const uint32_t old = w->style; w->style = static_cast<uint32_t>(a3); return old; }
            return 0;
        }
        case U32_GET_WINDOW_LONG:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            const int32_t idx = static_cast<int32_t>(a2);
            if (idx == -21) return static_cast<uint64_t>(w->userdata);
            if (idx == -4) return w->wndproc;
            if (idx == -16) return w->style;
            return 0;
        }
        case U32_GET_DLG_ITEM:
        {
            const uint32_t parent = static_cast<uint32_t>(a1);
            for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
            {
                if (wp->w[i].used && wp->w[i].parent_hwnd == parent &&
                    wp->w[i].ctrl_id == static_cast<uint32_t>(a2))
                    return encode_handle(HWND_BASE_TAG, static_cast<uint32_t>(i), wp->w[i].gen);
            }
            return 0;
        }
        case U32_MSGBOX_CREATE:
        {
            /* a1=text_ptr, a2=caption_ptr, a3=flags, a4=is_wide */
            char text[96]{}, cap[64]{};
            if (a1) copy_user_cstr(text, sizeof(text), a1, a4 != 0);
            if (a2) copy_user_cstr(cap, sizeof(cap), a2, a4 != 0);
            if (!cap[0]) str_copy(cap, sizeof(cap), "Message");
            size_t wi = MAX_GUI_WINDOWS;
            for (size_t i = 0; i < MAX_GUI_WINDOWS; ++i)
                if (!wp->w[i].used) { wi = i; break; }
            if (wi == MAX_GUI_WINDOWS) return 0;
            CompactWindow& w = wp->w[wi];
            const uint8_t next_gen = static_cast<uint8_t>((w.gen % 250u) + 1u);
            mem_zero(&w, sizeof(w));
            w.used = true; w.gen = next_gen;
            w.flags = WF_VISIBLE | WF_ENABLED | WF_DIRTY | WF_MSGBOX;
            w.style = WS_CAPTION | WS_SYSMENU | WS_VISIBLE | WS_BORDER;
            w.x = 220; w.y = 180; w.w = 320; w.h = 130;
            w.hbr_bg = 16;
            w.msgbox_flags = static_cast<uint16_t>(a3 & 0xFFFFu);
            str_copy(w.text, sizeof(w.text), cap);
            w.surface_id = static_cast<int16_t>(alloc_surface(slot, 316, 106, 0x00D4D0C8u));
            surface_draw_text_clip(slot, w.surface_id, 14, 18, text,
                                   str_len_bounded(text, sizeof(text) - 1),
                                   CTRL_TEXT, false, 0, 0, 0, 316, 70);
            const uint32_t hwnd = encode_handle(HWND_BASE_TAG, static_cast<uint32_t>(wi), w.gen);
            const auto add_btn = [&](int16_t bx, int16_t by, uint32_t id, const char* lbl)
            {
                for (size_t bi = 0; bi < MAX_GUI_WINDOWS; ++bi)
                {
                    if (!wp->w[bi].used)
                    {
                        CompactWindow& b = wp->w[bi];
                        const uint8_t bgen = static_cast<uint8_t>((b.gen % 250u) + 1u);
                        mem_zero(&b, sizeof(b));
                        b.used = true; b.gen = bgen; b.ctrl_kind = CTRL_BUTTON;
                        b.flags = WF_VISIBLE | WF_ENABLED; b.style = WS_CHILD | WS_VISIBLE;
                        b.x = bx; b.y = by; b.w = 76; b.h = 24;
                        b.parent_hwnd = hwnd; b.ctrl_id = id; b.surface_id = -1;
                        str_copy(b.text, sizeof(b.text), lbl);
                        break;
                    }
                }
            };
            const uint32_t mb_type = static_cast<uint32_t>(a3 & 0xFu);
            if (mb_type == MB_OKCANCEL) { add_btn(72, 68, IDOK, "OK"); add_btn(168, 68, IDCANCEL, "Cancel"); }
            else if (mb_type == MB_YESNO) { add_btn(72, 68, IDYES, "Yes"); add_btn(168, 68, IDNO, "No"); }
            else { add_btn(120, 68, IDOK, "OK"); }
            raise_window(slot, pi, &w, hwnd);
            present_desktop();
            return hwnd;
        }
        case U32_MSGBOX_CHECK:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w || !(w->flags & WF_MSGBOX)) return IDOK;
            poll_input(0);
            if (w->flags & WF_MSGBOX_DONE)
            {
                const int32_t res = w->msgbox_result;
                destroy_window_recursive(slot, static_cast<uint32_t>(a1));
                present_desktop();
                return static_cast<uint64_t>(res);
            }
            return 0; /* Still waiting */
        }
        case U32_LOAD_CURSOR:
            /* Bounded built-in cursor: never dereferences caller memory and
               returns a typed non-zero pseudo-handle valid for WndClass fields. */
            return HCURSOR_STOCK;
        case U32_LOAD_ICON:
            return HICON_STOCK;
        default: return 0;
        }
    }

    uint64_t dispatch_gdi32(uint32_t op, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4)
    {
        const uint64_t pid = g_hooks.current_pid ? g_hooks.current_pid() : 0;
        if (!pid) return 0;
        SubPageSlot* slot = ensure_proc_slot(pid);
        if (!slot) return 0;
        GdiPage* gp = gdi_of(slot);
        SurfacesPage* sp = surfs_of(slot);
        if (!gp || !sp) return 0;

        switch (op)
        {
        case G32_GET_DC:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w) return 0;
            return allocate_dc(slot, false, static_cast<uint32_t>(a1), w->surface_id);
        }
        case G32_RELEASE_DC:
        case G32_DELETE_DC:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a2 ? a2 : a1));
            if (!dc) return 0;
            const uint8_t gen = static_cast<uint8_t>((dc->gen % 250u) + 1u);
            mem_zero(dc, sizeof(*dc));
            dc->gen = gen;
            return 1;
        }
        case G32_BEGIN_PAINT:
        {
            CompactWindow* w = lookup_wnd(slot, static_cast<uint32_t>(a1));
            if (!w || !a2 || !g_hooks.copy_to_user) return 0;
            const uint32_t hdc = allocate_dc(slot, false, static_cast<uint32_t>(a1), w->surface_id);
            if (!hdc) return 0;
            int32_t cw = 0, ch = 0; get_client_dims(*w, &cw, &ch);
            PaintStruct64 ps{};
            ps.hdc = hdc; ps.fErase = 1;
            ps.rcPaint = {0, 0, cw, ch};
            if (!g_hooks.copy_to_user(a2, &ps, sizeof(ps)))
            {
                dispatch_gdi32(G32_DELETE_DC, hdc, 0, 0, 0);
                return 0;
            }
            return hdc;
        }
        case G32_END_PAINT:
        {
            if (a2 && g_hooks.copy_from_user)
            {
                PaintStruct64 ps{};
                if (g_hooks.copy_from_user(&ps, a2, sizeof(ps)))
                    dispatch_gdi32(G32_DELETE_DC, ps.hdc, 0, 0, 0);
            }
            if (g_desktop_active) present_desktop();
            return 1;
        }
        case G32_CREATE_COMPAT_DC:
            return allocate_dc(slot, true, 0, -1);
        case G32_CREATE_COMPAT_BMP:
        {
            const int32_t w = clamp_i32(static_cast<int32_t>(a2), 1, MAX_SURFACE_WIDTH);
            const int32_t h = clamp_i32(static_cast<int32_t>(a3), 1, MAX_SURFACE_HEIGHT);
            const int32_t sid = alloc_surface(slot, w, h, 0);
            if (sid < 0) return 0;
            const uint32_t hbmp = allocate_gdi_obj(slot, GOBJ_BITMAP, 0, 0,
                static_cast<int16_t>(w), static_cast<int16_t>(h), static_cast<int16_t>(sid));
            if (!hbmp) { free_surface(&sp->s[sid]); return 0; }
            return hbmp;
        }
        case G32_CREATE_SOLID_BRUSH:
            return allocate_gdi_obj(slot, GOBJ_BRUSH, static_cast<uint32_t>(a1), 0, 0, 0, -1);
        case G32_CREATE_PEN:
            return allocate_gdi_obj(slot, GOBJ_PEN, static_cast<uint32_t>(a3),
                                    static_cast<uint32_t>(a1), static_cast<int16_t>(a2), 0, -1);
        case G32_CREATE_FONT:
            return allocate_gdi_obj(slot, GOBJ_FONT, 0, static_cast<uint32_t>(a1),
                                    static_cast<int16_t>(FONT_CELL_W),
                                    static_cast<int16_t>(FONT_CELL_H), -1);
        case G32_GET_STOCK_OBJECT:
            if (a1 <= DEFAULT_GUI_FONT) return STOCK_OBJ_BASE + a1;
            return 0;
        case G32_SELECT_OBJECT:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return 0;
            const uint32_t hobj = static_cast<uint32_t>(a2);
            if (hobj >= STOCK_OBJ_BASE && hobj <= STOCK_OBJ_BASE + DEFAULT_GUI_FONT)
            {
                const uint32_t id = hobj - STOCK_OBJ_BASE;
                if (id <= NULL_BRUSH) { const uint32_t old = dc->sel_brush; dc->sel_brush = hobj; return old; }
                if (id <= NULL_PEN) { const uint32_t old = dc->sel_pen; dc->sel_pen = hobj; return old; }
                if (id == DEFAULT_GUI_FONT) { const uint32_t old = dc->sel_font; dc->sel_font = hobj; return old; }
                return 0;
            }
            CompactGdiObj* o = lookup_obj(slot, hobj);
            if (!o) return 0;
            if (o->kind == GOBJ_BRUSH) { const uint32_t old = dc->sel_brush; dc->sel_brush = hobj; return old; }
            if (o->kind == GOBJ_PEN) { const uint32_t old = dc->sel_pen; dc->sel_pen = hobj; return old; }
            if (o->kind == GOBJ_FONT) { const uint32_t old = dc->sel_font; dc->sel_font = hobj; return old; }
            if (o->kind == GOBJ_BITMAP)
            {
                const uint32_t old = dc->sel_bitmap;
                dc->sel_bitmap = hobj;
                if (dc->is_memory) dc->surface_id = o->surface_id;
                return old ? old : hobj;
            }
            return 0;
        }
        case G32_DELETE_OBJECT:
        {
            const uint32_t hobj = static_cast<uint32_t>(a1);
            if (hobj >= STOCK_OBJ_BASE && hobj <= STOCK_OBJ_BASE + DEFAULT_GUI_FONT) return 1;
            CompactGdiObj* o = lookup_obj(slot, hobj);
            if (!o) return 0;
            if (o->kind == GOBJ_BITMAP && o->surface_id >= 0)
                free_surface(&sp->s[o->surface_id]);
            const uint8_t gen = static_cast<uint8_t>((o->gen % 250u) + 1u);
            mem_zero(o, sizeof(*o));
            o->gen = gen;
            return 1;
        }
        case G32_MOVE_TO_EX:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return 0;
            if (a4 && g_hooks.copy_to_user)
            {
                Point64 prev{dc->cur_x, dc->cur_y};
                g_hooks.copy_to_user(a4, &prev, sizeof(prev));
            }
            dc->cur_x = static_cast<int16_t>(a2);
            dc->cur_y = static_cast<int16_t>(a3);
            return 1;
        }
        case G32_LINE_TO:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return 0;
            bool is_null = false;
            const uint32_t rgb = resolve_pen_rgb(slot, dc->sel_pen, &is_null);
            if (!is_null)
                surface_draw_line(slot, dc->surface_id, dc->cur_x, dc->cur_y,
                                  static_cast<int32_t>(a2), static_cast<int32_t>(a3), rgb);
            dc->cur_x = static_cast<int16_t>(a2);
            dc->cur_y = static_cast<int16_t>(a3);
            return 1;
        }
        case G32_RECTANGLE:
        {
            GdiDrawArgs64 args{};
            if (!a1 || !g_hooks.copy_from_user || !g_hooks.copy_from_user(&args, a1, sizeof(args)))
                return 0;
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(args.hdc));
            if (!dc) return 0;
            bool br_null = false, pen_null = false;
            const uint32_t br_rgb = resolve_brush_rgb(slot, dc->sel_brush, &br_null);
            const uint32_t pen_rgb = resolve_pen_rgb(slot, dc->sel_pen, &pen_null);
            if (!br_null)
                surface_fill_rect(slot, dc->surface_id, args.x, args.y,
                                  args.w - args.x, args.h - args.y, br_rgb);
            if (!pen_null && args.w > args.x && args.h > args.y)
            {
                surface_draw_line(slot, dc->surface_id, args.x, args.y, args.w - 1, args.y, pen_rgb);
                surface_draw_line(slot, dc->surface_id, args.x, args.h - 1, args.w - 1, args.h - 1, pen_rgb);
                surface_draw_line(slot, dc->surface_id, args.x, args.y, args.x, args.h - 1, pen_rgb);
                surface_draw_line(slot, dc->surface_id, args.w - 1, args.y, args.w - 1, args.h - 1, pen_rgb);
            }
            return 1;
        }
        case G32_FILL_RECT:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc || !a2 || !g_hooks.copy_from_user) return 0;
            Rect64 r{};
            if (!g_hooks.copy_from_user(&r, a2, sizeof(r))) return 0;
            bool br_null = false;
            const uint32_t br_rgb = resolve_brush_rgb(slot, a3, &br_null);
            if (!br_null)
                surface_fill_rect(slot, dc->surface_id, r.left, r.top,
                                  r.right - r.left, r.bottom - r.top, br_rgb);
            return 1;
        }
        case G32_ELLIPSE:
        {
            GdiDrawArgs64 args{};
            if (!a1 || !g_hooks.copy_from_user || !g_hooks.copy_from_user(&args, a1, sizeof(args)))
                return 0;
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(args.hdc));
            if (!dc) return 0;
            bool br_null = false, pen_null = false;
            const uint32_t br_rgb = resolve_brush_rgb(slot, dc->sel_brush, &br_null);
            const uint32_t pen_rgb = resolve_pen_rgb(slot, dc->sel_pen, &pen_null);
            surface_draw_ellipse(slot, dc->surface_id, args.x, args.y, args.w, args.h,
                                 br_rgb, !br_null, pen_rgb, !pen_null);
            return 1;
        }
        case G32_SET_PIXEL:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return CLR_INVALID;
            return surface_write_px(slot, dc->surface_id,
                static_cast<int32_t>(a2), static_cast<int32_t>(a3),
                colorref_to_argb(static_cast<uint32_t>(a4))) ? a4 : CLR_INVALID;
        }
        case G32_GET_PIXEL:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return CLR_INVALID;
            bool ok = false;
            const uint32_t rgb = surface_read_px(slot, dc->surface_id,
                static_cast<int32_t>(a2), static_cast<int32_t>(a3), &ok);
            return ok ? rgb_to_colorref(rgb) : CLR_INVALID;
        }
        case G32_BIT_BLT:
        {
            GdiDrawArgs64 args{};
            if (!a1 || !g_hooks.copy_from_user || !g_hooks.copy_from_user(&args, a1, sizeof(args)))
                return 0;
            CompactDc* dst = lookup_dc(slot, static_cast<uint32_t>(args.hdc));
            if (!dst) return 0;
            if (args.rop_or_flags == BLACKNESS)
            { surface_fill_rect(slot, dst->surface_id, args.x, args.y, args.w, args.h, 0); return 1; }
            if (args.rop_or_flags == WHITENESS)
            { surface_fill_rect(slot, dst->surface_id, args.x, args.y, args.w, args.h, 0x00FFFFFFu); return 1; }
            if (args.rop_or_flags == PATCOPY)
            {
                bool br_null = false;
                const uint32_t rgb = resolve_brush_rgb(slot, dst->sel_brush, &br_null);
                if (!br_null) surface_fill_rect(slot, dst->surface_id, args.x, args.y, args.w, args.h, rgb);
                return 1;
            }
            CompactDc* src = lookup_dc(slot, static_cast<uint32_t>(args.src_hdc));
            if (!src || src->surface_id < 0 || dst->surface_id < 0) return 0;
            for (int32_t ry = 0; ry < args.h; ++ry)
            {
                for (int32_t rx = 0; rx < args.w; ++rx)
                {
                    bool ok = false;
                    const uint32_t px = surface_read_px(slot, src->surface_id,
                                                        args.sx + rx, args.sy + ry, &ok);
                    if (ok) surface_write_px(slot, dst->surface_id, args.x + rx, args.y + ry, px);
                }
            }
            return 1;
        }
        case G32_STRETCH_BLT:
        {
            GdiDrawArgs64 args{};
            if (!a1 || !g_hooks.copy_from_user || !g_hooks.copy_from_user(&args, a1, sizeof(args)))
                return 0;
            CompactDc* dst = lookup_dc(slot, static_cast<uint32_t>(args.hdc));
            CompactDc* src = lookup_dc(slot, static_cast<uint32_t>(args.src_hdc));
            if (!dst || !src || args.w <= 0 || args.h <= 0 || args.sw <= 0 || args.sh <= 0)
                return 0;
            for (int32_t ry = 0; ry < args.h; ++ry)
            {
                const int32_t sy = args.sy + (ry * args.sh) / args.h;
                for (int32_t rx = 0; rx < args.w; ++rx)
                {
                    const int32_t sx = args.sx + (rx * args.sw) / args.w;
                    bool ok = false;
                    const uint32_t px = surface_read_px(slot, src->surface_id, sx, sy, &ok);
                    if (ok) surface_write_px(slot, dst->surface_id, args.x + rx, args.y + ry, px);
                }
            }
            return 1;
        }
        case G32_PAT_BLT:
        {
            CompactDc* dst = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dst) return 0;
            bool br_null = false;
            const uint32_t rgb = resolve_brush_rgb(slot, dst->sel_brush, &br_null);
            if (!br_null)
                surface_fill_rect(slot, dst->surface_id,
                    static_cast<int32_t>(a2 & 0xFFFFFFFFu),
                    static_cast<int32_t>((a2 >> 32) & 0xFFFFFFFFu),
                    static_cast<int32_t>(a3 & 0xFFFFFFFFu),
                    static_cast<int32_t>((a3 >> 32) & 0xFFFFFFFFu), rgb);
            return 1;
        }
        case G32_SET_BK_MODE:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return 0;
            const uint32_t old = dc->bk_mode;
            dc->bk_mode = static_cast<uint8_t>(a2);
            return old;
        }
        case G32_SET_TEXT_COLOR:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return CLR_INVALID;
            const uint32_t old = dc->text_color;
            dc->text_color = static_cast<uint32_t>(a2);
            return old;
        }
        case G32_SET_BK_COLOR:
        {
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(a1));
            if (!dc) return CLR_INVALID;
            const uint32_t old = dc->bk_color;
            dc->bk_color = static_cast<uint32_t>(a2);
            return old;
        }
        case G32_TEXT_OUT:
        {
            GdiDrawArgs64 args{};
            if (!a1 || !g_hooks.copy_from_user || !g_hooks.copy_from_user(&args, a1, sizeof(args)))
                return 0;
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(args.hdc));
            if (!dc || !args.ptr) return 0;
            char text[MAX_CTRL_TEXT_LEN]{};
            const size_t max_len = (args.w > 0 && args.w < static_cast<int32_t>(sizeof(text)))
                ? static_cast<size_t>(args.w) : (sizeof(text) - 1);
            if (!copy_user_cstr(text, max_len + 1, args.ptr, args.extra != 0)) return 0;
            const size_t len = str_len_bounded(text, max_len);
            surface_draw_text_clip(slot, dc->surface_id, args.x, args.y, text, len,
                                   colorref_to_argb(dc->text_color),
                                   dc->bk_mode == OPAQUE, colorref_to_argb(dc->bk_color),
                                   0, 0, MAX_SURFACE_WIDTH, MAX_SURFACE_HEIGHT);
            return 1;
        }
        case G32_DRAW_TEXT:
        {
            GdiDrawArgs64 args{};
            if (!a1 || !g_hooks.copy_from_user || !g_hooks.copy_from_user(&args, a1, sizeof(args)))
                return 0;
            CompactDc* dc = lookup_dc(slot, static_cast<uint32_t>(args.hdc));
            if (!dc || !args.ptr || !a2) return 0;
            Rect64 r{};
            if (!g_hooks.copy_from_user(&r, a2, sizeof(r))) return 0;
            char text[MAX_CTRL_TEXT_LEN]{};
            const size_t cap = (args.w > 0 && args.w < static_cast<int32_t>(sizeof(text)))
                ? static_cast<size_t>(args.w) + 1 : sizeof(text);
            if (!copy_user_cstr(text, cap, args.ptr, args.extra != 0)) return 0;
            const size_t len = str_len_bounded(text, sizeof(text) - 1);
            const int32_t tw = static_cast<int32_t>(len * FONT_CELL_W);
            int32_t tx = r.left;
            int32_t ty = r.top;
            if (args.rop_or_flags & DT_CENTER) tx = r.left + (r.right - r.left - tw) / 2;
            else if (args.rop_or_flags & DT_RIGHT) tx = r.right - tw;
            if (args.rop_or_flags & DT_VCENTER)
                ty = r.top + (r.bottom - r.top - static_cast<int32_t>(FONT_CELL_H)) / 2;
            surface_draw_text_clip(slot, dc->surface_id, tx, ty, text, len,
                                   colorref_to_argb(dc->text_color),
                                   dc->bk_mode == OPAQUE, colorref_to_argb(dc->bk_color),
                                   r.left, r.top, r.right, r.bottom);
            return FONT_CELL_H;
        }
        case G32_GET_TEXT_METRICS:
        {
            if (!a2 || !g_hooks.copy_to_user) return 0;
            TextMetricA64 tm{};
            tm.tmHeight = FONT_CELL_H;
            tm.tmAscent = 7;
            tm.tmDescent = 1;
            tm.tmAveCharWidth = FONT_CELL_W;
            tm.tmMaxCharWidth = FONT_CELL_W;
            tm.tmWeight = 400;
            tm.tmFirstChar = 0x20;
            tm.tmLastChar = 0x7E;
            tm.tmDefaultChar = '?';
            tm.tmBreakChar = ' ';
            return g_hooks.copy_to_user(a2, &tm, sizeof(tm)) ? 1 : 0;
        }
        case G32_GET_TEXT_EXTENT:
        {
            /* a1=hdc, a2=str_ptr, a3=(len | is_wide<<32), a4=out_size_ptr */
            if (!a4 || !g_hooks.copy_to_user) return 0;
            const uint32_t len = static_cast<uint32_t>(a3 & 0xFFFFFFFFu);
            Size64 sz{static_cast<int32_t>(len * FONT_CELL_W), static_cast<int32_t>(FONT_CELL_H)};
            return g_hooks.copy_to_user(a4, &sz, sizeof(sz)) ? 1 : 0;
        }
        default: return 0;
        }
    }
}
}
}
