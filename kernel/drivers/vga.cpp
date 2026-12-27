#include "vga.hpp"
#include "../memory/phys_access.hpp"
#include "../memory/physical.hpp"
#include <stddef.h>
#include <stdint.h>
#include "../../include/heartos_syscall.h"

namespace
{
    volatile uint16_t* const VGA_TEXT = (volatile uint16_t*)0xB8000;
    constexpr int TEXT_W = 80;
    constexpr int TEXT_H = 25;

    int row = 0;
    int col = 0;
    bool enabled = true;

    volatile uint32_t* framebuffer = nullptr;
    uint32_t fb_width = 0;
    uint32_t fb_height = 0;
    uint32_t fb_pitch = 0;
    uint32_t gui_viewport_x = 0;
    uint32_t gui_viewport_y = 0;
    uint32_t gui_viewport_width = 0;
    uint32_t gui_viewport_height = 0;
    bool gui_viewport_enabled = false;
    uint32_t foreground_pixel = 0x00FFFFFF;
    uint32_t background_pixel = 0;
    bool transparent_text = false;
    uint32_t framebuffer_format = HEARTOS_PIXEL_BGR_RESERVED8;
    HeartOSPixelMask framebuffer_mask{};
    constexpr uint32_t GOP_CELL_WIDTH = HEARTOS_GUI_CELL_WIDTH;
    constexpr uint32_t GOP_CELL_HEIGHT = HEARTOS_GUI_CELL_HEIGHT;
    constexpr uint64_t GOP_HISTORY_LINES = 512;
    constexpr uint32_t GOP_HISTORY_COLUMNS = 256;
    char gop_history[GOP_HISTORY_LINES][GOP_HISTORY_COLUMNS];
    uint64_t gop_history_line_count = 1;
    uint64_t gop_scroll_offset = 0;
    bool rendering_history = false;
    uint32_t gui_text_offset_x = 0;
    uint32_t gui_text_offset_y = 0;
    constexpr uint32_t GUI_POINTER_WIDTH = 10;
    constexpr uint32_t GUI_POINTER_HEIGHT = 16;
    uint32_t gui_pointer_x = 0;
    uint32_t gui_pointer_y = 0;
    uint32_t gui_pointer_buttons = 0;
    bool gui_pointer_enabled = false;
    bool gui_pointer_drawn = false;
    uint32_t gui_pointer_underlay[GUI_POINTER_HEIGHT][GUI_POINTER_WIDTH];
    /* Saved GOP image beneath the Win64 compositor, backed by lazily
       allocated 4 KiB physical pages (max 1280x800 = 1000 pages) so kernel
       .bss stays well below 0x400000 and console apps pay zero RAM. */
    constexpr uint32_t GUI_BACKGROUND_MAX_WIDTH = 1280;
    constexpr uint32_t GUI_BACKGROUND_MAX_HEIGHT = 800;
    constexpr size_t GUI_BACKGROUND_MAX_PAGES =
        (static_cast<size_t>(GUI_BACKGROUND_MAX_WIDTH) *
         GUI_BACKGROUND_MAX_HEIGHT * sizeof(uint32_t) +
         Memory::Physical::PAGE_SIZE - 1u) /
        Memory::Physical::PAGE_SIZE;
    constexpr uint64_t GUI_BACKGROUND_MIN_FREE_RESERVE = 64;
    uint64_t gui_background_pages[GUI_BACKGROUND_MAX_PAGES];
    size_t gui_background_page_count = 0;
    uint32_t gui_background_width = 0;
    uint32_t gui_background_height = 0;
    bool gui_background_valid = false;

    static uint32_t pack_rgb(uint8_t red, uint8_t green, uint8_t blue)
    {
        if (framebuffer_format == HEARTOS_PIXEL_RGB_RESERVED8)
            return static_cast<uint32_t>(red) |
                   (static_cast<uint32_t>(green) << 8) |
                   (static_cast<uint32_t>(blue) << 16);
        if (framebuffer_format == HEARTOS_PIXEL_BGR_RESERVED8)
            return static_cast<uint32_t>(blue) |
                   (static_cast<uint32_t>(green) << 8) |
                   (static_cast<uint32_t>(red) << 16);

        const auto channel = [](uint8_t value, uint32_t mask) -> uint32_t
        {
            if (mask == 0)
                return 0;
            uint32_t shift = 0;
            while (((mask >> shift) & 1u) == 0 && shift < 31)
                ++shift;
            const uint32_t range = mask >> shift;
            return ((static_cast<uint32_t>(value) * range + 127) / 255
                    << shift) & mask;
        };
        return channel(red, framebuffer_mask.red) |
               channel(green, framebuffer_mask.green) |
               channel(blue, framebuffer_mask.blue);
    }

    static void restore_gui_pointer()
    {
        if (!gui_pointer_drawn || !framebuffer)
            return;
        for (uint32_t y = 0; y < GUI_POINTER_HEIGHT; ++y)
        {
            const uint32_t pixel_y = gui_pointer_y + y;
            if (pixel_y >= fb_height)
                break;
            if (gui_viewport_enabled &&
                (pixel_y < gui_viewport_y ||
                 pixel_y - gui_viewport_y >= gui_viewport_height))
                continue;
            for (uint32_t x = 0; x < GUI_POINTER_WIDTH; ++x)
            {
                const uint32_t pixel_x = gui_pointer_x + x;
                if (pixel_x >= fb_width)
                    break;
                if (gui_viewport_enabled &&
                    (pixel_x < gui_viewport_x ||
                     pixel_x - gui_viewport_x >= gui_viewport_width))
                    continue;
                framebuffer[static_cast<uint64_t>(pixel_y) * fb_pitch + pixel_x] =
                    gui_pointer_underlay[y][x];
            }
        }
        gui_pointer_drawn = false;
    }

    static void draw_gui_pointer()
    {
        static const uint16_t outline[GUI_POINTER_HEIGHT] = {
            0x001, 0x003, 0x007, 0x00F, 0x01F, 0x03F, 0x07F, 0x0FF,
            0x1FF, 0x0FF, 0x0DF, 0x0CF, 0x187, 0x183, 0x303, 0x300
        };
        static const uint16_t interior[GUI_POINTER_HEIGHT] = {
            0x000, 0x000, 0x002, 0x006, 0x00E, 0x01E, 0x03E, 0x07E,
            0x0FE, 0x07E, 0x04E, 0x046, 0x086, 0x082, 0x102, 0x100
        };
        if (!gui_pointer_enabled || !framebuffer || fb_pitch < fb_width)
            return;

        const uint32_t edge = pack_rgb(8, 5, 8);
        const uint32_t face = (gui_pointer_buttons & 0x01u)
            ? pack_rgb(248, 237, 240) : pack_rgb(255, 23, 68);
        for (uint32_t y = 0; y < GUI_POINTER_HEIGHT; ++y)
        {
            const uint32_t pixel_y = gui_pointer_y + y;
            if (pixel_y >= fb_height)
                break;
            if (gui_viewport_enabled &&
                (pixel_y < gui_viewport_y ||
                 pixel_y - gui_viewport_y >= gui_viewport_height))
                continue;
            for (uint32_t x = 0; x < GUI_POINTER_WIDTH; ++x)
            {
                const uint32_t pixel_x = gui_pointer_x + x;
                if (pixel_x >= fb_width)
                    break;
                if (gui_viewport_enabled &&
                    (pixel_x < gui_viewport_x ||
                     pixel_x - gui_viewport_x >= gui_viewport_width))
                    continue;
                const uint64_t offset =
                    static_cast<uint64_t>(pixel_y) * fb_pitch + pixel_x;
                gui_pointer_underlay[y][x] = framebuffer[offset];
                const uint16_t bit = static_cast<uint16_t>(1u << x);
                if (interior[y] & bit)
                    framebuffer[offset] = face;
                else if (outline[y] & bit)
                    framebuffer[offset] = edge;
            }
        }
        gui_pointer_drawn = true;
    }

    static uint16_t text_cell(char c)
    {
        return (uint16_t)(0x0F00u | (uint8_t)c);
    }

    static void clear_text()
    {
        for (int y = 0; y < TEXT_H; ++y)
            for (int x = 0; x < TEXT_W; ++x)
                VGA_TEXT[y * TEXT_W + x] = text_cell(' ');
    }

    static void scroll_text()
    {
        for (int y = 1; y < TEXT_H; ++y)
            for (int x = 0; x < TEXT_W; ++x)
                VGA_TEXT[(y - 1) * TEXT_W + x] = VGA_TEXT[y * TEXT_W + x];

        for (int x = 0; x < TEXT_W; ++x)
            VGA_TEXT[(TEXT_H - 1) * TEXT_W + x] = text_cell(' ');

        row = TEXT_H - 1;
        col = 0;
    }

    static void put_text(char c)
    {
        if (c == '\r')
            return;

        if (c == '\b')
        {
            if (col > 0)
                --col;
            return;
        }

        if (c == '\n')
        {
            col = 0;
            ++row;
            if (row >= TEXT_H)
                scroll_text();
            return;
        }

        if (c == '\t')
        {
            col = (col + 4) & ~3;
            if (col >= TEXT_W)
            {
                col = 0;
                ++row;
                if (row >= TEXT_H)
                    scroll_text();
            }
            return;
        }

        if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E)
            c = '?';

        VGA_TEXT[row * TEXT_W + col] = text_cell(c);

        ++col;
        if (col >= TEXT_W)
        {
            col = 0;
            ++row;
            if (row >= TEXT_H)
                scroll_text();
        }
    }

    static void clear_gop()
    {
        if (!framebuffer || fb_width == 0 || fb_height == 0 || fb_pitch < fb_width)
            return;

        const uint64_t pixels = (uint64_t)fb_pitch * fb_height;
        for (uint64_t i = 0; i < pixels; ++i)
            framebuffer[i] = background_pixel;
    }

    static char* history_line(uint64_t line_number)
    {
        return gop_history[line_number % GOP_HISTORY_LINES];
    }

    static void clear_history_line(uint64_t line_number)
    {
        char* line = history_line(line_number);
        for (uint32_t column = 0; column < GOP_HISTORY_COLUMNS; ++column)
            line[column] = '\0';
    }

    static void put_gop(char c);

    static void render_console()
    {
        if (!framebuffer || fb_pitch < fb_width)
            return;

        const int saved_row = row;
        const int saved_col = col;
        const uint32_t saved_foreground = foreground_pixel;
        const bool saved_transparency = transparent_text;
        const bool saved_rendering = rendering_history;
        clear_gop();
        foreground_pixel = pack_rgb(255, 255, 255);
        transparent_text = false;
        rendering_history = true;

        const uint64_t rows = fb_height / GOP_CELL_HEIGHT;
        const uint64_t columns = fb_width / GOP_CELL_WIDTH;
        uint64_t end_line = gop_history_line_count > gop_scroll_offset
            ? gop_history_line_count - gop_scroll_offset : 0;
        const uint64_t oldest_line = gop_history_line_count > GOP_HISTORY_LINES
            ? gop_history_line_count - GOP_HISTORY_LINES : 0;
        uint64_t start_line = end_line > rows ? end_line - rows : 0;
        if (start_line < oldest_line)
            start_line = oldest_line;
        uint64_t screen_row = 0;
        for (uint64_t line_number = start_line;
             line_number < end_line && screen_row < rows; ++line_number)
        {
            row = static_cast<int>(screen_row++);
            col = 0;
            char* line = history_line(line_number);
            const uint64_t visible_columns = columns > 0 ? columns - 1 : 0;
            for (uint64_t column = 0;
                 column < visible_columns && column < GOP_HISTORY_COLUMNS &&
                 line[column] != '\0'; ++column)
            {
                col = static_cast<int>(column);
                put_gop(line[column]);
            }
        }

        row = saved_row;
        col = saved_col;
        foreground_pixel = saved_foreground;
        transparent_text = saved_transparency;
        rendering_history = saved_rendering;
    }

    static void scroll_gop()
    {
        if (!framebuffer || fb_height <= GOP_CELL_HEIGHT)
            return;

        const uint32_t rows = fb_height / GOP_CELL_HEIGHT;
        const uint32_t last_row_y = (rows - 1) * GOP_CELL_HEIGHT;
        const uint32_t scroll_height = fb_height - GOP_CELL_HEIGHT;
        for (uint32_t y = 0; y < scroll_height; ++y)
        {
            const uint64_t destination = (uint64_t)y * fb_pitch;
            const uint64_t source = (uint64_t)(y + GOP_CELL_HEIGHT) * fb_pitch;
            for (uint32_t x = 0; x < fb_pitch; ++x)
                framebuffer[destination + x] = framebuffer[source + x];
        }

        for (uint32_t y = last_row_y; y < fb_height; ++y)
        {
            const uint64_t offset = (uint64_t)y * fb_pitch;
            for (uint32_t x = 0; x < fb_pitch; ++x)
                framebuffer[offset + x] = background_pixel;
        }
    }

    static void advance_gop_row()
    {
        col = 0;
        if (!transparent_text && !rendering_history)
        {
            ++gop_history_line_count;
            clear_history_line(gop_history_line_count - 1);
        }
        const uint32_t rows = fb_height / GOP_CELL_HEIGHT;
        if (rows == 0)
        {
            row = 0;
            return;
        }
        if ((uint32_t)(row + 1) >= rows)
            scroll_gop();
        else
            ++row;
    }

    static void put_gop(char c)
    {
        // Built-in 5x7 font is doubled so the UEFI console remains readable
        // when QEMU scales the 1280x800 GOP framebuffer into a smaller window.
        static const uint8_t glyphs[][5] = {
            {0x7E,0x11,0x11,0x11,0x7E}, // A
            {0x7F,0x49,0x49,0x49,0x36}, // B
            {0x3E,0x41,0x41,0x41,0x22}, // C
            {0x7F,0x41,0x41,0x22,0x1C}, // D
            {0x7F,0x49,0x49,0x49,0x41}, // E
            {0x7F,0x09,0x09,0x09,0x01}, // F
            {0x3E,0x41,0x49,0x49,0x7A}, // G
            {0x7F,0x08,0x08,0x08,0x7F}, // H
            {0x00,0x41,0x7F,0x41,0x00}, // I
            {0x20,0x40,0x41,0x3F,0x01}, // J
            {0x7F,0x08,0x14,0x22,0x41}, // K
            {0x7F,0x40,0x40,0x40,0x40}, // L
            {0x7F,0x02,0x0C,0x02,0x7F}, // M
            {0x7F,0x04,0x08,0x10,0x7F}, // N
            {0x3E,0x41,0x41,0x41,0x3E}, // O
            {0x7F,0x09,0x09,0x09,0x06}, // P
            {0x3E,0x41,0x51,0x21,0x5E}, // Q
            {0x7F,0x09,0x19,0x29,0x46}, // R
            {0x46,0x49,0x49,0x49,0x31}, // S
            {0x01,0x01,0x7F,0x01,0x01}, // T
            {0x3F,0x40,0x40,0x40,0x3F}, // U
            {0x1F,0x20,0x40,0x20,0x1F}, // V
            {0x3F,0x40,0x38,0x40,0x3F}, // W
            {0x63,0x14,0x08,0x14,0x63}, // X
            {0x07,0x08,0x70,0x08,0x07}, // Y
            {0x61,0x51,0x49,0x45,0x43}, // Z
            {0x3E,0x51,0x49,0x45,0x3E}, // 0
            {0x00,0x42,0x7F,0x40,0x00}, // 1
            {0x42,0x61,0x51,0x49,0x46}, // 2
            {0x21,0x41,0x45,0x4B,0x31}, // 3
            {0x18,0x14,0x12,0x7F,0x10}, // 4
            {0x27,0x45,0x45,0x45,0x39}, // 5
            {0x3C,0x4A,0x49,0x49,0x30}, // 6
            {0x01,0x71,0x09,0x05,0x03}, // 7
            {0x36,0x49,0x49,0x49,0x36}, // 8
            {0x06,0x49,0x49,0x29,0x1E}, // 9
            {0x00,0x7F,0x41,0x41,0x00}, // [
            {0x00,0x41,0x41,0x7F,0x00}, // ]
            {0x00,0x36,0x36,0x00,0x00}, // :
            {0x00,0x60,0x60,0x00,0x00}, // .
            {0x14,0x14,0x14,0x14,0x14}, // =
            {0x00,0x80,0x60,0x00,0x00}, // ,
            {0x08,0x08,0x08,0x08,0x08}, // -
            {0x40,0x40,0x40,0x40,0x40}, // _
            {0x20,0x10,0x08,0x04,0x02}, // /
            {0x08,0x08,0x3E,0x08,0x08}, // +
            {0x14,0x08,0x3E,0x08,0x14}, // *
            {0x00,0x00,0x5F,0x00,0x00}, // !
            {0x02,0x01,0x51,0x09,0x06}, // ?
            {0x08,0x14,0x22,0x41,0x00}, // <
            {0x00,0x41,0x22,0x14,0x08}, // >
            {0x00,0x1C,0x22,0x41,0x00}, // (
            {0x00,0x41,0x22,0x1C,0x00}, // )
            {0x20,0x54,0x54,0x54,0x78}, // a
            {0x7F,0x48,0x44,0x44,0x38}, // b
            {0x38,0x44,0x44,0x44,0x20}, // c
            {0x38,0x44,0x44,0x48,0x7F}, // d
            {0x38,0x54,0x54,0x54,0x18}, // e
            {0x08,0x7E,0x09,0x01,0x02}, // f
            {0x0C,0x52,0x52,0x52,0x3E}, // g
            {0x7F,0x08,0x04,0x04,0x78}, // h
            {0x00,0x44,0x7D,0x40,0x00}, // i
            {0x20,0x40,0x44,0x3D,0x00}, // j
            {0x7F,0x10,0x28,0x44,0x00}, // k
            {0x00,0x41,0x7F,0x40,0x00}, // l
            {0x7C,0x04,0x18,0x04,0x78}, // m
            {0x7C,0x08,0x04,0x04,0x78}, // n
            {0x38,0x44,0x44,0x44,0x38}, // o
            {0x7C,0x14,0x14,0x14,0x08}, // p
            {0x08,0x14,0x14,0x18,0x7C}, // q
            {0x7C,0x08,0x04,0x04,0x08}, // r
            {0x48,0x54,0x54,0x54,0x20}, // s
            {0x04,0x3F,0x44,0x40,0x20}, // t
            {0x3C,0x40,0x40,0x20,0x7C}, // u
            {0x1C,0x20,0x40,0x20,0x1C}, // v
            {0x3C,0x40,0x30,0x40,0x3C}, // w
            {0x44,0x28,0x10,0x28,0x44}, // x
            {0x0C,0x50,0x50,0x50,0x3C}, // y
            {0x44,0x64,0x54,0x4C,0x44}, // z
            {0x00,0x00,0x00,0x00,0x00}  // space / default
        };

        if (!framebuffer || !fb_width || !fb_height || fb_pitch < fb_width)
            return;

        if (c == '\r')
        {
            col = 0;
            return;
        }
        if (c == '\n')
        {
            advance_gop_row();
            return;
        }
        if (c == '\b')
        {
            if (col > 0)
            {
                --col;
                if (!transparent_text && !rendering_history &&
                    static_cast<uint32_t>(col) < GOP_HISTORY_COLUMNS)
                    history_line(gop_history_line_count - 1)[col] = '\0';
            }
            return;
        }
        if (c == '\t')
        {
            col = (col + 4) & ~3;
            if ((uint32_t)col >= fb_width / GOP_CELL_WIDTH)
                advance_gop_row();
            return;
        }

        const int num_glyphs = sizeof(glyphs) / sizeof(glyphs[0]);
        int index = num_glyphs - 1;
        if (c >= 'A' && c <= 'Z')
        {
            index = c - 'A';
        }
        else if (c >= '0' && c <= '9')
            index = 26 + c - '0';
        else if (c >= 'a' && c <= 'z')
            index = 53 + c - 'a';
        else
        {
            switch (c)
            {
                case '[': index = 36; break;
                case ']': index = 37; break;
                case ':': index = 38; break;
                case '.': index = 39; break;
                case '=': index = 40; break;
                case ',': index = 41; break;
                case '-': index = 42; break;
                case '_': index = 43; break;
                case '/': index = 44; break;
                case '+': index = 45; break;
                case '*': index = 46; break;
                case '!': index = 47; break;
                case '?': index = 48; break;
                case '<': index = 49; break;
                case '>': index = 50; break;
                case '(': index = 51; break;
                case ')': index = 52; break;
                case ' ': index = 79; break;
                default: break;
            }
        }

        const uint32_t x0 = (uint32_t)col * GOP_CELL_WIDTH +
                            gui_text_offset_x;
        const uint32_t y0 = (uint32_t)row * GOP_CELL_HEIGHT +
                            gui_text_offset_y;

        if (!transparent_text)
            for (uint32_t y = 0; y < GOP_CELL_HEIGHT && y0 + y < fb_height; ++y)
                for (uint32_t x = 0; x < GOP_CELL_WIDTH && x0 + x < fb_width; ++x)
                    framebuffer[(uint64_t)(y0 + y) * fb_pitch + x0 + x] =
                        background_pixel;

        for (uint32_t x = 0; x < 5 && x0 + x < fb_width; ++x)
            for (uint32_t y = 0; y < 7 && y0 + y < fb_height; ++y)
                if (glyphs[index][x] & (1u << y))
                    for (uint32_t scale_y = 0;
                         scale_y < HEARTOS_GUI_FONT_SCALE;
                         ++scale_y)
                        for (uint32_t scale_x = 0;
                             scale_x < HEARTOS_GUI_FONT_SCALE;
                             ++scale_x)
                        {
                            const uint32_t pixel_x =
                                x0 + x * HEARTOS_GUI_FONT_SCALE + scale_x;
                            const uint32_t pixel_y =
                                y0 + y * HEARTOS_GUI_FONT_SCALE + scale_y;
                            if (pixel_x < fb_width && pixel_y < fb_height)
                                framebuffer[(uint64_t)pixel_y * fb_pitch + pixel_x] =
                                    foreground_pixel;
                        }

        if (!transparent_text && !rendering_history && col >= 0 &&
            static_cast<uint32_t>(col) < GOP_HISTORY_COLUMNS)
        {
            char* line = history_line(gop_history_line_count - 1);
            line[col] = c;
            if (static_cast<uint32_t>(col + 1) < GOP_HISTORY_COLUMNS)
                line[col + 1] = '\0';
        }

        ++col;
        if ((uint32_t)col >= fb_width / GOP_CELL_WIDTH)
            advance_gop_row();
    }
}

namespace VGA
{
    namespace
    {
        void fill_rect(uint32_t x, uint32_t y, uint32_t width,
                       uint32_t height, uint32_t color)
        {
            if (!framebuffer || x >= fb_width || y >= fb_height)
                return;
            if (width > fb_width - x)
                width = fb_width - x;
            if (height > fb_height - y)
                height = fb_height - y;
            for (uint32_t row_index = 0; row_index < height; ++row_index)
            {
                const uint64_t offset =
                    static_cast<uint64_t>(y + row_index) * fb_pitch + x;
                for (uint32_t column = 0; column < width; ++column)
                    framebuffer[offset + column] = color;
            }
        }

    }

    void init(const HeartOSBootInfo* boot)
    {
        row = 0;
        col = 0;
        gui_pointer_enabled = false;
        gui_pointer_drawn = false;
        gui_pointer_x = 0;
        gui_pointer_y = 0;
        gui_pointer_buttons = 0;
        framebuffer = nullptr;
        fb_width = 0;
        fb_height = 0;
        fb_pitch = 0;
        foreground_pixel = 0x00FFFFFF;
        background_pixel = 0;
        transparent_text = false;
        framebuffer_format = HEARTOS_PIXEL_BGR_RESERVED8;
        framebuffer_mask = {};

        const bool uefi =
            boot &&
            boot->magic == HEARTOS_BOOT_MAGIC &&
            boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI;

        if (uefi && boot->framebuffer.base &&
            boot->framebuffer.width && boot->framebuffer.height &&
            boot->framebuffer.pixels_per_scanline >= boot->framebuffer.width &&
            boot->framebuffer.height <= UINT64_MAX /
                (static_cast<uint64_t>(boot->framebuffer.pixels_per_scanline) * 4) &&
            boot->framebuffer.size >=
                static_cast<uint64_t>(boot->framebuffer.pixels_per_scanline) *
                    boot->framebuffer.height * 4 &&
            (boot->framebuffer.format == HEARTOS_PIXEL_RGB_RESERVED8 ||
             boot->framebuffer.format == HEARTOS_PIXEL_BGR_RESERVED8 ||
             boot->framebuffer.format == HEARTOS_PIXEL_BIT_MASK))
        {
            framebuffer = (volatile uint32_t*)(uintptr_t)boot->framebuffer.base;
            fb_width = boot->framebuffer.width;
            fb_height = boot->framebuffer.height;
            fb_pitch = boot->framebuffer.pixels_per_scanline;
            framebuffer_format = boot->framebuffer.format;
            framebuffer_mask = boot->pixel_mask;
            gop_history_line_count = 1;
            gop_scroll_offset = 0;
            for (uint64_t index = 0; index < GOP_HISTORY_LINES; ++index)
                clear_history_line(index);
            if (boot->framebuffer.format == HEARTOS_PIXEL_BIT_MASK)
            {
                foreground_pixel = boot->pixel_mask.red |
                                   boot->pixel_mask.green |
                                   boot->pixel_mask.blue;
            }
            clear_gop();
            enabled = true;
            return;
        }

        if (uefi)
        {
            /* UEFI text memory is not guaranteed to exist after handoff. */
            enabled = false;
            return;
        }

        enabled = true;
        clear_text();
    }

    bool get_display_size(uint32_t* width, uint32_t* height)
    {
        if (!framebuffer || !width || !height || fb_width == 0 ||
            fb_height == 0 || fb_pitch < fb_width)
            return false;
        *width = gui_viewport_enabled ? gui_viewport_width : fb_width;
        *height = gui_viewport_enabled ? gui_viewport_height : fb_height;
        return true;
    }

    bool gui_set_viewport(uint32_t x, uint32_t y, uint32_t width,
                          uint32_t height)
    {
        if (width == 0 && height == 0 && x == 0 && y == 0)
        {
            restore_gui_pointer();
            gui_pointer_enabled = false;
            gui_viewport_enabled = false;
            gui_viewport_x = gui_viewport_y = 0;
            gui_viewport_width = gui_viewport_height = 0;
            return true;
        }
        if (!framebuffer || fb_pitch < fb_width || width == 0 || height == 0 ||
            x >= fb_width || y >= fb_height || width > fb_width - x ||
            height > fb_height - y)
            return false;
        restore_gui_pointer();
        gui_pointer_enabled = false;
        gui_viewport_x = x;
        gui_viewport_y = y;
        gui_viewport_width = width;
        gui_viewport_height = height;
        gui_viewport_enabled = true;
        return true;
    }

    bool gui_fill_rect(uint32_t x, uint32_t y, uint32_t width,
                       uint32_t height, uint32_t rgb)
    {
        const uint32_t limit_width = gui_viewport_enabled
            ? gui_viewport_width : fb_width;
        const uint32_t limit_height = gui_viewport_enabled
            ? gui_viewport_height : fb_height;
        if (gui_viewport_enabled)
        {
            if (x >= limit_width || y >= limit_height)
                return false;
            if (width > limit_width - x) width = limit_width - x;
            if (height > limit_height - y) height = limit_height - y;
            x += gui_viewport_x;
            y += gui_viewport_y;
        }
        if (!framebuffer || fb_pitch < fb_width || x >= fb_width ||
            y >= fb_height || width == 0 || height == 0 ||
            static_cast<uint64_t>(width) * height >
                HEARTOS_GUI_MAX_FILL_PIXELS)
            return false;
        restore_gui_pointer();
        fill_rect(x, y, width, height,
                  pack_rgb((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF,
                           rgb & 0xFF));
        draw_gui_pointer();
        return true;
    }

    bool gui_draw_text(uint32_t x, uint32_t y, const char* text,
                       uint32_t rgb)
    {
        if (!framebuffer || fb_pitch < fb_width || !text)
            return false;

        uint32_t drawable_limit = 0;
        if (gui_viewport_enabled)
        {
            if (x >= gui_viewport_width || y >= gui_viewport_height ||
                gui_viewport_height - y < GOP_CELL_HEIGHT)
                return false;
            drawable_limit = (gui_viewport_width - x) / GOP_CELL_WIDTH;
            x += gui_viewport_x;
            y += gui_viewport_y;
        }
        else
        {
            if (x >= fb_width || y >= fb_height)
                return false;
            drawable_limit = (fb_width - x) / GOP_CELL_WIDTH;
        }

        restore_gui_pointer();
        const int saved_row = row;
        const int saved_col = col;
        const uint32_t saved_foreground = foreground_pixel;
        const bool saved_transparency = transparent_text;
        const uint32_t saved_offset_x = gui_text_offset_x;
        const uint32_t saved_offset_y = gui_text_offset_y;
        row = static_cast<int>(y / GOP_CELL_HEIGHT);
        col = static_cast<int>(x / GOP_CELL_WIDTH);
        gui_text_offset_x = x % GOP_CELL_WIDTH;
        gui_text_offset_y = y % GOP_CELL_HEIGHT;
        foreground_pixel = pack_rgb((rgb >> 16) & 0xFF,
                                    (rgb >> 8) & 0xFF, rgb & 0xFF);
        transparent_text = true;

        const uint32_t column_count = fb_width / GOP_CELL_WIDTH;
        const uint32_t available = column_count > static_cast<uint32_t>(col) + 1
            ? column_count - static_cast<uint32_t>(col) - 1 : 0;
        const uint32_t pixel_columns = (fb_width - x) / GOP_CELL_WIDTH;
        uint32_t drawable = available < pixel_columns
            ? available : pixel_columns;
        if (gui_viewport_enabled && drawable > drawable_limit)
            drawable = drawable_limit;
        for (uint32_t index = 0; index < drawable && text[index] != '\0';
             ++index)
        {
            if (static_cast<uint8_t>(text[index]) < 0x20 ||
                static_cast<uint8_t>(text[index]) > 0x7E)
            {
                transparent_text = saved_transparency;
                foreground_pixel = saved_foreground;
                row = saved_row;
                col = saved_col;
                gui_text_offset_x = saved_offset_x;
                gui_text_offset_y = saved_offset_y;
                draw_gui_pointer();
                return false;
            }
            put_gop(text[index]);
        }

        transparent_text = saved_transparency;
        foreground_pixel = saved_foreground;
        row = saved_row;
        col = saved_col;
        gui_text_offset_x = saved_offset_x;
        gui_text_offset_y = saved_offset_y;
        draw_gui_pointer();
        return true;
    }

    bool gui_draw_line(uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1,
                       uint32_t rgb)
    {
        if (gui_viewport_enabled)
        {
            if (x0 >= gui_viewport_width || x1 >= gui_viewport_width ||
                y0 >= gui_viewport_height || y1 >= gui_viewport_height)
                return false;
            x0 += gui_viewport_x;
            x1 += gui_viewport_x;
            y0 += gui_viewport_y;
            y1 += gui_viewport_y;
        }
        if (!framebuffer || fb_pitch < fb_width || x0 >= fb_width ||
            x1 >= fb_width || y0 >= fb_height || y1 >= fb_height)
            return false;

        int64_t x = x0;
        int64_t y = y0;
        const int64_t target_x = x1;
        const int64_t target_y = y1;
        const int64_t delta_x = target_x >= x ? target_x - x : x - target_x;
        const int64_t step_x = x < target_x ? 1 : -1;
        const int64_t delta_y = -(target_y >= y ? target_y - y : y - target_y);
        const int64_t step_y = y < target_y ? 1 : -1;
        const int64_t abs_delta_y = -delta_y;
        if ((delta_x > abs_delta_y ? delta_x : abs_delta_y) >=
            HEARTOS_GUI_MAX_LINE_PIXELS)
            return false;
        restore_gui_pointer();
        int64_t error = delta_x + delta_y;
        const uint32_t pixel = pack_rgb((rgb >> 16) & 0xFF,
                                        (rgb >> 8) & 0xFF, rgb & 0xFF);
        for (;;)
        {
            framebuffer[static_cast<uint64_t>(y) * fb_pitch +
                        static_cast<uint64_t>(x)] = pixel;
            if (x == target_x && y == target_y)
                break;
            const int64_t doubled_error = error * 2;
            if (doubled_error >= delta_y)
            {
                error += delta_y;
                x += step_x;
            }
            if (doubled_error <= delta_x)
            {
                error += delta_x;
                y += step_y;
            }
        }
        draw_gui_pointer();
        return true;
    }

    bool gui_blit_row(uint32_t x, uint32_t y, uint32_t pixel_count,
                      const uint32_t* rgb_pixels)
    {
        if (gui_viewport_enabled)
        {
            if (x >= gui_viewport_width || y >= gui_viewport_height ||
                pixel_count > gui_viewport_width - x)
                return false;
            x += gui_viewport_x;
            y += gui_viewport_y;
        }
        if (!framebuffer || fb_pitch < fb_width || !rgb_pixels ||
            y >= fb_height || x >= fb_width || pixel_count == 0 ||
            pixel_count > HEARTOS_GUI_MAX_BLIT_ROW_PIXELS ||
            pixel_count > fb_width - x)
            return false;

        restore_gui_pointer();
        const uint64_t row_offset = static_cast<uint64_t>(y) * fb_pitch + x;
        for (uint32_t index = 0; index < pixel_count; ++index)
        {
            const uint32_t rgb = rgb_pixels[index];
            framebuffer[row_offset + index] = pack_rgb(
                (rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
        }
        draw_gui_pointer();
        return true;
    }

    void gui_release_background()
    {
        while (gui_background_page_count != 0)
        {
            --gui_background_page_count;
            if (gui_background_pages[gui_background_page_count] != 0)
                Memory::Physical::free_page(
                    gui_background_pages[gui_background_page_count]);
            gui_background_pages[gui_background_page_count] = 0;
        }
        gui_background_width = 0;
        gui_background_height = 0;
        gui_background_valid = false;
    }

    bool gui_capture_background()
    {
        if (!framebuffer || !fb_pitch || !fb_width || !fb_height)
            return false;
        const uint32_t x0 = gui_viewport_enabled ? gui_viewport_x : 0;
        const uint32_t y0 = gui_viewport_enabled ? gui_viewport_y : 0;
        const uint32_t width = gui_viewport_enabled ? gui_viewport_width : fb_width;
        const uint32_t height = gui_viewport_enabled ? gui_viewport_height : fb_height;
        if (!width || !height || width > GUI_BACKGROUND_MAX_WIDTH ||
            height > GUI_BACKGROUND_MAX_HEIGHT || x0 > fb_width ||
            y0 > fb_height || width > fb_width - x0 || height > fb_height - y0)
            return false;
        gui_release_background();
        const size_t total_pixels = static_cast<size_t>(width) * height;
        const size_t needed_pages =
            (total_pixels * sizeof(uint32_t) +
             Memory::Physical::PAGE_SIZE - 1u) /
            Memory::Physical::PAGE_SIZE;
        if (needed_pages == 0 || needed_pages > GUI_BACKGROUND_MAX_PAGES ||
            Memory::Physical::available_pages() <=
                needed_pages + GUI_BACKGROUND_MIN_FREE_RESERVE)
            return false;
        for (size_t i = 0; i < needed_pages; ++i)
        {
            const uint64_t pa = Memory::Physical::allocate_page();
            if (!pa)
            {
                gui_release_background();
                return false;
            }
            gui_background_pages[gui_background_page_count++] = pa;
        }
        restore_gui_pointer();
        constexpr size_t PIXELS_PER_PAGE =
            Memory::Physical::PAGE_SIZE / sizeof(uint32_t);
        size_t pixel_index = 0;
        for (uint32_t y = 0; y < height; ++y)
        {
            const volatile uint32_t* src =
                framebuffer + static_cast<uint64_t>(y0 + y) * fb_pitch + x0;
            uint32_t x = 0;
            while (x < width)
            {
                const size_t page_idx = pixel_index / PIXELS_PER_PAGE;
                const size_t page_off = pixel_index % PIXELS_PER_PAGE;
                const size_t take_max = PIXELS_PER_PAGE - page_off;
                const size_t rem = width - x;
                const size_t take = rem < take_max ? rem : take_max;
                uint32_t* dst = reinterpret_cast<uint32_t*>(
                    Memory::phys_to_ptr(gui_background_pages[page_idx])) +
                    page_off;
                for (size_t i = 0; i < take; ++i)
                    dst[i] = src[x + i];
                x += static_cast<uint32_t>(take);
                pixel_index += take;
            }
        }
        gui_background_width = width;
        gui_background_height = height;
        gui_background_valid = true;
        return true;
    }

    bool gui_restore_background()
    {
        if (!framebuffer || !gui_background_valid ||
            !gui_background_width || !gui_background_height ||
            gui_background_page_count == 0)
            return false;
        const uint32_t x0 = gui_viewport_enabled ? gui_viewport_x : 0;
        const uint32_t y0 = gui_viewport_enabled ? gui_viewport_y : 0;
        if (x0 > fb_width || y0 > fb_height ||
            gui_background_width > fb_width - x0 ||
            gui_background_height > fb_height - y0)
            return false;
        restore_gui_pointer();
        constexpr size_t PIXELS_PER_PAGE =
            Memory::Physical::PAGE_SIZE / sizeof(uint32_t);
        size_t pixel_index = 0;
        for (uint32_t y = 0; y < gui_background_height; ++y)
        {
            volatile uint32_t* dst =
                framebuffer + static_cast<uint64_t>(y0 + y) * fb_pitch + x0;
            uint32_t x = 0;
            while (x < gui_background_width)
            {
                const size_t page_idx = pixel_index / PIXELS_PER_PAGE;
                if (page_idx >= gui_background_page_count)
                    return false;
                const size_t page_off = pixel_index % PIXELS_PER_PAGE;
                const size_t take_max = PIXELS_PER_PAGE - page_off;
                const size_t rem = gui_background_width - x;
                const size_t take = rem < take_max ? rem : take_max;
                const uint32_t* src = reinterpret_cast<const uint32_t*>(
                    Memory::phys_to_ptr(gui_background_pages[page_idx])) +
                    page_off;
                for (size_t i = 0; i < take; ++i)
                    dst[x + i] = src[i];
                x += static_cast<uint32_t>(take);
                pixel_index += take;
            }
        }
        return true;
    }

    bool gui_set_pointer(uint32_t x, uint32_t y, uint32_t buttons)
    {
        if (gui_viewport_enabled)
        {
            if (x >= gui_viewport_width) x = gui_viewport_width - 1;
            if (y >= gui_viewport_height) y = gui_viewport_height - 1;
            x += gui_viewport_x;
            y += gui_viewport_y;
        }
        if (!framebuffer || fb_pitch < fb_width || fb_width == 0 ||
            fb_height == 0 || x >= fb_width || y >= fb_height)
            return false;
        restore_gui_pointer();
        gui_pointer_x = x;
        gui_pointer_y = y;
        gui_pointer_buttons = buttons & 0x07u;
        gui_pointer_enabled = true;
        draw_gui_pointer();
        return true;
    }

    void restore_console()
    {
        restore_gui_pointer();
        gui_pointer_enabled = false;
        gop_scroll_offset = 0;
        render_console();
    }

    void scroll_console(int32_t line_delta)
    {
        if (!framebuffer || line_delta == 0)
            return;

        restore_gui_pointer();
        gui_pointer_enabled = false;

        if (line_delta > 0)
        {
            const uint64_t amount = static_cast<uint32_t>(line_delta);
            const uint64_t oldest_line = gop_history_line_count > GOP_HISTORY_LINES
                ? gop_history_line_count - GOP_HISTORY_LINES : 0;
            const uint64_t retained_lines = gop_history_line_count - oldest_line;
            const uint64_t visible_rows = fb_height / GOP_CELL_HEIGHT;
            const uint64_t maximum = retained_lines > visible_rows
                ? retained_lines - visible_rows : 0;
            if (gop_scroll_offset > maximum)
                gop_scroll_offset = maximum;
            gop_scroll_offset = amount > maximum - gop_scroll_offset
                ? maximum : gop_scroll_offset + amount;
        }
        else
        {
            const uint64_t amount = static_cast<uint64_t>(
                -static_cast<int64_t>(line_delta));
            gop_scroll_offset = amount > gop_scroll_offset
                ? 0 : gop_scroll_offset - amount;
        }
        render_console();
    }

    void putc(char c)
    {
        if (!enabled)
            return;
        if (framebuffer && gop_scroll_offset != 0)
        {
            gop_scroll_offset = 0;
            render_console();
        }

        if (framebuffer)
            put_gop(c);
        else
            put_text(c);
    }

    void write(const char* s)
    {
        if (!s)
            return;

        for (int i = 0; s[i]; ++i)
            putc(s[i]);
    }

    void write_hex(unsigned long long value)
    {
        static const char digits[] = "0123456789ABCDEF";
        write("0x");

        bool started = false;
        for (int shift = 60; shift >= 0; shift -= 4)
        {
            const unsigned x = (unsigned)((value >> shift) & 0xF);
            if (x || started || shift == 0)
            {
                putc(digits[x]);
                started = true;
            }
        }
    }
}
