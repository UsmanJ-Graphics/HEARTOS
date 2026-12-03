#include "vga.hpp"
#include <stdint.h>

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
    uint32_t foreground_pixel = 0x00FFFFFF;
    constexpr uint32_t GOP_FONT_SCALE = 2;
    constexpr uint32_t GOP_CELL_WIDTH = 6 * GOP_FONT_SCALE;
    constexpr uint32_t GOP_CELL_HEIGHT = 8 * GOP_FONT_SCALE;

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
            framebuffer[i] = 0;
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
                framebuffer[offset + x] = 0;
        }
    }

    static void advance_gop_row()
    {
        col = 0;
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
                --col;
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

        const uint32_t x0 = (uint32_t)col * GOP_CELL_WIDTH;
        const uint32_t y0 = (uint32_t)row * GOP_CELL_HEIGHT;

        for (uint32_t y = 0; y < GOP_CELL_HEIGHT && y0 + y < fb_height; ++y)
            for (uint32_t x = 0; x < GOP_CELL_WIDTH && x0 + x < fb_width; ++x)
                framebuffer[(uint64_t)(y0 + y) * fb_pitch + x0 + x] = 0;

        for (uint32_t x = 0; x < 5 && x0 + x < fb_width; ++x)
            for (uint32_t y = 0; y < 7 && y0 + y < fb_height; ++y)
                if (glyphs[index][x] & (1u << y))
                    for (uint32_t scale_y = 0; scale_y < GOP_FONT_SCALE;
                         ++scale_y)
                        for (uint32_t scale_x = 0; scale_x < GOP_FONT_SCALE;
                             ++scale_x)
                        {
                            const uint32_t pixel_x =
                                x0 + x * GOP_FONT_SCALE + scale_x;
                            const uint32_t pixel_y =
                                y0 + y * GOP_FONT_SCALE + scale_y;
                            if (pixel_x < fb_width && pixel_y < fb_height)
                                framebuffer[(uint64_t)pixel_y * fb_pitch + pixel_x] =
                                    foreground_pixel;
                        }

        ++col;
        if ((uint32_t)col >= fb_width / GOP_CELL_WIDTH)
            advance_gop_row();
    }
}

namespace VGA
{
    void init(const HeartOSBootInfo* boot)
    {
        row = 0;
        col = 0;
        framebuffer = nullptr;
        fb_width = 0;
        fb_height = 0;
        fb_pitch = 0;
        foreground_pixel = 0x00FFFFFF;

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

    void putc(char c)
    {
        if (!enabled)
            return;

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
