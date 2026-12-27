#pragma once
#include "../../include/heartos_boot.h"
namespace VGA
{
    void init(const HeartOSBootInfo* boot = nullptr);
    void putc(char character);
    void write(const char* text);
    void write_hex(unsigned long long value);
    bool get_display_size(uint32_t* width, uint32_t* height);
    bool gui_set_viewport(uint32_t x, uint32_t y, uint32_t width,
                          uint32_t height);
    bool gui_fill_rect(uint32_t x, uint32_t y, uint32_t width,
                       uint32_t height, uint32_t rgb);
    bool gui_draw_text(uint32_t x, uint32_t y, const char* text,
                       uint32_t rgb);
    bool gui_draw_line(uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1,
                       uint32_t rgb);
    bool gui_blit_row(uint32_t x, uint32_t y, uint32_t pixel_count,
                      const uint32_t* rgb_pixels);
    bool gui_capture_background();
    bool gui_restore_background();
    void gui_release_background();
    bool gui_set_pointer(uint32_t x, uint32_t y, uint32_t buttons);
    void restore_console();
    void scroll_console(int32_t line_delta);
}
