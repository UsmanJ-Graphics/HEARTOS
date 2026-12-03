#pragma once

#include <stdint.h>
#include "../../include/heartos_telemetry.h"

typedef struct
{
    uint32_t width;
    uint32_t height;
} HeartGuiDisplayInfo;

uint64_t HeartGui_get_telemetry(HeartOSTelemetrySnapshot* snapshot);
int HeartGui_get_display_info(HeartGuiDisplayInfo* info);
int HeartGui_set_viewport(uint32_t x, uint32_t y, uint32_t width,
                          uint32_t height);
void HeartGui_clear_viewport(void);
int HeartGui_fill_rect(uint32_t x, uint32_t y, uint32_t width,
                       uint32_t height, uint32_t rgb);
int HeartGui_draw_text(uint32_t x, uint32_t y, const char* text,
                       uint32_t rgb);
int HeartGui_draw_line(uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1,
                       uint32_t rgb);
int HeartGui_blit_row(uint32_t x, uint32_t y, const uint32_t* rgb_pixels,
                      uint32_t pixel_count);
int HeartGui_set_pointer(uint32_t x, uint32_t y, uint32_t buttons);
uint64_t HeartGui_read_mouse_event(void);
uint16_t HeartGui_wait_key(void);
uint16_t HeartGui_wait_key_or_tick(void);
uint64_t HeartGui_get_ticks(void);
void HeartGui_clear(uint32_t rgb);
void HeartGui_restore_console(void);
