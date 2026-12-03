#pragma once

#include <stdint.h>

void heart_monitor_run(void);
void heart_monitor_draw_in_window(uint32_t x, uint32_t y,
                                 uint32_t width, uint32_t height,
                                 uint32_t selected_tab);
