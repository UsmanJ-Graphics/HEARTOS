#pragma once

#include <stddef.h>
#include <stdint.h>

#include "toolkit.h"

#define HEART_GUI_COMPOSITOR_MAX_SURFACES 8u

typedef struct
{
    int32_t x;
    int32_t y;
    uint32_t width;
    uint32_t height;
    uint32_t* pixels;
    size_t pixel_capacity;
    uint8_t visible;
} HeartGuiSurface;

typedef struct
{
    HeartGuiSurface* surfaces[HEART_GUI_COMPOSITOR_MAX_SURFACES];
    uint32_t surface_count;
    uint32_t background_rgb;
    uint32_t* row_scratch;
    uint32_t row_capacity;
    HeartGuiDisplayInfo display;
} HeartGuiCompositor;

int HeartGui_surface_init(HeartGuiSurface* surface, int32_t x, int32_t y,
                          uint32_t width, uint32_t height,
                          uint32_t* pixel_storage, size_t pixel_capacity);
void HeartGui_surface_clear(HeartGuiSurface* surface, uint32_t rgb);
void HeartGui_surface_clear_argb(HeartGuiSurface* surface, uint32_t argb);
int HeartGui_surface_fill_rect(HeartGuiSurface* surface, int32_t x, int32_t y,
                               uint32_t width, uint32_t height, uint32_t rgb);
int HeartGui_compositor_init(HeartGuiCompositor* compositor,
                             uint32_t background_rgb,
                             uint32_t* row_scratch,
                             uint32_t row_capacity);
int HeartGui_compositor_add(HeartGuiCompositor* compositor,
                            HeartGuiSurface* surface);
int HeartGui_compositor_remove(HeartGuiCompositor* compositor,
                               HeartGuiSurface* surface);
int HeartGui_compositor_raise(HeartGuiCompositor* compositor,
                              HeartGuiSurface* surface);
int HeartGui_compositor_present(HeartGuiCompositor* compositor);
int HeartGui_compositor_present_rect(HeartGuiCompositor* compositor,
                                     uint32_t x, uint32_t y,
                                     uint32_t width, uint32_t height);
