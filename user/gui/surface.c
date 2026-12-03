#include "surface.h"

#include <stdbool.h>
#include "../../include/heartos_syscall.h"

static uint32_t opaque_rgb(uint32_t rgb)
{
    return 0xFF000000u | (rgb & 0x00FFFFFFu);
}

static bool surface_clip(const HeartGuiSurface* surface, int32_t* x,
                         int32_t* y, uint32_t* width, uint32_t* height)
{
    if (!surface || !surface->pixels || !width || !height ||
        surface->width == 0 || surface->height == 0 || *width == 0 ||
        *height == 0 || *x < 0 || *y < 0 ||
        (uint32_t)*x >= surface->width || (uint32_t)*y >= surface->height)
        return false;

    const uint32_t remaining_width = surface->width - (uint32_t)*x;
    const uint32_t remaining_height = surface->height - (uint32_t)*y;
    if (*width > remaining_width)
        *width = remaining_width;
    if (*height > remaining_height)
        *height = remaining_height;
    return true;
}

int HeartGui_surface_init(HeartGuiSurface* surface, int32_t x, int32_t y,
                          uint32_t width, uint32_t height,
                          uint32_t* pixel_storage, size_t pixel_capacity)
{
    if (!surface || !pixel_storage || width == 0 || height == 0 ||
        width > SIZE_MAX / height)
        return 0;
    const size_t required = (size_t)width * height;
    if (pixel_capacity < required)
        return 0;

    surface->x = x;
    surface->y = y;
    surface->width = width;
    surface->height = height;
    surface->pixels = pixel_storage;
    surface->pixel_capacity = pixel_capacity;
    surface->visible = 1;
    HeartGui_surface_clear(surface, 0x000000);
    return 1;
}

void HeartGui_surface_clear(HeartGuiSurface* surface, uint32_t rgb)
{
    HeartGui_surface_clear_argb(surface, opaque_rgb(rgb));
}

void HeartGui_surface_clear_argb(HeartGuiSurface* surface, uint32_t argb)
{
    if (!surface || !surface->pixels || surface->height == 0 ||
        surface->width > SIZE_MAX / surface->height)
        return;
    const size_t count = (size_t)surface->width * surface->height;
    if (count > surface->pixel_capacity)
        return;
    for (size_t index = 0; index < count; ++index)
        surface->pixels[index] = argb;
}

int HeartGui_surface_fill_rect(HeartGuiSurface* surface, int32_t x, int32_t y,
                               uint32_t width, uint32_t height, uint32_t rgb)
{
    if (!surface_clip(surface, &x, &y, &width, &height) ||
        surface->width > SIZE_MAX / surface->height ||
        (size_t)surface->width * surface->height > surface->pixel_capacity)
        return 0;

    const uint32_t pixel = opaque_rgb(rgb);
    for (uint32_t row = 0; row < height; ++row)
    {
        const size_t offset = (size_t)((uint32_t)y + row) * surface->width +
                              (uint32_t)x;
        for (uint32_t column = 0; column < width; ++column)
            surface->pixels[offset + column] = pixel;
    }
    return 1;
}

int HeartGui_compositor_init(HeartGuiCompositor* compositor,
                             uint32_t background_rgb,
                             uint32_t* row_scratch,
                             uint32_t row_capacity)
{
    if (!compositor || !row_scratch ||
        row_capacity < HEARTOS_GUI_MAX_BLIT_ROW_PIXELS ||
        !HeartGui_get_display_info(&compositor->display))
        return 0;

    compositor->surface_count = 0;
    compositor->background_rgb = background_rgb & 0x00FFFFFFu;
    compositor->row_scratch = row_scratch;
    compositor->row_capacity = row_capacity;
    return 1;
}

int HeartGui_compositor_add(HeartGuiCompositor* compositor,
                            HeartGuiSurface* surface)
{
    if (!compositor || !surface || !surface->pixels || surface->width == 0 ||
        surface->height == 0 || surface->width > SIZE_MAX / surface->height ||
        (size_t)surface->width * surface->height > surface->pixel_capacity ||
        compositor->surface_count >= HEART_GUI_COMPOSITOR_MAX_SURFACES)
        return 0;
    for (uint32_t index = 0; index < compositor->surface_count; ++index)
    {
        if (compositor->surfaces[index] == surface)
            return 0;
    }
    compositor->surfaces[compositor->surface_count++] = surface;
    return 1;
}

int HeartGui_compositor_remove(HeartGuiCompositor* compositor,
                               HeartGuiSurface* surface)
{
    if (!compositor || !surface)
        return 0;
    for (uint32_t index = 0; index < compositor->surface_count; ++index)
    {
        if (compositor->surfaces[index] != surface)
            continue;
        for (uint32_t next = index + 1; next < compositor->surface_count; ++next)
            compositor->surfaces[next - 1] = compositor->surfaces[next];
        --compositor->surface_count;
        return 1;
    }
    return 0;
}

int HeartGui_compositor_raise(HeartGuiCompositor* compositor,
                              HeartGuiSurface* surface)
{
    if (!compositor || !surface)
        return 0;
    for (uint32_t index = 0; index < compositor->surface_count; ++index)
    {
        if (compositor->surfaces[index] != surface)
            continue;
        for (uint32_t next = index + 1; next < compositor->surface_count; ++next)
            compositor->surfaces[next - 1] = compositor->surfaces[next];
        compositor->surfaces[compositor->surface_count - 1] = surface;
        return 1;
    }
    return 0;
}

static uint32_t blend_over(uint32_t foreground, uint32_t background)
{
    const uint32_t alpha = foreground >> 24;
    if (alpha == 0)
        return background;
    if (alpha == 255)
        return foreground & 0x00FFFFFFu;

    const uint32_t inverse = 255 - alpha;
    const uint32_t red = (((foreground >> 16) & 0xFF) * alpha +
                          ((background >> 16) & 0xFF) * inverse) / 255;
    const uint32_t green = (((foreground >> 8) & 0xFF) * alpha +
                            ((background >> 8) & 0xFF) * inverse) / 255;
    const uint32_t blue = ((foreground & 0xFF) * alpha +
                           (background & 0xFF) * inverse) / 255;
    return (red << 16) | (green << 8) | blue;
}

int HeartGui_compositor_present_rect(HeartGuiCompositor* compositor,
                                     uint32_t x, uint32_t y,
                                     uint32_t width, uint32_t height)
{
    if (!compositor || !compositor->row_scratch || !width || !height ||
        x >= compositor->display.width || y >= compositor->display.height)
        return 0;
    if (width > compositor->display.width - x)
        width = compositor->display.width - x;
    if (height > compositor->display.height - y)
        height = compositor->display.height - y;

    uint32_t chunk_capacity = compositor->row_capacity;
    if (chunk_capacity > HEARTOS_GUI_MAX_BLIT_ROW_PIXELS)
        chunk_capacity = HEARTOS_GUI_MAX_BLIT_ROW_PIXELS;
    for (uint32_t row = 0; row < height; ++row)
    {
        const uint32_t screen_y = y + row;
        for (uint32_t x_offset = 0; x_offset < width;)
        {
            const uint32_t chunk = width - x_offset < chunk_capacity
                ? width - x_offset : chunk_capacity;
            for (uint32_t column = 0; column < chunk; ++column)
                compositor->row_scratch[column] = compositor->background_rgb;

            const int64_t chunk_left = (int64_t)x + x_offset;
            const int64_t chunk_right = chunk_left + chunk;
            for (uint32_t layer = 0; layer < compositor->surface_count; ++layer)
            {
                const HeartGuiSurface* surface = compositor->surfaces[layer];
                if (!surface || !surface->visible || !surface->pixels ||
                    screen_y < (uint32_t)(surface->y < 0 ? 0 : surface->y) ||
                    (int64_t)screen_y >= (int64_t)surface->y + surface->height)
                    continue;

                const int64_t left = surface->x > chunk_left
                    ? surface->x : chunk_left;
                const int64_t right = (int64_t)surface->x + surface->width <
                                      chunk_right
                    ? (int64_t)surface->x + surface->width : chunk_right;
                if (right <= left)
                    continue;
                const uint32_t surface_y = (uint32_t)((int64_t)screen_y -
                                                       surface->y);
                const size_t source_row = (size_t)surface_y * surface->width;
                for (int64_t screen_x = left; screen_x < right; ++screen_x)
                {
                    const uint32_t destination =
                        (uint32_t)(screen_x - chunk_left);
                    const uint32_t source = (uint32_t)(screen_x - surface->x);
                    compositor->row_scratch[destination] = blend_over(
                        surface->pixels[source_row + source],
                        compositor->row_scratch[destination]);
                }
            }

            if (!HeartGui_blit_row(x + x_offset, screen_y,
                                   compositor->row_scratch, chunk))
                return 0;
            x_offset += chunk;
        }
    }
    return 1;
}

int HeartGui_compositor_present(HeartGuiCompositor* compositor)
{
    if (!compositor)
        return 0;
    return HeartGui_compositor_present_rect(compositor, 0, 0,
                                             compositor->display.width,
                                             compositor->display.height);
}
