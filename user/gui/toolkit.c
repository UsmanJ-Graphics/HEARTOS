#include "toolkit.h"

#include "../../include/heartos_keyboard.h"
#include "../../include/heartos_syscall.h"

static uint64_t syscall0(uint64_t number)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        :
        : "memory", "cc", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall1(uint64_t number, uint64_t argument1)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(argument1)
        : "memory", "cc", "rdx", "rsi", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall2(uint64_t number, uint64_t argument1,
                         uint64_t argument2)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(argument1), "S"(argument2)
        : "memory", "cc", "rcx", "rdx", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t syscall3(uint64_t number, uint64_t argument1,
                         uint64_t argument2, uint64_t argument3)
{
    __asm__ __volatile__(
        "int $0x80"
        : "+a"(number)
        : "D"(argument1), "S"(argument2), "d"(argument3)
        : "memory", "cc", "rcx", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t pack_pair(uint32_t first, uint32_t second)
{
    return (uint64_t)first | ((uint64_t)second << 32);
}

uint64_t HeartGui_get_telemetry(HeartOSTelemetrySnapshot* snapshot)
{
    return syscall1(HEARTOS_SYSCALL_GET_TELEMETRY,
                    (uint64_t)(uintptr_t)snapshot);
}

int HeartGui_get_display_info(HeartGuiDisplayInfo* info)
{
    if (!info)
        return 0;
    const uint64_t result = syscall0(HEARTOS_SYSCALL_GUI_GET_DISPLAY_SIZE);
    if ((int64_t)result < 0)
        return 0;
    info->width = (uint32_t)result;
    info->height = (uint32_t)(result >> 32);
    return info->width != 0 && info->height != 0;
}

int HeartGui_set_viewport(uint32_t x, uint32_t y, uint32_t width,
                          uint32_t height)
{
    return syscall3(HEARTOS_SYSCALL_GUI_SET_VIEWPORT,
                    pack_pair(x, y), pack_pair(width, height), 0) == 0;
}

void HeartGui_clear_viewport(void)
{
    (void)syscall3(HEARTOS_SYSCALL_GUI_SET_VIEWPORT, 0, 0, 0);
}

int HeartGui_fill_rect(uint32_t x, uint32_t y, uint32_t width,
                       uint32_t height, uint32_t rgb)
{
    HeartGuiDisplayInfo display;
    if (!HeartGui_get_display_info(&display) || width == 0 || height == 0 ||
        x >= display.width || y >= display.height)
        return 0;

    const uint32_t clipped_width = width > display.width - x
        ? display.width - x : width;
    const uint32_t clipped_height = height > display.height - y
        ? display.height - y : height;
    const uint32_t tile_width = clipped_width > HEARTOS_GUI_MAX_FILL_PIXELS
        ? HEARTOS_GUI_MAX_FILL_PIXELS : clipped_width;
    uint32_t tile_height = HEARTOS_GUI_MAX_FILL_PIXELS / tile_width;
    if (tile_height == 0)
        tile_height = 1;

    for (uint32_t y_offset = 0; y_offset < clipped_height;
         y_offset += tile_height)
    {
        const uint32_t draw_height = clipped_height - y_offset < tile_height
            ? clipped_height - y_offset : tile_height;
        for (uint32_t x_offset = 0; x_offset < clipped_width;
             x_offset += tile_width)
        {
            const uint32_t draw_width = clipped_width - x_offset < tile_width
                ? clipped_width - x_offset : tile_width;
            if (syscall3(HEARTOS_SYSCALL_GUI_FILL_RECT,
                         pack_pair(x + x_offset, y + y_offset),
                         pack_pair(draw_width, draw_height), rgb) != 0)
                return 0;
        }
    }
    return 1;
}

int HeartGui_draw_text(uint32_t x, uint32_t y, const char* text,
                       uint32_t rgb)
{
    if (!text)
        return 0;
    return syscall3(HEARTOS_SYSCALL_GUI_DRAW_TEXT,
                    pack_pair(x, y), (uint64_t)(uintptr_t)text, rgb) == 0;
}

int HeartGui_draw_line(uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1,
                       uint32_t rgb)
{
    return syscall3(HEARTOS_SYSCALL_GUI_DRAW_LINE,
                    pack_pair(x0, y0), pack_pair(x1, y1), rgb) == 0;
}

int HeartGui_blit_row(uint32_t x, uint32_t y, const uint32_t* rgb_pixels,
                      uint32_t pixel_count)
{
    HeartGuiDisplayInfo display;
    if (!rgb_pixels || pixel_count == 0 ||
        !HeartGui_get_display_info(&display) || y >= display.height ||
        x >= display.width || pixel_count > display.width - x)
        return 0;
    uint32_t offset = 0;
    while (offset < pixel_count)
    {
        const uint32_t remaining = pixel_count - offset;
        const uint32_t chunk = remaining > HEARTOS_GUI_MAX_BLIT_ROW_PIXELS
            ? HEARTOS_GUI_MAX_BLIT_ROW_PIXELS : remaining;
        if (syscall3(HEARTOS_SYSCALL_GUI_BLIT_ROW,
                     pack_pair(x + offset, y), chunk,
                     (uint64_t)(uintptr_t)(rgb_pixels + offset)) != 0)
            return 0;
        offset += chunk;
    }
    return 1;
}

int HeartGui_set_pointer(uint32_t x, uint32_t y, uint32_t buttons)
{
    return syscall2(HEARTOS_SYSCALL_GUI_SET_POINTER, pack_pair(x, y),
                    buttons) == 0;
}

uint64_t HeartGui_read_mouse_event(void)
{
    return syscall0(HEARTOS_SYSCALL_READ_MOUSE_EVENT);
}

uint16_t HeartGui_wait_key(void)
{
    return (uint16_t)syscall0(HEARTOS_SYSCALL_WAIT_CHAR);
}

uint16_t HeartGui_wait_key_or_tick(void)
{
    return (uint16_t)syscall0(HEARTOS_SYSCALL_WAIT_KEY_OR_TICK);
}

uint64_t HeartGui_get_ticks(void)
{
    return syscall0(HEARTOS_SYSCALL_GET_TICKS);
}

void HeartGui_clear(uint32_t rgb)
{
    HeartGuiDisplayInfo info;
    if (HeartGui_get_display_info(&info))
        (void)HeartGui_fill_rect(0, 0, info.width, info.height, rgb);
}

void HeartGui_restore_console(void)
{
    (void)syscall0(HEARTOS_SYSCALL_GUI_RESTORE_CONSOLE);
}
