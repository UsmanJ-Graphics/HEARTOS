#include "desktop.h"

#include <stddef.h>
#include <stdint.h>

#include "toolkit.h"
#include "../monitor/monitor.h"
#include "../../include/heartos_syscall.h"
#include "../../include/heartos_keyboard.h"
#include "../../include/heartos_mouse.h"

enum
{
    COLOR_BG = 0x0A080B,
    COLOR_PANEL = 0x181016,
    COLOR_PANEL_LIGHT = 0x28141D,
    COLOR_RED = 0xFF1744,
    COLOR_CRIMSON = 0xB31235,
    COLOR_PINK = 0xFF8FA3,
    COLOR_TEXT = 0xF8EDF0,
    COLOR_MUTED = 0xB99AA4,
    COLOR_GREEN = 0x00E676,
    FILE_BUFFER_SIZE = HEARTOS_MAX_DIRECTORY_LIST_BYTES,
    FILE_ENTRY_LIMIT = 48,
    PREVIEW_SIZE = 768,
    FILE_ROW_HEIGHT = 24
};

static uint64_t call1(uint64_t number, uint64_t a1)
{
    __asm__ __volatile__("int $0x80"
        : "+a"(number) : "D"(a1)
        : "memory", "cc", "rcx", "rdx", "rsi", "r8", "r9",
          "r10", "r11");
    return number;
}

static uint64_t call2(uint64_t number, uint64_t a1, uint64_t a2)
{
    __asm__ __volatile__("int $0x80"
        : "+a"(number) : "D"(a1), "S"(a2)
        : "memory", "cc", "rcx", "rdx", "r8", "r9", "r10", "r11");
    return number;
}

static uint64_t call3(uint64_t number, uint64_t a1, uint64_t a2,
                      uint64_t a3)
{
    __asm__ __volatile__("int $0x80"
        : "+a"(number) : "D"(a1), "S"(a2), "d"(a3)
        : "memory", "cc", "rcx", "r8", "r9", "r10", "r11");
    return number;
}

static int same_text(const char* a, const char* b)
{
    size_t index = 0;
    while (a[index] && b[index] && a[index] == b[index])
        ++index;
    return a[index] == b[index];
}

static size_t text_length(const char* text)
{
    size_t length = 0;
    while (text[length])
        ++length;
    return length;
}

static void copy_text(char* destination, const char* source, size_t capacity)
{
    if (capacity == 0)
        return;
    size_t index = 0;
    while (index + 1 < capacity && source[index])
    {
        destination[index] = source[index];
        ++index;
    }
    destination[index] = '\0';
}

static void text(uint32_t x, uint32_t y, const char* value, uint32_t color)
{
    (void)HeartGui_draw_text(x, y, value, color);
}

static void rect(uint32_t x, uint32_t y, uint32_t width, uint32_t height,
                 uint32_t color)
{
    (void)HeartGui_fill_rect(x, y, width, height, color);
}

static void draw_drag_outline(uint32_t x, uint32_t y, uint32_t width,
                              uint32_t height, uint32_t color)
{
    rect(x, y, width, 2, color);
    rect(x, y + height - 2, width, 2, color);
    rect(x, y, 2, height, color);
    rect(x + width - 2, y, 2, height, color);
}

static void draw_shell_frame(const HeartGuiDisplayInfo* display,
                             const char* page_name)
{
    HeartGui_clear(COLOR_BG);
    rect(0, 0, display->width, 42, COLOR_PANEL);
    rect(0, 40, display->width, 2, COLOR_RED);
    text(22, 14, "HEARTOS", COLOR_TEXT);
    text(112, 14, page_name, COLOR_PINK);
    HeartOSTelemetrySnapshot snapshot = {0};
    const char* state_name = "UNKNOWN";
    uint32_t state_color = COLOR_MUTED;
    if (HeartGui_get_telemetry(&snapshot) == 0 &&
        snapshot.version == HEARTOS_TELEMETRY_VERSION &&
        snapshot.size == sizeof(snapshot))
    {
        if (snapshot.system_state == HEARTOS_STATE_NORMAL)
        {
            state_name = "NORMAL";
            state_color = COLOR_GREEN;
        }
        else if (snapshot.system_state == HEARTOS_STATE_ALERT)
        {
            state_name = "ALERT";
            state_color = COLOR_PINK;
        }
        else if (snapshot.system_state == HEARTOS_STATE_PROTECT)
        {
            state_name = "PROTECT";
            state_color = COLOR_RED;
        }
        else if (snapshot.system_state == HEARTOS_STATE_RECOVERY)
        {
            state_name = "RECOVERY";
            state_color = COLOR_PINK;
        }
    }
    text(display->width - 166, 14, state_name, state_color);

    rect(0, display->height - 54, display->width, 54, COLOR_PANEL);
    rect(0, display->height - 56, display->width, 2, COLOR_CRIMSON);
    text(24, display->height - 34,
         "HEARTOS DESKTOP  |  ESC: RETURN TO SHELL", COLOR_MUTED);
}

static void draw_app_tile(uint32_t x, uint32_t y, const char* icon,
                          const char* label, int selected)
{
    if (selected)
        rect(x - 12, y - 10, 108, 96, COLOR_PANEL_LIGHT);
    rect(x, y, 64, 54, selected ? COLOR_CRIMSON : COLOR_PANEL);
    rect(x, y, 64, 2, COLOR_RED);
    text(x + 22, y + 15, icon, COLOR_PINK);
    text(x - 6, y + 65, label, COLOR_TEXT);
}

static void draw_desktop(const HeartGuiDisplayInfo* display, int selection)
{
    draw_shell_frame(display, "DESKTOP");
    text(44, 70, "WELCOME TO HEARTOS", COLOR_TEXT);
    text(44, 98, "Choose an app. Your files remain in the VFS.", COLOR_MUTED);
    draw_app_tile(72, 158, "[F]", "FILES", selection == 0);
    draw_app_tile(72, 280, "[H]", "HEART MONITOR", selection == 1);

    rect(36, display->height - 116, display->width - 72, 42, COLOR_PANEL);
    rect(36, display->height - 116, 4, 42, COLOR_RED);
    text(56, display->height - 102, "HEARTOS", COLOR_PINK);
    text(184, display->height - 102, "FILES", COLOR_TEXT);
    text(270, display->height - 102, "MONITOR", COLOR_TEXT);
    text(display->width - 180, display->height - 102,
         "FILES: VFS", COLOR_GREEN);
}

typedef struct
{
    char directory_buffer[FILE_BUFFER_SIZE];
    char* directory_entries[FILE_ENTRY_LIMIT];
    size_t directory_entry_count;
    char preview_buffer[PREVIEW_SIZE + 1];
    size_t preview_length;
} BrowserState;

typedef struct
{
    uint32_t x;
    uint32_t y;
    uint32_t width;
    uint32_t height;
    uint32_t drag_x;
    uint32_t drag_y;
    uint32_t move_x;
    uint32_t move_y;
    int dragging;
    int drag_outline_visible;
    int visible;
} BrowserWindow;

static int load_directory(BrowserState* state, const char* path)
{
    for (size_t index = 0; index < sizeof(state->directory_buffer); ++index)
        state->directory_buffer[index] = '\0';
    const uint64_t result = call3(HEARTOS_SYSCALL_LIST_DIRECTORY,
        (uint64_t)(uintptr_t)path,
        (uint64_t)(uintptr_t)state->directory_buffer,
        sizeof(state->directory_buffer));
    if ((int64_t)result < 0 || result > sizeof(state->directory_buffer))
        return 0;

    state->directory_entry_count = 0;
    size_t offset = 0;
    while (offset < result &&
           state->directory_entry_count < FILE_ENTRY_LIMIT)
    {
        char* entry = state->directory_buffer + offset;
        size_t length = 0;
        while (offset + length < result && entry[length])
            ++length;
        if (length == 0)
            break;
        state->directory_entries[state->directory_entry_count++] = entry;
        offset += length + 1;
    }
    return 1;
}

static int is_directory_name(const char* name)
{
    const size_t length = text_length(name);
    return length > 0 && name[length - 1] == '/';
}

static int open_text_preview(BrowserState* state, const char* path)
{
    state->preview_length = 0;
    state->preview_buffer[0] = '\0';
    const uint64_t descriptor = call2(HEARTOS_SYSCALL_OPEN_FILE,
        (uint64_t)(uintptr_t)path, HEARTOS_FILE_OPEN_READ);
    if ((int64_t)descriptor < 0 || descriptor > UINT32_MAX)
        return 0;

    while (state->preview_length < PREVIEW_SIZE)
    {
        const size_t remaining = PREVIEW_SIZE - state->preview_length;
        const size_t chunk = remaining > 256 ? 256 : remaining;
        const uint64_t read_count = call3(HEARTOS_SYSCALL_READ_FILE,
            descriptor,
            (uint64_t)(uintptr_t)(state->preview_buffer + state->preview_length),
            chunk);
        if ((int64_t)read_count < 0)
        {
            (void)call1(HEARTOS_SYSCALL_CLOSE_FILE, descriptor);
            return 0;
        }
        if (read_count == 0)
            break;
        state->preview_length += (size_t)read_count;
    }
    (void)call1(HEARTOS_SYSCALL_CLOSE_FILE, descriptor);

    for (size_t index = 0; index < state->preview_length; ++index)
    {
        const unsigned char character =
            (unsigned char)state->preview_buffer[index];
        if (character == '\r')
            state->preview_buffer[index] = ' ';
        else if (character == '\n' || character == '\t')
            state->preview_buffer[index] = ' ';
        else if (character < 0x20 || character > 0x7E)
            state->preview_buffer[index] = '.';
    }
    state->preview_buffer[state->preview_length] = '\0';
    return 1;
}

static void draw_file_browser(const BrowserState* state,
                              const BrowserWindow* window,
                              const char* path, int selected,
                              size_t first_entry,
                              int preview_open)
{
    const uint32_t x = window->x;
    const uint32_t y = window->y;
    const uint32_t width = window->width;
    const uint32_t height = window->height;
    rect(x + 5, y + 7, width, height, COLOR_BG);
    rect(x, y, width, height, COLOR_RED);
    rect(x + 2, y + 2, width - 4, height - 4, COLOR_PANEL);
    rect(x + 2, y + 2, width - 4, 36, COLOR_PANEL_LIGHT);
    text(x + 16, y + 13, "HEARTOS FILE MANAGER", COLOR_TEXT);
    text(x + width - 69, y + 13, "_", COLOR_MUTED);
    rect(x + width - 42, y + 7, 30, 26, COLOR_CRIMSON);
    text(x + width - 34, y + 13, "X", COLOR_TEXT);

    rect(x + 2, y + 40, width - 4, 38, COLOR_BG);
    text(x + 16, y + 52, "PATH", COLOR_MUTED);
    text(x + 70, y + 52, path, COLOR_TEXT);
    text(x + width - 154, y + 52, "VFS  |  READ", COLOR_GREEN);

    const uint32_t body_top = y + 88;
    const uint32_t body_height = height - 132;
    rect(x + 12, body_top, 164, body_height, COLOR_BG);
    text(x + 25, body_top + 16, "PLACES", COLOR_PINK);
    text(x + 25, body_top + 48, "/  ROOT", COLOR_TEXT);
    text(x + 25, body_top + 80, "VFS CONTENTS", COLOR_MUTED);
    text(x + 25, body_top + 108, "READ ONLY VIEW", COLOR_MUTED);

    const uint32_t list_x = x + 194;
    const uint32_t list_width = width - 218;
    text(list_x, body_top + 8, "NAME", COLOR_PINK);
    text(list_x + list_width - 106, body_top + 8, "TYPE", COLOR_PINK);
    const uint32_t available_rows = height > 228 ? height - 228 : 0;
    const uint32_t max_rows = available_rows / FILE_ROW_HEIGHT;
    for (size_t row = 0; row < max_rows; ++row)
    {
        const size_t index = first_entry + row;
        if (index >= state->directory_entry_count)
            break;
        const uint32_t row_y = body_top + 32 +
                               (uint32_t)row * FILE_ROW_HEIGHT;
        if ((int)index == selected)
            rect(list_x - 10, row_y - 2, list_width, FILE_ROW_HEIGHT,
                 COLOR_CRIMSON);
        text(list_x, row_y, state->directory_entries[index], COLOR_TEXT);
        text(list_x + list_width - 106, row_y,
             is_directory_name(state->directory_entries[index])
                 ? "FOLDER" : "FILE",
             COLOR_MUTED);
    }
    if (state->directory_entry_count == 0)
        text(list_x, body_top + 40, "This directory is empty.", COLOR_MUTED);

    if (preview_open)
    {
        const uint32_t preview_y = y + height - 108;
        rect(list_x - 10, preview_y, list_width, 70, COLOR_BG);
        rect(list_x - 10, preview_y, list_width, 2, COLOR_CRIMSON);
        text(list_x, preview_y + 8, "TEXT PREVIEW", COLOR_PINK);
        char line_buffer[81];
        size_t source = 0;
        size_t line_number = 0;
        while (source < state->preview_length && line_number < 3)
        {
            size_t column = 0;
            while (source < state->preview_length &&
                   state->preview_buffer[source] == ' ')
                ++source;
            while (source < state->preview_length &&
                   state->preview_buffer[source] != ' ' &&
                   column + 1 < sizeof(line_buffer))
                line_buffer[column++] = state->preview_buffer[source++];
            line_buffer[column] = '\0';
            text(list_x, preview_y + 28 + (uint32_t)line_number * 16,
                 line_buffer, COLOR_TEXT);
            ++line_number;
        }
    }

    text(x + 16, y + height - 26,
         "ENTER OPEN  UP/DOWN SELECT  BACKSPACE PARENT  ESC DESKTOP",
         COLOR_MUTED);
}

static int build_child_path(char* destination, size_t capacity,
                            const char* parent, const char* child)
{
    size_t used = text_length(parent);
    const size_t child_length = text_length(child);
    if (used + child_length + 2 > capacity)
        return 0;
    copy_text(destination, parent, capacity);
    if (used > 1 && destination[used - 1] == '/')
        --used;
    if (used == 1 && destination[0] == '/')
        used = 0;
    destination[used++] = '/';
    for (size_t index = 0; index < child_length; ++index)
    {
        if (child[index] == '/')
            break;
        destination[used++] = child[index];
    }
    destination[used] = '\0';
    return used <= HEARTOS_MAX_FILE_PATH_LENGTH;
}

static void parent_path(char* path)
{
    size_t length = text_length(path);
    while (length > 1 && path[length - 1] == '/')
        path[--length] = '\0';
    while (length > 1 && path[length - 1] != '/')
        path[--length] = '\0';
    if (length > 1)
        path[length - 1] = '\0';
    if (path[0] == '\0')
        copy_text(path, "/", HEARTOS_MAX_FILE_PATH_LENGTH + 1);
}

static int open_selected(BrowserState* state, char* path, size_t selected)
{
    if (selected >= state->directory_entry_count)
        return 0;
    char child[HEARTOS_MAX_FILE_PATH_LENGTH + 1];
    if (!build_child_path(child, sizeof(child), path,
                          state->directory_entries[selected]))
        return 0;
    if (is_directory_name(state->directory_entries[selected]))
    {
        size_t length = text_length(child);
        if (length > 1 && child[length - 1] == '/')
            child[length - 1] = '\0';
        copy_text(path, child, HEARTOS_MAX_FILE_PATH_LENGTH + 1);
        return 1;
    }
    const size_t length = text_length(child);
    if (length < 4 || child[length - 4] != '.' ||
        !((child[length - 3] == 'T' || child[length - 3] == 't') &&
          (child[length - 2] == 'X' || child[length - 2] == 'x') &&
          (child[length - 1] == 'T' || child[length - 1] == 't')))
    {
        state->preview_length = 0;
        copy_text(state->preview_buffer, "Preview supports text files only.",
                  sizeof(state->preview_buffer));
        state->preview_length = text_length(state->preview_buffer);
        return 2;
    }
    if (!open_text_preview(state, child))
    {
        state->preview_length = 0;
        copy_text(state->preview_buffer, "File could not be opened.",
                  sizeof(state->preview_buffer));
        state->preview_length = text_length(state->preview_buffer);
    }
    return 2;
}

static void draw_monitor_window(const BrowserWindow* window, uint32_t tab)
{
    const uint32_t x = window->x;
    const uint32_t y = window->y;
    const uint32_t w = window->width;
    const uint32_t h = window->height;
    rect(x + 5, y + 7, w, h, COLOR_BG);
    rect(x, y, w, h, COLOR_PINK);
    rect(x + 2, y + 2, w - 4, h - 4, COLOR_PANEL);
    rect(x + 2, y + 2, w - 4, 36, COLOR_PANEL_LIGHT);
    text(x + 16, y + 13, "HEARTOS MONITOR", COLOR_TEXT);
    text(x + w - 68, y + 13, "_", COLOR_MUTED);
    rect(x + w - 42, y + 7, 30, 26, COLOR_CRIMSON);
    text(x + w - 34, y + 13, "X", COLOR_TEXT);
    heart_monitor_draw_in_window(x + 2, y + 38, w - 4, h - 64, tab);
}

static int monitor_tab_from_point(uint32_t x, uint32_t y)
{
    if (x >= 118)
        return -1;
    if (y >= 98 && y < 170) return 0;
    if (y >= 178 && y < 236) return 1;
    if (y >= 242 && y < 300) return 2;
    if (y >= 306 && y < 364) return 3;
    if (y >= 370 && y < 428) return 4;
    return -1;
}

static int monitor_supports_desktop_window(const HeartGuiDisplayInfo* display)
{
    /* Leave the full 1024px monitor content width after window framing. */
    return display->width >= 1268 && display->height >= 700;
}

static void run_file_browser(const HeartGuiDisplayInfo* display,
                             uint32_t* pointer_x, uint32_t* pointer_y,
                             uint32_t* pointer_buttons,
                             int start_monitor)
{
    BrowserState state = {0};
    BrowserWindow window = {0};
    BrowserWindow monitor_window = {0};
    window.width = display->width > 1000
        ? display->width - 320 : display->width - 180;
    window.height = display->height - 170;
    window.x = (display->width - window.width) / 2;
    window.y = 52;
    window.visible = !start_monitor;
    monitor_window.width = display->width - 240;
    monitor_window.height = display->height - 180;
    monitor_window.x = display->width - monitor_window.width - 24;
    monitor_window.y = 96;
    monitor_window.visible = start_monitor;
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1] = "/";
    int selected = 0;
    int desktop_selection = start_monitor ? 1 : 0;
    uint32_t monitor_tab = 0;
    size_t first_visible = 0;
    int preview_open = 0;
    int focus = start_monitor ? 2 : 1;
    uint64_t last_monitor_refresh = HeartGui_get_ticks();
    if (!load_directory(&state, path))
        return;
    if (start_monitor && !monitor_supports_desktop_window(display))
    {
        heart_monitor_run();
        return;
    }

    int redraw = 1;
    for (;;)
    {
        if (redraw)
        {
            const size_t visible_rows = window.height > 228
                ? (window.height - 228) / FILE_ROW_HEIGHT : 1;
            if ((size_t)selected < first_visible)
                first_visible = (size_t)selected;
            else if ((size_t)selected >= first_visible + visible_rows)
                first_visible = (size_t)selected - visible_rows + 1;
            draw_desktop(display, desktop_selection);
            if (monitor_window.visible && focus != 2)
                draw_monitor_window(&monitor_window, monitor_tab);
            if (window.visible)
                draw_file_browser(&state, &window, path, selected, first_visible,
                                  preview_open);
            if (monitor_window.visible && focus == 2)
                draw_monitor_window(&monitor_window, monitor_tab);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                       *pointer_buttons);
            redraw = 0;
        }
        const uint16_t key = HeartGui_wait_key_or_tick();
        if (monitor_window.visible &&
            HeartGui_get_ticks() - last_monitor_refresh >= 100)
        {
            last_monitor_refresh = HeartGui_get_ticks();
            redraw = 1;
        }
        if (key == HEARTOS_KEY_ESCAPE)
        {
            if (focus != 0)
            {
                focus = 0;
                redraw = 1;
            }
            else
                return;
        }
        if (focus == 1 && window.visible && key == HEARTOS_KEY_UP)
        {
            if (selected > 0)
            {
                --selected;
                redraw = 1;
            }
        }
        else if (focus == 1 && window.visible && key == HEARTOS_KEY_DOWN)
        {
            if (selected + 1 < (int)state.directory_entry_count)
            {
                ++selected;
                redraw = 1;
            }
        }
        else if (focus == 1 && window.visible &&
                 (key == '\r' || key == '\n'))
        {
            const int action = open_selected(&state, path, (size_t)selected);
            if (action == 1)
            {
                selected = 0;
                first_visible = 0;
                preview_open = 0;
                if (!load_directory(&state, path))
                {
                    copy_text(path, "/", sizeof(path));
                    (void)load_directory(&state, path);
                }
                redraw = 1;
            }
            else if (action == 2)
            {
                preview_open = 1;
                redraw = 1;
            }
        }
        else if (focus == 1 && window.visible && key == '\b')
        {
            if (!same_text(path, "/"))
            {
                parent_path(path);
                selected = 0;
                first_visible = 0;
                preview_open = 0;
                (void)load_directory(&state, path);
                redraw = 1;
            }
        }
        else if (focus == 0 &&
                 (key == HEARTOS_KEY_UP || key == HEARTOS_KEY_DOWN))
        {
            desktop_selection = (desktop_selection + 1) % 2;
            redraw = 1;
        }
        else if (focus == 0 && (key == '\r' || key == '\n'))
        {
            if (desktop_selection == 0)
            {
                window.visible = 1;
                focus = 1;
            }
            else
            {
                if (monitor_supports_desktop_window(display))
                {
                    monitor_window.visible = 1;
                    focus = 2;
                }
                else
                {
                    heart_monitor_run();
                    focus = 0;
                }
            }
            redraw = 1;
        }
        else if (focus == 2 && monitor_window.visible &&
                 (key == HEARTOS_KEY_UP || key == HEARTOS_KEY_LEFT ||
                  key == HEARTOS_KEY_DOWN || key == HEARTOS_KEY_RIGHT))
        {
            monitor_tab = (monitor_tab +
                ((key == HEARTOS_KEY_UP || key == HEARTOS_KEY_LEFT) ? 4 : 1)) % 5;
            redraw = 1;
        }
        else if (key == '\t')
        {
            if (focus == 0)
                focus = window.visible ? 1 : monitor_window.visible ? 2 : 0;
            else if (focus == 1)
                focus = monitor_window.visible ? 2 : 0;
            else
                focus = window.visible ? 1 : 0;
            redraw = 1;
        }

        uint64_t event = HeartGui_read_mouse_event();
        while (event & HEARTOS_MOUSE_EVENT_VALID)
        {
            int64_t x = (int64_t)*pointer_x + HEARTOS_MOUSE_EVENT_DX(event);
            int64_t y = (int64_t)*pointer_y - HEARTOS_MOUSE_EVENT_DY(event);
            if (x < 0) x = 0;
            if (y < 0) y = 0;
            if (x >= display->width) x = display->width - 1;
            if (y >= display->height) y = display->height - 1;
            *pointer_x = (uint32_t)x;
            *pointer_y = (uint32_t)y;
            const uint32_t buttons =
                (uint32_t)HEARTOS_MOUSE_EVENT_BUTTONS(event);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y, buttons);
            const int left_down =
                (buttons & HEARTOS_MOUSE_BUTTON_LEFT) != 0;
            const int left_was_down =
                (*pointer_buttons & HEARTOS_MOUSE_BUTTON_LEFT) != 0;
            BrowserWindow* dragging_window = window.dragging ? &window
                : monitor_window.dragging ? &monitor_window : NULL;
            if (dragging_window && left_down)
            {
                int64_t next_x = (int64_t)*pointer_x -
                                 dragging_window->drag_x;
                int64_t next_y = (int64_t)*pointer_y -
                                 dragging_window->drag_y;
                const int64_t max_x = display->width - dragging_window->width;
                const int64_t max_y = display->height - 56 -
                                      dragging_window->height;
                if (next_x < 0) next_x = 0;
                if (next_x > max_x) next_x = max_x;
                if (next_y < 44) next_y = 44;
                if (next_y > max_y) next_y = max_y;
                if ((uint32_t)next_x != dragging_window->move_x ||
                    (uint32_t)next_y != dragging_window->move_y)
                {
                    if (dragging_window->drag_outline_visible)
                        draw_drag_outline(dragging_window->move_x,
                            dragging_window->move_y, dragging_window->width,
                            dragging_window->height, COLOR_BG);
                    dragging_window->move_x = (uint32_t)next_x;
                    dragging_window->move_y = (uint32_t)next_y;
                    draw_drag_outline(dragging_window->move_x,
                        dragging_window->move_y, dragging_window->width,
                        dragging_window->height, COLOR_PINK);
                    dragging_window->drag_outline_visible = 1;
                }
            }
            else if (!left_down)
            {
                if (window.dragging || monitor_window.dragging)
                {
                    BrowserWindow* moved_window = window.dragging
                        ? &window : &monitor_window;
                    if (moved_window->x != moved_window->move_x ||
                        moved_window->y != moved_window->move_y)
                    {
                        moved_window->x = moved_window->move_x;
                        moved_window->y = moved_window->move_y;
                    }
                    moved_window->drag_outline_visible = 0;
                    redraw = 1;
                }
                window.dragging = 0;
                monitor_window.dragging = 0;
            }

            if (left_down && !left_was_down)
            {
                int in_monitor = monitor_window.visible &&
                    *pointer_x >= monitor_window.x &&
                    *pointer_x < monitor_window.x + monitor_window.width &&
                    *pointer_y >= monitor_window.y &&
                    *pointer_y < monitor_window.y + monitor_window.height;
                int in_window = window.visible && *pointer_x >= window.x &&
                    *pointer_x < window.x + window.width &&
                    *pointer_y >= window.y &&
                    *pointer_y < window.y + window.height;
                if (focus == 2 && in_monitor)
                    in_window = 0;
                else if (focus == 1 && in_window)
                    in_monitor = 0;
                if (in_monitor && *pointer_y < monitor_window.y + 36)
                {
                    focus = 2;
                    redraw = 1;
                    const uint32_t relative_x = *pointer_x - monitor_window.x;
                    if (relative_x >= monitor_window.width - 42 ||
                        relative_x >= monitor_window.width - 78)
                    {
                        monitor_window.visible = 0;
                        focus = 0;
                    }
                    else
                    {
                        monitor_window.dragging = 1;
                        monitor_window.drag_x = *pointer_x - monitor_window.x;
                        monitor_window.drag_y = *pointer_y - monitor_window.y;
                        monitor_window.move_x = monitor_window.x;
                        monitor_window.move_y = monitor_window.y;
                        monitor_window.drag_outline_visible = 1;
                        draw_drag_outline(monitor_window.x, monitor_window.y,
                            monitor_window.width, monitor_window.height,
                            COLOR_PINK);
                    }
                }
                else if (in_window && *pointer_y < window.y + 36)
                {
                    focus = 1;
                    redraw = 1;
                    const uint32_t relative_x = *pointer_x - window.x;
                    if (relative_x >= window.width - 42)
                    {
                        window.visible = 0;
                        focus = 0;
                        redraw = 1;
                    }
                    if (relative_x >= window.width - 78)
                    {
                        window.visible = 0;
                        focus = 0;
                        redraw = 1;
                    }
                    if (window.visible)
                    {
                        window.dragging = 1;
                        window.drag_x = *pointer_x - window.x;
                        window.drag_y = *pointer_y - window.y;
                        window.move_x = window.x;
                        window.move_y = window.y;
                        window.drag_outline_visible = 1;
                        draw_drag_outline(window.x, window.y, window.width,
                                          window.height, COLOR_PINK);
                    }
                }
                else if (in_window)
                {
                    focus = 1;
                    redraw = 1;
                    const uint32_t list_x = window.x + 194;
                    const uint32_t list_top = window.y + 120;
                    if (*pointer_x >= list_x && *pointer_y >= list_top &&
                        *pointer_y < window.y + window.height - 112)
                    {
                        const uint32_t row = (*pointer_y - list_top) /
                                             FILE_ROW_HEIGHT;
                        const size_t entry_index = first_visible + row;
                        const size_t visible_rows = window.height > 228
                            ? (window.height - 228) / FILE_ROW_HEIGHT : 1;
                        if (row < visible_rows &&
                            entry_index < state.directory_entry_count)
                        {
                            selected = (int)entry_index;
                            const int action = open_selected(&state, path,
                                                             entry_index);
                            if (action == 1)
                            {
                                selected = 0;
                                first_visible = 0;
                                preview_open = 0;
                                if (!load_directory(&state, path))
                                {
                                    copy_text(path, "/", sizeof(path));
                                    (void)load_directory(&state, path);
                                }
                                redraw = 1;
                            }
                            else if (action == 2)
                            {
                                preview_open = 1;
                                redraw = 1;
                            }
                        }
                    }
                    else if (*pointer_x < window.x + 176 &&
                             *pointer_y > window.y + 120 &&
                             !same_text(path, "/"))
                    {
                        parent_path(path);
                        selected = 0;
                        first_visible = 0;
                        preview_open = 0;
                        (void)load_directory(&state, path);
                        redraw = 1;
                    }
                }
                else if (in_monitor)
                {
                    focus = 2;
                    const int clicked_tab = monitor_tab_from_point(
                        *pointer_x - (monitor_window.x + 2),
                        *pointer_y - (monitor_window.y + 38));
                    if (clicked_tab >= 0)
                        monitor_tab = (uint32_t)clicked_tab;
                    redraw = 1;
                }
                else if (*pointer_y >= 270 && *pointer_y < 378 &&
                         *pointer_x < 220)
                {
                    if (monitor_supports_desktop_window(display))
                    {
                        monitor_window.visible = 1;
                        focus = 2;
                    }
                    else
                    {
                        heart_monitor_run();
                        focus = 0;
                    }
                    redraw = 1;
                }
                else if ((*pointer_y >= 148 && *pointer_y < 250 &&
                          *pointer_x < 210) ||
                         (*pointer_y > display->height - 140 &&
                          *pointer_x < 270))
                {
                    window.visible = 1;
                    focus = 1;
                    redraw = 1;
                }
                else if (*pointer_y > display->height - 140 &&
                         *pointer_x >= 270 && *pointer_x < 390)
                {
                    if (monitor_supports_desktop_window(display))
                    {
                        monitor_window.visible = 1;
                        focus = 2;
                    }
                    else
                    {
                        heart_monitor_run();
                        focus = 0;
                    }
                    redraw = 1;
                }
            }
            *pointer_buttons = buttons;
            event = HeartGui_read_mouse_event();
        }
    }
}

void heart_desktop_run(void)
{
    HeartGuiDisplayInfo display;
    if (!HeartGui_get_display_info(&display) || display.width < 800 ||
        display.height < 600)
        return;

    uint32_t pointer_x = display.width / 2;
    uint32_t pointer_y = display.height / 2;
    uint32_t pointer_buttons = 0;
    int selection = 0;
    int redraw = 1;
    for (;;)
    {
        if (redraw)
        {
            draw_desktop(&display, selection);
            (void)HeartGui_set_pointer(pointer_x, pointer_y, pointer_buttons);
            redraw = 0;
        }
        const uint16_t key = HeartGui_wait_key_or_tick();
        if (key == HEARTOS_KEY_ESCAPE)
            break;
        if (key == HEARTOS_KEY_UP || key == HEARTOS_KEY_DOWN)
        {
            selection = (selection + 1) % 2;
            redraw = 1;
        }
        else if (key == '\r' || key == '\n')
        {
            if (selection == 0)
                run_file_browser(&display, &pointer_x, &pointer_y,
                                 &pointer_buttons, 0);
            else
                run_file_browser(&display, &pointer_x, &pointer_y,
                                 &pointer_buttons, 1);
            redraw = 1;
        }

        uint64_t event = HeartGui_read_mouse_event();
        while (event & HEARTOS_MOUSE_EVENT_VALID)
        {
            int64_t x = (int64_t)pointer_x + HEARTOS_MOUSE_EVENT_DX(event);
            int64_t y = (int64_t)pointer_y - HEARTOS_MOUSE_EVENT_DY(event);
            if (x < 0) x = 0;
            if (y < 0) y = 0;
            if (x >= display.width) x = display.width - 1;
            if (y >= display.height) y = display.height - 1;
            pointer_x = (uint32_t)x;
            pointer_y = (uint32_t)y;
            const uint32_t buttons =
                (uint32_t)HEARTOS_MOUSE_EVENT_BUTTONS(event);
            (void)HeartGui_set_pointer(pointer_x, pointer_y, buttons);
            if ((buttons & HEARTOS_MOUSE_BUTTON_LEFT) &&
                !(pointer_buttons & HEARTOS_MOUSE_BUTTON_LEFT))
            {
                if (pointer_y >= 148 && pointer_y < 250 && pointer_x < 210)
                {
                    selection = 0;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 0);
                    redraw = 1;
                }
                else if (pointer_y >= 270 && pointer_y < 378 && pointer_x < 220)
                {
                    selection = 1;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 1);
                    redraw = 1;
                }
                else if (pointer_y > display.height - 140 && pointer_x < 270)
                {
                    selection = 0;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 0);
                    redraw = 1;
                }
                else if (pointer_y > display.height - 140 && pointer_x < 380)
                {
                    selection = 1;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 1);
                    redraw = 1;
                }
            }
            pointer_buttons = buttons;
            event = HeartGui_read_mouse_event();
        }
    }
    HeartGui_restore_console();
}
