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

static uint64_t call0(uint64_t number)
{
    __asm__ __volatile__("int $0x80"
        : "+a"(number) :
        : "memory", "cc", "rcx", "rdx", "rsi", "rdi",
          "r8", "r9", "r10", "r11");
    return number;
}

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

static uint64_t pair(uint32_t x, uint32_t y)
{
    return (uint64_t)x | ((uint64_t)y << 32);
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

static void draw_file_browser(const HeartGuiDisplayInfo* display,
                              const BrowserState* state,
                              const char* path, int selected,
                              size_t first_entry,
                              int preview_open)
{
    draw_shell_frame(display, "FILE MANAGER");
    rect(34, 60, display->width - 68, display->height - 132, COLOR_PANEL);
    rect(34, 60, display->width - 68, 42, COLOR_PANEL_LIGHT);
    rect(34, 60, 4, display->height - 132, COLOR_RED);
    text(56, 74, "LOCATION", COLOR_MUTED);
    text(154, 74, path, COLOR_TEXT);
    text(display->width - 192, 74, "VFS  |  READ", COLOR_GREEN);

    const uint32_t body_top = 118;
    rect(48, body_top, 204, display->height - 230, COLOR_BG);
    text(66, body_top + 20, "PLACES", COLOR_PINK);
    text(66, body_top + 56, "/  ROOT", COLOR_TEXT);
    text(66, body_top + 88, "FILESYSTEM: /", COLOR_MUTED);
    text(66, body_top + 116, "VIEWER: READ ONLY", COLOR_MUTED);

    const uint32_t list_x = 278;
    const uint32_t list_width = display->width - list_x - 58;
    text(list_x, body_top + 18, "NAME", COLOR_PINK);
    text(list_x + list_width - 106, body_top + 18, "TYPE", COLOR_PINK);
    const uint32_t available_rows = display->height > body_top + 218
        ? display->height - body_top - 218 : 0;
    const uint32_t max_rows = available_rows / FILE_ROW_HEIGHT;
    for (size_t row = 0; row < max_rows; ++row)
    {
        const size_t index = first_entry + row;
        if (index >= state->directory_entry_count)
            break;
        const uint32_t row_y = body_top + 44 +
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
        text(list_x, body_top + 52, "This directory is empty.", COLOR_MUTED);

    if (preview_open)
    {
        rect(270, display->height - 190, display->width - 318, 100,
             COLOR_BG);
        rect(270, display->height - 190, display->width - 318, 2,
             COLOR_CRIMSON);
        text(288, display->height - 170, "TEXT PREVIEW", COLOR_PINK);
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
            text(288, display->height - 146 + (uint32_t)line_number * 18,
                 line_buffer, COLOR_TEXT);
            ++line_number;
        }
    }

    text(56, display->height - 78,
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

static void run_file_browser(const HeartGuiDisplayInfo* display,
                             uint32_t* pointer_x, uint32_t* pointer_y,
                             uint32_t* pointer_buttons)
{
    BrowserState state = {0};
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1] = "/";
    int selected = 0;
    size_t first_visible = 0;
    int preview_open = 0;
    if (!load_directory(&state, path))
        return;

    int redraw = 1;
    for (;;)
    {
        if (redraw)
        {
            const size_t visible_rows = display->height > 336
                ? (display->height - 336) / FILE_ROW_HEIGHT : 1;
            if ((size_t)selected < first_visible)
                first_visible = (size_t)selected;
            else if ((size_t)selected >= first_visible + visible_rows)
                first_visible = (size_t)selected - visible_rows + 1;
            draw_file_browser(display, &state, path, selected, first_visible,
                              preview_open);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                       *pointer_buttons);
            redraw = 0;
        }
        const uint16_t key = HeartGui_wait_key_or_tick();
        if (key == HEARTOS_KEY_ESCAPE)
            return;
        if (key == HEARTOS_KEY_UP)
        {
            if (selected > 0)
            {
                --selected;
                redraw = 1;
            }
        }
        else if (key == HEARTOS_KEY_DOWN)
        {
            if (selected + 1 < (int)state.directory_entry_count)
            {
                ++selected;
                redraw = 1;
            }
        }
        else if (key == '\r' || key == '\n')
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
        else if (key == '\b')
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
            if ((buttons & HEARTOS_MOUSE_BUTTON_LEFT) &&
                !(*pointer_buttons & HEARTOS_MOUSE_BUTTON_LEFT))
            {
                if (*pointer_y > display->height - 100 && *pointer_x < 180)
                    return;
                const uint32_t list_top = 162;
                if (*pointer_x >= 268 && *pointer_y >= list_top)
                {
                    const uint32_t row = (*pointer_y - list_top) /
                                         FILE_ROW_HEIGHT;
                    const size_t entry_index = first_visible + row;
                    const size_t visible_rows = display->height > 336
                        ? (display->height - 336) / FILE_ROW_HEIGHT : 1;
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
                else if (*pointer_x < 260 && *pointer_y > 190 &&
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
                                 &pointer_buttons);
            else
                heart_monitor_run();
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
                                     &pointer_buttons);
                    redraw = 1;
                }
                else if (pointer_y >= 270 && pointer_y < 378 && pointer_x < 220)
                {
                    selection = 1;
                    heart_monitor_run();
                    redraw = 1;
                }
                else if (pointer_y > display.height - 140 && pointer_x < 270)
                {
                    selection = 0;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons);
                    redraw = 1;
                }
                else if (pointer_y > display.height - 140 && pointer_x < 380)
                {
                    selection = 1;
                    heart_monitor_run();
                    redraw = 1;
                }
            }
            pointer_buttons = buttons;
            event = HeartGui_read_mouse_event();
        }
    }
    HeartGui_restore_console();
}
