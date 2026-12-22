#include "desktop.h"

#include <stddef.h>
#include <stdint.h>

#include "toolkit.h"
#include "transition.h"
#include "../monitor/monitor.h"
#include "../../include/heartos_syscall.h"
#include "../../include/heartos_keyboard.h"
#include "../../include/heartos_mouse.h"
#include "../shell/shell_api.h"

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
    FILE_ENTRY_LIMIT = 64,
    PREVIEW_SIZE = 768,
    FILE_ROW_HEIGHT = 24,
    TERMINAL_OUTPUT_CAPACITY = 4096,
    TERMINAL_LINE_CAPACITY = 128,
    TERMINAL_HISTORY_COUNT = 16,
    DOCK_PULSE_DURATION_TICKS = 24,
    DOCK_PULSE_PHASE_TICKS = 3,
    DOCK_PULSE_PHASE_COUNT = 8
};

typedef struct
{
    char output[TERMINAL_OUTPUT_CAPACITY];
    size_t output_length;
    char line[TERMINAL_LINE_CAPACITY];
    size_t length;
    size_t cursor;
    char history[TERMINAL_HISTORY_COUNT][TERMINAL_LINE_CAPACITY];
    size_t history_count;
    size_t history_position;
    size_t scroll_rows;
} TerminalState;

static TerminalState desktop_terminal;
static int desktop_motion_enabled = 1;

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

static void desktop_tile_position(const HeartGuiDisplayInfo* display,
                                 int tile, uint32_t* x, uint32_t* y)
{
    if (display->height >= 740)
    {
        *x = 72;
        *y = 158 + (uint32_t)tile * 122;
    }
    else
    {
        *x = 72 + (uint32_t)(tile % 2) * 180;
        *y = 158 + (uint32_t)(tile / 2) * 150;
    }
}

static int desktop_tile_at(const HeartGuiDisplayInfo* display,
                           uint32_t x, uint32_t y)
{
    for (int tile = 0; tile < 4; ++tile)
    {
        uint32_t tile_x = 0;
        uint32_t tile_y = 0;
        desktop_tile_position(display, tile, &tile_x, &tile_y);
        if (x >= tile_x - 12 && x < tile_x + 148 &&
            y >= tile_y - 10 && y < tile_y + 86)
            return tile;
    }
    return -1;
}

static size_t append_number(char* output, size_t capacity, size_t length,
                            uint32_t number)
{
    char digits[10];
    size_t digit_count = 0;
    do
    {
        digits[digit_count++] = (char)('0' + number % 10);
        number /= 10;
    } while (number != 0 && digit_count < sizeof(digits));
    while (digit_count != 0 && length + 1 < capacity)
        output[length++] = digits[--digit_count];
    return length;
}

static void draw_settings_page(const HeartGuiDisplayInfo* display)
{
    draw_shell_frame(display, "SETTINGS");
    text(44, 70, "HEARTOS SETTINGS", COLOR_TEXT);
    text(44, 98, "Changes apply to this session and reset on reboot.",
         COLOR_MUTED);

    const uint32_t panel_x = 44;
    const uint32_t panel_y = 144;
    const uint32_t panel_width = display->width - 88;
    rect(panel_x, panel_y, panel_width, 184, COLOR_PANEL);
    rect(panel_x, panel_y, 3, 184, COLOR_RED);
    rect(panel_x + 3, panel_y, panel_width - 3, 34, COLOR_PANEL_LIGHT);
    text(panel_x + 20, panel_y + 10, "INTERFACE MOTION", COLOR_TEXT);
    text(panel_x + 24, panel_y + 58, "Dock focus pulse", COLOR_MUTED);
    text(panel_x + 24, panel_y + 94,
         desktop_motion_enabled ? "ENABLED" : "DISABLED",
         desktop_motion_enabled ? COLOR_GREEN : COLOR_PINK);
    rect(panel_x + panel_width - 188, panel_y + 54, 148, 54,
         desktop_motion_enabled ? COLOR_CRIMSON : COLOR_PANEL_LIGHT);
    text(panel_x + panel_width - 164, panel_y + 72,
         desktop_motion_enabled ? "ON" : "OFF", COLOR_TEXT);
    text(panel_x + 24, panel_y + 142,
         "Press ENTER or SPACE to toggle.", COLOR_TEXT);

    text(panel_x, panel_y + 222, "DISPLAY", COLOR_PINK);
    text(panel_x, panel_y + 252, "Resolution", COLOR_MUTED);
    text(panel_x + 170, panel_y + 252, "GOP", COLOR_TEXT);
    char dimensions[32];
    size_t length = append_number(dimensions, sizeof(dimensions), 0,
                                  display->width);
    if (length + 1 < sizeof(dimensions))
        dimensions[length++] = 'x';
    length = append_number(dimensions, sizeof(dimensions), length,
                           display->height);
    dimensions[length] = '\0';
    text(panel_x + 230, panel_y + 252, dimensions, COLOR_TEXT);
    text(panel_x, panel_y + 286, "Text cell", COLOR_MUTED);
    char cell_size[32];
    length = append_number(cell_size, sizeof(cell_size), 0,
                           HEARTOS_GUI_CELL_WIDTH);
    if (length + 1 < sizeof(cell_size))
        cell_size[length++] = 'x';
    length = append_number(cell_size, sizeof(cell_size), length,
                           HEARTOS_GUI_CELL_HEIGHT);
    static const char suffix[] = " pixels";
    for (size_t index = 0; index < sizeof(suffix); ++index)
        if (length + 1 < sizeof(cell_size))
            cell_size[length++] = suffix[index];
    text(panel_x + 170, panel_y + 286, cell_size, COLOR_TEXT);

    rect(0, display->height - 54, display->width, 54, COLOR_PANEL);
    rect(0, display->height - 56, display->width, 2, COLOR_CRIMSON);
    text(24, display->height - 34,
         "SETTINGS  |  ENTER/SPACE: TOGGLE MOTION  |  ESC: BACK",
         COLOR_MUTED);
}

static void run_settings_page(const HeartGuiDisplayInfo* display,
                              uint32_t* pointer_x, uint32_t* pointer_y,
                              uint32_t* pointer_buttons)
{
    int redraw = 1;
    for (;;)
    {
        if (redraw)
        {
            draw_settings_page(display);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                       *pointer_buttons);
            redraw = 0;
        }

        const uint16_t key = HeartGui_wait_key_or_tick();
        if (key == HEARTOS_KEY_ESCAPE)
            return;
        if (key == '\r' || key == '\n' || key == ' ')
        {
            desktop_motion_enabled = !desktop_motion_enabled;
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
            if ((buttons & HEARTOS_MOUSE_BUTTON_LEFT) &&
                !(*pointer_buttons & HEARTOS_MOUSE_BUTTON_LEFT) &&
                *pointer_y >= 198 && *pointer_y < 252 &&
                *pointer_x >= 64 && *pointer_x < display->width - 64)
            {
                desktop_motion_enabled = !desktop_motion_enabled;
                redraw = 1;
            }
            *pointer_buttons = buttons;
            event = HeartGui_read_mouse_event();
        }
    }
}

static void draw_desktop_dock(const HeartGuiDisplayInfo* display, int focus,
                              uint8_t pulse_phase, int pulse_active)
{
    rect(36, display->height - 116, display->width - 72, 42, COLOR_PANEL);
    rect(36, display->height - 116, 4, 42, COLOR_RED);
    text(56, display->height - 102, "HEARTOS", COLOR_PINK);
    text(184, display->height - 102, "FILES", COLOR_TEXT);
    text(270, display->height - 102, "MONITOR", COLOR_TEXT);
    text(370, display->height - 102, "TERMINAL", COLOR_TEXT);
    text(display->width - 180, display->height - 102,
         "FILES: VFS", COLOR_GREEN);

    static const uint8_t pulse_scale[DOCK_PULSE_PHASE_COUNT] =
        {16, 24, 36, 48, 64, 48, 36, 24};
    uint32_t marker_x = 56;
    uint32_t marker_width = 56;
    if (focus == 1)
    {
        marker_x = 184;
        marker_width = 40;
    }
    else if (focus == 2)
    {
        marker_x = 270;
        marker_width = 56;
    }
    else if (focus == 3)
    {
        marker_x = 370;
        marker_width = 64;
    }
    const uint32_t pulse_width = pulse_active
        ? marker_width * pulse_scale[pulse_phase % DOCK_PULSE_PHASE_COUNT] / 64
        : marker_width;
    const uint32_t centered_x = marker_x + (marker_width - pulse_width) / 2;
    rect(centered_x, display->height - 80, pulse_width, 3,
         pulse_active && (pulse_phase & 1) ? COLOR_PINK : COLOR_RED);
}

static void draw_desktop(const HeartGuiDisplayInfo* display, int selection)
{
    draw_shell_frame(display, "DESKTOP");
    text(44, 70, "WELCOME TO HEARTOS", COLOR_TEXT);
    text(44, 98, "Choose an app. Your files remain in the VFS.", COLOR_MUTED);
    static const char* icons[] = {"[F]", "[H]", "[>]", "[S]"};
    static const char* labels[] = {"FILES", "HEART MONITOR", "TERMINAL",
                                   "SETTINGS"};
    for (int tile = 0; tile < 4; ++tile)
    {
        uint32_t x = 0;
        uint32_t y = 0;
        desktop_tile_position(display, tile, &x, &y);
        draw_app_tile(x, y, icons[tile], labels[tile], selection == tile);
    }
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

static void begin_window_transition(WindowTransition* transition,
                                    const BrowserWindow* window, int opening)
{
    window_transition_begin(transition, window->x, window->y, window->width,
                            window->height, opening, HeartGui_get_ticks());
}

/* Draw the current frame's border. The first drawn frame starts the clock. */
static void draw_window_transition(const HeartGuiDisplayInfo* display,
                                   WindowTransition* transition)
{
    if (!transition->active)
        return;
    static const uint32_t opening_colors[WINDOW_TRANSITION_PHASE_COUNT] =
        {COLOR_CRIMSON, COLOR_RED, COLOR_PINK, COLOR_RED, COLOR_PINK,
         COLOR_RED};
    static const uint32_t closing_colors[WINDOW_TRANSITION_PHASE_COUNT] =
        {COLOR_PINK, COLOR_RED, COLOR_PINK, COLOR_RED, COLOR_CRIMSON,
         COLOR_PANEL};
    const uint8_t phase = transition->phase < WINDOW_TRANSITION_PHASE_COUNT
        ? transition->phase : WINDOW_TRANSITION_PHASE_COUNT - 1;
    const uint32_t color = transition->opening ? opening_colors[phase]
                                               : closing_colors[phase];
    WindowTransitionRect rects[WINDOW_TRANSITION_RECT_COUNT];
    const unsigned count = window_transition_outline(
        transition, display->width, display->height, rects);
    for (unsigned index = 0; index < count; ++index)
        rect(rects[index].x, rects[index].y, rects[index].width,
             rects[index].height, color);
    if (!transition->anchored)
        window_transition_anchor(transition, HeartGui_get_ticks());
}

static int next_window_focus(int current, int files_visible,
                             int monitor_visible, int terminal_visible)
{
    const int visible[] = {files_visible, monitor_visible, terminal_visible};
    const int order[] = {1, 2, 3};
    int current_index = -1;
    for (int index = 0; index < 3; ++index)
    {
        if (order[index] == current)
            current_index = index;
    }

    for (int step = 1; step <= 3; ++step)
    {
        const int index = current_index < 0
            ? step - 1 : (current_index + step) % 3;
        if (visible[index])
            return order[index];
    }
    return 0;
}

static void terminal_append(TerminalState* state, const char* value)
{
    for (size_t index = 0; value[index] != '\0'; ++index)
    {
        if (state->output_length + 1 >= sizeof(state->output))
        {
            size_t remove = state->output_length / 2;
            while (remove < state->output_length &&
                   state->output[remove] != '\n')
                ++remove;
            if (remove < state->output_length)
                ++remove;
            else
                remove = state->output_length;
            size_t remaining = state->output_length - remove;
            for (size_t move = 0; move < remaining; ++move)
                state->output[move] = state->output[remove + move];
            state->output_length = remaining;
            state->output[state->output_length] = '\0';
        }
        state->output[state->output_length++] = value[index];
        state->output[state->output_length] = '\0';
    }
}

static void terminal_initialize_if_empty(TerminalState* state)
{
    if (state->output_length == 0)
        terminal_append(state,
            "HeartOS desktop terminal\r\nType help to see available commands.\r\n");
}

static void terminal_store_history(TerminalState* state)
{
    if (state->length == 0 || state->length >= TERMINAL_LINE_CAPACITY ||
        (state->history_count != 0 &&
         same_text(state->history[state->history_count - 1], state->line)))
        return;
    if (state->history_count == TERMINAL_HISTORY_COUNT)
    {
        for (size_t entry = 1; entry < TERMINAL_HISTORY_COUNT; ++entry)
            copy_text(state->history[entry - 1], state->history[entry],
                      TERMINAL_LINE_CAPACITY);
        --state->history_count;
    }
    copy_text(state->history[state->history_count++], state->line,
              TERMINAL_LINE_CAPACITY);
}

static void terminal_submit(TerminalState* state)
{
    state->line[state->length] = '\0';
    terminal_store_history(state);
    state->scroll_rows = 0;

    char prompt[HEARTOS_MAX_FILE_PATH_LENGTH + 32];
    (void)heart_shell_gui_prompt(prompt, sizeof(prompt));
    terminal_append(state, prompt);
    terminal_append(state, state->line);
    terminal_append(state, "\r\n");

    char result[2048];
    const size_t result_length = heart_shell_gui_execute(
        state->line, result, sizeof(result));
    result[result_length < sizeof(result) ? result_length : sizeof(result) - 1]
        = '\0';
    terminal_append(state, result);
    if (result_length != 0 && result[result_length - 1] != '\n')
        terminal_append(state, "\r\n");

    state->length = 0;
    state->cursor = 0;
    state->line[0] = '\0';
    state->history_position = state->history_count;
}

static uint32_t terminal_visible_rows(const BrowserWindow* window)
{
    const uint32_t content_height = window->height - 42;
    const uint32_t output_y = 14;
    const uint32_t input_y = content_height > 30
        ? content_height - 26 : 4;
    const uint32_t rows = input_y > output_y
        ? (input_y - output_y) / 18 : 1;
    return rows == 0 ? 1 : rows;
}

static uint32_t terminal_columns(const BrowserWindow* window)
{
    const uint32_t content_width = window->width - 6;
    uint32_t columns = (content_width - 24) / HEARTOS_GUI_CELL_WIDTH;
    if (columns > 144) columns = 144;
    return columns == 0 ? 1 : columns;
}

static uint32_t terminal_output_rows(const TerminalState* state,
                                     const BrowserWindow* window)
{
    const uint32_t max_columns = terminal_columns(window);
    uint32_t rows = 1;
    uint32_t column = 0;
    for (size_t index = 0; index < state->output_length; ++index)
    {
        const char character = state->output[index];
        if (character == '\n' ||
            (character != '\r' && ++column >= max_columns))
        {
            ++rows;
            column = 0;
        }
    }
    return rows;
}

static int terminal_handle_key(TerminalState* state,
                               const BrowserWindow* window, uint16_t key)
{
    const uint32_t page_rows = terminal_visible_rows(window);
    const uint32_t output_rows = terminal_output_rows(state, window);
    const uint32_t max_scroll = output_rows > page_rows
        ? output_rows - page_rows : 0;
    if (key == HEARTOS_KEY_PAGE_UP)
    {
        state->scroll_rows = state->scroll_rows + page_rows > max_scroll
            ? max_scroll : state->scroll_rows + page_rows;
        return 1;
    }
    if (key == HEARTOS_KEY_PAGE_DOWN)
    {
        state->scroll_rows = state->scroll_rows > page_rows
            ? state->scroll_rows - page_rows : 0;
        return 1;
    }

    if (key == '\r' || key == '\n')
    {
        terminal_submit(state);
        return 1;
    }
    if (key == HEARTOS_KEY_LEFT)
    {
        if (state->cursor != 0) --state->cursor;
        return 1;
    }
    if (key == HEARTOS_KEY_RIGHT)
    {
        if (state->cursor < state->length) ++state->cursor;
        return 1;
    }
    if (key == HEARTOS_KEY_UP || key == HEARTOS_KEY_DOWN)
    {
        if (state->history_count == 0)
            return 0;
        if (key == HEARTOS_KEY_UP)
        {
            if (state->history_position == 0 ||
                state->history_position >= state->history_count)
                state->history_position = state->history_count - 1;
            else
                --state->history_position;
        }
        else if (state->history_position < state->history_count)
            ++state->history_position;
        if (state->history_position == state->history_count)
        {
            state->length = 0;
            state->line[0] = '\0';
        }
        else
        {
            copy_text(state->line,
                      state->history[state->history_position],
                      sizeof(state->line));
            state->length = text_length(state->line);
        }
        state->cursor = state->length;
        state->scroll_rows = 0;
        return 1;
    }
    if (key == '\b')
    {
        if (state->cursor != 0)
        {
            for (size_t index = state->cursor; index < state->length; ++index)
                state->line[index - 1] = state->line[index];
            --state->cursor;
            --state->length;
            state->line[state->length] = '\0';
            state->scroll_rows = 0;
            return 1;
        }
        return 0;
    }
    if (key >= 0x20 && key <= 0x7E &&
        state->length + 1 < sizeof(state->line))
    {
        for (size_t index = state->length; index > state->cursor; --index)
            state->line[index] = state->line[index - 1];
        state->line[state->cursor++] = (char)key;
        ++state->length;
        state->line[state->length] = '\0';
        state->scroll_rows = 0;
        return 1;
    }
    return 0;
}

static void draw_terminal_window(const TerminalState* state,
                                const BrowserWindow* window, int focused)
{
    const uint32_t x = window->x;
    const uint32_t y = window->y;
    const uint32_t w = window->width;
    const uint32_t h = window->height;
    rect(x, y, w, h, focused ? COLOR_RED : COLOR_MUTED);
    rect(x + 2, y + 2, w - 4, h - 4, COLOR_PANEL);
    rect(x + 2, y + 2, w - 4, 34, COLOR_PANEL_LIGHT);
    text(x + 14, y + 12, "HEARTOS TERMINAL", COLOR_TEXT);
    text(x + w - 78, y + 12, "_", COLOR_MUTED);
    rect(x + w - 42, y + 7, 30, 26, COLOR_CRIMSON);
    text(x + w - 34, y + 13, "X", COLOR_TEXT);

    const uint32_t content_height = h - 42;
    const uint32_t content_width = w - 6;
    if (!HeartGui_set_viewport(x + 3, y + 38,
                               content_width, content_height))
        return;
    rect(0, 0, content_width, content_height, COLOR_BG);

    const uint32_t output_x = 12;
    const uint32_t output_y = 14;
    const uint32_t line_height = HEARTOS_GUI_CELL_HEIGHT + 2;
    const uint32_t input_y = content_height > 30
        ? content_height - 26 : 4;
    const uint32_t max_rows = terminal_visible_rows(window);
    const uint32_t max_columns = terminal_columns(window);
    const uint32_t output_rows = terminal_output_rows(state, window);
    const uint32_t skipped_rows = output_rows > max_rows + state->scroll_rows
        ? output_rows - max_rows - (uint32_t)state->scroll_rows : 0;

    size_t first = 0;
    uint32_t completed_rows = 0;
    uint32_t column = 0;
    for (size_t index = 0; index < state->output_length; ++index)
    {
        const char character = state->output[index];
        if (character == '\n' ||
            (character != '\r' && ++column >= max_columns))
        {
            ++completed_rows;
            column = 0;
            if (completed_rows <= skipped_rows)
                first = index + 1;
        }
    }

    uint32_t row = 0;
    char line[145];
    size_t line_length = 0;
    column = 0;
    for (size_t index = first; index < state->output_length; ++index)
    {
        const char character = state->output[index];
        if (character == '\r')
            continue;
        if (character == '\n' || column >= max_columns)
        {
            line[line_length] = '\0';
            if (row < max_rows)
                text(output_x, output_y + row * line_height, line, COLOR_TEXT);
            ++row;
            line_length = 0;
            column = 0;
            if (character == '\n')
                continue;
        }
        if (line_length + 1 < sizeof(line))
            line[line_length++] = character;
        ++column;
    }
    if (row < max_rows)
    {
        line[line_length] = '\0';
        text(output_x, output_y + row * line_height, line, COLOR_TEXT);
    }

    char prompt[HEARTOS_MAX_FILE_PATH_LENGTH + 32];
    const size_t prompt_length = heart_shell_gui_prompt(prompt, sizeof(prompt));
    rect(0, input_y - 8, content_width, 1, COLOR_RED);
    rect(0, input_y - 4, content_width, 22, COLOR_PANEL_LIGHT);
    text(output_x, input_y, prompt, COLOR_PINK);
    text(output_x + (uint32_t)prompt_length * HEARTOS_GUI_CELL_WIDTH,
         input_y, state->line,
         COLOR_TEXT);
    text(output_x + (uint32_t)(prompt_length + state->cursor) *
             HEARTOS_GUI_CELL_WIDTH,
         input_y, "|", COLOR_RED);
    HeartGui_clear_viewport();
}

static void draw_terminal_input(const TerminalState* state,
                                const BrowserWindow* window)
{
    const uint32_t content_width = window->width - 6;
    const uint32_t content_height = window->height - 42;
    const uint32_t input_y = content_height > 30
        ? content_height - 26 : 4;
    if (!HeartGui_set_viewport(window->x + 3, window->y + 38,
                               content_width, content_height))
        return;

    rect(0, input_y - 8, content_width, 1, COLOR_RED);
    rect(0, input_y - 4, content_width, 22, COLOR_PANEL_LIGHT);
    const uint32_t output_x = 12;
    char prompt[HEARTOS_MAX_FILE_PATH_LENGTH + 32];
    const size_t prompt_length = heart_shell_gui_prompt(prompt, sizeof(prompt));
    text(output_x, input_y, prompt, COLOR_PINK);
    text(output_x + (uint32_t)prompt_length * HEARTOS_GUI_CELL_WIDTH,
         input_y, state->line,
         COLOR_TEXT);
    text(output_x + (uint32_t)(prompt_length + state->cursor) *
             HEARTOS_GUI_CELL_WIDTH,
         input_y, "|", COLOR_RED);
    HeartGui_clear_viewport();
}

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
                              int preview_open, int focused)
{
    const uint32_t x = window->x;
    const uint32_t y = window->y;
    const uint32_t width = window->width;
    const uint32_t height = window->height;
    rect(x + 5, y + 7, width, height, COLOR_BG);
    rect(x, y, width, height, focused ? COLOR_RED : COLOR_MUTED);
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

static void drain_pending_pointer_events(uint32_t* pointer_x,
                                         uint32_t* pointer_y,
                                         uint32_t* pointer_buttons,
                                         const HeartGuiDisplayInfo* display)
{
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
        *pointer_buttons = (uint32_t)HEARTOS_MOUSE_EVENT_BUTTONS(event);
        event = HeartGui_read_mouse_event();
    }
}

static int open_selected(BrowserState* state, char* path, size_t selected,
                         uint32_t* pointer_x, uint32_t* pointer_y,
                         uint32_t* pointer_buttons,
                         const HeartGuiDisplayInfo* display)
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
    if (length >= 4 && child[length - 4] == '.' &&
        ((child[length - 3] == 'E' || child[length - 3] == 'e') &&
         (child[length - 2] == 'X' || child[length - 2] == 'x') &&
         (child[length - 1] == 'E' || child[length - 1] == 'e')))
    {
        /* Reuse the exact Hrun syscall path: the kernel performs bounded
         * user copies, ValveManager authorization, PE validation and launch.
         * The desktop resumes here after the application exits. */
        const char empty_arguments[] = "";
        int32_t exit_code = 0;
        const uint64_t result = call3(HEARTOS_SYSCALL_RUN_PROGRAM,
            (uint64_t)(uintptr_t)child,
            (uint64_t)(uintptr_t)empty_arguments,
            (uint64_t)(uintptr_t)&exit_code);
        /* The desktop's event ring accumulated input while the synchronous
         * child ran. Absorb its net motion/button state so stale clicks are
         * never replayed on the file browser after the child exits. */
        drain_pending_pointer_events(pointer_x, pointer_y, pointer_buttons,
                                     display);
        (void)HeartGui_set_pointer(*pointer_x, *pointer_y, *pointer_buttons);
        state->preview_length = 0;
        if (result == 0)
        {
            copy_text(state->preview_buffer,
                      "Application finished. Directory refreshed.",
                      sizeof(state->preview_buffer));
        }
        else if (result == (uint64_t)-13)
        {
            copy_text(state->preview_buffer,
                      "Application launch was denied or cancelled.",
                      sizeof(state->preview_buffer));
        }
        else
        {
            copy_text(state->preview_buffer,
                      "Application could not be launched.",
                      sizeof(state->preview_buffer));
        }
        state->preview_length = text_length(state->preview_buffer);
        (void)load_directory(state, path);
        return 3;
    }
    if (length < 4 || child[length - 4] != '.' ||
        !((child[length - 3] == 'T' || child[length - 3] == 't') &&
          (child[length - 2] == 'X' || child[length - 2] == 'x') &&
          (child[length - 1] == 'T' || child[length - 1] == 't')))
    {
        state->preview_length = 0;
        copy_text(state->preview_buffer,
                  "Select a TXT file or launch an EXE application.",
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

static void draw_monitor_window(const BrowserWindow* window, uint32_t tab,
                                int focused)
{
    const uint32_t x = window->x;
    const uint32_t y = window->y;
    const uint32_t w = window->width;
    const uint32_t h = window->height;
    rect(x + 5, y + 7, w, h, COLOR_BG);
    rect(x, y, w, h, focused ? COLOR_PINK : COLOR_MUTED);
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
                             int start_app)
{
    BrowserState state = {0};
    BrowserWindow window = {0};
    BrowserWindow monitor_window = {0};
    BrowserWindow terminal_window = {0};
    WindowTransition window_transition = {0};
    window.width = display->width > 1000
        ? display->width - 320 : display->width - 180;
    window.height = display->height - 170;
    window.x = (display->width - window.width) / 2;
    window.y = 52;
    window.visible = start_app == 0;
    monitor_window.width = display->width - 240;
    monitor_window.height = display->height - 180;
    monitor_window.x = display->width - monitor_window.width - 24;
    monitor_window.y = 96;
    monitor_window.visible = start_app == 1;
    terminal_window.width = display->width > 1080
        ? 760 : display->width - 80;
    terminal_window.height = display->height - 220;
    terminal_window.x = (display->width - terminal_window.width) / 2;
    terminal_window.y = 92;
    terminal_window.visible = start_app == 2;
    if (terminal_window.width < 520 || terminal_window.height < 360)
    {
        terminal_window.width = display->width - 48;
        terminal_window.height = display->height - 160;
        terminal_window.x = 24;
        terminal_window.y = 52;
    }
    char path[HEARTOS_MAX_FILE_PATH_LENGTH + 1] = "/";
    int selected = 0;
    int desktop_selection = start_app == 1 ? 1 : start_app == 2 ? 2 : 0;
    uint32_t monitor_tab = 0;
    size_t first_visible = 0;
    int preview_open = 0;
    int focus = start_app == 1 ? 2 : start_app == 2 ? 3 : 1;
    uint64_t last_monitor_refresh = HeartGui_get_ticks();
    int last_dock_focus = focus;
    uint32_t dock_pulse_remaining = 0;
    uint8_t dock_pulse_phase = 0;
    if (!load_directory(&state, path))
        return;
    terminal_initialize_if_empty(&desktop_terminal);
    if (start_app == 1 && !monitor_supports_desktop_window(display))
    {
        heart_monitor_run();
        return;
    }

    /* Start the border clock only once setup is done and the window is about
     * to be drawn. */
    if (start_app == 0)
        begin_window_transition(&window_transition, &window, 1);
    else if (start_app == 1)
        begin_window_transition(&window_transition, &monitor_window, 1);
    else if (start_app == 2)
        begin_window_transition(&window_transition, &terminal_window, 1);

    int redraw = 1;
    int redraw_terminal_only = 0;
    int redraw_terminal_input_only = 0;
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
                draw_monitor_window(&monitor_window, monitor_tab, 0);
            if (terminal_window.visible && focus != 3)
                draw_terminal_window(&desktop_terminal, &terminal_window, 0);
            if (window.visible && focus != 1)
                draw_file_browser(&state, &window, path, selected, first_visible,
                                  preview_open, 0);
            if (window.visible && focus == 1)
                draw_file_browser(&state, &window, path, selected, first_visible,
                                  preview_open, 1);
            if (terminal_window.visible && focus == 3)
                draw_terminal_window(&desktop_terminal, &terminal_window, 1);
            if (monitor_window.visible && focus == 2)
                draw_monitor_window(&monitor_window, monitor_tab, 1);
            /* Border first, dock last: the dock sits above the windows (the
             * Monitor window's lower edge extends under it), so a border
             * must not be painted over the dock. */
            draw_window_transition(display, &window_transition);
            draw_desktop_dock(display, focus, dock_pulse_phase,
                              desktop_motion_enabled &&
                                  dock_pulse_remaining != 0);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                       *pointer_buttons);
            redraw = 0;
            redraw_terminal_only = 0;
            redraw_terminal_input_only = 0;
        }
        else if (redraw_terminal_only && terminal_window.visible)
        {
            /* Terminal keystrokes only change its content. Avoid repainting
             * the entire desktop framebuffer for every character. */
            draw_terminal_window(&desktop_terminal, &terminal_window,
                                focus == 3);
            /* Border first, dock last: the dock sits above the windows (the
             * Monitor window's lower edge extends under it), so a border
             * must not be painted over the dock. */
            draw_window_transition(display, &window_transition);
            draw_desktop_dock(display, focus, dock_pulse_phase,
                              desktop_motion_enabled &&
                                  dock_pulse_remaining != 0);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                       *pointer_buttons);
            redraw_terminal_only = 0;
            redraw_terminal_input_only = 0;
        }
        else if (redraw_terminal_input_only && terminal_window.visible)
        {
            /* Editing and moving the input cursor only dirties one text row. */
            draw_terminal_input(&desktop_terminal, &terminal_window);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                       *pointer_buttons);
            redraw_terminal_input_only = 0;
        }
        const uint16_t key = HeartGui_wait_key_or_tick();
        if (key == 0 && desktop_motion_enabled &&
            dock_pulse_remaining != 0)
        {
            --dock_pulse_remaining;
            if (dock_pulse_remaining % DOCK_PULSE_PHASE_TICKS == 0)
            {
                const uint32_t elapsed =
                    DOCK_PULSE_DURATION_TICKS - dock_pulse_remaining;
                dock_pulse_phase = (uint8_t)(elapsed /
                    DOCK_PULSE_PHASE_TICKS);
                draw_desktop_dock(display, focus, dock_pulse_phase,
                                  desktop_motion_enabled &&
                                      dock_pulse_remaining != 0);
                (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                           *pointer_buttons);
            }
        }
        if (window_transition.active)
        {
            /* Advance on every wakeup, not only idle ticks, so held keys
             * cannot freeze the border, and by elapsed PIT ticks, so slow
             * redraws cannot stretch it. The final full redraw erases it. */
            const WindowTransitionEvent transition_event =
                window_transition_update(&window_transition,
                                         HeartGui_get_ticks());
            if (transition_event == WINDOW_TRANSITION_EVENT_FINISHED)
                redraw = 1;
            else if (transition_event ==
                     WINDOW_TRANSITION_EVENT_PHASE_CHANGED)
            {
                draw_window_transition(display, &window_transition);
                draw_desktop_dock(display, focus, dock_pulse_phase,
                                  desktop_motion_enabled &&
                                      dock_pulse_remaining != 0);
                (void)HeartGui_set_pointer(*pointer_x, *pointer_y,
                                           *pointer_buttons);
            }
        }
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
            const int action = open_selected(&state, path, (size_t)selected,
                                              pointer_x, pointer_y,
                                              pointer_buttons, display);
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
            else if (action == 2 || action == 3)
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
            desktop_selection = (desktop_selection + 1) % 4;
            redraw = 1;
        }
        else if (focus == 0 && (key == '\r' || key == '\n'))
        {
            if (desktop_selection == 0)
            {
                window.visible = 1;
                focus = 1;
                begin_window_transition(&window_transition, &window, 1);
            }
            else if (desktop_selection == 2)
            {
                terminal_initialize_if_empty(&desktop_terminal);
                terminal_window.visible = 1;
                focus = 3;
                begin_window_transition(&window_transition,
                                        &terminal_window, 1);
            }
            else if (desktop_selection == 3)
            {
                window_transition_cancel(&window_transition);
                run_settings_page(display, pointer_x, pointer_y,
                                  pointer_buttons);
                redraw = 1;
            }
            else
            {
                if (monitor_supports_desktop_window(display))
                {
                    monitor_window.visible = 1;
                    focus = 2;
                    begin_window_transition(&window_transition,
                                            &monitor_window, 1);
                }
                else
                {
                    window_transition_cancel(&window_transition);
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
        else if (focus == 3 && terminal_window.visible &&
                 terminal_handle_key(&desktop_terminal,
                                     &terminal_window, key))
        {
            if (key == '\r' || key == '\n' ||
                key == HEARTOS_KEY_PAGE_UP || key == HEARTOS_KEY_PAGE_DOWN)
                redraw_terminal_only = 1;
            else
                redraw_terminal_input_only = 1;
        }
        else if (key == '\t')
        {
            focus = next_window_focus(focus, window.visible,
                                      monitor_window.visible,
                                      terminal_window.visible);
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
            uint32_t buttons =
                (uint32_t)HEARTOS_MOUSE_EVENT_BUTTONS(event);
            (void)HeartGui_set_pointer(*pointer_x, *pointer_y, buttons);
            const int left_down =
                (buttons & HEARTOS_MOUSE_BUTTON_LEFT) != 0;
            const int left_was_down =
                (*pointer_buttons & HEARTOS_MOUSE_BUTTON_LEFT) != 0;
            BrowserWindow* dragging_window = window.dragging ? &window
                : monitor_window.dragging ? &monitor_window
                : terminal_window.dragging ? &terminal_window : NULL;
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
                if (window.dragging || monitor_window.dragging ||
                    terminal_window.dragging)
                {
                    BrowserWindow* moved_window = window.dragging ? &window
                        : monitor_window.dragging ? &monitor_window
                        : &terminal_window;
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
                terminal_window.dragging = 0;
            }

            if (left_down && !left_was_down)
            {
                if (*pointer_y >= display->height - 116 &&
                    *pointer_y < display->height - 74 &&
                    *pointer_x >= 160 && *pointer_x < 520)
                {
                    if (*pointer_x < 270)
                    {
                        window.visible = 1;
                        desktop_selection = 0;
                        focus = 1;
                        begin_window_transition(&window_transition,
                                                &window, 1);
                    }
                    else if (*pointer_x < 390)
                    {
                        monitor_window.visible = 1;
                        desktop_selection = 1;
                        focus = 2;
                        begin_window_transition(&window_transition,
                                                &monitor_window, 1);
                    }
                    else
                    {
                        terminal_initialize_if_empty(&desktop_terminal);
                        terminal_window.visible = 1;
                        desktop_selection = 2;
                        focus = 3;
                        begin_window_transition(&window_transition,
                                                &terminal_window, 1);
                    }
                    redraw = 1;
                    *pointer_buttons = buttons;
                    event = HeartGui_read_mouse_event();
                    continue;
                }

                int in_monitor = monitor_window.visible &&
                    *pointer_x >= monitor_window.x &&
                    *pointer_x < monitor_window.x + monitor_window.width &&
                    *pointer_y >= monitor_window.y &&
                    *pointer_y < monitor_window.y + monitor_window.height;
                int in_terminal = terminal_window.visible &&
                    *pointer_x >= terminal_window.x &&
                    *pointer_x < terminal_window.x + terminal_window.width &&
                    *pointer_y >= terminal_window.y &&
                    *pointer_y < terminal_window.y + terminal_window.height;
                int in_window = window.visible && *pointer_x >= window.x &&
                    *pointer_x < window.x + window.width &&
                    *pointer_y >= window.y &&
                    *pointer_y < window.y + window.height;
                if (focus == 2 && in_monitor)
                {
                    in_window = 0;
                    in_terminal = 0;
                }
                else if (focus == 3 && in_terminal)
                {
                    in_monitor = 0;
                    in_window = 0;
                }
                else if (focus == 1 && in_window)
                {
                    in_monitor = 0;
                    in_terminal = 0;
                }
                else if (in_terminal)
                {
                    in_monitor = 0;
                    in_window = 0;
                }
                if (in_terminal && *pointer_y < terminal_window.y + 36)
                {
                    focus = 3;
                    const uint32_t relative_x =
                        *pointer_x - terminal_window.x;
                    if (relative_x >= terminal_window.width - 42)
                    {
                        begin_window_transition(&window_transition,
                                                &terminal_window, 0);
                        terminal_window.visible = 0;
                        desktop_terminal = (TerminalState){0};
                        focus = next_window_focus(3, window.visible,
                            monitor_window.visible, terminal_window.visible);
                    }
                    else if (relative_x >= terminal_window.width - 78)
                    {
                        begin_window_transition(&window_transition,
                                                &terminal_window, 0);
                        terminal_window.visible = 0;
                        focus = next_window_focus(3, window.visible,
                            monitor_window.visible, terminal_window.visible);
                    }
                    else
                    {
                        terminal_window.dragging = 1;
                        terminal_window.drag_x =
                            *pointer_x - terminal_window.x;
                        terminal_window.drag_y =
                            *pointer_y - terminal_window.y;
                        terminal_window.move_x = terminal_window.x;
                        terminal_window.move_y = terminal_window.y;
                        terminal_window.drag_outline_visible = 1;
                        draw_drag_outline(terminal_window.x,
                            terminal_window.y, terminal_window.width,
                            terminal_window.height, COLOR_PINK);
                    }
                    redraw = 1;
                }
                else if (in_monitor && *pointer_y < monitor_window.y + 36)
                {
                    focus = 2;
                    redraw = 1;
                    const uint32_t relative_x = *pointer_x - monitor_window.x;
                    if (relative_x >= monitor_window.width - 42)
                    {
                        begin_window_transition(&window_transition,
                                                &monitor_window, 0);
                        monitor_window.visible = 0;
                        monitor_tab = 0;
                        focus = next_window_focus(2, window.visible,
                            monitor_window.visible, terminal_window.visible);
                    }
                    else if (relative_x >= monitor_window.width - 78)
                    {
                        begin_window_transition(&window_transition,
                                                &monitor_window, 0);
                        monitor_window.visible = 0;
                        focus = next_window_focus(2, window.visible,
                            monitor_window.visible, terminal_window.visible);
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
                        begin_window_transition(&window_transition,
                                                &window, 0);
                        window.visible = 0;
                        copy_text(path, "/", sizeof(path));
                        selected = 0;
                        first_visible = 0;
                        preview_open = 0;
                        (void)load_directory(&state, path);
                        focus = next_window_focus(1, window.visible,
                            monitor_window.visible, terminal_window.visible);
                        redraw = 1;
                    }
                    else if (relative_x >= window.width - 78)
                    {
                        begin_window_transition(&window_transition,
                                                &window, 0);
                        window.visible = 0;
                        focus = next_window_focus(1, window.visible,
                            monitor_window.visible, terminal_window.visible);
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
                                                             entry_index,
                                                             pointer_x,
                                                             pointer_y,
                                                             pointer_buttons,
                                                             display);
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
                            else if (action == 2 || action == 3)
                            {
                                if (action == 3)
                                    buttons = *pointer_buttons;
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
                else if (in_terminal)
                {
                    focus = 3;
                    redraw = 1;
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
                else if (*pointer_y >= display->height - 116 &&
                         *pointer_y < display->height - 74 &&
                         *pointer_x >= 160 && *pointer_x < 520)
                {
                    if (*pointer_x < 270)
                    {
                        window.visible = 1;
                        desktop_selection = 0;
                        focus = 1;
                    }
                    else if (*pointer_x < 390)
                    {
                        monitor_window.visible = 1;
                        desktop_selection = 1;
                        focus = 2;
                    }
                    else
                    {
                        terminal_initialize_if_empty(&desktop_terminal);
                        terminal_window.visible = 1;
                        desktop_selection = 2;
                        focus = 3;
                    }
                    redraw = 1;
                }
                else
                {
                    const int tile = desktop_tile_at(display,
                        *pointer_x, *pointer_y);
                    if (tile >= 0)
                    {
                        desktop_selection = tile;
                        if (tile == 0)
                        {
                            window.visible = 1;
                            focus = 1;
                            begin_window_transition(&window_transition,
                                                    &window, 1);
                        }
                        else if (tile == 1)
                        {
                            if (monitor_supports_desktop_window(display))
                            {
                                monitor_window.visible = 1;
                                focus = 2;
                                begin_window_transition(&window_transition,
                                                        &monitor_window, 1);
                            }
                            else
                            {
                                window_transition_cancel(&window_transition);
                                heart_monitor_run();
                                focus = 0;
                            }
                        }
                        else if (tile == 2)
                        {
                            terminal_initialize_if_empty(&desktop_terminal);
                            terminal_window.visible = 1;
                            focus = 3;
                            begin_window_transition(&window_transition,
                                                    &terminal_window, 1);
                        }
                        else
                        {
                            window_transition_cancel(&window_transition);
                            run_settings_page(display, pointer_x, pointer_y,
                                              pointer_buttons);
                        }
                        redraw = 1;
                    }
                }
            }
            *pointer_buttons = buttons;
            event = HeartGui_read_mouse_event();
        }

        if (focus != last_dock_focus)
        {
            last_dock_focus = focus;
            dock_pulse_phase = 0;
            dock_pulse_remaining = desktop_motion_enabled
                ? DOCK_PULSE_DURATION_TICKS : 0;
            redraw = 1;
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
            draw_desktop_dock(&display, 0, 0, 0);
            (void)HeartGui_set_pointer(pointer_x, pointer_y, pointer_buttons);
            redraw = 0;
        }
        const uint16_t key = HeartGui_wait_key_or_tick();
        if (key == HEARTOS_KEY_ESCAPE)
            break;
        if (key == HEARTOS_KEY_UP || key == HEARTOS_KEY_DOWN)
        {
            selection = (selection + 1) % 4;
            redraw = 1;
        }
        else if (key == '\r' || key == '\n')
        {
            if (selection == 0)
                run_file_browser(&display, &pointer_x, &pointer_y,
                                 &pointer_buttons, 0);
            else if (selection == 1)
                run_file_browser(&display, &pointer_x, &pointer_y,
                                 &pointer_buttons, 1);
            else if (selection == 2)
                run_file_browser(&display, &pointer_x, &pointer_y,
                                 &pointer_buttons, 2);
            else
                run_settings_page(&display, &pointer_x, &pointer_y,
                                  &pointer_buttons);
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
                const int tile = desktop_tile_at(&display,
                                                  pointer_x, pointer_y);
                if (tile == 0)
                {
                    selection = tile;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 0);
                    redraw = 1;
                }
                else if (tile == 1)
                {
                    selection = tile;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 1);
                    redraw = 1;
                }
                else if (tile == 2)
                {
                    selection = tile;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 2);
                    redraw = 1;
                }
                else if (tile == 3)
                {
                    selection = tile;
                    run_settings_page(&display, &pointer_x, &pointer_y,
                                      &pointer_buttons);
                    redraw = 1;
                }
                else if (pointer_y >= display.height - 116 &&
                         pointer_y < display.height - 74 &&
                         pointer_x >= 160 && pointer_x < 270)
                {
                    selection = 0;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 0);
                    redraw = 1;
                }
                else if (pointer_y >= display.height - 116 &&
                         pointer_y < display.height - 74 &&
                         pointer_x >= 270 && pointer_x < 390)
                {
                    selection = 1;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 1);
                    redraw = 1;
                }
                else if (pointer_y >= display.height - 116 &&
                         pointer_y < display.height - 74 &&
                         pointer_x >= 390 && pointer_x < 520)
                {
                    selection = 2;
                    run_file_browser(&display, &pointer_x, &pointer_y,
                                     &pointer_buttons, 2);
                    redraw = 1;
                }
            }
            pointer_buttons = buttons;
            event = HeartGui_read_mouse_event();
        }
    }
    HeartGui_restore_console();
}
