#include "monitor.h"

#include <stdbool.h>
#include "../gui/toolkit.h"
#include "../../include/heartos_keyboard.h"
#include "../../include/heartos_mouse.h"
#include "../../include/heartos_telemetry.h"

enum
{
    COLOR_BACKGROUND = 0x090509,
    COLOR_PANEL = 0x170D12,
    COLOR_PANEL_TOP = 0x261017,
    COLOR_BORDER = 0x8D1734,
    COLOR_RED = 0xFF1744,
    COLOR_CRIMSON = 0xB31235,
    COLOR_PINK = 0xFF8FA3,
    COLOR_GREEN = 0x00E676,
    COLOR_AMBER = 0xFFC857,
    COLOR_WHITE = 0xF8EDF0,
    COLOR_MUTED = 0xB99AA4,
    COLOR_TRACK = 0x35151F,
    TEXT_HEIGHT = 16
};

enum
{
    TAB_MONITOR = 0,
    TAB_MACHINE,
    TAB_DEVICES,
    TAB_SETTINGS,
    TAB_ABOUT,
    TAB_COUNT
};

static void text(uint32_t x, uint32_t y, const char* value, uint32_t color)
{
    (void)HeartGui_draw_text(x, y, value, color);
}

static void rectangle(uint32_t x, uint32_t y, uint32_t width,
                      uint32_t height, uint32_t color)
{
    (void)HeartGui_fill_rect(x, y, width, height, color);
}

static void line(uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1,
                 uint32_t color)
{
    (void)HeartGui_draw_line(x0, y0, x1, y1, color);
}

static void number_to_text(uint64_t value, char buffer[21])
{
    char reversed[20];
    uint32_t length = 0;
    do
    {
        reversed[length++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0 && length < sizeof(reversed));
    for (uint32_t index = 0; index < length; ++index)
        buffer[index] = reversed[length - index - 1];
    buffer[length] = '\0';
}

static void number(uint32_t x, uint32_t y, uint64_t value, uint32_t color)
{
    char buffer[21];
    number_to_text(value, buffer);
    text(x, y, buffer, color);
}

static void panel(uint32_t x, uint32_t y, uint32_t width, uint32_t height,
                  const char* title)
{
    rectangle(x, y, width, height, COLOR_BORDER);
    rectangle(x + 2, y + 2, width - 4, height - 4, COLOR_PANEL);
    rectangle(x + 2, y + 2, width - 4, 42, COLOR_PANEL_TOP);
    rectangle(x + 16, y + 18, 4, 16, COLOR_RED);
    text(x + 30, y + 16, title, COLOR_WHITE);
}

static void bar(uint32_t x, uint32_t y, uint32_t width, uint64_t percent,
                const char* label, uint32_t color)
{
    if (percent > 100)
        percent = 100;
    text(x, y, label, COLOR_WHITE);
    const uint32_t bar_x = x + 94;
    const uint32_t bar_width = width > 150 ? width - 150 : 40;
    rectangle(bar_x, y + 2, bar_width, 12, COLOR_TRACK);
    rectangle(bar_x, y + 2,
              (uint32_t)((uint64_t)bar_width * percent / 100), 12, color);
    number(bar_x + bar_width + 10, y, percent, COLOR_WHITE);
    text(bar_x + bar_width + 48, y, "PCT", COLOR_MUTED);
}

static void heart_mark(uint32_t x, uint32_t y, uint32_t scale)
{
    const uint32_t red = COLOR_RED;
    line(x + scale, y + scale, x + 3 * scale, y + 3 * scale, red);
    line(x + 3 * scale, y + 3 * scale, x + 5 * scale, y + scale, red);
    line(x + 5 * scale, y + scale, x + 7 * scale, y + scale, red);
    line(x + 7 * scale, y + scale, x + 9 * scale, y + 3 * scale, red);
    line(x + 9 * scale, y + 3 * scale, x + 9 * scale, y + 5 * scale, red);
    line(x + 9 * scale, y + 5 * scale, x + 5 * scale, y + 9 * scale, red);
    line(x + 5 * scale, y + 9 * scale, x + scale, y + 5 * scale, red);
    line(x + scale, y + 5 * scale, x + scale, y + scale, red);
    line(x + 2 * scale, y + 5 * scale, x + 4 * scale, y + 5 * scale, red);
    line(x + 4 * scale, y + 5 * scale, x + 5 * scale, y + 3 * scale, red);
    line(x + 5 * scale, y + 3 * scale, x + 6 * scale, y + 7 * scale, red);
    line(x + 6 * scale, y + 7 * scale, x + 7 * scale, y + 5 * scale, red);
    line(x + 7 * scale, y + 5 * scale, x + 8 * scale, y + 5 * scale, red);
}

static uint64_t percent(uint64_t part, uint64_t total)
{
    if (total == 0)
        return 0;
    // These telemetry counters advance at the PIT rate, so they remain well
    // inside the multiplication range during practical system uptimes.
    return part * 100 / total;
}

static void scheduler_shares(const HeartOSTelemetrySnapshot* snapshot,
                             uint64_t* idle, uint64_t* kernel,
                             uint64_t* process)
{
    const uint64_t total = snapshot->idle_ticks + snapshot->kernel_ticks +
                           snapshot->process_ticks;
    *idle = percent(snapshot->idle_ticks, total);
    *kernel = percent(snapshot->kernel_ticks, total);
    /* Assign integer-rounding remainder to the final category so the display
       totals exactly 100 percent instead of appearing to lose CPU time. */
    *process = total == 0 ? 0 : 100 - *idle - *kernel;
}

static void draw_header(uint32_t width, uint32_t main_x,
                        uint32_t main_width,
                        const HeartOSTelemetrySnapshot* snapshot)
{
    rectangle(0, 0, width, 42, 0x0D080B);
    rectangle(0, 40, width, 2, COLOR_CRIMSON);
    heart_mark(18, 7, 3);
    text(62, 14, "HEARTOS MONITOR", COLOR_WHITE);

    rectangle(0, 44, width, 34, 0x10090D);
    text(18, 54, "FILE   MACHINE   VIEW   INPUT   DEVICES   HELP", COLOR_PINK);
    const char* state = snapshot->system_state == HEARTOS_STATE_NORMAL
        ? "NORMAL" : snapshot->system_state == HEARTOS_STATE_ALERT
            ? "ALERT" : snapshot->system_state == HEARTOS_STATE_PROTECT
                ? "PROTECT" : "RECOVERY";
    const uint32_t state_color = snapshot->system_state == HEARTOS_STATE_NORMAL
        ? COLOR_GREEN : snapshot->system_state == HEARTOS_STATE_ALERT
            ? COLOR_AMBER : COLOR_RED;
    text(main_x + main_width - 206, 54, "HEARTOS", COLOR_PINK);
    text(main_x + main_width - 92, 54, state, state_color);
}

static void draw_sidebar(uint32_t height, uint32_t sidebar_width,
                         uint32_t selected_tab)
{
    rectangle(0, 80, sidebar_width, height - 122, 0x10090D);
    const char* labels[] = {"MONITOR", "MACHINE", "DEVICES", "SETTINGS", "ABOUT"};
    const uint32_t tops[] = {98, 178, 242, 306, 370};
    const uint32_t label_y[] = {148, 214, 278, 342, 406};
    for (uint32_t index = 0; index < sizeof(labels) / sizeof(labels[0]); ++index)
    {
        if (index == selected_tab)
        {
            /* Monitor has an icon above its label, so keep its taller original
               hit-area; the remaining entries only need to frame the label. */
            const uint32_t selection_height = index == TAB_MONITOR ? 72 : 58;
            rectangle(0, tops[index], sidebar_width - 2, selection_height,
                      COLOR_CRIMSON);
            rectangle(2, tops[index] + 2, sidebar_width - 6,
                      selection_height - 4, COLOR_PANEL_TOP);
        }
        text(26, label_y[index], labels[index],
             index == selected_tab ? COLOR_WHITE : COLOR_MUTED);
    }
    if (selected_tab == 0)
        heart_mark(42, 108, 3);
}

static void draw_hero(uint32_t x, uint32_t y, uint32_t width,
                      uint32_t height)
{
    rectangle(x, y, width, height, COLOR_RED);
    rectangle(x + 2, y + 2, width - 4, height - 4, 0x210A12);
    rectangle(x + 2, y + height - 6, width - 4, 4, COLOR_CRIMSON);
    heart_mark(x + 34, y + 24, 8);
    text(x + 146, y + 38, "HEARTOS", COLOR_WHITE);
    text(x + 148, y + 72, "MONITOR  OPTIMIZE  HEAL", COLOR_PINK);
    text(x + width - 240, y + 44, "BUILT WITH PASSION", COLOR_WHITE);
    text(x + width - 206, y + 70, "POWERED BY YOU", COLOR_PINK);

    const uint32_t ecg_x = x + 430;
    const uint32_t ecg_y = y + height / 2 + 4;
    const uint32_t ecg_width = width > 700 ? width - 700 : 160;
    const uint32_t step = ecg_width / 12;
    uint32_t px = ecg_x;
    uint32_t py = ecg_y;
    const int32_t offsets[] = {0, 0, -8, 0, 0, -30, 28, -8, 4, 0, 0, 0};
    for (uint32_t index = 0; index < sizeof(offsets) / sizeof(offsets[0]); ++index)
    {
        const uint32_t nx = ecg_x + step * (index + 1);
        const int32_t next_y_signed = (int32_t)ecg_y + offsets[index];
        const uint32_t ny = next_y_signed < 0 ? 0 : (uint32_t)next_y_signed;
        line(px, py, nx, py, COLOR_RED);
        line(nx, py, nx, ny, COLOR_RED);
        px = nx;
        py = ny;
    }
    line(px, py, ecg_x + ecg_width, py, COLOR_RED);
}

static void draw_status(uint32_t x, uint32_t y, uint32_t width,
                        uint32_t height,
                        const HeartOSTelemetrySnapshot* snapshot, int compact)
{
    panel(x, y, width, height, "SYSTEM STATUS");
    const uint32_t state_color = snapshot->system_state == HEARTOS_STATE_NORMAL
        ? COLOR_GREEN : snapshot->system_state == HEARTOS_STATE_ALERT
            ? COLOR_AMBER : COLOR_RED;
    const char* state_name = snapshot->system_state == HEARTOS_STATE_NORMAL
        ? "NORMAL" : snapshot->system_state == HEARTOS_STATE_ALERT
            ? "ALERT" : snapshot->system_state == HEARTOS_STATE_PROTECT
                ? "PROTECT" : snapshot->system_state == HEARTOS_STATE_RECOVERY
                    ? "RECOVERY" : "UNKNOWN";
    const uint32_t icon_y = y + (compact ? 48u : 66u);
    const uint32_t state_y = y + (compact ? 54u : 76u);
    const uint32_t health_y = y + (compact ? 76u : 102u);
    const uint32_t divider_y = y + (compact ? 102u : 136u);
    const uint32_t uptime_y = y + (compact ? 112u : 152u);
    heart_mark(x + 46, icon_y, 5);
    text(x + 128, state_y, state_name, state_color);
    const char* health = snapshot->system_state == HEARTOS_STATE_NORMAL
        ? "ALL CLEAR" : snapshot->system_state == HEARTOS_STATE_ALERT
            ? "CHECK STATUS" : snapshot->system_state == HEARTOS_STATE_RECOVERY
                ? "RECOVERY" : "PROTECT MODE";
    text(x + 128, health_y, health, COLOR_WHITE);
    rectangle(x + 24, divider_y, width - 48, 1, COLOR_BORDER);
    text(x + 28, uptime_y, "UPTIME", COLOR_MUTED);
    const uint64_t seconds = snapshot->pit_ticks / 100;
    number(x + 124, uptime_y, seconds / 60, COLOR_WHITE);
    text(x + 146, uptime_y, "MIN", COLOR_MUTED);
    number(x + 190, uptime_y, seconds % 60, COLOR_WHITE);
    text(x + 212, uptime_y, "SEC", COLOR_MUTED);
}

static void draw_cpu(uint32_t x, uint32_t y, uint32_t width,
                     uint32_t height,
                     const HeartOSTelemetrySnapshot* snapshot, int compact)
{
    panel(x, y, width, height, "CPU AND KERNEL ACTIVITY");
    const uint64_t total = snapshot->idle_ticks + snapshot->kernel_ticks +
                           snapshot->process_ticks;
    uint64_t idle = 0;
    uint64_t kernel = 0;
    uint64_t process = 0;
    scheduler_shares(snapshot, &idle, &kernel, &process);
    const uint32_t left = x + 24;
    const uint32_t top = y + (compact ? 50u : 62u);
    const uint32_t bar_width = width > 470 ? width - 160 : width - 120;
    text(left, top, "SCHEDULER SHARE SINCE BOOT", COLOR_MUTED);
    const uint32_t row_step = compact ? 30u : 36u;
    const uint32_t first_row = compact ? 24u : 32u;
    bar(left, top + first_row, bar_width, idle, "IDLE", COLOR_RED);
    bar(left, top + first_row + row_step, bar_width, kernel, "KERNEL",
        COLOR_CRIMSON);
    bar(left, top + first_row + row_step * 2, bar_width, process, "PROCESS",
        COLOR_PINK);
    if (total == 0)
        text(left, top + 142, "WAITING FOR SCHEDULER SAMPLES", COLOR_AMBER);
}

static void draw_memory(uint32_t x, uint32_t y, uint32_t width,
                        uint32_t height, uint64_t free_pages,
                        uint64_t total_pages, int compact, int tiny)
{
    panel(x, y, width, height, "MEMORY USAGE");
    const uint64_t free_mib = free_pages / 256;
    const uint64_t total_mib = total_pages / 256;
    const uint64_t used_pages = total_pages > free_pages
        ? total_pages - free_pages : 0;
    const uint64_t used_percent = percent(used_pages, total_pages);
    const uint32_t free_label_y = tiny ? 44u : compact ? 48u : 58u;
    const uint32_t free_value_y = tiny ? 62u : compact ? 66u : 82u;
    const uint32_t total_label_y = tiny ? 80u : compact ? 88u : 108u;
    const uint32_t total_value_y = tiny ? 98u : compact ? 106u : 132u;
    const uint32_t bar_y = tiny ? 116u : compact ? 132u : 168u;
    const uint32_t bar_height = tiny ? 8u : 12u;
    const uint32_t used_y = compact ? 156u : 198u;
    text(x + 18, y + free_label_y, "FREE MANAGED", COLOR_MUTED);
    number(x + 18, y + free_value_y, free_mib, COLOR_PINK);
    text(x + 78, y + free_value_y, "MIB", COLOR_PINK);
    text(x + 18, y + total_label_y, "TOTAL MANAGED", COLOR_MUTED);
    number(x + 18, y + total_value_y, total_mib, COLOR_WHITE);
    text(x + 78, y + total_value_y, "MIB", COLOR_MUTED);
    const uint32_t track_width = width - 52;
    rectangle(x + 26, y + bar_y, track_width, bar_height, COLOR_TRACK);
    rectangle(x + 26, y + bar_y,
              (uint32_t)((uint64_t)track_width * used_percent / 100),
              bar_height,
              COLOR_RED);
    if (!tiny)
    {
        text(x + 26, y + used_y, "USED", COLOR_MUTED);
        number(x + 76, y + used_y, used_percent, COLOR_WHITE);
        text(x + 122, y + used_y, "PCT", COLOR_MUTED);
    }
}

static void draw_processes(uint32_t x, uint32_t y, uint32_t width,
                           uint32_t height, uint64_t active_processes,
                           int compact)
{
    panel(x, y, width, height, "PROCESSES");
    const uint32_t number_y = compact ? 58u : 82u;
    const uint32_t label_y = compact ? 88u : 122u;
    number(x + width / 2 - 18, y + number_y, active_processes, COLOR_WHITE);
    text(x + width / 2 - 72, y + label_y, "ACTIVE PROCESSES", COLOR_MUTED);
    (void)height;
}

static void draw_current_process(uint32_t x, uint32_t y, uint32_t width,
                                 uint32_t height, uint64_t ticks,
                                 int compact)
{
    panel(x, y, width, height, "THIS PROCESS");
    const uint32_t value_y = compact ? 58u : 82u;
    const uint32_t label_y = compact ? 88u : 122u;
    heart_mark(x + 28, y + (compact ? 60u : 84u), 4);
    number(x + 112, y + value_y, ticks, COLOR_WHITE);
    const uint32_t label_x = compact && width > 184
        ? x + width - 184 : x + 112;
    text(label_x, y + label_y, "SCHEDULER TICKS", COLOR_MUTED);
    (void)height;
}

#define MONITOR_REFRESH_TICKS 100u

static void draw_footer(uint32_t width, uint32_t height)
{
    rectangle(0, height - 40, width, 40, 0x10090D);
    rectangle(0, height - 40, width, 2, COLOR_CRIMSON);
    text(18, height - 26, "ARROWS / CLICK NAV", COLOR_PINK);
    text(width - 276, height - 26, "ESC  BACK TO SHELL", COLOR_WHITE);
}

static int sidebar_tab_at(uint32_t x, uint32_t y)
{
    if (x >= 118)
        return -1;
    if (y >= 98 && y < 170) return TAB_MONITOR;
    if (y >= 178 && y < 236) return TAB_MACHINE;
    if (y >= 242 && y < 300) return TAB_DEVICES;
    if (y >= 306 && y < 364) return TAB_SETTINGS;
    if (y >= 370 && y < 428) return TAB_ABOUT;
    return -1;
}

static void draw_monitor_page(uint32_t width, uint32_t height,
                              const HeartOSTelemetrySnapshot* snapshot)
{
    const uint32_t sidebar_width = 118;
    const uint32_t main_x = sidebar_width + 18;
    const uint32_t main_width = width - main_x - 24;
    HeartGui_clear(COLOR_BACKGROUND);
    draw_header(width, main_x, main_width, snapshot);
    draw_sidebar(height, sidebar_width, TAB_MONITOR);

    const int compact = height < 740;
    const int tiny = height < 580;
    draw_hero(main_x, 94, main_width, compact ? 104u : 132u);

    const uint32_t top_y = compact ? 210u : 244u;
    const uint32_t top_height = tiny ? 156u : compact ? 180u : 210u;
    const uint32_t gap = 14;
    const uint32_t status_width = main_width * 34 / 100;
    const uint32_t cpu_x = main_x + status_width + gap;
    const uint32_t cpu_width = main_width - status_width - gap;
    draw_status(main_x, top_y, status_width, top_height, snapshot, tiny);
    draw_cpu(cpu_x, top_y, cpu_width, top_height, snapshot, compact);

    const uint32_t cards_y = tiny ? 380u : compact ? 400u : 472u;
    const uint32_t cards_height = height - cards_y - 52;
    const uint32_t card_gap = 14;
    const uint32_t card_width = (main_width - card_gap * 2) / 3;
    draw_memory(main_x, cards_y, card_width, cards_height,
                snapshot->free_pages, snapshot->total_pages, compact, tiny);
    draw_processes(main_x + card_width + card_gap, cards_y, card_width,
                   cards_height, snapshot->active_processes, tiny);
    draw_current_process(main_x + (card_width + card_gap) * 2, cards_y,
                         card_width, cards_height,
                         snapshot->current_process_ticks, tiny);
    draw_footer(width, height);
}

static void draw_info_page(uint32_t width, uint32_t height, uint32_t tab,
                           const HeartOSTelemetrySnapshot* snapshot)
{
    const uint32_t sidebar_width = 118;
    const uint32_t main_x = sidebar_width + 18;
    const uint32_t main_width = width - main_x - 24;
    HeartGui_clear(COLOR_BACKGROUND);
    draw_header(width, main_x, main_width, snapshot);
    draw_sidebar(height, sidebar_width, tab);
    draw_footer(width, height);

    const char* title = tab == TAB_MACHINE ? "MACHINE STATUS"
        : tab == TAB_DEVICES ? "DEVICE STATUS"
        : tab == TAB_SETTINGS ? "MONITOR SETTINGS" : "ABOUT HEARTOS MONITOR";
    panel(main_x, 94, main_width, height - 156, title);

    if (tab == TAB_MACHINE)
    {
        const uint32_t label_x = main_x + 32;
        const uint32_t value_x = main_x + 400;
        const uint32_t row_start = height < 620 ? 144u : 164u;
        const uint32_t row_step = height < 620 ? 34u : 46u;
        const uint64_t uptime_seconds = snapshot->pit_ticks / 100;
        const uint64_t free_mib = snapshot->free_pages / 256;
        const uint64_t total_mib = snapshot->total_pages / 256;
        const char* state = snapshot->system_state == HEARTOS_STATE_NORMAL
            ? "NORMAL" : snapshot->system_state == HEARTOS_STATE_ALERT
                ? "ALERT" : snapshot->system_state == HEARTOS_STATE_PROTECT
                    ? "PROTECT" : "RECOVERY";
        text(label_x, row_start, "SYSTEM STATE", COLOR_MUTED);
        text(value_x, row_start, state, COLOR_GREEN);
        text(label_x, row_start + row_step, "UPTIME", COLOR_MUTED);
        number(value_x, row_start + row_step, uptime_seconds, COLOR_WHITE);
        text(value_x + 96, row_start + row_step, "SECONDS (EST.)", COLOR_MUTED);
        text(label_x, row_start + row_step * 2, "ACTIVE PROCESSES", COLOR_MUTED);
        number(value_x, row_start + row_step * 2, snapshot->active_processes,
               COLOR_WHITE);
        text(label_x, row_start + row_step * 3, "FREE MANAGED MEMORY",
             COLOR_MUTED);
        number(value_x, row_start + row_step * 3, free_mib, COLOR_PINK);
        text(value_x + 60, row_start + row_step * 3, "MIB", COLOR_PINK);
        text(label_x, row_start + row_step * 4, "TOTAL MANAGED MEMORY",
             COLOR_MUTED);
        number(value_x, row_start + row_step * 4, total_mib, COLOR_WHITE);
        text(value_x + 60, row_start + row_step * 4, "MIB", COLOR_MUTED);
        text(label_x, row_start + row_step * 5,
             "THIS PROCESS SCHEDULER TICKS", COLOR_MUTED);
        number(value_x, row_start + row_step * 5,
               snapshot->current_process_ticks, COLOR_WHITE);
        text(label_x, row_start + row_step * 6,
             "SCHEDULER SHARE SINCE BOOT", COLOR_MUTED);
        uint64_t idle_percent = 0;
        uint64_t kernel_percent = 0;
        uint64_t process_percent = 0;
        scheduler_shares(snapshot, &idle_percent, &kernel_percent,
                         &process_percent);
        text(label_x, row_start + row_step * 7, "IDLE", COLOR_MUTED);
        number(value_x, row_start + row_step * 7, idle_percent, COLOR_WHITE);
        text(value_x + 44, row_start + row_step * 7, "PCT", COLOR_MUTED);
        text(label_x, row_start + row_step * 8, "KERNEL", COLOR_MUTED);
        number(value_x, row_start + row_step * 8, kernel_percent, COLOR_WHITE);
        text(value_x + 44, row_start + row_step * 8, "PCT", COLOR_MUTED);
        text(label_x, row_start + row_step * 9, "PROCESS", COLOR_MUTED);
        number(value_x, row_start + row_step * 9, process_percent, COLOR_WHITE);
        text(value_x + 44, row_start + row_step * 9, "PCT", COLOR_MUTED);
        text(label_x, row_start + row_step * 10 - 12,
             "CPU SHARE USES COARSE PIT SCHEDULER SAMPLES", COLOR_AMBER);
    }
    else if (tab == TAB_DEVICES)
    {
        text(main_x + 32, 164, "DEVICE INVENTORY IS NOT EXPOSED TO THIS APP YET",
             COLOR_AMBER);
        text(main_x + 32, 202,
             "The current read-only system API reports kernel telemetry only.",
             COLOR_WHITE);
        text(main_x + 32, 232,
             "No device status is fabricated for this page.", COLOR_MUTED);
    }
    else if (tab == TAB_SETTINGS)
    {
        text(main_x + 32, 164, "TELEMETRY REFRESH", COLOR_MUTED);
        text(main_x + 240, 164, "1 SECOND", COLOR_WHITE);
        text(main_x + 32, 210, "NAVIGATION", COLOR_MUTED);
        text(main_x + 240, 210, "ARROWS OR CLICK", COLOR_WHITE);
        text(main_x + 32, 256, "RETURN TO SHELL", COLOR_MUTED);
        text(main_x + 240, 256, "ESCAPE", COLOR_WHITE);
        text(main_x + 32, 322,
             "SETTINGS ARE INFORMATIONAL; CONFIGURATION IS NOT IMPLEMENTED.",
             COLOR_AMBER);
    }
    else
    {
        text(main_x + 32, 164, "HEARTOS USER-SPACE SYSTEM MONITOR", COLOR_PINK);
        text(main_x + 32, 210,
             "This application reads a bounded telemetry snapshot through the",
             COLOR_WHITE);
        text(main_x + 32, 238,
             "HeartOS system-call API and renders with the user-space GUI toolkit.",
             COLOR_WHITE);
        text(main_x + 32, 292,
             "Kernel policy and privileged actions remain inside HeartKernel.",
             COLOR_MUTED);
    }
}

static void draw_page(uint32_t width, uint32_t height, uint32_t tab,
                      const HeartOSTelemetrySnapshot* snapshot)
{
    if (tab == TAB_MONITOR)
        draw_monitor_page(width, height, snapshot);
    else
        draw_info_page(width, height, tab, snapshot);
}

void heart_monitor_run(void)
{
    HeartGuiDisplayInfo display;
    HeartOSTelemetrySnapshot snapshot = {0};
    if (!HeartGui_get_display_info(&display) || display.width < 1024 ||
        display.height < 740 ||
        HeartGui_get_telemetry(&snapshot) != 0 ||
        snapshot.version != HEARTOS_TELEMETRY_VERSION ||
        snapshot.size != sizeof(snapshot))
    {
        return;
    }

    uint32_t selected_tab = TAB_MONITOR;
    uint32_t pointer_x = display.width / 2;
    uint32_t pointer_y = display.height / 2;
    uint32_t pointer_buttons = 0;
    uint64_t last_refresh = HeartGui_get_ticks();
    draw_page(display.width, display.height, selected_tab, &snapshot);
    (void)HeartGui_set_pointer(pointer_x, pointer_y, pointer_buttons);

    for (;;)
    {
        const uint16_t key = HeartGui_wait_key_or_tick();
        if (key == HEARTOS_KEY_ESCAPE)
            break;

        bool redraw = false;
        if (key == HEARTOS_KEY_UP || key == HEARTOS_KEY_LEFT)
        {
            selected_tab = selected_tab == 0 ? TAB_COUNT - 1 : selected_tab - 1;
            redraw = true;
        }
        else if (key == HEARTOS_KEY_DOWN || key == HEARTOS_KEY_RIGHT)
        {
            selected_tab = (selected_tab + 1) % TAB_COUNT;
            redraw = true;
        }

        uint64_t mouse_event = HeartGui_read_mouse_event();
        while (mouse_event & HEARTOS_MOUSE_EVENT_VALID)
        {
            const int32_t dx = HEARTOS_MOUSE_EVENT_DX(mouse_event);
            const int32_t dy = HEARTOS_MOUSE_EVENT_DY(mouse_event);
            int64_t next_x = (int64_t)pointer_x + dx;
            int64_t next_y = (int64_t)pointer_y - dy;
            if (next_x < 0) next_x = 0;
            if (next_y < 0) next_y = 0;
            if (next_x >= display.width) next_x = display.width - 1;
            if (next_y >= display.height) next_y = display.height - 1;
            pointer_x = (uint32_t)next_x;
            pointer_y = (uint32_t)next_y;

            const uint32_t new_buttons =
                (uint32_t)HEARTOS_MOUSE_EVENT_BUTTONS(mouse_event);
            (void)HeartGui_set_pointer(pointer_x, pointer_y, new_buttons);
            if ((new_buttons & HEARTOS_MOUSE_BUTTON_LEFT) != 0 &&
                (pointer_buttons & HEARTOS_MOUSE_BUTTON_LEFT) == 0)
            {
                const int clicked_tab = sidebar_tab_at(pointer_x, pointer_y);
                if (clicked_tab >= 0 &&
                    (uint32_t)clicked_tab != selected_tab)
                {
                    selected_tab = (uint32_t)clicked_tab;
                    redraw = true;
                }
            }
            pointer_buttons = new_buttons;
            mouse_event = HeartGui_read_mouse_event();
        }

        const uint64_t now = HeartGui_get_ticks();
        if (now - last_refresh >= MONITOR_REFRESH_TICKS)
        {
            HeartOSTelemetrySnapshot fresh = {0};
            if (HeartGui_get_telemetry(&fresh) == 0 &&
                fresh.version == HEARTOS_TELEMETRY_VERSION &&
                fresh.size == sizeof(fresh))
            {
                snapshot = fresh;
                redraw = true;
            }
            last_refresh = now;
        }

        if (redraw)
            draw_page(display.width, display.height, selected_tab, &snapshot);
    }
    HeartGui_restore_console();
}

void heart_monitor_draw_in_window(uint32_t x, uint32_t y,
                                  uint32_t width, uint32_t height,
                                  uint32_t selected_tab)
{
    HeartOSTelemetrySnapshot snapshot = {0};
    if (selected_tab >= TAB_COUNT ||
        width < 1024 || height < 520 ||
        !HeartGui_set_viewport(x, y, width, height))
        return;
    if (HeartGui_get_telemetry(&snapshot) == 0 &&
        snapshot.version == HEARTOS_TELEMETRY_VERSION &&
        snapshot.size == sizeof(snapshot))
        draw_page(width, height, selected_tab, &snapshot);
    HeartGui_clear_viewport();
}
