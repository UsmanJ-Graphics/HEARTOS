#pragma once

/*
 * Tick-driven window border transition state for the HeartOS desktop.
 *
 * This header is intentionally freestanding and free of syscalls so the same
 * timing logic can be exercised by a host test. Callers supply the current PIT
 * tick (100 Hz), which keeps transitions nonblocking and independent of how
 * many times the event loop happens to wake up or how long a redraw takes.
 */

#include <stdint.h>

enum
{
    WINDOW_TRANSITION_DURATION_TICKS = 12, /* 120 ms at 100 Hz */
    WINDOW_TRANSITION_PHASE_TICKS = 2,
    WINDOW_TRANSITION_PHASE_COUNT = 6,
    WINDOW_TRANSITION_BORDER = 2,
    WINDOW_TRANSITION_RECT_COUNT = 4
};

typedef enum
{
    WINDOW_TRANSITION_EVENT_NONE = 0,
    WINDOW_TRANSITION_EVENT_PHASE_CHANGED = 1,
    WINDOW_TRANSITION_EVENT_FINISHED = 2
} WindowTransitionEvent;

typedef struct
{
    uint32_t x;
    uint32_t y;
    uint32_t width;
    uint32_t height;
    uint64_t start_tick;
    uint8_t phase;
    int opening;
    int active;
    /* Set once the first frame has been drawn. The clock starts then, so a
     * slow full-desktop redraw cannot consume the animation before it is
     * ever visible. */
    int anchored;
} WindowTransition;

typedef struct
{
    uint32_t x;
    uint32_t y;
    uint32_t width;
    uint32_t height;
} WindowTransitionRect;

static inline void window_transition_begin(WindowTransition* transition,
                                           uint32_t x, uint32_t y,
                                           uint32_t width, uint32_t height,
                                           int opening, uint64_t now)
{
    transition->x = x;
    transition->y = y;
    transition->width = width;
    transition->height = height;
    transition->start_tick = now;
    transition->phase = 0;
    transition->opening = opening;
    transition->active = 1;
    transition->anchored = 0;
}

static inline void window_transition_cancel(WindowTransition* transition)
{
    transition->active = 0;
    transition->anchored = 0;
}

/* Restart the clock at the moment the first frame became visible. */
static inline void window_transition_anchor(WindowTransition* transition,
                                            uint64_t now)
{
    if (transition->active && !transition->anchored)
    {
        transition->start_tick = now;
        transition->anchored = 1;
    }
}

/*
 * Advance to `now`. Runs on every event-loop wakeup (key or tick), so held
 * keys cannot freeze a transition. Late callers skip straight to the phase
 * that matches the elapsed time. A tick counter that moves backwards ends the
 * transition so its border is always cleaned up.
 */
static inline WindowTransitionEvent window_transition_update(
    WindowTransition* transition, uint64_t now)
{
    if (!transition->active)
        return WINDOW_TRANSITION_EVENT_NONE;
    if (!transition->anchored)
    {
        window_transition_anchor(transition, now);
        return WINDOW_TRANSITION_EVENT_NONE;
    }
    if (now < transition->start_tick)
    {
        transition->active = 0;
        return WINDOW_TRANSITION_EVENT_FINISHED;
    }
    const uint64_t elapsed = now - transition->start_tick;
    if (elapsed >= WINDOW_TRANSITION_DURATION_TICKS)
    {
        transition->active = 0;
        return WINDOW_TRANSITION_EVENT_FINISHED;
    }
    uint64_t phase = elapsed / WINDOW_TRANSITION_PHASE_TICKS;
    if (phase >= WINDOW_TRANSITION_PHASE_COUNT)
        phase = WINDOW_TRANSITION_PHASE_COUNT - 1;
    if (phase == transition->phase)
        return WINDOW_TRANSITION_EVENT_NONE;
    transition->phase = (uint8_t)phase;
    return WINDOW_TRANSITION_EVENT_PHASE_CHANGED;
}

static inline unsigned window_transition_push_clipped(
    WindowTransitionRect* rects, unsigned count, uint64_t x, uint64_t y,
    uint64_t width, uint64_t height, uint32_t display_width,
    uint32_t display_height)
{
    if (width == 0 || height == 0 || x >= display_width ||
        y >= display_height)
        return count;
    if (width > display_width - x)
        width = display_width - x;
    if (height > display_height - y)
        height = display_height - y;
    rects[count].x = (uint32_t)x;
    rects[count].y = (uint32_t)y;
    rects[count].width = (uint32_t)width;
    rects[count].height = (uint32_t)height;
    return count + 1;
}

/*
 * Fill up to four non-overlapping border rectangles (top, bottom, left,
 * right) for the window's true geometry, each clipped to the display, so a
 * window hanging off a screen edge does not get a border drawn at that edge.
 * Returns the number of non-empty rectangles written. Degenerate windows
 * cannot underflow.
 */
static inline unsigned window_transition_outline(
    const WindowTransition* transition, uint32_t display_width,
    uint32_t display_height,
    WindowTransitionRect rects[WINDOW_TRANSITION_RECT_COUNT])
{
    if (!transition->active || transition->width == 0 ||
        transition->height == 0)
        return 0;
    const uint64_t x = transition->x;
    const uint64_t y = transition->y;
    const uint64_t width = transition->width;
    const uint64_t height = transition->height;
    const uint64_t top_h = height < WINDOW_TRANSITION_BORDER
        ? height : WINDOW_TRANSITION_BORDER;
    const uint64_t left_w = width < WINDOW_TRANSITION_BORDER
        ? width : WINDOW_TRANSITION_BORDER;
    unsigned count = 0;
    count = window_transition_push_clipped(rects, count, x, y, width, top_h,
                                           display_width, display_height);
    if (height > top_h)
    {
        const uint64_t bottom_h = height - top_h < WINDOW_TRANSITION_BORDER
            ? height - top_h : WINDOW_TRANSITION_BORDER;
        count = window_transition_push_clipped(
            rects, count, x, y + height - bottom_h, width, bottom_h,
            display_width, display_height);
    }
    if (height > 2 * WINDOW_TRANSITION_BORDER)
    {
        const uint64_t side_y = y + WINDOW_TRANSITION_BORDER;
        const uint64_t side_h = height - 2 * WINDOW_TRANSITION_BORDER;
        count = window_transition_push_clipped(rects, count, x, side_y,
                                               left_w, side_h,
                                               display_width, display_height);
        if (width > left_w)
        {
            const uint64_t right_w = width - left_w < WINDOW_TRANSITION_BORDER
                ? width - left_w : WINDOW_TRANSITION_BORDER;
            count = window_transition_push_clipped(
                rects, count, x + width - right_w, side_y, right_w, side_h,
                display_width, display_height);
        }
    }
    return count;
}
