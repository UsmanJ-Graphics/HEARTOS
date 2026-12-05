/* Deterministic host test for the desktop window-border transition timing
 * and geometry (user/gui/transition.h). No kernel, QEMU, Unicorn or third-
 * party packages are required. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../user/gui/transition.h"

_Static_assert(WINDOW_TRANSITION_DURATION_TICKS * 10 == 120,
               "transition must last 120 ms at the 100 Hz PIT rate");
_Static_assert(WINDOW_TRANSITION_DURATION_TICKS ==
               WINDOW_TRANSITION_PHASE_TICKS * WINDOW_TRANSITION_PHASE_COUNT,
               "phases must exactly tile the duration");

static int failures;
#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++failures; } } \
    while (0)

static void test_basic_timeline(void)
{
    WindowTransition t = {0};
    CHECK(window_transition_update(&t, 5) == WINDOW_TRANSITION_EVENT_NONE);
    window_transition_begin(&t, 10, 20, 300, 200, 1, 100);
    CHECK(t.active && !t.anchored && t.phase == 0 && t.opening == 1);
    /* Slow first redraw: the clock starts when the first frame is drawn. */
    window_transition_anchor(&t, 105);
    CHECK(t.anchored && t.start_tick == 105);
    window_transition_anchor(&t, 150); /* second anchor must not restart */
    CHECK(t.start_tick == 105);

    static const WindowTransitionEvent expected[WINDOW_TRANSITION_DURATION_TICKS + 1] = {
        WINDOW_TRANSITION_EVENT_NONE,          /* elapsed 0  phase 0 */
        WINDOW_TRANSITION_EVENT_NONE,          /* 1 */
        WINDOW_TRANSITION_EVENT_PHASE_CHANGED, /* 2  phase 1 */
        WINDOW_TRANSITION_EVENT_NONE,          /* 3 */
        WINDOW_TRANSITION_EVENT_PHASE_CHANGED, /* 4  phase 2 */
        WINDOW_TRANSITION_EVENT_NONE,          /* 5 */
        WINDOW_TRANSITION_EVENT_PHASE_CHANGED, /* 6  phase 3 */
        WINDOW_TRANSITION_EVENT_NONE,          /* 7 */
        WINDOW_TRANSITION_EVENT_PHASE_CHANGED, /* 8  phase 4 */
        WINDOW_TRANSITION_EVENT_NONE,          /* 9 */
        WINDOW_TRANSITION_EVENT_PHASE_CHANGED, /* 10 phase 5 */
        WINDOW_TRANSITION_EVENT_NONE,          /* 11 */
        WINDOW_TRANSITION_EVENT_FINISHED       /* 12 */
    };
    for (unsigned elapsed = 0; elapsed <= WINDOW_TRANSITION_DURATION_TICKS;
         ++elapsed)
    {
        CHECK(window_transition_update(&t, 105 + elapsed) ==
              expected[elapsed]);
        if (elapsed < WINDOW_TRANSITION_DURATION_TICKS)
            CHECK(t.phase == elapsed / WINDOW_TRANSITION_PHASE_TICKS);
    }
    CHECK(!t.active);
    CHECK(window_transition_update(&t, 200) == WINDOW_TRANSITION_EVENT_NONE);
}

static void test_repeated_wakeups_do_not_advance(void)
{
    /* Held keys wake the loop many times per tick; the same tick must never
     * change state (and different wakeups must not count as ticks). */
    WindowTransition t = {0};
    window_transition_begin(&t, 0, 0, 100, 100, 0, 50);
    window_transition_anchor(&t, 50);
    for (int i = 0; i < 1000; ++i)
        CHECK(window_transition_update(&t, 51) ==
              WINDOW_TRANSITION_EVENT_NONE);
    CHECK(t.active && t.phase == 0);
    CHECK(window_transition_update(&t, 52) ==
          WINDOW_TRANSITION_EVENT_PHASE_CHANGED);
    for (int i = 0; i < 1000; ++i)
        CHECK(window_transition_update(&t, 52) ==
              WINDOW_TRANSITION_EVENT_NONE);
}

static void test_late_updates_skip_phases_and_finish(void)
{
    WindowTransition t = {0};
    window_transition_begin(&t, 0, 0, 100, 100, 1, 0);
    window_transition_anchor(&t, 0);
    CHECK(window_transition_update(&t, 9) ==
          WINDOW_TRANSITION_EVENT_PHASE_CHANGED);
    CHECK(t.phase == 4);
    CHECK(window_transition_update(&t, 1000000) ==
          WINDOW_TRANSITION_EVENT_FINISHED);
    CHECK(!t.active);

    window_transition_begin(&t, 0, 0, 100, 100, 1, 0);
    window_transition_anchor(&t, 0);
    CHECK(window_transition_update(&t, 12) ==
          WINDOW_TRANSITION_EVENT_FINISHED);
}

static void test_unanchored_update_anchors_itself(void)
{
    WindowTransition t = {0};
    window_transition_begin(&t, 0, 0, 100, 100, 1, 10);
    CHECK(window_transition_update(&t, 500) == WINDOW_TRANSITION_EVENT_NONE);
    CHECK(t.anchored && t.start_tick == 500 && t.active);
    CHECK(window_transition_update(&t, 502) ==
          WINDOW_TRANSITION_EVENT_PHASE_CHANGED);
}

static void test_restart_cancel_and_clock_faults(void)
{
    WindowTransition t = {0};
    window_transition_begin(&t, 0, 0, 100, 100, 1, 0);
    window_transition_anchor(&t, 0);
    CHECK(window_transition_update(&t, 6) ==
          WINDOW_TRANSITION_EVENT_PHASE_CHANGED);
    /* A new begin (for example close right after open) restarts cleanly. */
    window_transition_begin(&t, 5, 6, 70, 80, 0, 6);
    CHECK(t.active && !t.opening && t.phase == 0 && !t.anchored &&
          t.x == 5 && t.y == 6 && t.width == 70 && t.height == 80);
    window_transition_cancel(&t);
    CHECK(!t.active);
    CHECK(window_transition_update(&t, 100) == WINDOW_TRANSITION_EVENT_NONE);

    /* A tick counter that moves backwards must still clean up. */
    window_transition_begin(&t, 0, 0, 100, 100, 1, 100);
    window_transition_anchor(&t, 100);
    CHECK(window_transition_update(&t, 99) ==
          WINDOW_TRANSITION_EVENT_FINISHED);
    CHECK(!t.active);

    /* Large tick values do not overflow. */
    window_transition_begin(&t, 0, 0, 100, 100, 1, UINT64_MAX - 5);
    window_transition_anchor(&t, UINT64_MAX - 5);
    CHECK(window_transition_update(&t, UINT64_MAX) ==
          WINDOW_TRANSITION_EVENT_PHASE_CHANGED);
    CHECK(t.phase == 2);
}

static void test_one_tick_stepping_visits_every_phase_once(void)
{
    WindowTransition t = {0};
    window_transition_begin(&t, 0, 0, 64, 64, 1, 1000);
    window_transition_anchor(&t, 1000);
    unsigned changes = 0, finished = 0;
    unsigned last = 0;
    for (uint64_t now = 1000; now < 1100; ++now)
    {
        const WindowTransitionEvent e = window_transition_update(&t, now);
        if (e == WINDOW_TRANSITION_EVENT_PHASE_CHANGED)
        {
            ++changes;
            CHECK(t.phase == last + 1);
            CHECK(t.phase < WINDOW_TRANSITION_PHASE_COUNT);
            last = t.phase;
        }
        else if (e == WINDOW_TRANSITION_EVENT_FINISHED)
        {
            ++finished;
            CHECK(now - 1000 == WINDOW_TRANSITION_DURATION_TICKS);
        }
    }
    CHECK(changes == WINDOW_TRANSITION_PHASE_COUNT - 1);
    CHECK(finished == 1);
}

enum { BM_W = 40, BM_H = 30 };

static void fill(uint8_t* bm, uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                 uint8_t value, int* overlap)
{
    for (uint32_t yy = y; yy < y + h; ++yy)
        for (uint32_t xx = x; xx < x + w; ++xx)
        {
            CHECK(xx < BM_W && yy < BM_H); /* never draws out of bounds */
            if (xx < BM_W && yy < BM_H)
            {
                if (bm[yy * BM_W + xx] && overlap)
                    ++*overlap;
                bm[yy * BM_W + xx] = value;
            }
        }
}

/* Reference: the original four full-size border strips, clipped. */
static void reference(uint8_t* bm, uint32_t x, uint32_t y, uint32_t w,
                      uint32_t h)
{
    for (uint32_t yy = 0; yy < BM_H; ++yy)
        for (uint32_t xx = 0; xx < BM_W; ++xx)
        {
            if (xx < x || yy < y || xx >= x + w || yy >= y + h)
                continue;
            const uint32_t rx = xx - x, ry = yy - y;
            if (ry < 2 || ry >= h - 2 || rx < 2 || rx >= w - 2)
                bm[yy * BM_W + xx] = 1;
        }
}

static void test_outline_geometry(void)
{
    for (uint32_t w = 0; w <= 12; ++w)
        for (uint32_t h = 0; h <= 12; ++h)
            for (uint32_t x = 0; x < BM_W + 2; x += 7)
                for (uint32_t y = 0; y < BM_H + 2; y += 5)
                {
                    WindowTransition t = {0};
                    window_transition_begin(&t, x, y, w, h, 1, 0);
                    WindowTransitionRect rects[WINDOW_TRANSITION_RECT_COUNT];
                    const unsigned n = window_transition_outline(
                        &t, BM_W, BM_H, rects);
                    CHECK(n <= WINDOW_TRANSITION_RECT_COUNT);
                    uint8_t got[BM_H * BM_W] = {0};
                    uint8_t want[BM_H * BM_W] = {0};
                    int overlap = 0;
                    for (unsigned i = 0; i < n; ++i)
                    {
                        CHECK(rects[i].width > 0 && rects[i].height > 0);
                        fill(got, rects[i].x, rects[i].y, rects[i].width,
                             rects[i].height, 1, &overlap);
                    }
                    CHECK(overlap == 0);
                    if (w >= 1 && h >= 1)
                    {
                        /* The reference formula underflows below 2 px, so
                         * only compare windows that have real borders. */
                        if (w >= 4 && h >= 4)
                        {
                            reference(want, x, y, w, h);
                            CHECK(memcmp(got, want, sizeof(got)) == 0);
                        }
                    }
                }
    /* Typical window: exact border pixel count. */
    WindowTransition t = {0};
    window_transition_begin(&t, 4, 3, 20, 10, 0, 0);
    WindowTransitionRect rects[WINDOW_TRANSITION_RECT_COUNT];
    CHECK(window_transition_outline(&t, BM_W, BM_H, rects) == 4);
    unsigned area = 0;
    for (unsigned i = 0; i < 4; ++i)
        area += rects[i].width * rects[i].height;
    CHECK(area == 20 * 10 - 16 * 6);
    window_transition_cancel(&t);
    CHECK(window_transition_outline(&t, BM_W, BM_H, rects) == 0);
}

int main(void)
{
    test_basic_timeline();
    test_repeated_wakeups_do_not_advance();
    test_late_updates_skip_phases_and_finish();
    test_unanchored_update_anchors_itself();
    test_restart_cancel_and_clock_faults();
    test_one_tick_stepping_visits_every_phase_once();
    test_outline_geometry();
    if (failures)
    {
        printf("gui_transition_host_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("gui_transition_host_test: all checks passed\n");
    return 0;
}
