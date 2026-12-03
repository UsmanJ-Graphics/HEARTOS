#pragma once

#include <stdint.h>

/* READ_MOUSE_EVENT returns zero when the queue is empty. A set valid bit marks
   an event; the remaining fields contain signed 16-bit deltas and buttons. */
#define HEARTOS_MOUSE_EVENT_VALID (1ULL << 63)
#define HEARTOS_MOUSE_EVENT_DX(event) ((int16_t)((event) & 0xFFFFu))
#define HEARTOS_MOUSE_EVENT_DY(event) ((int16_t)(((event) >> 16) & 0xFFFFu))
#define HEARTOS_MOUSE_EVENT_BUTTONS(event) (((event) >> 32) & 0x07u)

#define HEARTOS_MOUSE_BUTTON_LEFT 0x01u
#define HEARTOS_MOUSE_BUTTON_RIGHT 0x02u
#define HEARTOS_MOUSE_BUTTON_MIDDLE 0x04u
