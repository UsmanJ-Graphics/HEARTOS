#pragma once

#include "win64_gui_abi.hpp"

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace Win64
{
namespace Gui
{
    struct HostHooks
    {
        uint64_t (*alloc_page)();
        bool (*free_page)(uint64_t phys);
        uint8_t* (*phys_to_ptr)(uint64_t phys);
        bool (*copy_from_user)(void* dst, uint64_t src_va, size_t len);
        bool (*copy_to_user)(uint64_t dst_va, const void* src, size_t len);
        bool (*user_writable)(uint64_t va, size_t len);
        uint64_t (*current_pid)();
        uint64_t (*get_ticks)();
        bool (*get_display_size)(uint32_t* w, uint32_t* h);
        bool (*blit_row)(uint32_t x, uint32_t y, uint32_t count, const uint32_t* rgb);
        bool (*capture_background)();
        bool (*restore_background)();
        void (*release_background)();
        bool (*set_pointer)(uint32_t x, uint32_t y, uint32_t buttons);
        void (*restore_console)();
        bool (*read_key)(uint16_t* key);
        bool (*read_mouse_event)(uint64_t* event);
        void (*flush_mouse_events)();
    };

    void install_hooks(const HostHooks& hooks);
    void reset_all();
    void cleanup_process(uint64_t process_id);
    bool process_has_windows(uint64_t process_id);

    /* Syscall 120: USER32 dispatch (op, a1, a2, a3, a4) -> Win64 return value. */
    uint64_t dispatch_user32(uint32_t op, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4);

    /* Syscall 121: GDI32 dispatch (op, a1, a2, a3, a4) -> Win64 return value. */
    uint64_t dispatch_gdi32(uint32_t op, uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4);

    /* Syscall 122: Composite all visible windows + cursor to GOP display. */
    bool present_desktop();

    /* Syscall 123: Poll hardware keyboard/mouse and route into focused window. */
    uint32_t poll_input(uint32_t timeout_ms);

    /* Keep the compositor pointer state aligned with a native HeartOS GUI
     * (HDesktop) that owns the screen while no Win64 GUI session is active.
     * This only updates coordinates/buttons; it never posts input messages. */
    void set_pointer_position(int32_t x, int32_t y, uint32_t buttons);
}
}
}
