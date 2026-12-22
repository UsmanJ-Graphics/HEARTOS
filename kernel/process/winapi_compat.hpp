#pragma once

#include "pe64.hpp"

#include <stddef.h>
#include <stdint.h>

namespace Process
{
namespace WinAPI
{
    constexpr size_t STUB_PAGE_SIZE = 4096;
    constexpr size_t COMMAND_LINE_WIDE_OFFSET = 512;
    constexpr size_t COMMAND_LINE_MAX_CHARS = 320;
    constexpr uint32_t INITIALIZE_CRITICAL_SECTION_OFFSET = 0x000;
    constexpr uint32_t DELETE_CRITICAL_SECTION_OFFSET = 0x020;
    constexpr uint32_t ENTER_CRITICAL_SECTION_OFFSET = 0x040;
    constexpr uint32_t LEAVE_CRITICAL_SECTION_OFFSET = 0x060;
    constexpr uint32_t TRY_ENTER_CRITICAL_SECTION_OFFSET = 0x080;
    constexpr uint32_t SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET = 0x0A0;
    constexpr uint32_t CRITICAL_SECTION_FAILFAST_OFFSET = 0x0E0;
    constexpr uint32_t EXIT_PROCESS_OFFSET = 0x100;
    constexpr uint32_t GET_STD_HANDLE_OFFSET = 0x120;
    constexpr uint32_t GET_LAST_ERROR_OFFSET = 0x160;
    constexpr uint32_t WRITE_FILE_OFFSET = 0x180;
    constexpr uint32_t WRITE_CONSOLE_A_OFFSET = 0x180;
    constexpr uint32_t VIRTUAL_ALLOC_OFFSET = 0x1C0;
    constexpr uint32_t VIRTUAL_FREE_OFFSET = 0x200;
    constexpr uint32_t GET_PROCESS_HEAP_OFFSET = 0x240;
    constexpr uint32_t GET_SYSTEM_FILETIME_OFFSET = 0x246;
    constexpr uint32_t HEAP_ALLOC_OFFSET = 0x260;
    constexpr uint32_t HEAP_FREE_OFFSET = 0x2C0;
    constexpr uint32_t CREATE_FILE_A_OFFSET = 0x300;
    constexpr uint32_t READ_FILE_OFFSET = 0x340;
    constexpr uint32_t CLOSE_HANDLE_OFFSET = 0x380;
    constexpr uint32_t SET_FILE_POINTER_OFFSET = 0x3A0;
    constexpr uint32_t CREATE_EVENT_A_OFFSET = 0x3E0;
    constexpr uint32_t WAIT_FOR_MULTIPLE_OBJECTS_OFFSET = 0x410;
    constexpr uint32_t CREATE_MUTEX_A_OFFSET = 0xE20;
    constexpr uint32_t RELEASE_MUTEX_OFFSET = 0xE60;
    constexpr uint32_t SET_PROCESS_AFFINITY_MASK_OFFSET = 0xE00;
    constexpr uint32_t SET_FILE_POINTER_EX_OFFSET = 0x7C0;
    constexpr uint32_t GET_FILE_SIZE_EX_OFFSET = 0x440;
    constexpr uint32_t GET_FILE_ATTRIBUTES_A_OFFSET = 0x480;
    constexpr uint32_t GET_TICK_COUNT64_OFFSET = 0x4C0;
    constexpr uint32_t GET_STARTUP_INFO_A_OFFSET = 0x4D0;
    constexpr uint32_t GET_FILE_TYPE_OFFSET = 0x500;
    constexpr uint32_t GET_CURRENT_PROCESS_ID_OFFSET = 0x540;
    constexpr uint32_t GET_PROCESS_AFFINITY_MASK_OFFSET = 0x548;
    constexpr uint32_t GET_CURRENT_PROCESS_OFFSET = 0x580;
    constexpr uint32_t TERMINATE_PROCESS_OFFSET = 0x527;
    constexpr uint32_t SET_EVENT_OFFSET = 0x590;
    constexpr uint32_t GET_CURRENT_THREAD_ID_OFFSET = 0x5C0;
    constexpr uint32_t GET_CURRENT_THREAD_OFFSET = 0x5D0;
    constexpr uint32_t GET_THREAD_PRIORITY_OFFSET = 0x5E0;
    constexpr uint32_t SLEEP_OFFSET = 0x600;
    constexpr uint32_t GET_FILE_SIZE_OFFSET = 0x640;
    constexpr uint32_t IS_DBCS_LEAD_BYTE_EX_OFFSET = 0x621;
    constexpr uint32_t IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET = 0x5B6;
    constexpr uint32_t IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET = 0x65C;
constexpr uint32_t IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET = 0x75A;
constexpr uint32_t MULTIBYTE_TO_WIDECHAR_OFFSET = 0x168;
constexpr uint32_t WIDECHAR_TO_MULTIBYTE_OFFSET = 0x814;
constexpr uint32_t VIRTUALQUERY_OFFSET = 0x1AC;
constexpr uint32_t SET_LAST_ERROR_OFFSET = 0x680;
    constexpr uint32_t SET_LAST_ERROR_FROM_ERRNO_OFFSET = 0x6C0;
    constexpr uint32_t GET_TICK_COUNT_OFFSET = 0x700;
    constexpr uint32_t RESET_EVENT_OFFSET = 0x710;
    constexpr uint32_t QUERY_PERFORMANCE_COUNTER_OFFSET = 0x740;
    constexpr uint32_t QUERY_PERFORMANCE_FREQUENCY_OFFSET = 0x780;
    constexpr uint32_t WAIT_FOR_SINGLE_OBJECT_OFFSET = 0x7A0;
    constexpr uint32_t CREATE_SEMAPHORE_A_OFFSET = 0xEA0;
    constexpr uint32_t RELEASE_SEMAPHORE_OFFSET = 0xEE0;
    constexpr uint32_t CRT_MEMCPY_OFFSET = 0x800;
    constexpr uint32_t CRT_MEMMOVE_OFFSET = 0x840;
    constexpr uint32_t CRT_MEMSET_OFFSET = 0x880;
    constexpr uint32_t CRT_MEMCMP_OFFSET = 0x8C0;
    constexpr uint32_t CRT_STRLEN_OFFSET = 0x900;
    constexpr uint32_t CRT_STRCMP_OFFSET = 0x940;
    constexpr uint32_t CRT_STRCPY_OFFSET = 0x980;
    constexpr uint32_t CRT_ISSPACE_OFFSET = 0x9A0;
    // C-locale exports in previously unused slots; existing offsets unchanged.
    constexpr uint32_t CRT_TOWLOWER_OFFSET = 0x0C0;
    constexpr uint32_t CRT_TOWUPPER_OFFSET = 0x728;
    constexpr uint32_t CRT_WCSCOLL_OFFSET = 0x894;
    constexpr uint32_t CRT_STRXFRM_OFFSET = 0x298;
    constexpr uint32_t CRT_WCSXFRM_OFFSET = 0xA12;
    constexpr uint32_t CRT_INITTERM_OFFSET = 0xBDD;
    constexpr uint32_t CRT_MALLOC_OFFSET = 0x9C0;
    constexpr uint32_t DUPLICATE_HANDLE_OFFSET = 0x9D5;
    constexpr uint32_t CRT_FREE_OFFSET = 0xA00;
    constexpr uint32_t GET_MODULE_HANDLE_A_OFFSET = 0xA40;
    constexpr uint32_t GET_MODULE_HANDLE_W_OFFSET = 0xA80;
    constexpr uint32_t GET_MODULE_FILE_NAME_A_OFFSET = 0xAC0;
    constexpr uint32_t GET_HANDLE_INFORMATION_OFFSET = 0xAF4;
    constexpr uint32_t GET_MODULE_FILE_NAME_W_OFFSET = 0xB40;
    constexpr uint32_t ADD_ATOM_A_OFFSET = 0xB80;
    constexpr uint32_t FIND_ATOM_A_OFFSET = 0xBA0;
    constexpr uint32_t GET_ATOM_NAME_A_OFFSET = 0xBC0;
    constexpr uint32_t GET_COMMAND_LINE_A_OFFSET = 0xC00;
    constexpr uint32_t GET_COMMAND_LINE_W_OFFSET = 0xC20;
    constexpr uint32_t MODULE_PATH_DATA_OFFSET = 0xC40;
    constexpr uint32_t MODULE_PATH_WIDE_OFFSET = 0xD80;
    constexpr uint32_t GET_FILE_ATTRIBUTES_W_OFFSET = 0xF00;
    constexpr uint32_t CRT_MEMCHR_OFFSET = 0xA60;
    constexpr uint32_t CRT_STRNCMP_OFFSET = 0xA98;
    constexpr uint32_t CRT_WCSLEN_OFFSET = 0xB10;
    constexpr uint32_t CRT_STRNICMP_OFFSET = 0x911;
    constexpr uint32_t CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET = 0xB20;
    constexpr uint32_t CRT_CALLOC_OFFSET = 0xF80;
    constexpr uint32_t CRT_REALLOC_OFFSET = 0xFA0;
    constexpr uint32_t VIRTUALPROTECT_OFFSET = 0xFDC;
    constexpr uint32_t GET_PROC_ADDRESS_OFFSET = 0xE8D;
    constexpr uint32_t RETURN_TO_EXIT_OFFSET = 0x150;
    constexpr uint32_t TLS_ALLOC_OFFSET = 0x128;
    constexpr uint32_t TLS_GET_VALUE_OFFSET = 0x137;
    constexpr uint32_t TLS_SET_VALUE_OFFSET = 0x141;

    // Separate process-private RW state and RX extensions, immediately after
    // the four stack pages. Old 4 KiB stub and command-line offsets do not move.
    constexpr uint32_t CRT_STATE_OFFSET = 0x6000;
    constexpr uint32_t CRT_CODE_OFFSET = 0x7000;
    constexpr uint32_t CRT_CODE2_OFFSET = 0x8000;
    /* Phase 18 runtime RX page, PEB RW page, and main-thread TEB RW page. */
    constexpr uint32_t PHASE18_CODE_OFFSET = 0x9000;
    constexpr uint32_t PEB_OFFSET = 0xA000;
    constexpr uint32_t TEB_OFFSET = 0xB000;
    /* Phase 19 runtime RX page and process-local RW data page (__pioinfo, LDR, wide pushback). */
    constexpr uint32_t PHASE19_CODE_OFFSET = 0xC000;
    constexpr uint32_t PHASE19_DATA_OFFSET = 0xD000;
    /* Phase 20 Windows GUI runtime RX stub pages (USER32.dll and GDI32.dll). */
    constexpr uint32_t PHASE20_USER32_OFFSET = 0xE000;
    constexpr uint32_t PHASE20_GDI32_OFFSET = 0xF000;
    /* USER32.dll stub entry points (match scripts/phase20_user32_stubs.S .org). */
    constexpr uint32_t P20_U32_REGISTER_CLASS_A = PHASE20_USER32_OFFSET + 0x020;
    constexpr uint32_t P20_U32_REGISTER_CLASS_W = PHASE20_USER32_OFFSET + 0x050;
    constexpr uint32_t P20_U32_REGISTER_CLASS_EX_A = PHASE20_USER32_OFFSET + 0x080;
    constexpr uint32_t P20_U32_REGISTER_CLASS_EX_W = PHASE20_USER32_OFFSET + 0x0B0;
    constexpr uint32_t P20_U32_UNREGISTER_CLASS_A = PHASE20_USER32_OFFSET + 0x0E0;
    constexpr uint32_t P20_U32_UNREGISTER_CLASS_W = PHASE20_USER32_OFFSET + 0x110;
    constexpr uint32_t P20_U32_CREATE_WINDOW_EX_A = PHASE20_USER32_OFFSET + 0x140;
    constexpr uint32_t P20_U32_CREATE_WINDOW_EX_W = PHASE20_USER32_OFFSET + 0x150;
    constexpr uint32_t P20_U32_DESTROY_WINDOW = PHASE20_USER32_OFFSET + 0xE70;
    constexpr uint32_t P20_U32_IS_WINDOW = PHASE20_USER32_OFFSET + 0x270;
    constexpr uint32_t P20_U32_SHOW_WINDOW = PHASE20_USER32_OFFSET + 0x2A0;
    constexpr uint32_t P20_U32_UPDATE_WINDOW = PHASE20_USER32_OFFSET + 0x2D0;
    constexpr uint32_t P20_U32_MOVE_WINDOW = PHASE20_USER32_OFFSET + 0x300;
    constexpr uint32_t P20_U32_SET_WINDOW_POS = PHASE20_USER32_OFFSET + 0x350;
    constexpr uint32_t P20_U32_GET_WINDOW_RECT = PHASE20_USER32_OFFSET + 0x3A0;
    constexpr uint32_t P20_U32_GET_CLIENT_RECT = PHASE20_USER32_OFFSET + 0x3D0;
    constexpr uint32_t P20_U32_GET_WINDOW_TEXT_A = PHASE20_USER32_OFFSET + 0x400;
    constexpr uint32_t P20_U32_GET_WINDOW_TEXT_W = PHASE20_USER32_OFFSET + 0x430;
    constexpr uint32_t P20_U32_SET_WINDOW_TEXT_A = PHASE20_USER32_OFFSET + 0x460;
    constexpr uint32_t P20_U32_SET_WINDOW_TEXT_W = PHASE20_USER32_OFFSET + 0x490;
    constexpr uint32_t P20_U32_GET_PARENT = PHASE20_USER32_OFFSET + 0x4C0;
    constexpr uint32_t P20_U32_SET_PARENT = PHASE20_USER32_OFFSET + 0x4F0;
    constexpr uint32_t P20_U32_ENABLE_WINDOW = PHASE20_USER32_OFFSET + 0x520;
    constexpr uint32_t P20_U32_IS_WINDOW_ENABLED = PHASE20_USER32_OFFSET + 0x550;
    constexpr uint32_t P20_U32_IS_WINDOW_VISIBLE = PHASE20_USER32_OFFSET + 0x580;
    constexpr uint32_t P20_U32_GET_MESSAGE = PHASE20_USER32_OFFSET + 0x5B0;
    constexpr uint32_t P20_U32_PEEK_MESSAGE = PHASE20_USER32_OFFSET + 0x5F0;
    constexpr uint32_t P20_U32_POST_MESSAGE = PHASE20_USER32_OFFSET + 0x630;
    constexpr uint32_t P20_U32_POST_QUIT_MESSAGE = PHASE20_USER32_OFFSET + 0x660;
    constexpr uint32_t P20_U32_DEF_WINDOW_PROC = PHASE20_USER32_OFFSET + 0x690;
    constexpr uint32_t P20_U32_DISPATCH_MESSAGE = PHASE20_USER32_OFFSET + 0x6C0;
    constexpr uint32_t P20_U32_SEND_MESSAGE = PHASE20_USER32_OFFSET + 0x730;
    constexpr uint32_t P20_U32_TRANSLATE_MESSAGE = PHASE20_USER32_OFFSET + 0x7B0;
    constexpr uint32_t P20_U32_REGISTER_WM_A = PHASE20_USER32_OFFSET + 0x7C0;
    constexpr uint32_t P20_U32_REGISTER_WM_W = PHASE20_USER32_OFFSET + 0x7F0;
    constexpr uint32_t P20_U32_SET_FOCUS = PHASE20_USER32_OFFSET + 0x820;
    constexpr uint32_t P20_U32_GET_FOCUS = PHASE20_USER32_OFFSET + 0x850;
    constexpr uint32_t P20_U32_SET_CAPTURE = PHASE20_USER32_OFFSET + 0x880;
    constexpr uint32_t P20_U32_RELEASE_CAPTURE = PHASE20_USER32_OFFSET + 0x8B0;
    constexpr uint32_t P20_U32_GET_CAPTURE = PHASE20_USER32_OFFSET + 0x8E0;
    constexpr uint32_t P20_U32_SET_ACTIVE_WINDOW = PHASE20_USER32_OFFSET + 0x910;
    constexpr uint32_t P20_U32_GET_ACTIVE_WINDOW = PHASE20_USER32_OFFSET + 0x940;
    constexpr uint32_t P20_U32_GET_FOREGROUND_WINDOW = PHASE20_USER32_OFFSET + 0x970;
    constexpr uint32_t P20_U32_GET_KEY_STATE = PHASE20_USER32_OFFSET + 0x9A0;
    constexpr uint32_t P20_U32_GET_SYSTEM_METRICS = PHASE20_USER32_OFFSET + 0x9D0;
    constexpr uint32_t P20_U32_INVALIDATE_RECT = PHASE20_USER32_OFFSET + 0xA00;
    constexpr uint32_t P20_U32_OPEN_CLIPBOARD = PHASE20_USER32_OFFSET + 0xA30;
    constexpr uint32_t P20_U32_CLOSE_CLIPBOARD = PHASE20_USER32_OFFSET + 0xA60;
    constexpr uint32_t P20_U32_EMPTY_CLIPBOARD = PHASE20_USER32_OFFSET + 0xA90;
    constexpr uint32_t P20_U32_SET_CLIPBOARD_DATA = PHASE20_USER32_OFFSET + 0xAC0;
    constexpr uint32_t P20_U32_GET_CLIPBOARD_DATA = PHASE20_USER32_OFFSET + 0xAF0;
    constexpr uint32_t P20_U32_IS_CLIP_AVAIL = PHASE20_USER32_OFFSET + 0xB20;
    constexpr uint32_t P20_U32_SET_TIMER = PHASE20_USER32_OFFSET + 0xB50;
    constexpr uint32_t P20_U32_KILL_TIMER = PHASE20_USER32_OFFSET + 0xB80;
    constexpr uint32_t P20_U32_SET_WINDOW_LONG_PTR = PHASE20_USER32_OFFSET + 0xBB0;
    constexpr uint32_t P20_U32_GET_WINDOW_LONG_PTR = PHASE20_USER32_OFFSET + 0xBE0;
    constexpr uint32_t P20_U32_GET_DLG_ITEM = PHASE20_USER32_OFFSET + 0xC10;
    constexpr uint32_t P20_U32_MESSAGE_BOX_A = PHASE20_USER32_OFFSET + 0xC40;
    constexpr uint32_t P20_U32_MESSAGE_BOX_W = PHASE20_USER32_OFFSET + 0xC50;
    constexpr uint32_t P20_U32_GET_DC = PHASE20_USER32_OFFSET + 0xCB0;
    constexpr uint32_t P20_U32_RELEASE_DC = PHASE20_USER32_OFFSET + 0xCE0;
    constexpr uint32_t P20_U32_BEGIN_PAINT = PHASE20_USER32_OFFSET + 0xD10;
    constexpr uint32_t P20_U32_END_PAINT = PHASE20_USER32_OFFSET + 0xD40;
    constexpr uint32_t P20_U32_FILL_RECT = PHASE20_USER32_OFFSET + 0xD70;
    constexpr uint32_t P20_U32_DRAW_TEXT_A = PHASE20_USER32_OFFSET + 0xDA0;
    constexpr uint32_t P20_U32_DRAW_TEXT_W = PHASE20_USER32_OFFSET + 0xDB0;
    constexpr uint32_t P20_U32_LOAD_CURSOR = PHASE20_USER32_OFFSET + 0xE20;
    constexpr uint32_t P20_U32_LOAD_ICON = PHASE20_USER32_OFFSET + 0xE50;
    /* GDI32.dll stub entry points (match scripts/phase20_gdi32_stubs.S .org). */
    constexpr uint32_t P20_G32_CREATE_COMPAT_DC = PHASE20_GDI32_OFFSET + 0x020;
    constexpr uint32_t P20_G32_DELETE_DC = PHASE20_GDI32_OFFSET + 0x050;
    constexpr uint32_t P20_G32_CREATE_COMPAT_BMP = PHASE20_GDI32_OFFSET + 0x080;
    constexpr uint32_t P20_G32_CREATE_SOLID_BRUSH = PHASE20_GDI32_OFFSET + 0x0B0;
    constexpr uint32_t P20_G32_CREATE_PEN = PHASE20_GDI32_OFFSET + 0x0E0;
    constexpr uint32_t P20_G32_CREATE_FONT = PHASE20_GDI32_OFFSET + 0x110;
    constexpr uint32_t P20_G32_CREATE_FONT_INDIRECT = PHASE20_GDI32_OFFSET + 0x140;
    constexpr uint32_t P20_G32_SELECT_OBJECT = PHASE20_GDI32_OFFSET + 0x180;
    constexpr uint32_t P20_G32_DELETE_OBJECT = PHASE20_GDI32_OFFSET + 0x1B0;
    constexpr uint32_t P20_G32_GET_STOCK_OBJECT = PHASE20_GDI32_OFFSET + 0x1E0;
    constexpr uint32_t P20_G32_MOVE_TO_EX = PHASE20_GDI32_OFFSET + 0x210;
    constexpr uint32_t P20_G32_LINE_TO = PHASE20_GDI32_OFFSET + 0x240;
    constexpr uint32_t P20_G32_RECTANGLE = PHASE20_GDI32_OFFSET + 0x270;
    constexpr uint32_t P20_G32_ELLIPSE = PHASE20_GDI32_OFFSET + 0x280;
    constexpr uint32_t P20_G32_SET_PIXEL = PHASE20_GDI32_OFFSET + 0x2F0;
    constexpr uint32_t P20_G32_GET_PIXEL = PHASE20_GDI32_OFFSET + 0x320;
    constexpr uint32_t P20_G32_BIT_BLT = PHASE20_GDI32_OFFSET + 0x350;
    constexpr uint32_t P20_G32_STRETCH_BLT = PHASE20_GDI32_OFFSET + 0x3E0;
    constexpr uint32_t P20_G32_PAT_BLT = PHASE20_GDI32_OFFSET + 0x480;
    constexpr uint32_t P20_G32_SET_BK_MODE = PHASE20_GDI32_OFFSET + 0x4D0;
    constexpr uint32_t P20_G32_SET_TEXT_COLOR = PHASE20_GDI32_OFFSET + 0x500;
    constexpr uint32_t P20_G32_SET_BK_COLOR = PHASE20_GDI32_OFFSET + 0x530;
    constexpr uint32_t P20_G32_TEXT_OUT_A = PHASE20_GDI32_OFFSET + 0x560;
    constexpr uint32_t P20_G32_TEXT_OUT_W = PHASE20_GDI32_OFFSET + 0x570;
    constexpr uint32_t P20_G32_GET_TEXT_METRICS = PHASE20_GDI32_OFFSET + 0x5E0;
    constexpr uint32_t P20_G32_GET_TEXT_EXTENT_A = PHASE20_GDI32_OFFSET + 0x610;
    constexpr uint32_t P20_G32_GET_TEXT_EXTENT_W = PHASE20_GDI32_OFFSET + 0x640;
    constexpr uint32_t P20_G32_CREATE_DC = PHASE20_GDI32_OFFSET + 0x680;
    constexpr uint32_t P19_DLLONEXIT_OFFSET = PHASE19_CODE_OFFSET + 0x080;
    constexpr uint32_t P19_FTIME_OFFSET = PHASE19_CODE_OFFSET + 0x130;
    constexpr uint32_t P19_GETWC_OFFSET = PHASE19_CODE_OFFSET + 0x1f0;
    constexpr uint32_t P19_PUTWC_OFFSET = PHASE19_CODE_OFFSET + 0x270;
    constexpr uint32_t P19_UNGETWC_OFFSET = PHASE19_CODE_OFFSET + 0x2d0;
    constexpr uint32_t P19_STRFTIME_OFFSET = PHASE19_CODE_OFFSET + 0x960;
    constexpr uint32_t P19_WCSFTIME_OFFSET = PHASE19_CODE_OFFSET + 0x970;
    constexpr uint32_t P19_LOAD_LIBRARY_A_OFFSET = PHASE19_CODE_OFFSET + 0x980;
    constexpr uint32_t P19_LOAD_LIBRARY_W_OFFSET = PHASE19_CODE_OFFSET + 0x990;
    constexpr uint32_t P19_LOAD_LIBRARY_EX_A_OFFSET = PHASE19_CODE_OFFSET + 0x9a0;
    constexpr uint32_t P19_LOAD_LIBRARY_EX_W_OFFSET = PHASE19_CODE_OFFSET + 0x9b0;
    constexpr uint32_t P19_FREE_LIBRARY_OFFSET = PHASE19_CODE_OFFSET + 0xaa0;
    constexpr uint32_t P19_GMHE_A_OFFSET = PHASE19_CODE_OFFSET + 0xb30;
    constexpr uint32_t P19_GMHE_W_OFFSET = PHASE19_CODE_OFFSET + 0xb40;
    constexpr uint32_t P19_DISABLE_TLC_OFFSET = PHASE19_CODE_OFFSET + 0xb70;
    constexpr uint32_t P19_GET_PROC_ADDR_OFFSET = PHASE19_CODE_OFFSET + 0xba0;
    constexpr uint32_t P19_CREATE_FM_A_OFFSET = PHASE19_CODE_OFFSET + 0xbd0;
    constexpr uint32_t P19_CREATE_FM_W_OFFSET = PHASE19_CODE_OFFSET + 0xbe0;
    constexpr uint32_t P19_OPEN_FM_A_OFFSET = PHASE19_CODE_OFFSET + 0xc30;
    constexpr uint32_t P19_OPEN_FM_W_OFFSET = PHASE19_CODE_OFFSET + 0xc60;
    constexpr uint32_t P19_MAP_VIEW_OFFSET = PHASE19_CODE_OFFSET + 0xc90;
    constexpr uint32_t P19_MAP_VIEW_EX_OFFSET = PHASE19_CODE_OFFSET + 0xcd0;
    constexpr uint32_t P19_UNMAP_VIEW_OFFSET = PHASE19_CODE_OFFSET + 0xcf0;
    constexpr uint32_t P19_FLUSH_VIEW_OFFSET = PHASE19_CODE_OFFSET + 0xd20;
    constexpr uint32_t P19_GET_OVERLAPPED_OFFSET = PHASE19_CODE_OFFSET + 0xd50;
    constexpr uint32_t P19_CANCEL_IO_OFFSET = PHASE19_CODE_OFFSET + 0xd80;
    constexpr uint32_t P19_CANCEL_IO_EX_OFFSET = PHASE19_CODE_OFFSET + 0xd90;
    constexpr uint32_t P19_REG_OPEN_A_OFFSET = PHASE19_CODE_OFFSET + 0xdb0;
    constexpr uint32_t P19_REG_CREATE_A_OFFSET = PHASE19_CODE_OFFSET + 0xdd0;
    constexpr uint32_t P19_REG_QUERY_A_OFFSET = PHASE19_CODE_OFFSET + 0xdf0;
    constexpr uint32_t P19_REG_SET_A_OFFSET = PHASE19_CODE_OFFSET + 0xe30;
    constexpr uint32_t P19_REG_DELETE_A_OFFSET = PHASE19_CODE_OFFSET + 0xe70;
    constexpr uint32_t P19_REG_CLOSE_OFFSET = PHASE19_CODE_OFFSET + 0xe90;
    constexpr uint32_t P19_REG_ENUM_KEY_A_OFFSET = PHASE19_CODE_OFFSET + 0xec0;
    constexpr uint32_t P19_REG_ENUM_VAL_A_OFFSET = PHASE19_CODE_OFFSET + 0xef0;
    constexpr uint32_t P19_PIOINFO_OFFSET = PHASE19_DATA_OFFSET + 0x000;
    constexpr uint32_t P18_CREATE_THREAD_OFFSET = PHASE18_CODE_OFFSET + 0x0b0;
    constexpr uint32_t P18_BEGINTHREADEX_OFFSET = PHASE18_CODE_OFFSET + 0x130;
    constexpr uint32_t P18_EXIT_THREAD_OFFSET = PHASE18_CODE_OFFSET + 0x200;
    constexpr uint32_t P18_ENDTHREADEX_OFFSET = PHASE18_CODE_OFFSET + 0x220;
    constexpr uint32_t P18_GET_EXIT_CODE_THREAD_OFFSET = PHASE18_CODE_OFFSET + 0x230;
    constexpr uint32_t P18_SUSPEND_THREAD_OFFSET = PHASE18_CODE_OFFSET + 0x270;
    constexpr uint32_t P18_RESUME_THREAD_OFFSET = PHASE18_CODE_OFFSET + 0x2b0;
    constexpr uint32_t P18_SET_THREAD_PRIORITY_OFFSET = PHASE18_CODE_OFFSET + 0x2f0;
    constexpr uint32_t P18_GET_THREAD_CONTEXT_OFFSET = PHASE18_CODE_OFFSET + 0x330;
    constexpr uint32_t P18_SET_THREAD_CONTEXT_OFFSET = PHASE18_CODE_OFFSET + 0x370;
    constexpr uint32_t P18_LOCK_OFFSET = PHASE18_CODE_OFFSET + 0x3b0;
    constexpr uint32_t P18_UNLOCK_OFFSET = PHASE18_CODE_OFFSET + 0x3d0;
    constexpr uint32_t P18_RTL_CAPTURE_CONTEXT_OFFSET = PHASE18_CODE_OFFSET + 0x3f0;
    constexpr uint32_t P18_RTL_LOOKUP_FE_OFFSET = PHASE18_CODE_OFFSET + 0x4c0;
    constexpr uint32_t P18_RTL_ADD_FT_OFFSET = PHASE18_CODE_OFFSET + 0x510;
    constexpr uint32_t P18_RTL_VIRTUAL_UNWIND_OFFSET = PHASE18_CODE_OFFSET + 0x550;
    constexpr uint32_t P18_SET_UEF_OFFSET = PHASE18_CODE_OFFSET + 0x5f0;
    constexpr uint32_t P18_UEF_OFFSET = PHASE18_CODE_OFFSET + 0x610;
    constexpr uint32_t P18_C_SPECIFIC_HANDLER_OFFSET = PHASE18_CODE_OFFSET + 0x630;
    constexpr uint32_t P18_SETJMP_OFFSET = PHASE18_CODE_OFFSET + 0x7e0;
    constexpr uint32_t P18_LONGJMP_OFFSET = PHASE18_CODE_OFFSET + 0x8a0;
    constexpr uint32_t P18_SIGNAL_OFFSET = PHASE18_CODE_OFFSET + 0x960;
    constexpr uint32_t P18_RTL_UNWIND_EX_OFFSET = PHASE18_CODE_OFFSET + 0x9b0;
    constexpr uint32_t P18_RAISE_EXCEPTION_OFFSET = PHASE18_CODE_OFFSET + 0xb20;
    constexpr uint32_t CRT_EXIT_STATE = 0xe20;
    constexpr uint32_t CRT_APP_TYPE = 0xe24;
    constexpr uint32_t CRT_ONEXIT_COUNT = 0xe28;
    constexpr uint32_t CRT_USER_MATHERR = 0xe30;
    constexpr uint32_t CRT_ONEXIT_TABLE = 0xe40;
    constexpr size_t CRT_ONEXIT_MAX = 32;
    constexpr uint32_t CRT_ONEXIT_OFFSET = CRT_CODE2_OFFSET + 0x000;
    constexpr uint32_t CRT_ATEXIT_OFFSET = CRT_CODE2_OFFSET + 0x040;
    constexpr uint32_t CRT_CEXIT_OFFSET = CRT_CODE2_OFFSET + 0x080;
    constexpr uint32_t CRT_EXIT_OFFSET = CRT_CODE2_OFFSET + 0x0e0;
    constexpr uint32_t CRT_UNDERSCORE_EXIT_OFFSET = CRT_CODE2_OFFSET + 0x110;
    constexpr uint32_t CRT_ABORT_OFFSET = CRT_CODE2_OFFSET + 0x130;
    constexpr uint32_t CRT_AMSG_EXIT_OFFSET = CRT_CODE2_OFFSET + 0x150;
    constexpr uint32_t CRT_SET_APP_TYPE_OFFSET = CRT_CODE2_OFFSET + 0x190;
    constexpr uint32_t CRT_SETUSERMATHERR_OFFSET = CRT_CODE2_OFFSET + 0x1a0;
    constexpr uint32_t CRT_LCONV_INIT_OFFSET = CRT_CODE2_OFFSET + 0x1b0;
    constexpr uint32_t CRT_FSTAT64_OFFSET = CRT_CODE2_OFFSET + 0x200;
    constexpr uint32_t CRT_EOF_OFFSET = CRT_CODE2_OFFSET + 0x2a0;
    constexpr uint32_t CRT_TELLI64_OFFSET = CRT_CODE2_OFFSET + 0x310;
    constexpr uint32_t CRT_TELL_OFFSET = CRT_CODE2_OFFSET + 0x320;
    constexpr uint32_t CRT_LSEEK_OFFSET = CRT_CODE2_OFFSET + 0x360;
    constexpr uint32_t CRT_SETMODE_OFFSET = CRT_CODE2_OFFSET + 0x3a0;
    constexpr uint32_t CRT_STRERROR_OFFSET = CRT_CODE2_OFFSET + 0x410;
    constexpr uint32_t CRT_STRNLEN_OFFSET = CRT_CODE2_OFFSET + 0x4c0;
    constexpr uint32_t CRT_STRCHR_OFFSET = CRT_CODE2_OFFSET + 0x4e0;
    constexpr uint32_t CRT_STRRCHR_OFFSET = CRT_CODE2_OFFSET + 0x510;
    constexpr uint32_t CRT_STRNCPY_OFFSET = CRT_CODE2_OFFSET + 0x540;
    constexpr uint32_t CRT_ISDIGIT_OFFSET = CRT_CODE2_OFFSET + 0x580;
    constexpr uint32_t CRT_ISALPHA_OFFSET = CRT_CODE2_OFFSET + 0x598;
    constexpr uint32_t CRT_ISALNUM_OFFSET = CRT_CODE2_OFFSET + 0x5b8;
    constexpr uint32_t CRT_ISXDIGIT_OFFSET = CRT_CODE2_OFFSET + 0x5e0;
    constexpr uint32_t CRT_TOUPPER_OFFSET = CRT_CODE2_OFFSET + 0x610;
    constexpr uint32_t CRT_TOLOWER_OFFSET = CRT_CODE2_OFFSET + 0x630;
    constexpr uint32_t CRT_STRTOULL_OFFSET = CRT_CODE2_OFFSET + 0x800;
    constexpr uint32_t CRT_STRTOLL_OFFSET = CRT_CODE2_OFFSET + 0x840;
    constexpr uint32_t CRT_STRTOUL_OFFSET = CRT_CODE2_OFFSET + 0x8c0;
    constexpr uint32_t CRT_STRTOL_OFFSET = CRT_CODE2_OFFSET + 0x900;
    constexpr uint32_t CRT_ATOI_OFFSET = CRT_CODE2_OFFSET + 0x960;
    constexpr uint32_t CRT_ATOL_OFFSET = CRT_CODE2_OFFSET + 0x970;
    constexpr uint32_t CRT_ATOI64_OFFSET = CRT_CODE2_OFFSET + 0x980;
    static_assert(CRT_ONEXIT_TABLE + CRT_ONEXIT_MAX * 8 <= STUB_PAGE_SIZE, "CRT onexit table bounds");
    constexpr uint32_t CRT_ERRNO_OFFSET = CRT_CODE_OFFSET;
    constexpr uint32_t CRT_DOSERRNO_OFFSET = CRT_CODE_OFFSET + 0x10;
    constexpr uint32_t CRT_GETMAINARGS_OFFSET = CRT_CODE_OFFSET + 0x20;
    constexpr uint32_t CRT_ISWCTYPE_OFFSET = CRT_CODE_OFFSET + 0x80;
    constexpr uint32_t CRT_LC_CODEPAGE_OFFSET = CRT_CODE_OFFSET + 0xe0;
    constexpr uint32_t CRT_GETENV_OFFSET = CRT_CODE_OFFSET + 0xf0;
    constexpr uint32_t CRT_WRITE_OFFSET = CRT_CODE_OFFSET + 0x100;
    constexpr uint32_t CRT_IOB_OFFSET = CRT_CODE_OFFSET + 0x120;
    constexpr uint32_t CRT_FILENO_OFFSET = CRT_CODE_OFFSET + 0x140;
    constexpr uint32_t CRT_FPUTC_OFFSET = CRT_CODE_OFFSET + 0x160;
    constexpr uint32_t CRT_FPUTS_OFFSET = CRT_CODE_OFFSET + 0x1c0;
    constexpr uint32_t CRT_FWRITE_OFFSET = CRT_CODE_OFFSET + 0x220;
    constexpr uint32_t CRT_FFLUSH_OFFSET = CRT_CODE_OFFSET + 0x2a0;
    constexpr uint32_t CRT_SETVBUF_OFFSET = CRT_CODE_OFFSET + 0x3d0;
    constexpr uint32_t CRT_PRINTF_OFFSET = CRT_CODE_OFFSET + 0x400;
    constexpr uint32_t CRT_FPRINTF_OFFSET = CRT_CODE_OFFSET + 0x440;
    constexpr uint32_t CRT_VFPRINTF_OFFSET = CRT_CODE_OFFSET + 0x480;
    constexpr uint32_t CRT_SPRINTF_OFFSET = CRT_CODE_OFFSET + 0x4c0;
    constexpr uint32_t CRT_FORMAT_THUNK = 0x540;
    constexpr uint32_t CRT_READ_OFFSET = CRT_CODE_OFFSET + 0x580;
    constexpr uint32_t CRT_GETC_OFFSET = CRT_CODE_OFFSET + 0x5c0;
    constexpr uint32_t CRT_UNGETC_OFFSET = CRT_CODE_OFFSET + 0x640;
    constexpr uint32_t CRT_INPUT_THUNK = 0x6a0;
    constexpr uint32_t CRT_FGETS_OFFSET = CRT_CODE_OFFSET + 0x700;
    constexpr uint32_t CRT_SETLOCALE_OFFSET = CRT_CODE_OFFSET + 0x790;
    constexpr uint32_t CRT_LSEEKI64_OFFSET = CRT_CODE_OFFSET + 0xfa8;
    constexpr uint32_t CRT_FILELENGTHI64_OFFSET = CRT_CODE_OFFSET + 0x7d0;
    constexpr uint32_t CRT_LOCALECONV_OFFSET = CRT_CODE_OFFSET + 0x7c0;
    constexpr uint32_t CRT_LCONV = 0xb10;
    constexpr uint32_t CRT_LCONV_STRINGS = CRT_LCONV + 88;
    constexpr uint32_t CRT_OPEN_OFFSET = CRT_CODE_OFFSET + 0x9b6;
    constexpr uint32_t CRT_CLOSE_OFFSET = CRT_CODE_OFFSET + 0xc91;
    constexpr uint32_t CRT_FDOPEN_OFFSET = CRT_CODE_OFFSET + 0xb2c;
    constexpr uint32_t CRT_FOPEN_OFFSET = CRT_CODE_OFFSET + 0x800;
    constexpr uint32_t CRT_FCLOSE_OFFSET = CRT_CODE_OFFSET + 0x920;
    constexpr uint32_t CRT_FOPEN_DESC_OFFSET = CRT_CODE_OFFSET + 0x860;
    constexpr uint32_t CRT_FCLOSE_DESC_OFFSET = CRT_CODE_OFFSET + 0x960;
    constexpr uint32_t CRT_FREAD_OFFSET = CRT_CODE_OFFSET + 0x980;
    constexpr uint32_t CRT_FILE_FWRITE_OFFSET = CRT_CODE_OFFSET + 0x990;
    constexpr uint32_t CRT_FSEEK_OFFSET = CRT_CODE_OFFSET + 0xb60;
    constexpr uint32_t CRT_FTELL_OFFSET = CRT_CODE_OFFSET + 0xbe0;
    constexpr uint32_t CRT_REWIND_OFFSET = CRT_CODE_OFFSET + 0xc40;
    constexpr uint32_t CRT_FEOF_OFFSET = CRT_CODE_OFFSET + 0xc80;
    constexpr uint32_t CRT_FERROR_OFFSET = CRT_CODE_OFFSET + 0xca0;
    constexpr uint32_t CRT_CLEARERR_OFFSET = CRT_CODE_OFFSET + 0xcc0;
    constexpr uint32_t CRT_FILE_GETC_OFFSET = CRT_CODE_OFFSET + 0xd40;
    constexpr uint32_t CRT_FILE_UNGETC_OFFSET = CRT_CODE_OFFSET + 0xd90;
    constexpr uint32_t CRT_FILE_PUTC_OFFSET = CRT_CODE_OFFSET + 0xe20;
    constexpr uint32_t CRT_FILE_FGETS_OFFSET = CRT_CODE_OFFSET + 0xe80;
    constexpr uint32_t CRT_FILE_FPUTS_OFFSET = CRT_CODE_OFFSET + 0xf20;
    constexpr uint32_t CRT_FILE_FFLUSH_OFFSET = CRT_CODE_OFFSET + 0xfc0;
    constexpr uint32_t CRT_FGETPOS_OFFSET = CRT_CODE_OFFSET + 0xc50;
    constexpr uint32_t CRT_FSETPOS_OFFSET = CRT_CODE_OFFSET + 0xdf0;
    constexpr uint32_t CRT_FILE_SLOTS = 0xc00;
    static_assert(CRT_LCONV >= 0xb04 && CRT_LCONV_STRINGS + 3 <= CRT_FILE_SLOTS, "locale state bounds");
    static_assert(CRT_FILE_SLOTS + 8 * 48 <= 0xe00, "file slots/native hooks overlap");
    static_assert(0xe10 <= CRT_EXIT_STATE, "native hooks/exit state overlap");
    constexpr uint32_t CRT_LINE_THUNK = 0x780;
    constexpr uint32_t CRT_INPUT_PUSHBACK = 0xb00;
    constexpr uint32_t CRT_CONSOLE_THUNK = 0x3c0;
    constexpr uint32_t CRT_IOB = 0xa00;
    constexpr uint32_t CRT_FILE_SIZE = 48;
    static_assert(CRT_IOB + 3 * CRT_FILE_SIZE <= STUB_PAGE_SIZE, "CRT stdio bounds");
    static_assert(CRT_IOB + 3 * CRT_FILE_SIZE <= CRT_INPUT_PUSHBACK && CRT_INPUT_PUSHBACK + 4 <= STUB_PAGE_SIZE, "CRT pushback bounds");
    constexpr uint32_t CRT_FMODE_OFFSET = CRT_STATE_OFFSET + 8;
    constexpr uint32_t CRT_MB_CUR_MAX_OFFSET = CRT_STATE_OFFSET + 12;
    constexpr uint32_t CRT_ACMDLN_OFFSET = CRT_STATE_OFFSET + 16;
    constexpr uint32_t CRT_INITENV_OFFSET = CRT_STATE_OFFSET + 24;
    constexpr uint32_t CRT_ARGC = 32;
    constexpr uint32_t CRT_ARGV = 0x40;
    constexpr uint32_t CRT_ENV = 0x600;
    constexpr uint32_t CRT_CMD = 0x640;
    constexpr uint32_t CRT_ARGS = 0x800;
    constexpr size_t CRT_MAX_ARGS = 161;
    static_assert(CRT_ARGV + (CRT_MAX_ARGS + 1) * 8 <= CRT_ENV, "CRT argv capacity");
    static_assert(CRT_CMD + COMMAND_LINE_MAX_CHARS + 1 <= CRT_ARGS, "CRT command capacity");
    static_assert(CRT_ARGS + COMMAND_LINE_MAX_CHARS + 1 <= CRT_IOB, "CRT strings capacity");
    bool build_crt_state_page(uint8_t* page, size_t page_size,
                              const uint8_t* command_line, size_t command_line_size,
                              uint64_t guest_base);
    bool build_crt_code_page(uint8_t* page, size_t page_size);
    bool build_crt_code2_page(uint8_t* page, size_t page_size);
    bool build_phase18_code_page(uint8_t* page, size_t page_size);
    bool build_phase19_code_page(uint8_t* page, size_t page_size);
    bool build_phase20_user32_page(uint8_t* page, size_t page_size);
    bool build_phase20_gdi32_page(uint8_t* page, size_t page_size);

    enum class Error : uint8_t
    {
        None,
        InvalidArgument,
        UnsupportedModule,
        UnsupportedImport,
        UnsupportedOrdinal,
        AddressOutOfRange
    };

    enum class BuiltinModule : uint8_t
    {
        Kernel32 = 1,
        Kernelbase = 2,
        Msvcrt = 3,
        Ucrtbase = 4,
        User32 = 5,
        Gdi32 = 6
    };

    uint64_t builtin_module_handle(uint64_t process_id, BuiltinModule module);
    bool builtin_module_from_handle(uint64_t process_id, uint64_t handle,
                                    BuiltinModule* module);
    bool builtin_module_name(BuiltinModule module, char* output,
                             size_t capacity);
    bool resolve_export(const char* module_name, const char* export_name,
                        uint64_t stub_page, uint64_t* guest_address,
                        Error* error = nullptr);

    /* Return the guest virtual address for one explicitly supported import. */
    bool resolve_import(const PE64::ImportModule& module,
                        const PE64::Import& import, uint64_t stub_page,
                        uint64_t* guest_address, Error* error = nullptr);

    /* Populate a page with position-independent Win64-to-HeartOS syscall stubs. */
    bool build_stub_page(uint8_t* page, size_t page_size,
                         uint64_t image_base = 0,
                         const char* module_path = nullptr,
                         uint64_t stub_page_address = 0,
                         uint64_t command_line_page_address = 0);

    /* Build immutable GetCommandLineA/W strings in a separate guest page. */
    bool build_command_line_page(uint8_t* page, size_t page_size,
                                 const char* module_path,
                                 const char* argument_text);
}
}
