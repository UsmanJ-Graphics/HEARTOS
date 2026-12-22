#include "winapi_compat.hpp"
#include "crt_console_stubs.hpp"
#include "crt_format_stubs.hpp"
#include "crt_input_stubs.hpp"
#include "crt_line_stubs.hpp"
#include "crt_file_stubs.hpp"
#include "crt_ext_stubs.hpp"
#include "phase18_stubs.hpp"
#include "phase19_stubs.hpp"
#include "phase20_stubs.hpp"

namespace
{
    struct StartupInfoA64
    {
        uint32_t cb;
        char* lpReserved;
        char* lpDesktop;
        char* lpTitle;
        uint32_t dwX;
        uint32_t dwY;
        uint32_t dwXSize;
        uint32_t dwYSize;
        uint32_t dwXCountChars;
        uint32_t dwYCountChars;
        uint32_t dwFillAttribute;
        uint32_t dwFlags;
        uint16_t wShowWindow;
        uint16_t cbReserved2;
        uint8_t* lpReserved2;
        void* hStdInput;
        void* hStdOutput;
        void* hStdError;
    };
    /* GetHandleInformation reports only the supported flag set (zero). */
    static const uint8_t get_handle_information[] = {
        0x57, 0x56,                               // preserve rdi, rsi
        0x48, 0x89, 0xCF,                         // rdi = handle
        0x48, 0x89, 0xD6,                         // rsi = flags output
        0x6A, 0x48, 0x58,                         // push GET_HANDLE_INFORMATION; pop rax
        0xCD, 0x80,                               // int 0x80
        0x5E, 0x5F, 0xC3                          // restore; ret BOOL
    };

    static_assert(sizeof(void*) == 8, "STARTUPINFOA requires Win64 pointers");
    static_assert(sizeof(StartupInfoA64) == 104, "STARTUPINFOA x64 size");
    static_assert(offsetof(StartupInfoA64, cb) == 0, "STARTUPINFOA cb offset");
    static_assert(offsetof(StartupInfoA64, lpReserved) == 8,
                  "STARTUPINFOA lpReserved offset");
    static_assert(offsetof(StartupInfoA64, lpDesktop) == 16,
                  "STARTUPINFOA lpDesktop offset");
    static_assert(offsetof(StartupInfoA64, lpTitle) == 24,
                  "STARTUPINFOA lpTitle offset");
    static_assert(offsetof(StartupInfoA64, dwX) == 32, "STARTUPINFOA dwX offset");
    static_assert(offsetof(StartupInfoA64, dwY) == 36, "STARTUPINFOA dwY offset");
    static_assert(offsetof(StartupInfoA64, dwXSize) == 40,
                  "STARTUPINFOA dwXSize offset");
    static_assert(offsetof(StartupInfoA64, dwYSize) == 44,
                  "STARTUPINFOA dwYSize offset");
    static_assert(offsetof(StartupInfoA64, dwXCountChars) == 48,
                  "STARTUPINFOA dwXCountChars offset");
    static_assert(offsetof(StartupInfoA64, dwYCountChars) == 52,
                  "STARTUPINFOA dwYCountChars offset");
    static_assert(offsetof(StartupInfoA64, dwFillAttribute) == 56,
                  "STARTUPINFOA dwFillAttribute offset");
    static_assert(offsetof(StartupInfoA64, dwFlags) == 60,
                  "STARTUPINFOA dwFlags offset");
    static_assert(offsetof(StartupInfoA64, wShowWindow) == 64,
                  "STARTUPINFOA wShowWindow offset");
    static_assert(offsetof(StartupInfoA64, cbReserved2) == 66,
                  "STARTUPINFOA cbReserved2 offset");
    static_assert(offsetof(StartupInfoA64, lpReserved2) == 72,
                  "STARTUPINFOA lpReserved2 offset");
    static_assert(offsetof(StartupInfoA64, hStdInput) == 80,
                  "STARTUPINFOA hStdInput offset");
    static_assert(offsetof(StartupInfoA64, hStdOutput) == 88,
                  "STARTUPINFOA hStdOutput offset");
    static_assert(offsetof(StartupInfoA64, hStdError) == 96,
                  "STARTUPINFOA hStdError offset");

    bool equal_ascii_case_insensitive(const char* left, const char* right)
    {
        if (!left || !right)
            return false;
        while (*left && *right)
        {
            char a = *left++;
            char b = *right++;
            if (a >= 'A' && a <= 'Z')
                a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = static_cast<char>(b - 'A' + 'a');
            if (a != b)
                return false;
        }
        return *left == '\0' && *right == '\0';
    }

    bool starts_ascii_case_insensitive(const char* value, const char* prefix)
    {
        if (!value || !prefix)
            return false;
        while (*prefix)
        {
            char a = *value++;
            char b = *prefix++;
            if (a >= 'A' && a <= 'Z')
                a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z')
                b = static_cast<char>(b - 'A' + 'a');
            if (a != b)
                return false;
        }
        return true;
    }

    void copy_code(uint8_t* page, uint32_t offset,
                   const uint8_t* code, size_t length)
    {
        for (size_t i = 0; i < length; ++i)
            page[offset + i] = code[i];
    }

    bool patch_rip_relative_pointer(uint8_t* page, uint32_t instruction_offset,
                                    uint64_t instruction_address,
                                    uint64_t target_address)
    {
        if (!page || instruction_address > UINT64_MAX - 7)
            return false;
        const uint64_t next_instruction = instruction_address + 7;
        int64_t displacement = 0;
        if (target_address >= next_instruction)
        {
            const uint64_t distance = target_address - next_instruction;
            if (distance > INT32_MAX)
                return false;
            displacement = static_cast<int64_t>(distance);
        }
        else
        {
            const uint64_t distance = next_instruction - target_address;
            if (distance > static_cast<uint64_t>(INT32_MAX) + 1)
                return false;
            displacement = -static_cast<int64_t>(distance);
        }

        const uint32_t encoded = static_cast<uint32_t>(
            static_cast<int32_t>(displacement));
        for (size_t index = 0; index < sizeof(encoded); ++index)
            page[instruction_offset + 3 + index] =
                static_cast<uint8_t>(encoded >> (index * 8));
        return true;
    }

    bool patch_rel32_branch(uint8_t* page, uint32_t branch_offset,
                            uint32_t instruction_size,
                            uint32_t target_offset)
    {
        if (!page || instruction_size < 5 ||
            branch_offset > Process::WinAPI::STUB_PAGE_SIZE - instruction_size ||
            target_offset >= Process::WinAPI::STUB_PAGE_SIZE)
            return false;
        const int64_t displacement = static_cast<int64_t>(target_offset) -
            (static_cast<int64_t>(branch_offset) +
             static_cast<int64_t>(instruction_size));
        if (displacement > INT32_MAX || displacement < INT32_MIN)
            return false;
        const uint32_t encoded = static_cast<uint32_t>(
            static_cast<int32_t>(displacement));
        const uint32_t disp_offset = branch_offset + instruction_size - 4;
        for (size_t index = 0; index < sizeof(encoded); ++index)
            page[disp_offset + index] =
                static_cast<uint8_t>(encoded >> (index * 8));
        return true;
    }

    bool patch_rel8_branch(uint8_t* page, uint32_t branch_offset,
                           uint32_t instruction_size,
                           uint32_t target_offset)
    {
        if (!page || instruction_size < 2 ||
            instruction_size > Process::WinAPI::STUB_PAGE_SIZE ||
            branch_offset > Process::WinAPI::STUB_PAGE_SIZE - instruction_size ||
            target_offset >= Process::WinAPI::STUB_PAGE_SIZE)
            return false;
        const int64_t displacement = static_cast<int64_t>(target_offset) -
            (static_cast<int64_t>(branch_offset) +
             static_cast<int64_t>(instruction_size));
        if (displacement > INT8_MAX || displacement < INT8_MIN)
            return false;
        page[branch_offset + instruction_size - 1] =
            static_cast<uint8_t>(static_cast<int8_t>(displacement));
        return true;
    }
}

namespace Process
{
namespace WinAPI
{
    bool resolve_user32_export(const char* name, uint32_t* out)
    {
        if (!name || !out) return false;
        auto eq = [&](const char* target) { return equal_ascii_case_insensitive(name, target); };
        if (eq("RegisterClassA")) *out = P20_U32_REGISTER_CLASS_A;
        else if (eq("RegisterClassW")) *out = P20_U32_REGISTER_CLASS_W;
        else if (eq("RegisterClassExA")) *out = P20_U32_REGISTER_CLASS_EX_A;
        else if (eq("RegisterClassExW")) *out = P20_U32_REGISTER_CLASS_EX_W;
        else if (eq("UnregisterClassA")) *out = P20_U32_UNREGISTER_CLASS_A;
        else if (eq("UnregisterClassW")) *out = P20_U32_UNREGISTER_CLASS_W;
        else if (eq("CreateWindowExA")) *out = P20_U32_CREATE_WINDOW_EX_A;
        else if (eq("CreateWindowExW")) *out = P20_U32_CREATE_WINDOW_EX_W;
        else if (eq("DestroyWindow")) *out = P20_U32_DESTROY_WINDOW;
        else if (eq("IsWindow")) *out = P20_U32_IS_WINDOW;
        else if (eq("ShowWindow")) *out = P20_U32_SHOW_WINDOW;
        else if (eq("UpdateWindow")) *out = P20_U32_UPDATE_WINDOW;
        else if (eq("MoveWindow")) *out = P20_U32_MOVE_WINDOW;
        else if (eq("SetWindowPos")) *out = P20_U32_SET_WINDOW_POS;
        else if (eq("GetWindowRect")) *out = P20_U32_GET_WINDOW_RECT;
        else if (eq("GetClientRect")) *out = P20_U32_GET_CLIENT_RECT;
        else if (eq("GetWindowTextA")) *out = P20_U32_GET_WINDOW_TEXT_A;
        else if (eq("GetWindowTextW")) *out = P20_U32_GET_WINDOW_TEXT_W;
        else if (eq("SetWindowTextA")) *out = P20_U32_SET_WINDOW_TEXT_A;
        else if (eq("SetWindowTextW")) *out = P20_U32_SET_WINDOW_TEXT_W;
        else if (eq("GetParent")) *out = P20_U32_GET_PARENT;
        else if (eq("SetParent")) *out = P20_U32_SET_PARENT;
        else if (eq("EnableWindow")) *out = P20_U32_ENABLE_WINDOW;
        else if (eq("IsWindowEnabled")) *out = P20_U32_IS_WINDOW_ENABLED;
        else if (eq("IsWindowVisible")) *out = P20_U32_IS_WINDOW_VISIBLE;
        else if (eq("GetMessageA") || eq("GetMessageW")) *out = P20_U32_GET_MESSAGE;
        else if (eq("PeekMessageA") || eq("PeekMessageW")) *out = P20_U32_PEEK_MESSAGE;
        else if (eq("PostMessageA") || eq("PostMessageW")) *out = P20_U32_POST_MESSAGE;
        else if (eq("PostQuitMessage")) *out = P20_U32_POST_QUIT_MESSAGE;
        else if (eq("DefWindowProcA") || eq("DefWindowProcW")) *out = P20_U32_DEF_WINDOW_PROC;
        else if (eq("DispatchMessageA") || eq("DispatchMessageW")) *out = P20_U32_DISPATCH_MESSAGE;
        else if (eq("SendMessageA") || eq("SendMessageW")) *out = P20_U32_SEND_MESSAGE;
        else if (eq("TranslateMessage")) *out = P20_U32_TRANSLATE_MESSAGE;
        else if (eq("RegisterWindowMessageA")) *out = P20_U32_REGISTER_WM_A;
        else if (eq("RegisterWindowMessageW")) *out = P20_U32_REGISTER_WM_W;
        else if (eq("SetFocus")) *out = P20_U32_SET_FOCUS;
        else if (eq("GetFocus")) *out = P20_U32_GET_FOCUS;
        else if (eq("SetCapture")) *out = P20_U32_SET_CAPTURE;
        else if (eq("ReleaseCapture")) *out = P20_U32_RELEASE_CAPTURE;
        else if (eq("GetCapture")) *out = P20_U32_GET_CAPTURE;
        else if (eq("SetActiveWindow")) *out = P20_U32_SET_ACTIVE_WINDOW;
        else if (eq("GetActiveWindow")) *out = P20_U32_GET_ACTIVE_WINDOW;
        else if (eq("GetForegroundWindow")) *out = P20_U32_GET_FOREGROUND_WINDOW;
        else if (eq("GetKeyState") || eq("GetAsyncKeyState")) *out = P20_U32_GET_KEY_STATE;
        else if (eq("GetSystemMetrics")) *out = P20_U32_GET_SYSTEM_METRICS;
        else if (eq("InvalidateRect")) *out = P20_U32_INVALIDATE_RECT;
        else if (eq("OpenClipboard")) *out = P20_U32_OPEN_CLIPBOARD;
        else if (eq("CloseClipboard")) *out = P20_U32_CLOSE_CLIPBOARD;
        else if (eq("EmptyClipboard")) *out = P20_U32_EMPTY_CLIPBOARD;
        else if (eq("SetClipboardData")) *out = P20_U32_SET_CLIPBOARD_DATA;
        else if (eq("GetClipboardData")) *out = P20_U32_GET_CLIPBOARD_DATA;
        else if (eq("IsClipboardFormatAvailable")) *out = P20_U32_IS_CLIP_AVAIL;
        else if (eq("SetTimer")) *out = P20_U32_SET_TIMER;
        else if (eq("KillTimer")) *out = P20_U32_KILL_TIMER;
        else if (eq("SetWindowLongPtrA") || eq("SetWindowLongPtrW")) *out = P20_U32_SET_WINDOW_LONG_PTR;
        else if (eq("GetWindowLongPtrA") || eq("GetWindowLongPtrW")) *out = P20_U32_GET_WINDOW_LONG_PTR;
        else if (eq("GetDlgItem")) *out = P20_U32_GET_DLG_ITEM;
        else if (eq("MessageBoxA")) *out = P20_U32_MESSAGE_BOX_A;
        else if (eq("MessageBoxW")) *out = P20_U32_MESSAGE_BOX_W;
        else if (eq("GetDC")) *out = P20_U32_GET_DC;
        else if (eq("ReleaseDC")) *out = P20_U32_RELEASE_DC;
        else if (eq("BeginPaint")) *out = P20_U32_BEGIN_PAINT;
        else if (eq("EndPaint")) *out = P20_U32_END_PAINT;
        else if (eq("FillRect")) *out = P20_U32_FILL_RECT;
        else if (eq("DrawTextA")) *out = P20_U32_DRAW_TEXT_A;
        else if (eq("DrawTextW")) *out = P20_U32_DRAW_TEXT_W;
        else if (eq("LoadCursorA") || eq("LoadCursorW")) *out = P20_U32_LOAD_CURSOR;
        else if (eq("LoadIconA") || eq("LoadIconW")) *out = P20_U32_LOAD_ICON;
        else if (eq("SendNotifyMessageA") || eq("SendNotifyMessageW")) *out = P20_U32_POST_MESSAGE;
        else if (eq("GetWindowLongA") || eq("GetWindowLongW")) *out = P20_U32_GET_WINDOW_LONG_PTR;
        else if (eq("SetWindowLongA") || eq("SetWindowLongW")) *out = P20_U32_SET_WINDOW_LONG_PTR;
        else return false;
        return true;
    }

    bool resolve_gdi32_export(const char* name, uint32_t* out)
    {
        if (!name || !out) return false;
        auto eq = [&](const char* target) { return equal_ascii_case_insensitive(name, target); };
        if (eq("CreateCompatibleDC")) *out = P20_G32_CREATE_COMPAT_DC;
        else if (eq("DeleteDC")) *out = P20_G32_DELETE_DC;
        else if (eq("CreateCompatibleBitmap")) *out = P20_G32_CREATE_COMPAT_BMP;
        else if (eq("CreateSolidBrush")) *out = P20_G32_CREATE_SOLID_BRUSH;
        else if (eq("CreatePen")) *out = P20_G32_CREATE_PEN;
        else if (eq("CreateFontA") || eq("CreateFontW")) *out = P20_G32_CREATE_FONT;
        else if (eq("CreateFontIndirectA") || eq("CreateFontIndirectW")) *out = P20_G32_CREATE_FONT_INDIRECT;
        else if (eq("SelectObject")) *out = P20_G32_SELECT_OBJECT;
        else if (eq("DeleteObject")) *out = P20_G32_DELETE_OBJECT;
        else if (eq("GetStockObject")) *out = P20_G32_GET_STOCK_OBJECT;
        else if (eq("MoveToEx")) *out = P20_G32_MOVE_TO_EX;
        else if (eq("LineTo")) *out = P20_G32_LINE_TO;
        else if (eq("Rectangle")) *out = P20_G32_RECTANGLE;
        else if (eq("Ellipse")) *out = P20_G32_ELLIPSE;
        else if (eq("SetPixel")) *out = P20_G32_SET_PIXEL;
        else if (eq("GetPixel")) *out = P20_G32_GET_PIXEL;
        else if (eq("BitBlt")) *out = P20_G32_BIT_BLT;
        else if (eq("StretchBlt")) *out = P20_G32_STRETCH_BLT;
        else if (eq("PatBlt")) *out = P20_G32_PAT_BLT;
        else if (eq("SetBkMode")) *out = P20_G32_SET_BK_MODE;
        else if (eq("SetTextColor")) *out = P20_G32_SET_TEXT_COLOR;
        else if (eq("SetBkColor")) *out = P20_G32_SET_BK_COLOR;
        else if (eq("TextOutA")) *out = P20_G32_TEXT_OUT_A;
        else if (eq("TextOutW")) *out = P20_G32_TEXT_OUT_W;
        else if (eq("GetTextMetricsA") || eq("GetTextMetricsW")) *out = P20_G32_GET_TEXT_METRICS;
        else if (eq("GetTextExtentPoint32A")) *out = P20_G32_GET_TEXT_EXTENT_A;
        else if (eq("GetTextExtentPoint32W")) *out = P20_G32_GET_TEXT_EXTENT_W;
        else if (eq("CreateDCA") || eq("CreateDCW")) *out = P20_G32_CREATE_DC;
        else return false;
        return true;
    }

    uint64_t builtin_module_handle(uint64_t process_id, BuiltinModule module)
    {
        const uint8_t module_id = static_cast<uint8_t>(module);
        if (process_id == 0 || process_id > 0xFFFFFFFFULL ||
            module_id == 0 || module_id > 6)
            return 0;
        /* Keep opaque HMODULE values in the canonical lower half, while
           separating tag, 32-bit PID, and module ID fields. */
        return 0x0000400000000000ULL | (process_id << 8) | module_id;
    }

    bool builtin_module_from_handle(uint64_t process_id, uint64_t handle,
                                    BuiltinModule* module)
    {
        if (!module || process_id == 0 || process_id > 0xFFFFFFFFULL ||
            (handle >> 47) != 0 ||
            (handle & 0x00007F0000000000ULL) != 0x0000400000000000ULL ||
            ((handle >> 8) & 0xFFFFFFFFULL) != process_id)
            return false;
        const uint8_t module_id = static_cast<uint8_t>(handle);
        if (module_id < 1 || module_id > 6 ||
            (handle & 0xFF) != module_id)
            return false;
        *module = static_cast<BuiltinModule>(module_id);
        return true;
    }

    bool builtin_module_name(BuiltinModule module, char* output,
                             size_t capacity)
    {
        if (!output || capacity == 0)
            return false;
        const char* name = nullptr;
        switch (module)
        {
        case BuiltinModule::Kernel32: name = "KERNEL32.dll"; break;
        case BuiltinModule::Kernelbase: name = "KERNELBASE.dll"; break;
        case BuiltinModule::Msvcrt: name = "MSVCRT.dll"; break;
        case BuiltinModule::Ucrtbase: name = "UCRTBASE.dll"; break;
        case BuiltinModule::User32: name = "USER32.dll"; break;
        case BuiltinModule::Gdi32: name = "GDI32.dll"; break;
        default: return false;
        }
        size_t index = 0;
        while (name[index] != '\0')
        {
            if (index + 1 >= capacity)
                return false;
            output[index] = name[index];
            ++index;
        }
        output[index] = '\0';
        return true;
    }

    bool resolve_export(const char* module_name, const char* export_name,
                        uint64_t stub_page, uint64_t* guest_address,
                        Error* error)
    {
        if (error)
            *error = Error::None;
        if (!module_name || !export_name || !guest_address)
        {
            if (error)
                *error = Error::InvalidArgument;
            return false;
        }
        PE64::ImportModule module{};
        PE64::Import import{};
        size_t index = 0;
        for (; index + 1 < sizeof(module.name) && module_name[index]; ++index)
            module.name[index] = module_name[index];
        if (module_name[index] != '\0')
        {
            if (error)
                *error = Error::UnsupportedModule;
            return false;
        }
        index = 0;
        for (; index + 1 < sizeof(import.name) && export_name[index]; ++index)
            import.name[index] = export_name[index];
        if (export_name[index] != '\0' || index == 0)
        {
            if (error)
                *error = Error::UnsupportedImport;
            return false;
        }
        if (equal_ascii_case_insensitive(module.name, "USER32.dll") ||
            equal_ascii_case_insensitive(module.name, "GDI32.dll"))
        {
            import.by_ordinal = false;
            return resolve_import(module, import, stub_page, guest_address, error);
        }
        const bool crt_module =
            equal_ascii_case_insensitive(module.name, "MSVCRT.dll") ||
            equal_ascii_case_insensitive(module.name, "UCRTBASE.dll");
        const bool crt_export =
            equal_ascii_case_insensitive(import.name, "memcpy") ||
            equal_ascii_case_insensitive(import.name, "memmove") ||
            equal_ascii_case_insensitive(import.name, "memset") ||
            equal_ascii_case_insensitive(import.name, "memcmp") ||
            equal_ascii_case_insensitive(import.name, "strlen") ||
            equal_ascii_case_insensitive(import.name, "strcmp") ||
            equal_ascii_case_insensitive(import.name, "strcpy") ||
            equal_ascii_case_insensitive(import.name, "malloc") ||
            equal_ascii_case_insensitive(import.name, "calloc") ||
            equal_ascii_case_insensitive(import.name, "realloc") ||
            equal_ascii_case_insensitive(import.name, "free") ||
            equal_ascii_case_insensitive(import.name, "memchr") ||
            equal_ascii_case_insensitive(import.name, "strncmp") ||
            equal_ascii_case_insensitive(import.name, "_strnicmp") ||
            equal_ascii_case_insensitive(import.name, "wcslen") ||
            equal_ascii_case_insensitive(import.name, "___lc_codepage_func") ||
            equal_ascii_case_insensitive(import.name, "getenv") ||
            equal_ascii_case_insensitive(import.name, "setlocale") ||
            equal_ascii_case_insensitive(import.name, "localeconv") ||
            equal_ascii_case_insensitive(import.name, "iswctype") ||
            equal_ascii_case_insensitive(import.name, "_lseeki64") ||
            equal_ascii_case_insensitive(import.name, "_filelengthi64") ||
            equal_ascii_case_insensitive(import.name, "setvbuf") ||
            equal_ascii_case_insensitive(import.name, "isspace") ||
            equal_ascii_case_insensitive(import.name, "strcoll") ||
            equal_ascii_case_insensitive(import.name, "wcscoll") ||
            equal_ascii_case_insensitive(import.name, "strxfrm") ||
            equal_ascii_case_insensitive(import.name, "wcsxfrm") ||
            equal_ascii_case_insensitive(import.name, "towlower") ||
            equal_ascii_case_insensitive(import.name, "towupper") ||
            equal_ascii_case_insensitive(import.name, "_initterm") ||
            equal_ascii_case_insensitive(import.name, "_onexit") ||
            equal_ascii_case_insensitive(import.name, "atexit") ||
            equal_ascii_case_insensitive(import.name, "_cexit") ||
            equal_ascii_case_insensitive(import.name, "exit") ||
            equal_ascii_case_insensitive(import.name, "_exit") ||
            equal_ascii_case_insensitive(import.name, "abort") ||
            equal_ascii_case_insensitive(import.name, "_amsg_exit") ||
            equal_ascii_case_insensitive(import.name, "__set_app_type") ||
            equal_ascii_case_insensitive(import.name, "__setusermatherr") ||
            equal_ascii_case_insensitive(import.name, "__lconv_init") ||
            equal_ascii_case_insensitive(import.name, "_fstat64") ||
            equal_ascii_case_insensitive(import.name, "_eof") ||
            equal_ascii_case_insensitive(import.name, "_telli64") ||
            equal_ascii_case_insensitive(import.name, "_tell") ||
            equal_ascii_case_insensitive(import.name, "_lseek") ||
            equal_ascii_case_insensitive(import.name, "_setmode") ||
            equal_ascii_case_insensitive(import.name, "strerror") ||
            equal_ascii_case_insensitive(import.name, "strnlen") ||
            equal_ascii_case_insensitive(import.name, "strchr") ||
            equal_ascii_case_insensitive(import.name, "strrchr") ||
            equal_ascii_case_insensitive(import.name, "strncpy") ||
            equal_ascii_case_insensitive(import.name, "isdigit") ||
            equal_ascii_case_insensitive(import.name, "isalpha") ||
            equal_ascii_case_insensitive(import.name, "isalnum") ||
            equal_ascii_case_insensitive(import.name, "isxdigit") ||
            equal_ascii_case_insensitive(import.name, "toupper") ||
            equal_ascii_case_insensitive(import.name, "tolower") ||
            equal_ascii_case_insensitive(import.name, "strtoull") ||
            equal_ascii_case_insensitive(import.name, "strtoll") ||
            equal_ascii_case_insensitive(import.name, "strtoul") ||
            equal_ascii_case_insensitive(import.name, "strtol") ||
            equal_ascii_case_insensitive(import.name, "atoi") ||
            equal_ascii_case_insensitive(import.name, "atol") ||
            equal_ascii_case_insensitive(import.name, "_atoi64") ||
            equal_ascii_case_insensitive(import.name, "_beginthreadex") ||
            equal_ascii_case_insensitive(import.name, "_endthreadex") ||
            equal_ascii_case_insensitive(import.name, "_lock") ||
            equal_ascii_case_insensitive(import.name, "_unlock") ||
            equal_ascii_case_insensitive(import.name, "__C_specific_handler") ||
            equal_ascii_case_insensitive(import.name, "_setjmp") ||
            equal_ascii_case_insensitive(import.name, "longjmp") ||
            equal_ascii_case_insensitive(import.name, "signal") ||
            equal_ascii_case_insensitive(import.name, "__dllonexit") ||
            equal_ascii_case_insensitive(import.name, "__pioinfo") ||
            equal_ascii_case_insensitive(import.name, "_ftime") ||
            equal_ascii_case_insensitive(import.name, "strftime") ||
            equal_ascii_case_insensitive(import.name, "wcsftime") ||
            equal_ascii_case_insensitive(import.name, "getwc") ||
            equal_ascii_case_insensitive(import.name, "putwc") ||
            equal_ascii_case_insensitive(import.name, "ungetwc") ||
            equal_ascii_case_insensitive(import.name, "_errno") ||
            equal_ascii_case_insensitive(import.name, "__doserrno") ||
            equal_ascii_case_insensitive(import.name, "__getmainargs") ||
            equal_ascii_case_insensitive(import.name, "_fmode") ||
            equal_ascii_case_insensitive(import.name, "__mb_cur_max") ||
            equal_ascii_case_insensitive(import.name, "_acmdln") ||
            equal_ascii_case_insensitive(import.name, "__initenv") ||
            equal_ascii_case_insensitive(import.name, "_write") ||
            equal_ascii_case_insensitive(import.name, "__iob_func") ||
            equal_ascii_case_insensitive(import.name, "_open") ||
            equal_ascii_case_insensitive(import.name, "_close") ||
            equal_ascii_case_insensitive(import.name, "_fdopen") ||
            equal_ascii_case_insensitive(import.name, "_fileno") ||
            equal_ascii_case_insensitive(import.name, "fputc") ||
            equal_ascii_case_insensitive(import.name, "putc") ||
            equal_ascii_case_insensitive(import.name, "fputs") ||
            equal_ascii_case_insensitive(import.name, "fwrite") ||
            equal_ascii_case_insensitive(import.name, "fflush") ||
            equal_ascii_case_insensitive(import.name, "printf") ||
            equal_ascii_case_insensitive(import.name, "fprintf") ||
            equal_ascii_case_insensitive(import.name, "vfprintf") ||
            equal_ascii_case_insensitive(import.name, "sprintf") ||
            equal_ascii_case_insensitive(import.name, "_read") ||
equal_ascii_case_insensitive(import.name, "getc") ||
                 equal_ascii_case_insensitive(import.name, "fgetc") ||
             equal_ascii_case_insensitive(import.name, "ungetc") ||
             equal_ascii_case_insensitive(import.name, "fgets") ||
             equal_ascii_case_insensitive(import.name, "fopen") ||
             equal_ascii_case_insensitive(import.name, "fclose") ||
             equal_ascii_case_insensitive(import.name, "fread") ||
             equal_ascii_case_insensitive(import.name, "fgetpos") ||
             equal_ascii_case_insensitive(import.name, "fsetpos") ||
             equal_ascii_case_insensitive(import.name, "fseek") ||
             equal_ascii_case_insensitive(import.name, "ftell") ||
             equal_ascii_case_insensitive(import.name, "rewind") ||
             equal_ascii_case_insensitive(import.name, "feof") ||
             equal_ascii_case_insensitive(import.name, "ferror") ||
             equal_ascii_case_insensitive(import.name, "clearerr");
        if (crt_module != crt_export)
        {
            if (error)
                *error = Error::UnsupportedImport;
            return false;
        }
        import.by_ordinal = false;
        return resolve_import(module, import, stub_page, guest_address, error);
    }

    bool resolve_import(const PE64::ImportModule& module,
                        const PE64::Import& import, uint64_t stub_page,
                        uint64_t* guest_address, Error* error)
    {
        if (error)
            *error = Error::None;
        if (!guest_address || (stub_page & (STUB_PAGE_SIZE - 1)) != 0)
        {
            if (error)
                *error = Error::InvalidArgument;
            return false;
        }
        /* Modern Windows import tables may name KernelBase or an API-set
           contract instead of Kernel32. Resolve only the explicit exports
           below for those modules; this does not imply full DLL support. */
        const bool crt_module =
            equal_ascii_case_insensitive(module.name, "MSVCRT.dll") ||
            equal_ascii_case_insensitive(module.name, "UCRTBASE.dll") ||
            starts_ascii_case_insensitive(module.name, "api-ms-win-crt-");
        const bool advapi_module =
            equal_ascii_case_insensitive(module.name, "ADVAPI32.dll");
        const bool user32_module =
            equal_ascii_case_insensitive(module.name, "USER32.dll");
        const bool gdi32_module =
            equal_ascii_case_insensitive(module.name, "GDI32.dll");
        const bool supported_module =
            equal_ascii_case_insensitive(module.name, "KERNEL32.dll") ||
            equal_ascii_case_insensitive(module.name, "KERNELBASE.dll") ||
            starts_ascii_case_insensitive(module.name, "api-ms-win-core-") ||
            advapi_module ||
            user32_module ||
            gdi32_module ||
            crt_module;
        if (!supported_module)
        {
            if (error)
                *error = Error::UnsupportedModule;
            return false;
        }
        if (import.by_ordinal)
        {
            if (error)
                *error = Error::UnsupportedOrdinal;
            return false;
        }
        if (user32_module || gdi32_module)
        {
            uint32_t gui_offset = 0;
            const bool matched = user32_module
                ? resolve_user32_export(import.name, &gui_offset)
                : resolve_gdi32_export(import.name, &gui_offset);
            if (!matched)
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            if (stub_page > UINT64_MAX - gui_offset)
            {
                if (error)
                    *error = Error::AddressOutOfRange;
                return false;
            }
            *guest_address = stub_page + gui_offset;
            return true;
        }

        uint32_t offset = 0;
        if (equal_ascii_case_insensitive(import.name, "TerminateProcess"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = TERMINATE_PROCESS_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "ExitProcess"))
            offset = EXIT_PROCESS_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetStdHandle"))
            offset = GET_STD_HANDLE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetStartupInfoA"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = GET_STARTUP_INFO_A_OFFSET;
        }
        else if (equal_ascii_case_insensitive(
                     import.name, "GetHandleInformation"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = GET_HANDLE_INFORMATION_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "DuplicateHandle"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = DUPLICATE_HANDLE_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "WriteFile"))
            offset = WRITE_FILE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "WriteConsoleA"))
            offset = WRITE_CONSOLE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetLastError"))
            offset = GET_LAST_ERROR_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "VirtualAlloc"))
            offset = VIRTUAL_ALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "VirtualFree"))
            offset = VIRTUAL_FREE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetProcessHeap"))
            offset = GET_PROCESS_HEAP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "HeapAlloc"))
            offset = HEAP_ALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "HeapFree"))
            offset = HEAP_FREE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CreateFileA"))
            offset = CREATE_FILE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "ReadFile"))
            offset = READ_FILE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CloseHandle"))
            offset = CLOSE_HANDLE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetFilePointer"))
            offset = SET_FILE_POINTER_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CreateEventA"))
            offset = CREATE_EVENT_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "WaitForMultipleObjects"))
            offset = WAIT_FOR_MULTIPLE_OBJECTS_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CreateMutexA"))
            offset = CREATE_MUTEX_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "ReleaseMutex"))
            offset = RELEASE_MUTEX_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "CreateSemaphoreA"))
            offset = CREATE_SEMAPHORE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "ReleaseSemaphore"))
            offset = RELEASE_SEMAPHORE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "TlsAlloc"))
            offset = TLS_ALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "TlsGetValue"))
            offset = TLS_GET_VALUE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "TlsSetValue"))
            offset = TLS_SET_VALUE_OFFSET;
        else if (equal_ascii_case_insensitive(
                     import.name, "InitializeCriticalSection"))
            offset = INITIALIZE_CRITICAL_SECTION_OFFSET;
        else if (equal_ascii_case_insensitive(
                     import.name, "DeleteCriticalSection"))
            offset = DELETE_CRITICAL_SECTION_OFFSET;
        else if (equal_ascii_case_insensitive(
                     import.name, "EnterCriticalSection"))
            offset = ENTER_CRITICAL_SECTION_OFFSET;
        else if (equal_ascii_case_insensitive(
                     import.name, "LeaveCriticalSection"))
            offset = LEAVE_CRITICAL_SECTION_OFFSET;
        else if (equal_ascii_case_insensitive(
                     import.name, "TryEnterCriticalSection"))
            offset = TRY_ENTER_CRITICAL_SECTION_OFFSET;
        else if (equal_ascii_case_insensitive(
                     import.name, "SetCriticalSectionSpinCount"))
            offset = SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetFilePointerEx"))
            offset = SET_FILE_POINTER_EX_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileSizeEx"))
            offset = GET_FILE_SIZE_EX_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileAttributesA"))
            offset = GET_FILE_ATTRIBUTES_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileAttributesW"))
            offset = GET_FILE_ATTRIBUTES_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCommandLineA"))
            offset = GET_COMMAND_LINE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCommandLineW"))
            offset = GET_COMMAND_LINE_W_OFFSET;
#if __STDC_HOSTED__ || defined(HEARTOS_QEMU_UTC_RTC)
        else if (equal_ascii_case_insensitive(import.name, "GetSystemTimeAsFileTime"))
            offset = GET_SYSTEM_FILETIME_OFFSET;
#endif
        else if (equal_ascii_case_insensitive(import.name, "GetTickCount64"))
            offset = GET_TICK_COUNT64_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetTickCount"))
            offset = GET_TICK_COUNT_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "QueryPerformanceCounter"))
            offset = QUERY_PERFORMANCE_COUNTER_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "QueryPerformanceFrequency"))
            offset = QUERY_PERFORMANCE_FREQUENCY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memcpy"))
            offset = CRT_MEMCPY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memmove"))
            offset = CRT_MEMMOVE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memset"))
            offset = CRT_MEMSET_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memcmp"))
            offset = CRT_MEMCMP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strlen"))
            offset = CRT_STRLEN_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strcmp"))
            offset = CRT_STRCMP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strcpy"))
            offset = CRT_STRCPY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "malloc"))
            offset = CRT_MALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "calloc"))
            offset = CRT_CALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "realloc"))
            offset = CRT_REALLOC_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "free"))
            offset = CRT_FREE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "memchr"))
            offset = CRT_MEMCHR_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "strncmp"))
            offset = CRT_STRNCMP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "_strnicmp"))
            offset = CRT_STRNICMP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "setlocale") ||
                 equal_ascii_case_insensitive(import.name, "localeconv"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = equal_ascii_case_insensitive(import.name, "setlocale")
                ? CRT_SETLOCALE_OFFSET : CRT_LOCALECONV_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "getenv"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_GETENV_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "___lc_codepage_func"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_LC_CODEPAGE_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_lseeki64"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_LSEEKI64_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_filelengthi64"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_FILELENGTHI64_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "setvbuf"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_SETVBUF_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "iswctype"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_ISWCTYPE_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "isspace"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_ISSPACE_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "strcoll") ||
                 equal_ascii_case_insensitive(import.name, "wcscoll") ||
                 equal_ascii_case_insensitive(import.name, "strxfrm") ||
                 equal_ascii_case_insensitive(import.name, "wcsxfrm") ||
                 equal_ascii_case_insensitive(import.name, "towlower") ||
                 equal_ascii_case_insensitive(import.name, "towupper"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "strcoll"))
                offset = CRT_STRCMP_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "wcscoll"))
                offset = CRT_WCSCOLL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strxfrm"))
                offset = CRT_STRXFRM_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "wcsxfrm"))
                offset = CRT_WCSXFRM_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "towlower"))
                offset = CRT_TOWLOWER_OFFSET;
            else
                offset = CRT_TOWUPPER_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_initterm"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = CRT_INITTERM_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_errno") ||
                 equal_ascii_case_insensitive(import.name, "__doserrno") ||
                 equal_ascii_case_insensitive(import.name, "__getmainargs") ||
                 equal_ascii_case_insensitive(import.name, "_fmode") ||
                 equal_ascii_case_insensitive(import.name, "__mb_cur_max") ||
                 equal_ascii_case_insensitive(import.name, "_acmdln") ||
                 equal_ascii_case_insensitive(import.name, "__initenv"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "_errno")) offset = CRT_ERRNO_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__doserrno")) offset = CRT_DOSERRNO_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__getmainargs")) offset = CRT_GETMAINARGS_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_fmode")) offset = CRT_FMODE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__mb_cur_max")) offset = CRT_MB_CUR_MAX_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_acmdln")) offset = CRT_ACMDLN_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__initenv")) offset = CRT_INITENV_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_write") ||
                 equal_ascii_case_insensitive(import.name, "__iob_func") ||
                 equal_ascii_case_insensitive(import.name, "_open") ||
                 equal_ascii_case_insensitive(import.name, "_close") ||
                 equal_ascii_case_insensitive(import.name, "_fdopen") ||
                 equal_ascii_case_insensitive(import.name, "_fileno") ||
                 equal_ascii_case_insensitive(import.name, "fputc") ||
                 equal_ascii_case_insensitive(import.name, "putc") ||
                 equal_ascii_case_insensitive(import.name, "fputs") ||
                 equal_ascii_case_insensitive(import.name, "fwrite") ||
                 equal_ascii_case_insensitive(import.name, "fflush"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "_write")) offset = CRT_WRITE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__iob_func")) offset = CRT_IOB_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_open")) offset = CRT_OPEN_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_close")) offset = CRT_CLOSE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_fdopen")) offset = CRT_FDOPEN_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_fileno")) offset = CRT_FILENO_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "fputc") ||
                     equal_ascii_case_insensitive(import.name, "putc")) offset = CRT_FILE_PUTC_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "fputs")) offset = CRT_FILE_FPUTS_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "fwrite")) offset = CRT_FILE_FWRITE_OFFSET;
            else offset = CRT_FILE_FFLUSH_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "printf") ||
                 equal_ascii_case_insensitive(import.name, "fprintf") ||
                 equal_ascii_case_insensitive(import.name, "vfprintf") ||
                 equal_ascii_case_insensitive(import.name, "sprintf"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "printf")) offset = CRT_PRINTF_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "fprintf")) offset = CRT_FPRINTF_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "vfprintf")) offset = CRT_VFPRINTF_OFFSET;
            else offset = CRT_SPRINTF_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "fgetpos") ||
                 equal_ascii_case_insensitive(import.name, "fsetpos"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            offset = equal_ascii_case_insensitive(import.name, "fgetpos")
                ? CRT_FGETPOS_OFFSET : CRT_FSETPOS_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "fseek") ||
                 equal_ascii_case_insensitive(import.name, "ftell") ||
                 equal_ascii_case_insensitive(import.name, "rewind") ||
                 equal_ascii_case_insensitive(import.name, "feof") ||
                 equal_ascii_case_insensitive(import.name, "ferror") ||
                 equal_ascii_case_insensitive(import.name, "clearerr"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "fseek")) offset = CRT_FSEEK_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "ftell")) offset = CRT_FTELL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "rewind")) offset = CRT_REWIND_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "feof")) offset = CRT_FEOF_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "ferror")) offset = CRT_FERROR_OFFSET;
            else offset = CRT_CLEARERR_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "fopen") ||
                 equal_ascii_case_insensitive(import.name, "fclose") ||
                 equal_ascii_case_insensitive(import.name, "fread"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "fopen")) offset = CRT_FOPEN_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "fclose")) offset = CRT_FCLOSE_OFFSET;
            else offset = CRT_FREAD_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_read") ||
                 equal_ascii_case_insensitive(import.name, "getc") ||
                 equal_ascii_case_insensitive(import.name, "fgetc") ||
                 equal_ascii_case_insensitive(import.name, "ungetc") ||
                 equal_ascii_case_insensitive(import.name, "fgets"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "_read")) offset = CRT_READ_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "getc") || equal_ascii_case_insensitive(import.name, "fgetc")) offset = CRT_FILE_GETC_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "ungetc")) offset = CRT_FILE_UNGETC_OFFSET;
            else offset = CRT_FILE_FGETS_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_onexit") ||
                 equal_ascii_case_insensitive(import.name, "atexit") ||
                 equal_ascii_case_insensitive(import.name, "_cexit") ||
                 equal_ascii_case_insensitive(import.name, "exit") ||
                 equal_ascii_case_insensitive(import.name, "_exit") ||
                 equal_ascii_case_insensitive(import.name, "abort") ||
                 equal_ascii_case_insensitive(import.name, "_amsg_exit") ||
                 equal_ascii_case_insensitive(import.name, "__set_app_type") ||
                 equal_ascii_case_insensitive(import.name, "__setusermatherr") ||
                 equal_ascii_case_insensitive(import.name, "__lconv_init") ||
                 equal_ascii_case_insensitive(import.name, "_fstat64") ||
                 equal_ascii_case_insensitive(import.name, "_eof") ||
                 equal_ascii_case_insensitive(import.name, "_telli64") ||
                 equal_ascii_case_insensitive(import.name, "_tell") ||
                 equal_ascii_case_insensitive(import.name, "_lseek") ||
                 equal_ascii_case_insensitive(import.name, "_setmode") ||
                 equal_ascii_case_insensitive(import.name, "strerror") ||
                 equal_ascii_case_insensitive(import.name, "strnlen") ||
                 equal_ascii_case_insensitive(import.name, "strchr") ||
                 equal_ascii_case_insensitive(import.name, "strrchr") ||
                 equal_ascii_case_insensitive(import.name, "strncpy") ||
                 equal_ascii_case_insensitive(import.name, "isdigit") ||
                 equal_ascii_case_insensitive(import.name, "isalpha") ||
                 equal_ascii_case_insensitive(import.name, "isalnum") ||
                 equal_ascii_case_insensitive(import.name, "isxdigit") ||
                 equal_ascii_case_insensitive(import.name, "toupper") ||
                 equal_ascii_case_insensitive(import.name, "tolower") ||
                 equal_ascii_case_insensitive(import.name, "strtoull") ||
                 equal_ascii_case_insensitive(import.name, "strtoll") ||
                 equal_ascii_case_insensitive(import.name, "strtoul") ||
                 equal_ascii_case_insensitive(import.name, "strtol") ||
                 equal_ascii_case_insensitive(import.name, "atoi") ||
                 equal_ascii_case_insensitive(import.name, "atol") ||
                 equal_ascii_case_insensitive(import.name, "_atoi64"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "_onexit")) offset = CRT_ONEXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "atexit")) offset = CRT_ATEXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_cexit")) offset = CRT_CEXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "exit")) offset = CRT_EXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_exit")) offset = CRT_UNDERSCORE_EXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "abort")) offset = CRT_ABORT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_amsg_exit")) offset = CRT_AMSG_EXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__set_app_type")) offset = CRT_SET_APP_TYPE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__setusermatherr")) offset = CRT_SETUSERMATHERR_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__lconv_init")) offset = CRT_LCONV_INIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_fstat64")) offset = CRT_FSTAT64_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_eof")) offset = CRT_EOF_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_telli64")) offset = CRT_TELLI64_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_tell")) offset = CRT_TELL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_lseek")) offset = CRT_LSEEK_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_setmode")) offset = CRT_SETMODE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strerror")) offset = CRT_STRERROR_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strnlen")) offset = CRT_STRNLEN_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strchr")) offset = CRT_STRCHR_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strrchr")) offset = CRT_STRRCHR_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strncpy")) offset = CRT_STRNCPY_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "isdigit")) offset = CRT_ISDIGIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "isalpha")) offset = CRT_ISALPHA_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "isalnum")) offset = CRT_ISALNUM_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "isxdigit")) offset = CRT_ISXDIGIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "toupper")) offset = CRT_TOUPPER_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "tolower")) offset = CRT_TOLOWER_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strtoull")) offset = CRT_STRTOULL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strtoll")) offset = CRT_STRTOLL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strtoul")) offset = CRT_STRTOUL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strtol")) offset = CRT_STRTOL_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "atoi")) offset = CRT_ATOI_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "atol")) offset = CRT_ATOL_OFFSET;
            else offset = CRT_ATOI64_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "_beginthreadex") ||
                 equal_ascii_case_insensitive(import.name, "_endthreadex") ||
                 equal_ascii_case_insensitive(import.name, "_lock") ||
                 equal_ascii_case_insensitive(import.name, "_unlock") ||
                 equal_ascii_case_insensitive(import.name, "__C_specific_handler") ||
                 equal_ascii_case_insensitive(import.name, "_setjmp") ||
                 equal_ascii_case_insensitive(import.name, "longjmp") ||
                 equal_ascii_case_insensitive(import.name, "signal"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "_beginthreadex")) offset = P18_BEGINTHREADEX_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_endthreadex")) offset = P18_ENDTHREADEX_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_lock")) offset = P18_LOCK_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_unlock")) offset = P18_UNLOCK_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__C_specific_handler")) offset = P18_C_SPECIFIC_HANDLER_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_setjmp")) offset = P18_SETJMP_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "longjmp")) offset = P18_LONGJMP_OFFSET;
            else offset = P18_SIGNAL_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "CreateThread") ||
                 equal_ascii_case_insensitive(import.name, "ExitThread") ||
                 equal_ascii_case_insensitive(import.name, "GetExitCodeThread") ||
                 equal_ascii_case_insensitive(import.name, "SuspendThread") ||
                 equal_ascii_case_insensitive(import.name, "ResumeThread") ||
                 equal_ascii_case_insensitive(import.name, "SetThreadPriority") ||
                 equal_ascii_case_insensitive(import.name, "GetThreadContext") ||
                 equal_ascii_case_insensitive(import.name, "SetThreadContext") ||
                 equal_ascii_case_insensitive(import.name, "RtlCaptureContext") ||
                 equal_ascii_case_insensitive(import.name, "RtlLookupFunctionEntry") ||
                 equal_ascii_case_insensitive(import.name, "RtlAddFunctionTable") ||
                 equal_ascii_case_insensitive(import.name, "RtlVirtualUnwind") ||
                 equal_ascii_case_insensitive(import.name, "RtlUnwindEx") ||
                 equal_ascii_case_insensitive(import.name, "RaiseException") ||
                 equal_ascii_case_insensitive(import.name, "SetUnhandledExceptionFilter") ||
                 equal_ascii_case_insensitive(import.name, "UnhandledExceptionFilter"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "CreateThread")) offset = P18_CREATE_THREAD_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "ExitThread")) offset = P18_EXIT_THREAD_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "GetExitCodeThread")) offset = P18_GET_EXIT_CODE_THREAD_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "SuspendThread")) offset = P18_SUSPEND_THREAD_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "ResumeThread")) offset = P18_RESUME_THREAD_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "SetThreadPriority")) offset = P18_SET_THREAD_PRIORITY_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "GetThreadContext")) offset = P18_GET_THREAD_CONTEXT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "SetThreadContext")) offset = P18_SET_THREAD_CONTEXT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RtlCaptureContext")) offset = P18_RTL_CAPTURE_CONTEXT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RtlLookupFunctionEntry")) offset = P18_RTL_LOOKUP_FE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RtlAddFunctionTable")) offset = P18_RTL_ADD_FT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RtlVirtualUnwind")) offset = P18_RTL_VIRTUAL_UNWIND_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RtlUnwindEx")) offset = P18_RTL_UNWIND_EX_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RaiseException")) offset = P18_RAISE_EXCEPTION_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "SetUnhandledExceptionFilter")) offset = P18_SET_UEF_OFFSET;
            else offset = P18_UEF_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "__dllonexit") ||
                 equal_ascii_case_insensitive(import.name, "__pioinfo") ||
                 equal_ascii_case_insensitive(import.name, "_ftime") ||
                 equal_ascii_case_insensitive(import.name, "strftime") ||
                 equal_ascii_case_insensitive(import.name, "wcsftime") ||
                 equal_ascii_case_insensitive(import.name, "getwc") ||
                 equal_ascii_case_insensitive(import.name, "putwc") ||
                 equal_ascii_case_insensitive(import.name, "ungetwc"))
        {
            if (!equal_ascii_case_insensitive(module.name, "MSVCRT.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "__dllonexit")) offset = P19_DLLONEXIT_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "__pioinfo")) offset = P19_PIOINFO_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "_ftime")) offset = P19_FTIME_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "strftime")) offset = P19_STRFTIME_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "wcsftime")) offset = P19_WCSFTIME_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "getwc")) offset = P19_GETWC_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "putwc")) offset = P19_PUTWC_OFFSET;
            else offset = P19_UNGETWC_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "LoadLibraryA") ||
                 equal_ascii_case_insensitive(import.name, "LoadLibraryW") ||
                 equal_ascii_case_insensitive(import.name, "LoadLibraryExA") ||
                 equal_ascii_case_insensitive(import.name, "LoadLibraryExW") ||
                 equal_ascii_case_insensitive(import.name, "FreeLibrary") ||
                 equal_ascii_case_insensitive(import.name, "GetModuleHandleExA") ||
                 equal_ascii_case_insensitive(import.name, "GetModuleHandleExW") ||
                 equal_ascii_case_insensitive(import.name, "DisableThreadLibraryCalls") ||
                 equal_ascii_case_insensitive(import.name, "CreateFileMappingA") ||
                 equal_ascii_case_insensitive(import.name, "CreateFileMappingW") ||
                 equal_ascii_case_insensitive(import.name, "OpenFileMappingA") ||
                 equal_ascii_case_insensitive(import.name, "OpenFileMappingW") ||
                 equal_ascii_case_insensitive(import.name, "MapViewOfFile") ||
                 equal_ascii_case_insensitive(import.name, "MapViewOfFileEx") ||
                 equal_ascii_case_insensitive(import.name, "UnmapViewOfFile") ||
                 equal_ascii_case_insensitive(import.name, "FlushViewOfFile") ||
                 equal_ascii_case_insensitive(import.name, "GetOverlappedResult") ||
                 equal_ascii_case_insensitive(import.name, "CancelIo") ||
                 equal_ascii_case_insensitive(import.name, "CancelIoEx"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll") &&
                !equal_ascii_case_insensitive(module.name, "KERNELBASE.dll"))
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "LoadLibraryA")) offset = P19_LOAD_LIBRARY_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "LoadLibraryW")) offset = P19_LOAD_LIBRARY_W_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "LoadLibraryExA")) offset = P19_LOAD_LIBRARY_EX_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "LoadLibraryExW")) offset = P19_LOAD_LIBRARY_EX_W_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "FreeLibrary")) offset = P19_FREE_LIBRARY_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "GetModuleHandleExA")) offset = P19_GMHE_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "GetModuleHandleExW")) offset = P19_GMHE_W_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "DisableThreadLibraryCalls")) offset = P19_DISABLE_TLC_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "CreateFileMappingA")) offset = P19_CREATE_FM_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "CreateFileMappingW")) offset = P19_CREATE_FM_W_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "OpenFileMappingA")) offset = P19_OPEN_FM_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "OpenFileMappingW")) offset = P19_OPEN_FM_W_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "MapViewOfFile")) offset = P19_MAP_VIEW_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "MapViewOfFileEx")) offset = P19_MAP_VIEW_EX_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "UnmapViewOfFile")) offset = P19_UNMAP_VIEW_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "FlushViewOfFile")) offset = P19_FLUSH_VIEW_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "GetOverlappedResult")) offset = P19_GET_OVERLAPPED_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "CancelIo")) offset = P19_CANCEL_IO_OFFSET;
            else offset = P19_CANCEL_IO_EX_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "RegOpenKeyExA") ||
                 equal_ascii_case_insensitive(import.name, "RegCreateKeyExA") ||
                 equal_ascii_case_insensitive(import.name, "RegQueryValueExA") ||
                 equal_ascii_case_insensitive(import.name, "RegSetValueExA") ||
                 equal_ascii_case_insensitive(import.name, "RegDeleteValueA") ||
                 equal_ascii_case_insensitive(import.name, "RegCloseKey") ||
                 equal_ascii_case_insensitive(import.name, "RegEnumKeyExA") ||
                 equal_ascii_case_insensitive(import.name, "RegEnumValueA"))
        {
            if (!advapi_module)
            {
                if (error) *error = Error::UnsupportedImport;
                return false;
            }
            if (equal_ascii_case_insensitive(import.name, "RegOpenKeyExA")) offset = P19_REG_OPEN_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RegCreateKeyExA")) offset = P19_REG_CREATE_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RegQueryValueExA")) offset = P19_REG_QUERY_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RegSetValueExA")) offset = P19_REG_SET_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RegDeleteValueA")) offset = P19_REG_DELETE_A_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RegCloseKey")) offset = P19_REG_CLOSE_OFFSET;
            else if (equal_ascii_case_insensitive(import.name, "RegEnumKeyExA")) offset = P19_REG_ENUM_KEY_A_OFFSET;
            else offset = P19_REG_ENUM_VAL_A_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "wcslen"))
            offset = CRT_WCSLEN_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleHandleA"))
            offset = GET_MODULE_HANDLE_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleHandleW"))
            offset = GET_MODULE_HANDLE_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetProcAddress"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = GET_PROC_ADDRESS_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "VirtualQuery"))
        {
            /* Bounded KERNEL32 VirtualQuery is resolved only from KERNEL32.dll;
               modern Windows may route it through KernelBase or API-sets, which
               this shim deliberately does not implement. */
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = VIRTUALQUERY_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "VirtualProtect"))
        {
            /* Bounded KERNEL32 VirtualProtect is resolved only from KERNEL32.dll;
               page-protection changes are limited to the current process's
               tracked regions and W+X is always rejected. */
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = VIRTUALPROTECT_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "GetModuleFileNameA"))
            offset = GET_MODULE_FILE_NAME_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetModuleFileNameW"))
            offset = GET_MODULE_FILE_NAME_W_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileType"))
            offset = GET_FILE_TYPE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentProcessId"))
            offset = GET_CURRENT_PROCESS_ID_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "GetProcessAffinityMask"))
            offset = GET_PROCESS_AFFINITY_MASK_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "SetProcessAffinityMask"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = SET_PROCESS_AFFINITY_MASK_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name,
                                               "IsDBCSLeadByteEx"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = IS_DBCS_LEAD_BYTE_EX_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name,
                                               "MultiByteToWideChar"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = MULTIBYTE_TO_WIDECHAR_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name,
                                               "WideCharToMultiByte"))
        {
            if (!equal_ascii_case_insensitive(module.name, "KERNEL32.dll"))
            {
                if (error)
                    *error = Error::UnsupportedImport;
                return false;
            }
            offset = WIDECHAR_TO_MULTIBYTE_OFFSET;
        }
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentProcess"))
            offset = GET_CURRENT_PROCESS_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetEvent"))
            offset = SET_EVENT_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentThreadId"))
            offset = GET_CURRENT_THREAD_ID_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetCurrentThread"))
            offset = GET_CURRENT_THREAD_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetThreadPriority"))
            offset = GET_THREAD_PRIORITY_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "Sleep"))
            offset = SLEEP_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetFileSize"))
            offset = GET_FILE_SIZE_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "SetLastError"))
            offset = SET_LAST_ERROR_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "ResetEvent"))
            offset = RESET_EVENT_OFFSET;
        else if (equal_ascii_case_insensitive(import.name,
                                               "WaitForSingleObject"))
            offset = WAIT_FOR_SINGLE_OBJECT_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "AddAtomA"))
            offset = ADD_ATOM_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "FindAtomA"))
            offset = FIND_ATOM_A_OFFSET;
        else if (equal_ascii_case_insensitive(import.name, "GetAtomNameA"))
            offset = GET_ATOM_NAME_A_OFFSET;
        else
        {
            if (error)
                *error = Error::UnsupportedImport;
            return false;
        }

        const bool crt_export =
            ((offset >= CRT_MEMCPY_OFFSET && offset <= CRT_FREE_OFFSET) &&
             offset != DUPLICATE_HANDLE_OFFSET &&
             offset != WIDECHAR_TO_MULTIBYTE_OFFSET) ||
            offset == CRT_CALLOC_OFFSET ||
            offset == CRT_REALLOC_OFFSET ||
            offset == CRT_MEMCHR_OFFSET ||
            offset == CRT_STRNCMP_OFFSET ||
            offset == CRT_STRNICMP_OFFSET ||
            offset == CRT_WCSLEN_OFFSET ||
            offset == CRT_WCSCOLL_OFFSET ||
            offset == CRT_TOWLOWER_OFFSET ||
            offset == CRT_TOWUPPER_OFFSET ||
            offset == CRT_STRXFRM_OFFSET ||
            offset == CRT_WCSXFRM_OFFSET ||
            offset == CRT_LC_CODEPAGE_OFFSET ||
            offset == CRT_GETENV_OFFSET ||
            offset == CRT_ISWCTYPE_OFFSET ||
            offset == CRT_SETVBUF_OFFSET ||
            offset == CRT_LSEEKI64_OFFSET ||
            offset == CRT_FILELENGTHI64_OFFSET ||
            offset == CRT_SETLOCALE_OFFSET || offset == CRT_LOCALECONV_OFFSET ||
            offset == CRT_INITTERM_OFFSET ||
            offset == CRT_ERRNO_OFFSET ||
            offset == CRT_DOSERRNO_OFFSET ||
            offset == CRT_GETMAINARGS_OFFSET ||
            offset == CRT_FMODE_OFFSET ||
            offset == CRT_MB_CUR_MAX_OFFSET ||
            offset == CRT_ACMDLN_OFFSET ||
            offset == CRT_INITENV_OFFSET ||
            offset == CRT_WRITE_OFFSET || offset == CRT_IOB_OFFSET ||
            offset == CRT_OPEN_OFFSET || offset == CRT_CLOSE_OFFSET || offset == CRT_FDOPEN_OFFSET || offset == CRT_FILENO_OFFSET || offset == CRT_FPUTC_OFFSET ||
            offset == CRT_FPUTS_OFFSET || offset == CRT_FWRITE_OFFSET ||
            offset == CRT_FFLUSH_OFFSET || offset == CRT_PRINTF_OFFSET ||
            offset == CRT_FPRINTF_OFFSET || offset == CRT_VFPRINTF_OFFSET || offset == CRT_SPRINTF_OFFSET ||
            offset == CRT_FILE_FFLUSH_OFFSET || offset == CRT_FILE_GETC_OFFSET || offset == CRT_FILE_UNGETC_OFFSET ||
            offset == CRT_FILE_PUTC_OFFSET || offset == CRT_FILE_FGETS_OFFSET || offset == CRT_FILE_FPUTS_OFFSET ||
            offset == CRT_FGETPOS_OFFSET || offset == CRT_FSETPOS_OFFSET || offset == CRT_FSEEK_OFFSET || offset == CRT_FTELL_OFFSET || offset == CRT_REWIND_OFFSET ||
            offset == CRT_FEOF_OFFSET || offset == CRT_FERROR_OFFSET || offset == CRT_CLEARERR_OFFSET ||
            offset == CRT_FOPEN_OFFSET || offset == CRT_FCLOSE_OFFSET || offset == CRT_FREAD_OFFSET || offset == CRT_FILE_FWRITE_OFFSET ||
            offset == CRT_READ_OFFSET || offset == CRT_GETC_OFFSET || offset == CRT_UNGETC_OFFSET || offset == CRT_FGETS_OFFSET ||
            (offset >= CRT_CODE2_OFFSET && offset < CRT_CODE2_OFFSET + STUB_PAGE_SIZE) ||
            offset == P18_BEGINTHREADEX_OFFSET || offset == P18_ENDTHREADEX_OFFSET ||
            offset == P18_LOCK_OFFSET || offset == P18_UNLOCK_OFFSET ||
            offset == P18_C_SPECIFIC_HANDLER_OFFSET || offset == P18_SETJMP_OFFSET ||
            offset == P18_LONGJMP_OFFSET || offset == P18_SIGNAL_OFFSET ||
            offset == P19_DLLONEXIT_OFFSET || offset == P19_PIOINFO_OFFSET ||
            offset == P19_FTIME_OFFSET || offset == P19_STRFTIME_OFFSET ||
            offset == P19_WCSFTIME_OFFSET || offset == P19_GETWC_OFFSET ||
            offset == P19_PUTWC_OFFSET || offset == P19_UNGETWC_OFFSET;
        if (crt_module != crt_export)
        {
            if (error)
                *error = Error::UnsupportedImport;
            return false;
        }

        if (stub_page > UINT64_MAX - offset)
        {
            if (error)
                *error = Error::AddressOutOfRange;
            return false;
        }
        *guest_address = stub_page + offset;
        return true;
    }

    bool build_stub_page(uint8_t* page, size_t page_size,
                         uint64_t image_base, const char* module_path,
                         uint64_t stub_page_address,
                         uint64_t command_line_page_address)
    {
        if (!page || page_size < STUB_PAGE_SIZE)
            return false;
        for (size_t i = 0; i < STUB_PAGE_SIZE; ++i)
            page[i] = 0;

        /* TerminateProcess supports only GetCurrentProcess() (-1). Invalid
           handles use the shared errno mapper (-EBADF -> ERROR_INVALID_HANDLE).
           The valid path forwards uExitCode to the existing ExitProcess stub. */
        static const uint8_t terminate_process[] = {
            0x48, 0x83, 0xF9, 0xFF,                   // cmp rcx, -1
            0x75, 0x07,                               // jne .invalid
            0x89, 0xD1,                               // mov ecx, edx
            0xE9, 0, 0, 0, 0,                         // jmp ExitProcess (patched)
            0x6A, 0xF7, 0x58,                         // .invalid: push -EBADF; pop rax
            0xE9, 0, 0, 0, 0                          // jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t TERMINATE_PROCESS_EXIT_JMP = 8;
        constexpr uint32_t TERMINATE_PROCESS_ERROR_JMP = 16;

        /* ExitProcess(exitCode): HeartOS EXIT syscall; it never returns. */
        static const uint8_t exit_process[] = {
            0x48, 0x89, 0xCF,                         // mov rdi, rcx
            0x48, 0xC7, 0xC0, 0x02, 0x00, 0x00, 0x00, // mov rax, EXIT
            0xCD, 0x80,                               // int 0x80
            0x0F, 0x0B                                // ud2
        };
        /* This first console bridge maps all standard handles to console output. */
        static const uint8_t get_std_handle[] = {
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
            0xC3                                      // ret
        };
        static const uint8_t tls_alloc[] = {
            0x6A, 0x3F, 0x58,                         // push TLS_ALLOC; pop rax
            0xCD, 0x80,                               // int 0x80
            0x85, 0xC0,                               // test eax, eax
            0x78, 0x01,                               // js .failure
            0xC3,                                     // ret (index)
            0xE9, 0x00, 0x00, 0x00, 0x00              // .failure -> error mapper
        };
        constexpr uint32_t TLS_ALLOC_ERRNO_JMP_OFFSET = 10;
        static const uint8_t tls_get_value[] = {
            0x57,                                     // preserve rdi
            0x89, 0xCF,                               // mov edi, ecx
            0x6A, 0x40, 0x58,                         // push TLS_GET_VALUE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F, 0xC3                                // pop rdi; ret (opaque value)
        };
        static const uint8_t tls_set_value[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x89, 0xCF,                               // mov edi, ecx
            0x48, 0x89, 0xD6,                         // mov rsi, rdx
            0x6A, 0x41, 0x58,                         // push TLS_SET_VALUE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F, 0xC3                          // pop rsi; pop rdi; ret
        };
        /* Critical-section failures from void APIs cannot be returned as a
           Win32 status. Contained user misuse exits only the current process. */
        static const uint8_t initialize_critical_section[] = {
            0x57, 0x48, 0x89, 0xCF,                   // preserve rdi; mov rdi,rcx
            0x6A, 0x42, 0x58,                         // INITIALIZE_CRITICAL_SECTION
            0xCD, 0x80,                               // int 0x80
            0x5F, 0x48, 0x85, 0xC0,                   // pop rdi; test rax,rax
            0x79, 0x05,                               // jns .return
            0xE9, 0, 0, 0, 0,                         // jmp fail-fast (patched)
            0xC3                                      // .return
        };
        constexpr uint32_t INITIALIZE_CRITICAL_SECTION_FAILFAST_JMP = 15;
        static const uint8_t delete_critical_section[] = {
            0x57, 0x48, 0x89, 0xCF,
            0x6A, 0x43, 0x58,                         // DELETE_CRITICAL_SECTION
            0xCD, 0x80,
            0x5F, 0x48, 0x85, 0xC0,
            0x79, 0x05,
            0xE9, 0, 0, 0, 0,
            0xC3
        };
        constexpr uint32_t DELETE_CRITICAL_SECTION_FAILFAST_JMP = 15;
        static const uint8_t enter_critical_section[] = {
            0x57, 0x48, 0x89, 0xCF,
            0x6A, 0x44, 0x58,                         // ENTER_CRITICAL_SECTION
            0xCD, 0x80,
            0x5F, 0x48, 0x85, 0xC0,
            0x79, 0x05,
            0xE9, 0, 0, 0, 0,
            0xC3
        };
        constexpr uint32_t ENTER_CRITICAL_SECTION_FAILFAST_JMP = 15;
        static const uint8_t leave_critical_section[] = {
            0x57, 0x48, 0x89, 0xCF,
            0x6A, 0x45, 0x58,                         // LEAVE_CRITICAL_SECTION
            0xCD, 0x80,
            0x5F, 0x48, 0x85, 0xC0,
            0x79, 0x05,
            0xE9, 0, 0, 0, 0,
            0xC3
        };
        constexpr uint32_t LEAVE_CRITICAL_SECTION_FAILFAST_JMP = 15;
        static const uint8_t try_enter_critical_section[] = {
            0x57, 0x48, 0x89, 0xCF,
            0x6A, 0x46, 0x58,                         // TRY_ENTER_CRITICAL_SECTION
            0xCD, 0x80,
            0x5F, 0x48, 0x85, 0xC0,
            0x79, 0x05,
            0xE9, 0, 0, 0, 0,
            0xC3
        };
        constexpr uint32_t TRY_ENTER_CRITICAL_SECTION_FAILFAST_JMP = 15;
        static const uint8_t set_critical_section_spin_count[] = {
            0x57, 0x56,                               // preserve rdi,rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0x89, 0xD6,                               // mov esi,edx
            0x6A, 0x47, 0x58,                         // SET_CRITICAL_SECTION_SPIN_COUNT
            0xCD, 0x80,
            0x5E, 0x5F, 0x48, 0x85, 0xC0,
            0x79, 0x05,
            0xE9, 0, 0, 0, 0,
            0xC3
        };
        constexpr uint32_t SET_CRITICAL_SECTION_SPIN_COUNT_FAILFAST_JMP = 19;
        static const uint8_t critical_section_failfast[] = {
            0xBF, 0x82, 0xFF, 0xFF, 0xFF,             // USER_FAULT exit code
            0xB8, 0x02, 0, 0, 0,                     // EXIT syscall
            0xCD, 0x80,
            0x0F, 0x0B                                // unexpected return
        };
        /* WriteFile/WriteConsoleA -> HeartOS WRITE(buffer, byteCount). */
        static const uint8_t write_console[] = {
            0x57,                                     // push rdi
            0x56,                                     // push rsi
            0x48, 0x89, 0xD7,                         // mov rdi, rdx
            0x44, 0x89, 0xC6,                         // mov esi, r8d (DWORD length)
            0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00,// mov rax, WRITE
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x78, 0x10,                               // js .failure
            0x4D, 0x85, 0xC9,                         // test r9, r9
            0x74, 0x03,                               // jz .no_count
            0x41, 0x89, 0x01,                         // mov [r9], eax
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, TRUE
            0x5E, 0x5F, 0xC3,                         // pop rsi; pop rdi; ret
            0x31, 0xC0,                               // .failure: xor eax,eax
            0x5E, 0x5F, 0xC3                          // pop rsi; pop rdi; ret
        };
        static const uint8_t get_last_error[] = {
            0xB8, 0x2F, 0, 0, 0,                     // mov eax,GET_LAST_ERROR (47)
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret (DWORD in eax)
        };
        static const uint8_t set_last_error[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x89, 0xCF,                               // mov edi,ecx (DWORD error)
            0x6A, 0x30, 0x58,                         // push SET_LAST_ERROR (48); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0xC3,                                     // ret
            // Tail thunks shared by error paths (offset +10, +26, +45 inside
            // SET_LAST_ERROR_OFFSET): each reserves 32-byte Win64 shadow space
            // and 16-byte stack alignment before calling set_last_error_from_errno.
            0x48, 0x83, 0xEC, 0x28,                   // +10 tail_err_ret0: sub rsp, 0x28
            0xE8, 0x00, 0x00, 0x00, 0x00,             // +14 call errno mapper (patched)
            0x48, 0x83, 0xC4, 0x28,                   // add rsp, 0x28
            0x31, 0xC0,                               // xor eax, eax (FALSE)
            0xC3,                                     // ret
            0x48, 0x83, 0xEC, 0x28,                   // +26 tail_err_ret_dword_m1: sub rsp, 0x28
            0xE8, 0x00, 0x00, 0x00, 0x00,             // +30 call errno mapper (patched)
            0x48, 0x83, 0xC4, 0x28,                   // add rsp, 0x28
            0xB8, 0xFF, 0xFF, 0xFF, 0xFF,             // mov eax, -1 (DWORD)
            0xC3,                                     // ret
            0x48, 0x83, 0xEC, 0x28,                   // +45 tail_err_ret_qword_m1: sub rsp, 0x28
            0xE8, 0x00, 0x00, 0x00, 0x00,             // +49 call errno mapper (patched)
            0x48, 0x83, 0xC4, 0x28,                   // add rsp, 0x28
            0x6A, 0xFF, 0x58,                         // push -1; pop rax (INVALID_HANDLE_VALUE)
            0xC3                                      // ret
        };
        constexpr uint32_t TAIL_ERR_RET0_OFFSET = SET_LAST_ERROR_OFFSET + 10;
        constexpr uint32_t TAIL_ERR_RET0_CALL_OFFSET = SET_LAST_ERROR_OFFSET + 14;
        constexpr uint32_t TAIL_ERR_RET_DWORD_M1_OFFSET = SET_LAST_ERROR_OFFSET + 26;
        constexpr uint32_t TAIL_ERR_RET_DWORD_M1_CALL_OFFSET = SET_LAST_ERROR_OFFSET + 30;
        constexpr uint32_t TAIL_ERR_RET_QWORD_M1_OFFSET = SET_LAST_ERROR_OFFSET + 45;
        constexpr uint32_t TAIL_ERR_RET_QWORD_M1_CALL_OFFSET = SET_LAST_ERROR_OFFSET + 49;
        /* VirtualAlloc(NULL, size, MEM_RESERVE|MEM_COMMIT, PAGE_READWRITE).
           Param failure (non-null base, zero size, unsupported flags/protect)
           -> ERROR_INVALID_PARAMETER (87); allocation failure (rax == 0)
           -> ERROR_NOT_ENOUGH_MEMORY (8); success returns base in RAX and
           preserves the prior last-error. */
        static const uint8_t virtual_alloc[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x75, 0x29,                               // jne .param_fail
            0x48, 0x85, 0xD2,                         // test rdx,rdx
            0x74, 0x24,                               // jz .param_fail
            0x41, 0x81, 0xF8, 0x00, 0x30, 0x00, 0x00,// cmp r8d,0x3000
            0x75, 0x1B,                               // jne .param_fail
            0x41, 0x83, 0xF9, 0x04,                   // cmp r9d,4
            0x75, 0x15,                               // jne .param_fail
            0x57,                                     // preserve Win64 rdi
            0x48, 0x89, 0xD7,                         // mov rdi,rdx
            0x6A, 0x25, 0x58,                         // push ALLOC; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x75, 0x05,                               // jnz .success
            0x6A, 0x08, 0x59,                         // push 8; pop rcx (ERROR_NOT_ENOUGH_MEMORY)
            0xEB, 0x04,                               // jmp .seterr
            0xC3,                                     // .success: ret (RAX = base)
            0x6A, 0x57, 0x59,                         // .param_fail: push 87; pop rcx (ERROR_INVALID_PARAMETER)
            0x57,                                     // .seterr: preserve rdi
            0x89, 0xCF,                               // mov edi,ecx
            0x6A, 0x30, 0x58,                         // push SET_LAST_ERROR; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x31, 0xC0,                               // xor eax,eax (NULL)
            0xC3                                      // ret
        };
        /* VirtualFree(base, 0, MEM_RELEASE).
           Invalid parameters or failed USER_MEMORY_FREE (rax == 0) set
           ERROR_INVALID_PARAMETER (87) and return FALSE; success returns
           TRUE and preserves last-error. */
        static const uint8_t virtual_free[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x74, 0x21,                               // jz .fail
            0x48, 0x85, 0xD2,                         // test rdx,rdx
            0x75, 0x1C,                               // jne .fail
            0x41, 0x81, 0xF8, 0x00, 0x80, 0x00, 0x00,// cmp r8d,0x8000
            0x75, 0x13,                               // jne .fail
            0x57,                                     // preserve Win64 rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0x6A, 0x26, 0x58,                         // push FREE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x74, 0x04,                               // jz .fail
            0x6A, 0x01, 0x58,                         // push 1; pop rax (TRUE)
            0xC3,                                     // ret
            0x57,                                     // .fail: preserve rdi
            0x6A, 0x57, 0x5F,                         // push 87; pop rdi (ERROR_INVALID_PARAMETER)
            0x6A, 0x30, 0x58,                         // push SET_LAST_ERROR; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x31, 0xC0,                               // xor eax,eax (FALSE)
            0xC3                                      // ret
        };
        /* A single process-private heap handle; all returned pages are zeroed. */
        static const uint8_t get_process_heap[] = {
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax,1
            0xC3                                      // ret
        };
        /* HeapAlloc(handle=1, flags=0|HEAP_ZERO_MEMORY, size).
           Param failure -> ERROR_INVALID_PARAMETER (87); allocation failure
           (rax == 0) -> ERROR_NOT_ENOUGH_MEMORY (8); success preserves
           last-error. */
        static const uint8_t heap_alloc[] = {
            0x48, 0x83, 0xF9, 0x01,                   // cmp rcx,1
            0x75, 0x23,                               // jne .param_fail
            0x85, 0xD2,                               // test edx,edx
            0x74, 0x05,                               // jz .check_size
            0x83, 0xFA, 0x08,                         // cmp edx,8
            0x75, 0x1A,                               // jne .param_fail
            0x4D, 0x85, 0xC0,                         // .check_size: test r8,r8
            0x74, 0x15,                               // jz .param_fail
            0x57,                                     // preserve Win64 rdi
            0x4C, 0x89, 0xC7,                         // mov rdi,r8
            0x6A, 0x25, 0x58,                         // push ALLOC; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x75, 0x05,                               // jnz .success
            0x6A, 0x08, 0x59,                         // push 8; pop rcx (ERROR_NOT_ENOUGH_MEMORY)
            0xEB, 0x04,                               // jmp .seterr
            0xC3,                                     // .success: ret (RAX = base)
            0x6A, 0x57, 0x59,                         // .param_fail: push 87; pop rcx (ERROR_INVALID_PARAMETER)
            0x57,                                     // .seterr: preserve rdi
            0x89, 0xCF,                               // mov edi,ecx
            0x6A, 0x30, 0x58,                         // push SET_LAST_ERROR; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x31, 0xC0,                               // xor eax,eax (NULL)
            0xC3                                      // ret
        };
        /* HeapFree(handle=1, flags=0, allocation).
           Invalid handle/flags or failed USER_MEMORY_FREE (including NULL
           or unowned pointer) set ERROR_INVALID_PARAMETER (87) and return
           FALSE; success returns TRUE and preserves last-error. */
        static const uint8_t heap_free[] = {
            0x48, 0x83, 0xF9, 0x01,                   // cmp rcx,1
            0x75, 0x17,                               // jne .fail
            0x85, 0xD2,                               // test edx,edx
            0x75, 0x13,                               // jne .fail
            0x57,                                     // preserve Win64 rdi
            0x4C, 0x89, 0xC7,                         // mov rdi,r8
            0x6A, 0x26, 0x58,                         // push FREE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x74, 0x04,                               // jz .fail
            0x6A, 0x01, 0x58,                         // push 1; pop rax (TRUE)
            0xC3,                                     // ret
            0x57,                                     // .fail: preserve rdi
            0x6A, 0x57, 0x5F,                         // push 87; pop rdi (ERROR_INVALID_PARAMETER)
            0x6A, 0x30, 0x58,                         // push SET_LAST_ERROR; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x31, 0xC0,                               // xor eax,eax (FALSE)
            0xC3                                      // ret
        };
        /* CreateFileA: existing files with GENERIC_READ only.
           Null path or unsupported access/security/disposition sets
           ERROR_INVALID_PARAMETER (87); a real VFS/kernel failure (errno in
           RAX) is translated via tail_err_ret_qword_m1. Returns
           INVALID_HANDLE_VALUE on any failure and preserves last-error on
           success. */
        static const uint8_t create_file_a[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x74, 0x2E,                               // jz .param_fail
            0x81, 0xFA, 0x00, 0x00, 0x00, 0x80,       // cmp edx,GENERIC_READ
            0x75, 0x26,                               // jne .param_fail
            0x4D, 0x85, 0xC9,                         // test r9,r9 (security attrs)
            0x75, 0x21,                               // jne .param_fail
            0x83, 0x7C, 0x24, 0x28, 0x03,             // cmp dword [rsp+0x28],OPEN_EXISTING
            0x75, 0x1A,                               // jne .param_fail
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0x6A, 0x01, 0x5E,                         // push READ; pop rsi
            0x6A, 0x07, 0x58,                         // push OPEN_FILE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E,                                     // pop rsi
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x01,                               // js .syscall_fail
            0xC3,                                     // ret (RAX = handle)
            0xE9, 0x00, 0x00, 0x00, 0x00,             // .syscall_fail: jmp tail_err_ret_qword_m1 (patched)
            0x6A, 0xEA, 0x58,                         // .param_fail: push -EINVAL; pop rax
            0xEB, 0xF6                                // jmp .syscall_fail
        };
        constexpr uint32_t CREATE_FILE_A_ERRNO_JMP_OFFSET = 46;
        /* ReadFile(handle,buffer,size,bytesRead,NULL) -> READ_FILE syscall.
           Non-null OVERLAPPED sets ERROR_INVALID_PARAMETER (87); kernel
           errno is translated via tail_err_ret0. Success writes *bytesRead
           (if non-null) and preserves last-error. */
        static const uint8_t read_file[] = {
            0x48, 0x83, 0x7C, 0x24, 0x28, 0x00,       // cmp qword [rsp+0x28],0
            0x75, 0x28,                               // jne .param_fail
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (buffer)
            0x44, 0x89, 0xC2,                         // mov edx,r8d (DWORD length)
            0x6A, 0x08, 0x58,                         // push READ_FILE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E,                                     // pop rsi
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x0C,                               // js .syscall_fail
            0x4D, 0x85, 0xC9,                         // test r9,r9
            0x74, 0x03,                               // jz .no_count
            0x41, 0x89, 0x01,                         // mov [r9],eax
            0x6A, 0x01, 0x58,                         // .no_count: push TRUE; pop rax
            0xC3,                                     // ret
            0xE9, 0x00, 0x00, 0x00, 0x00,             // .syscall_fail: jmp tail_err_ret0 (patched)
            0x6A, 0xEA, 0x58,                         // .param_fail: push -EINVAL; pop rax
            0xEB, 0xF6                                // jmp .syscall_fail
        };
        constexpr uint32_t READ_FILE_ERRNO_JMP_OFFSET = 43;
        /* CloseHandle(handle) -> process-private CLOSE_FILE descriptor.
           Success returns TRUE and preserves last-error; failure (errno in
           RAX) is translated via tail_err_ret0 and returns FALSE. */
        static const uint8_t close_handle[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx
            0xB8, 0x0B, 0x00, 0x00, 0x00,             // mov eax,CLOSE_FILE
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x04,                               // js .fail
            0x6A, 0x01, 0x58,                         // push 1; pop rax (TRUE)
            0xC3,                                     // ret
            0xE9, 0x00, 0x00, 0x00, 0x00              // .fail: jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t CLOSE_HANDLE_ERRNO_JMP_OFFSET = 21;
        /* CreateEventA: only unnamed, default-security events are supported.
           The table is private to this process. Non-null security attributes
           or a name fail with ERROR_INVALID_PARAMETER; allocation errors use
           the shared errno mapper. */
        static const uint8_t create_event_a[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x85, 0xC9,                         // test rcx,rcx (attributes)
            0x75, 0x18,                               // jne .param_fail
            0x4D, 0x85, 0xC9,                         // test r9,r9 (name)
            0x75, 0x13,                               // jne .param_fail
            0x48, 0x89, 0xD7,                         // mov rdi,rdx (manual reset)
            0x4C, 0x89, 0xC6,                         // mov rsi,r8 (initial state)
            0x6A, 0x36, 0x58,                         // push CREATE_EVENT (54); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi, pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x06,                               // js .fail
            0xC3,                                     // ret (HANDLE)
            0x5E, 0x5F,                               // .param_fail: restore regs
            0x6A, 0xEA, 0x58,                         // push -EINVAL; pop rax
            0xE9, 0, 0, 0, 0                          // .fail: jmp tail_err_ret0
        };
        constexpr uint32_t CREATE_EVENT_A_ERRNO_JMP_OFFSET = 36;
        /* HANDLE values are copied and validated by the syscall before waits. */
        static const uint8_t wait_for_multiple_objects[] = {
            0x53, 0x57, 0x56,                         // preserve rbx,rdi,rsi
            0x89, 0xCF,                               // mov edi,ecx (count)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (handles)
            0x44, 0x89, 0xC2,                         // mov edx,r8d (waitAll)
            0x44, 0x89, 0xCB,                         // mov ebx,r9d (timeout)
            0x6A, 0x3E, 0x58,                         // push WAIT_MULTIPLE; pop rax
            0xCD, 0x80,
            0x5E, 0x5F, 0x5B,
            0x48, 0x85, 0xC0,
            0x78, 0x01,
            0xC3,
            0xE9, 0, 0, 0, 0
        };
        constexpr uint32_t WAIT_FOR_MULTIPLE_OBJECTS_ERRNO_JMP_OFFSET = 28;
        /* CreateMutexA/ReleaseMutex: process-local mutexes (unnamed or
           bounded case-sensitive name), owned by the current scheduler thread
           and recursive for that thread. Non-NULL security attributes fail. */
        static const uint8_t create_mutex_a[] = {
            0x57, 0x56,                               // preserve rdi,rsi
            0x48, 0x85, 0xC9,                         // test rcx,attributes
            0x75, 0x18,                               // jne param_fail (+31)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (initial owner)
            0x4C, 0x89, 0xC2,                         // mov rdx,r8 (optional name)
            0x6A, 0x3A, 0x58,                         // push CREATE_MUTEX(58); pop rax
            0xCD, 0x80,
            0x5E, 0x5F,
            0x48, 0x85, 0xC0,
            0x78, 0x01,                               // js fail (+26)
            0xC3,
            0xE9, 0, 0, 0, 0,                         // errno -> shared mapper
            0xBF, 0x57, 0, 0, 0,
            0xB8, 0x30, 0, 0, 0,
            0xCD, 0x80,
            0x5E, 0x5F,
            0x31, 0xC0,
            0xC3
        };
        constexpr uint32_t CREATE_MUTEX_A_ERRNO_JMP_OFFSET = 26;
        static const uint8_t release_mutex[] = {
            0x57,
            0x48, 0x89, 0xCF,
            0x6A, 0x3B, 0x58,
            0xCD, 0x80,
            0x5F,
            0x48, 0x85, 0xC0,
            0x78, 0x04,
            0x6A, 0x01, 0x58,
            0xC3,
            0x48, 0x83, 0xF8, 0xFF,
            0x74, 0x04,
            0xE9, 0, 0, 0, 0,
            0xBF, 0x20, 0x01, 0, 0,
            0xB8, 0x30, 0, 0, 0,
            0xCD, 0x80,
            0x31, 0xC0,
            0xC3
        };
        /* SetEvent/ResetEvent: return TRUE on syscall success, FALSE and a
           translated thread-local last-error on failure. */
        static const uint8_t set_event[] = {
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x6A, 0x37, 0x58,                         // push SET_EVENT (55); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x04,                               // js .fail
            0x6A, 0x01, 0x58,                         // TRUE
            0xC3,                                     // ret
            0xE9, 0, 0, 0, 0                          // .fail: jmp tail_err_ret0
        };
        constexpr uint32_t SET_EVENT_ERRNO_JMP_OFFSET = 19;
        static const uint8_t reset_event[] = {
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x6A, 0x38, 0x58,                         // push RESET_EVENT (56); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x04,                               // js .fail
            0x6A, 0x01, 0x58,                         // TRUE
            0xC3,                                     // ret
            0xE9, 0, 0, 0, 0                          // .fail: jmp tail_err_ret0
        };
        constexpr uint32_t RESET_EVENT_ERRNO_JMP_OFFSET = 19;
        /* WaitForSingleObject(handle, milliseconds) returns WAIT_OBJECT_0,
           WAIT_TIMEOUT or WAIT_FAILED; on negative errno, preserve DWORD -1
           semantics and set thread-local last-error. */
        static const uint8_t wait_for_single_object[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x89, 0xD6,                               // mov esi,edx (timeout)
            0x6A, 0x39, 0x58,                         // push WAIT_SINGLE_OBJECT (57); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi, pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x01,                               // js .fail
            0xC3,                                     // ret (WAIT status)
            0xE9, 0, 0, 0, 0                          // .fail: jmp tail_err_ret_dword_m1
        };
        constexpr uint32_t WAIT_FOR_SINGLE_OBJECT_ERRNO_JMP_OFFSET = 20;
        static const uint8_t create_semaphore_a[] = {
            0x57, 0x56,
            0x48, 0x85, 0xC9,
            0x75, 0x1D,
            0x4D, 0x85, 0xC9,
            0x75, 0x18,
            0x48, 0x89, 0xD6,
            0x4C, 0x89, 0xC2,
            0x6A, 0x3C, 0x58,
            0xCD, 0x80,
            0x5E, 0x5F,
            0x48, 0x85, 0xC0,
            0x78, 0x01,
            0xC3,
            0xE9, 0, 0, 0, 0,
            0xBF, 0x57, 0, 0, 0,                         // mov edi,87
            0xB8, 0x30, 0, 0, 0,                         // mov eax,SET_LAST_ERROR
            0xCD, 0x80,
            0x5E, 0x5F,
            0x31, 0xC0,
            0xC3
        };
        constexpr uint32_t CREATE_SEMAPHORE_A_ERRNO_JMP_OFFSET = 31;
        static const uint8_t release_semaphore[] = {
            0x57, 0x56,
            0x48, 0x89, 0xCF,
            0x48, 0x89, 0xD6,
            0x4C, 0x89, 0xC2,                         // mov rdx,r8 (previous-count pointer)
            0x6A, 0x3D, 0x58,
            0xCD, 0x80,
            0x5E, 0x5F,
            0x48, 0x85, 0xC0,
            0x78, 0x04,
            0x6A, 0x01, 0x58,
            0xC3,
            0xE9, 0, 0, 0, 0
        };
        constexpr uint32_t RELEASE_SEMAPHORE_ERRNO_JMP_OFFSET = 27;
        /* SetFilePointer(handle, low, NULL, origin): bounded 32-bit seek.
           Non-null high pointer or unsupported origin sets
           ERROR_INVALID_PARAMETER (87); syscall errno is translated via
           tail_err_ret_dword_m1. Returns INVALID_SET_FILE_POINTER (-1) on
           failure and preserves last-error on success. */
        static const uint8_t set_file_pointer[] = {
            0x4D, 0x85, 0xC0,                         // test r8,r8 (high pointer)
            0x75, 0x23,                               // jne .param_fail
            0x41, 0x83, 0xF9, 0x02,                   // cmp r9d,FILE_END
            0x77, 0x1D,                               // ja .param_fail
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x63, 0xF2,                         // movsxd rsi,edx (signed displacement)
            0x44, 0x89, 0xCA,                         // mov edx,r9d (origin syscall arg; r8==0)
            0x6A, 0x28, 0x58,                         // push SEEK_FILE_EX; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E,                                     // pop rsi
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x01,                               // js .syscall_fail
            0xC3,                                     // ret (EAX = new position, upper 32 zeroed)
            0xE9, 0x00, 0x00, 0x00, 0x00,             // .syscall_fail: jmp tail_err_ret_dword_m1 (patched)
            0x6A, 0xEA, 0x58,                         // .param_fail: push -EINVAL; pop rax
            0xEB, 0xF6                                // jmp .syscall_fail
        };
        constexpr uint32_t SET_FILE_POINTER_ERRNO_JMP_OFFSET = 35;
        /* SetFilePointerEx(handle, LARGE_INTEGER*, optional result, origin).
           Kernel copy helpers validate both pointers before reading/writing.
           A null displacement pointer or unsupported origin sets
           ERROR_INVALID_PARAMETER (87); a real VFS/pointer failure (errno in
           RAX) is translated via tail_err_ret0 and returns FALSE. Success
           returns TRUE (1) and preserves last-error. */
        static const uint8_t set_file_pointer_ex[] = {
            0x53,                                     // preserve Win64 nonvolatile rbx
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x85, 0xD2,                         // test rdx,rdx
            0x74, 0x29,                               // jz .param_fail
            0x41, 0x83, 0xF9, 0x02,                   // cmp r9d,FILE_END
            0x77, 0x23,                               // ja .param_fail
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (offset ptr)
            0x44, 0x89, 0xCA,                         // mov edx,r9d (origin)
            0x4C, 0x89, 0xC3,                         // mov rbx,r8 (optional output)
            0x41, 0xB8, 0x58, 0x50, 0x46, 0x53,       // mov r8d,SEEK mode tag
            0x6A, 0x28, 0x58,                         // push SEEK_FILE_EX; pop rax
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x0A,                               // js .syscall_fail
            0x6A, 0x01, 0x58,                         // push 1; pop rax (TRUE)
            0x5E, 0x5F, 0x5B, 0xC3,                   // pop rsi; pop rdi; pop rbx; ret
            0x6A, 0xEA, 0x58,                         // .param_fail: push -EINVAL; pop rax
            0x5E, 0x5F, 0x5B,                         // .syscall_fail: pop rsi; pop rdi; pop rbx
            0xE9, 0x00, 0x00, 0x00, 0x00              // jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t SET_FILE_POINTER_EX_ERRNO_JMP_OFFSET = 55;
        /* GetFileSizeEx(handle, lpFileSize) -> GET_FILE_SIZE(fd, lpFileSize).
           The kernel validates lpFileSize and stores the 64-bit size with
           copy_to_user, so a bad pointer yields FALSE instead of a fault and
           nothing is written on failure. The handle's position is unchanged. */
        static const uint8_t get_file_size_ex[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (PLARGE_INTEGER)
            0xB8, 0x27, 0x00, 0x00, 0x00,             // mov eax,GET_FILE_SIZE (39)
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x75, 0x06,                               // jnz .failure
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax,TRUE
            0xC3,                                     // ret
            0xE9, 0x00, 0x00, 0x00, 0x00              // .failure: jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t GET_FILE_SIZE_EX_ERRNO_JMP_OFFSET = 28;

        /* GetFileAttributesA(path) returns NORMAL, DIRECTORY, or INVALID.
           NULL path sets ERROR_INVALID_PARAMETER (87); kernel errno (e.g.
           ENOENT/EFAULT/EINVAL) is translated via tail_err_ret_dword_m1.
           Success preserves last-error. */
        static const uint8_t get_file_attributes_a[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x74, 0x2D,                               // jz .param_fail
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (path)
            0x6A, 0x29, 0x58,                         // push GET_PATH_KIND; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x19,                               // js .syscall_fail
            0x83, 0xF8, 0x01,                         // cmp eax,FILE
            0x74, 0x0B,                               // je .file
            0x83, 0xF8, 0x02,                         // cmp eax,DIRECTORY
            0x75, 0x0C,                               // jne .unexpected
            0xB8, 0x10, 0x00, 0x00, 0x00,             // FILE_ATTRIBUTE_DIRECTORY
            0xC3,                                     // ret
            0xB8, 0x80, 0x00, 0x00, 0x00,             // .file: FILE_ATTRIBUTE_NORMAL
            0xC3,                                     // ret
            0x6A, 0xFF, 0x58,                         // .unexpected: push -1; pop rax
            0xE9, 0x00, 0x00, 0x00, 0x00,             // .syscall_fail: jmp tail_err_ret_dword_m1 (patched)
            0x6A, 0xEA, 0x58,                         // .param_fail: push -EINVAL; pop rax
            0xEB, 0xF6                                // jmp .syscall_fail
        };
        constexpr uint32_t GET_FILE_ATTRIBUTES_A_ERRNO_JMP_OFFSET = 45;
        /* GetFileAttributesW converts bounded ASCII UTF-16 paths on the stack.
           NULL, non-ASCII, or overlong paths set ERROR_INVALID_PARAMETER (87);
           a VFS/kernel failure (errno in RAX) is translated via
           tail_err_ret_dword_m1 and returns INVALID_FILE_ATTRIBUTES.
           Success preserves last-error. */
        static const uint8_t get_file_attributes_w[] = {
            0x57, 0x56,                               // push rdi; push rsi
            0x48, 0x81, 0xEC, 0x20, 0x01, 0x00, 0x00, // sub rsp, 0x120
            0x48, 0x89, 0xCE,                         // mov rsi, rcx
            0x48, 0x8D, 0x7C, 0x24, 0x20,             // lea rdi, [rsp+0x20]
            0x45, 0x31, 0xD2,                         // xor r10d, r10d
            0x48, 0x85, 0xC9,                         // test rcx, rcx
            0x74, 0x50,                               // jz .param_fail
            0x42, 0x0F, 0xB7, 0x04, 0x56,             // .loop: movzx eax, word [rsi+r10*2]
            0x66, 0x85, 0xC0,                         // test ax, ax
            0x74, 0x17,                               // jz .done_copy
            0x83, 0xF8, 0x7F,                         // cmp eax, 0x7F
            0x77, 0x41,                               // ja .param_fail
            0x41, 0x81, 0xFA, 0xFF, 0x00, 0x00, 0x00, // cmp r10d, 255
            0x73, 0x38,                               // jae .param_fail
            0x42, 0x88, 0x04, 0x17,                   // mov [rdi+r10], al
            0x41, 0xFF, 0xC2,                         // inc r10d
            0xEB, 0xDF,                               // jmp .loop
            0x42, 0xC6, 0x04, 0x17, 0x00,             // .done_copy: mov byte [rdi+r10], 0
            0x6A, 0x29, 0x58,                         // push GET_PATH_KIND; pop rax
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x78, 0x28,                               // js .syscall_fail
            0x83, 0xF8, 0x01,                         // cmp eax, 1
            0x74, 0x0C,                               // je .file
            0x83, 0xF8, 0x02,                         // cmp eax, 2
            0x75, 0x1B,                               // jne .unexpected
            0xB8, 0x10, 0x00, 0x00, 0x00,             // mov eax, FILE_ATTRIBUTE_DIRECTORY
            0xEB, 0x05,                               // jmp .epilogue
            0xB8, 0x80, 0x00, 0x00, 0x00,             // .file: mov eax, FILE_ATTRIBUTE_NORMAL
            0x48, 0x81, 0xC4, 0x20, 0x01, 0x00, 0x00, // .epilogue: add rsp, 0x120
            0x5E, 0x5F, 0xC3,                         // pop rsi; pop rdi; ret
            0x6A, 0xEA, 0x58,                         // .param_fail: push -EINVAL; pop rax
            0xEB, 0x03,                               // jmp .syscall_fail
            0x6A, 0xFF, 0x58,                         // .unexpected: push -1; pop rax
            0x48, 0x81, 0xC4, 0x20, 0x01, 0x00, 0x00, // .syscall_fail: add rsp, 0x120
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0xE9, 0x00, 0x00, 0x00, 0x00              // jmp tail_err_ret_dword_m1 (patched)
        };
        constexpr uint32_t GET_FILE_ATTRIBUTES_W_ERRNO_JMP_OFFSET = 122;
        static const uint8_t get_command_line_a[] = {
            0x48, 0x8D, 0x05, 0x39, 0, 0, 0, 0xC3
        };
        static const uint8_t get_command_line_w[] = {
            0x48, 0x8D, 0x05, 0x59, 0x01, 0, 0, 0xC3
        };
        // RCX remains the output pointer; all nonvolatile registers untouched.
        // Void Win32 API: failure faults only the current guest (UD2), never
        // returns false success or writes a fabricated timestamp.
        static const uint8_t get_system_filetime[] = {
            0x6A, 80, 0x58, 0xCD, 0x80, // push 80; pop rax; int 80h
            0x85, 0xC0, 0x75, 0x01, 0xC3, 0x0F, 0x0B
        };
        /* GetTickCount64(): convert the existing 100 Hz PIT count to ms.
           This reports monotonic time since boot with 10 ms source resolution. */
        static const uint8_t get_tick_count64[] = {
            0x31, 0xC0,                               // mov eax,GET_TICKS (0)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x6B, 0xC0, 0x0A,                 // imul rax,rax,10 ms/tick
            0xC3                                      // ret
        };
        /* GetStartupInfoA: zero the exact x64 structure, set cb, and expose
           the same console handle (1) returned by GetStdHandle. */
        static const uint8_t get_startup_info_a[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // rdi = structure
            0x48, 0x89, 0xCA,                         // rdx = structure
            0x31, 0xC0,                               // zero qword fill
            0xB9, 0x0D, 0, 0, 0,                     // 13 qwords (104 bytes)
            0xF3, 0x48, 0xAB,                         // rep stosq
            0xC7, 0x02, 0x68, 0, 0, 0,               // cb = 104
            0xC7, 0x42, 0x50, 0x01, 0, 0, 0,         // hStdInput = 1
            0xC7, 0x42, 0x58, 0x01, 0, 0, 0,         // hStdOutput = 1
            0xC7, 0x42, 0x60, 0x01, 0, 0, 0,         // hStdError = 1
            0x5F, 0xC3                                // restore rdi; ret
        };
        /* GetTickCount(): same PIT source, with the Windows DWORD wraparound. */
        static const uint8_t get_tick_count[] = {
            0x31, 0xC0,                               // mov eax,GET_TICKS (0)
            0xCD, 0x80,                               // int 0x80
            0x6B, 0xC0, 0x0A,                         // imul eax,eax,10 ms/tick
            0xC3                                      // ret (DWORD in eax)
        };
        /* QueryPerformanceCounter(out): safely copy the raw PIT tick count. */
        static const uint8_t query_performance_counter[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (output)
            0x31, 0xF6,                               // xor esi,esi (counter)
            0xB8, 0x31, 0, 0, 0,                     // mov eax,QUERY_PERFORMANCE (49)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x0F, 0x94, 0xC0,                         // sete al
            0x0F, 0xB6, 0xC0,                         // movzx eax,al
            0x5E, 0x5F, 0xC3                          // restore; ret BOOL
        };
        /* QueryPerformanceFrequency(out): expose PIT ticks per second. */
        static const uint8_t query_performance_frequency[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (output)
            0xBE, 0x01, 0, 0, 0,                     // mov esi,1 (frequency)
            0xB8, 0x31, 0, 0, 0,                     // mov eax,QUERY_PERFORMANCE (49)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x0F, 0x94, 0xC0,                         // sete al
            0x0F, 0xB6, 0xC0,                         // movzx eax,al
            0x5E, 0x5F, 0xC3                          // restore; ret BOOL
        };
        /* Minimal MSVCRT/UCRT memory and string primitives. */
        static const uint8_t crt_memcpy[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xC8,                         // return destination in rax
            0x48, 0x89, 0xCF,                         // rdi = destination
            0x48, 0x89, 0xD6,                         // rsi = source
            0x4C, 0x89, 0xC1,                         // rcx = length
            0xFC, 0xF3, 0xA4,                         // cld; rep movsb
            0x5E, 0x5F, 0xC3
        };
        static const uint8_t crt_memmove[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x48, 0x89, 0xC8,                         // return destination
            0x4D, 0x85, 0xC0,                         // test length
            0x74, 0x2F,                               // jz .done
            0x48, 0x39, 0xD1,                         // cmp destination,source
            0x76, 0x1E,                               // jbe .forward
            0x49, 0x89, 0xC9,                         // r9 = destination
            0x49, 0x29, 0xD1,                         // r9 -= source
            0x4D, 0x39, 0xC1,                         // cmp distance,length
            0x73, 0x13,                               // jae .forward
            0x4A, 0x8D, 0x7C, 0x01, 0xFF,           // rdi = dst+len-1
            0x4A, 0x8D, 0x74, 0x02, 0xFF,           // rsi = src+len-1
            0x4C, 0x89, 0xC1,                         // rcx = length
            0xFD, 0xF3, 0xA4,                         // std; rep movsb
            0xFC,                                     // restore clear direction
            0xEB, 0x0C,                               // jmp .done
            0x48, 0x89, 0xCF,                         // .forward: rdi = destination
            0x48, 0x89, 0xD6,                         // rsi = source
            0x4C, 0x89, 0xC1,                         // rcx = length
            0xFC, 0xF3, 0xA4,                         // cld; rep movsb
            0x5E, 0x5F, 0xC3                          // .done: restore; ret
        };
        static const uint8_t crt_memset[] = {
            0x57,                                     // preserve rdi
            0x49, 0x89, 0xC9,                         // preserve destination in r9
            0x48, 0x89, 0xCF,                         // rdi = destination
            0x4C, 0x89, 0xC1,                         // rcx = length
            0x88, 0xD0,                               // al = byte value
            0xFC, 0xF3, 0xAA,                         // cld; rep stosb
            0x4C, 0x89, 0xC8,                         // return destination
            0x5F, 0xC3
        };
        static const uint8_t crt_memcmp[] = {
            0x31, 0xC0,                               // default equal
            0x4D, 0x85, 0xC0,                         // test length
            0x74, 0x18,                               // jz .return
            0x44, 0x0F, 0xB6, 0x09,                   // r9d = byte [rcx]
            0x44, 0x0F, 0xB6, 0x12,                   // r10d = byte [rdx]
            0x45, 0x39, 0xD1,                         // cmp r9d,r10d
            0x75, 0x0C,                               // jne .different
            0x48, 0xFF, 0xC1,                         // inc rcx
            0x48, 0xFF, 0xC2,                         // inc rdx
            0x49, 0xFF, 0xC8,                         // dec r8
            0x75, 0xE8,                               // jnz .loop
            0xC3,                                     // .return
            0x44, 0x89, 0xC8,                         // .different: eax = r9d
            0x44, 0x29, 0xD0,                         // eax -= r10d
            0xC3
        };
        static const uint8_t crt_strlen[] = {
            0x31, 0xD2,                               // rdx = length
            0x80, 0x3C, 0x11, 0,                     // cmp byte [rcx+rdx],0
            0x74, 0x04,                               // je .done
            0x48, 0xFF, 0xC2,                         // inc rdx
            0xEB, 0xF5,                               // jmp .loop
            0x48, 0x89, 0xD0,                         // .done: rax = length
            0xC3
        };
        static const uint8_t crt_strcmp[] = {
            0x44, 0x0F, 0xB6, 0x01,                   // r8d = byte [rcx]
            0x44, 0x0F, 0xB6, 0x0A,                   // r9d = byte [rdx]
            0x45, 0x39, 0xC8,                         // cmp r8d,r9d
            0x75, 0x0D,                               // jne .different
            0x45, 0x85, 0xC0,                         // test r8d,r8d
            0x74, 0x0F,                               // je .equal
            0x48, 0xFF, 0xC1,                         // inc rcx
            0x48, 0xFF, 0xC2,                         // inc rdx
            0xEB, 0xE6,                               // jmp .loop
            0x44, 0x89, 0xC0,                         // .different: eax = r8d
            0x44, 0x29, 0xC8,                         // eax -= r9d
            0xC3,                                     // ret
            0x31, 0xC0,                               // .equal: xor eax,eax
            0xC3
        };
        static const uint8_t crt_memchr[] = {
            0x4D, 0x85, 0xC0,                         // test count
            0x74, 0x12,                               // zero count -> NULL
            0x48, 0x89, 0xC8,                         // rax = ptr
            0x0F, 0xB6, 0xD2,                         // edx = unsigned value byte
            0x38, 0x10,                               // cmp byte [rax],dl
            0x74, 0x0B,                               // found
            0x48, 0xFF, 0xC0,                         // inc ptr
            0x49, 0xFF, 0xC8,                         // dec count
            0x75, 0xF4,                               // loop while count
            0x31, 0xC0,                               // not found -> NULL
            0xC3,
            0xC3                                      // found -> ptr
        };
        static const uint8_t crt_strncmp[] = {
            0x4D, 0x85, 0xC0,                         // test count
            0x74, 0x1B,                               // zero count -> equal
            0x0F, 0xB6, 0x01,                         // eax = unsigned [rcx]
            0x44, 0x0F, 0xB6, 0x12,                   // r10d = unsigned [rdx]
            0x44, 0x39, 0xD0,                         // cmp eax,r10d
            0x75, 0x12,                               // different bytes
            0x85, 0xC0,                               // test left byte
            0x74, 0x0B,                               // equal NUL terminator
            0x48, 0xFF, 0xC1,                         // inc left
            0x48, 0xFF, 0xC2,                         // inc right
            0x49, 0xFF, 0xC8,                         // dec count
            0x75, 0xE5,                               // loop while count
            0x31, 0xC0,                               // equal
            0xC3,
            0x44, 0x29, 0xD0,                         // first unsigned-byte difference
            0xC3
        };
        static const uint8_t crt_wcslen[] = {
            0x31, 0xC0,                               // length = 0
            0x66, 0x83, 0x3C, 0x41, 0x00,             // cmp word [rcx+rax*2],0
            0x74, 0x05,                               // terminator
            0x48, 0xFF, 0xC0,                         // inc code-unit length
            0xEB, 0xF4,                               // loop
            0xC3
        };
        /* _strnicmp entry jumps through an out-of-line ASCII fold helper.
           It uses only volatile registers; the helper folds A-Z and leaves
           all other byte values unchanged. */
        static const uint8_t crt_strnicmp[] = {
            0x49, 0x89, 0xD3,                         // r11 = right pointer
            0x4D, 0x85, 0xC0,                         // test count
            0x74, 0x00,                               // jz .equal (patched)
            0x0F, 0xB6, 0x01,                         // .loop: eax = [rcx]
            0x41, 0x8A, 0x13,                         // dl = [r11]
            0x0F, 0xB6, 0xD2,                         // zero-extend right byte
            0xE9, 0, 0, 0, 0,                        // jmp ASCII fold helper
            0x85, 0xC0,                               // .continue: test result
            0x75, 0x00,                               // jnz .return (patched)
            0x84, 0xD2,                               // test folded right byte
            0x74, 0x00,                               // jz .return (patched)
            0x48, 0xFF, 0xC1,                         // inc left pointer
            0x49, 0xFF, 0xC3,                         // inc right pointer
            0x49, 0xFF, 0xC8,                         // dec count
            0x75, 0x00,                               // jnz .loop (patched)
            0x31, 0xC0,                               // .equal: xor eax,eax
            0xC3,
            0xC3                                      // .return: ret
        };
        static const uint8_t crt_strnicmp_ascii_fold_helper[] = {
            0x3C, 0x41,                               // cmp al,'A'
            0x72, 0x00,                               // jb .right (patched)
            0x3C, 0x5A,                               // cmp al,'Z'
            0x77, 0x00,                               // ja .right (patched)
            0x0C, 0x20,                               // or al,0x20
            0x80, 0xFA, 0x41,                         // .right: cmp dl,'A'
            0x72, 0x00,                               // jb .compare (patched)
            0x80, 0xFA, 0x5A,                         // cmp dl,'Z'
            0x77, 0x00,                               // ja .compare (patched)
            0x80, 0xCA, 0x20,                         // or dl,0x20
            0x29, 0xD0,                               // .compare: sub eax,edx
            0xE9, 0, 0, 0, 0                         // jmp back to caller stub
        };
        static const uint8_t crt_strcpy[] = {
            0x49, 0x89, 0xC8,                         // r8 = destination (return value)
            0x8A, 0x02,                               // .loop: al = [rdx]
            0x88, 0x01,                               // [rcx] = al
            0x48, 0xFF, 0xC1,                         // inc rcx
            0x48, 0xFF, 0xC2,                         // inc rdx
            0x84, 0xC0,                               // test al,al
            0x75, 0xF2,                               // jnz .loop
            0x4C, 0x89, 0xC0,                         // rax = destination
            0xC3
        };
        /* _initterm(first,last): iterate [first,last) of guest function
           pointers, skip NULL, and call each using Win64 shadow space and
           alignment. RSI/RDI are preserved; callbacks must obey Win64 ABI. */
        static const uint8_t crt_initterm[] = {
            0x56, 0x57, 0x48, 0x83, 0xEC, 0x28, 0x51, 0x5E, 0x52, 0x5F,
            0x48, 0x39, 0xFE, 0x73, 0x0C, 0xFC, 0x48, 0xAD, 0x48, 0x85,
            0xC0, 0x74, 0xF3, 0xFF, 0xD0, 0xEB, 0xEF, 0x48, 0x83, 0xC4,
            0x28, 0x5F, 0x5E, 0xC3,
        };
        /* MSVCRT C-locale subset. Windows wint_t/WCHAR are 16-bit.
           All operations execute in ring 3, use volatile registers only,
           and never touch last-error. Transform returns source length and
           copies including NUL only when capacity exceeds that length. */
        static const uint8_t crt_towlower[] = {
            0x0F, 0xB7, 0xC1, 0x8D, 0x50, 0xBF, 0x83, 0xFA, 0x19, 0x77, 0x03, 0x83,
            0xC0, 0x20, 0xC3,
        };
        static const uint8_t crt_towupper[] = {
            0x0F, 0xB7, 0xC1, 0x8D, 0x50, 0x9F, 0x83, 0xFA, 0x19, 0x77, 0x03, 0x83,
            0xE8, 0x20, 0xC3,
        };
        static const uint8_t crt_wcscoll[] = {
            0x0F, 0xB7, 0x01, 0x44, 0x0F, 0xB7, 0x0A, 0x44, 0x29, 0xC8, 0x75, 0x0F,
            0x45, 0x85, 0xC9, 0x74, 0x0A, 0x48, 0x83, 0xC1, 0x02, 0x48, 0x83, 0xC2,
            0x02, 0xEB, 0xE5, 0xC3,
        };
        static const uint8_t crt_strxfrm[] = {
            0x31, 0xC0, 0x80, 0x3C, 0x02, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC0, 0xEB,
            0xF5, 0x4C, 0x39, 0xC0, 0x73, 0x13, 0x45, 0x31, 0xC9, 0x46, 0x8A, 0x14,
            0x0A, 0x46, 0x88, 0x14, 0x09, 0x49, 0xFF, 0xC1, 0x49, 0x39, 0xC1, 0x76,
            0xF0, 0xC3,
        };
        static const uint8_t crt_wcsxfrm[] = {
            0x31, 0xC0, 0x66, 0x83, 0x3C, 0x42, 0x00, 0x74, 0x05, 0x48, 0xFF, 0xC0,
            0xEB, 0xF4, 0x4C, 0x39, 0xC0, 0x73, 0x15, 0x45, 0x31, 0xC9, 0x66, 0x46,
            0x8B, 0x14, 0x4A, 0x66, 0x46, 0x89, 0x14, 0x49, 0x49, 0xFF, 0xC1, 0x49,
            0x39, 0xC1, 0x76, 0xEE, 0xC3,
        };
        /* MSVCRT isspace(int): fixed C locale; only HT through CR and SP.
           Use the low DWORD argument, return _SPACE (8) or zero, and touch
           no memory or last-error state. Out-of-domain integers return zero. */
        static const uint8_t crt_isspace[] = {
            0x31, 0xC0,                               // xor eax,eax
            0x8D, 0x51, 0xF7,                         // lea edx,[rcx-9]
            0x83, 0xFA, 0x04,                         // cmp edx,4 (unsigned)
            0x0F, 0x96, 0xC0,                         // setbe al
            0x83, 0xF9, 0x20,                         // cmp ecx,32
            0x0F, 0x94, 0xC2,                         // sete dl
            0x08, 0xD0,                               // or al,dl
            0xC1, 0xE0, 0x03,                         // shl eax,3
            0xC3                                      // ret
        };
        static const uint8_t crt_malloc[] = {
            0x48, 0x85, 0xC9,                         // size zero -> null
            0x74, 0x0D,
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xCF,                         // rdi = size
            0xB8, 0x25, 0, 0, 0,                     // USER_MEMORY_ALLOCATE (37)
            0xCD, 0x80,
            0x5F, 0xC3,
            0x31, 0xC0, 0xC3                          // .zero: return NULL
        };
        /* DuplicateHandle is limited to current-process synchronization
           handles, SAME_ACCESS, and non-inheritable duplicates. The syscall
           validates the packed stack arguments and sets Win32 last-error. */
        static const uint8_t duplicate_handle[] = {
            0x57, 0x56, 0x53,                         // preserve rdi, rsi, rbx
            0x48, 0x89, 0xCF,                         // rdi = source process
            0x48, 0x89, 0xD6,                         // rsi = source handle
            0x4C, 0x89, 0xC2,                         // rdx = target process
            0x4C, 0x89, 0xCB,                         // rbx = output pointer
            0x44, 0x8B, 0x44, 0x24, 0x50,           // r8d = options (stack arg 7)
            0x44, 0x8B, 0x54, 0x24, 0x48,           // r10d = inherit (stack arg 6)
            0x49, 0xC1, 0xE2, 0x20,                 // pack inherit into high dword
            0x4D, 0x09, 0xD0,                         // r8 |= r10
            0x6A, 0x49, 0x58,                         // push DUPLICATE_LOCAL_SYNC_HANDLE; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5B, 0x5E, 0x5F,                         // restore rbx, rsi, rdi
            0xC3                                      // ret BOOL
        };
        /* calloc(count, size): reject zero count/size or 64-bit unsigned
           multiplication overflow without issuing a syscall, then request
           per-process demand-zeroed pages via USER_MEMORY_ALLOCATE. */
        static const uint8_t crt_calloc[] = {
            0x48, 0x85, 0xC9,                         // test rcx, rcx (count)
            0x74, 0x18,                               // jz .null
            0x48, 0x85, 0xD2,                         // test rdx, rdx (size)
            0x74, 0x13,                               // jz .null
            0x48, 0x89, 0xC8,                         // mov rax, rcx
            0x48, 0xF7, 0xE2,                         // mul rdx (RDX:RAX = count * size)
            0x72, 0x0B,                               // jc .null (overflow -> NULL)
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xC7,                         // mov rdi, rax
            0x6A, 0x25, 0x58,                         // push USER_MEMORY_ALLOCATE (37); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0xC3,                                     // ret
            0x31, 0xC0,                               // .null: xor eax, eax
            0xC3                                      // ret
        };
        /* realloc(ptr, new_size):
           - realloc(NULL, 0) -> NULL (0 syscalls).
           - realloc(NULL, new_size) -> USER_MEMORY_ALLOCATE(new_size).
           - realloc(ptr, 0) -> USER_MEMORY_FREE(ptr), then NULL.
           - realloc(ptr, new_size) -> USER_MEMORY_REALLOCATE(ptr, new_size),
             copying min(old requested size, new_size) in the kernel and
             preserving old ptr + data if resizing fails. */
        static const uint8_t crt_realloc[] = {
            0x48, 0x85, 0xC9,                         // test rcx, rcx (ptr)
            0x74, 0x15,                               // jz .null_ptr
            0x48, 0x85, 0xD2,                         // test rdx, rdx (new_size)
            0x74, 0x20,                               // jz .zero_size
            0x57, 0x56,                               // preserve Win64 rdi, rsi
            0x48, 0x89, 0xCF,                         // mov rdi, rcx (base)
            0x48, 0x89, 0xD6,                         // mov rsi, rdx (new_size)
            0x6A, 0x32, 0x58,                         // push USER_MEMORY_REALLOCATE (50); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0xC3,                                     // ret
            0x48, 0x85, 0xD2,                         // .null_ptr: test rdx, rdx
            0x74, 0x15,                               // jz .ret_null
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xD7,                         // mov rdi, rdx
            0x6A, 0x25, 0x58,                         // push USER_MEMORY_ALLOCATE (37); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F, 0xC3,                               // pop rdi; ret
            0x57,                                     // .zero_size: preserve rdi
            0x48, 0x89, 0xCF,                         // mov rdi, rcx
            0x6A, 0x26, 0x58,                         // push USER_MEMORY_FREE (38); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x31, 0xC0,                               // .ret_null: xor eax, eax
            0xC3                                      // ret
        };
        static const uint8_t crt_free[] = {
            0x48, 0x85, 0xC9,                         // free(NULL) is a no-op
            0x74, 0x0C,
            0x57,
            0x48, 0x89, 0xCF,                         // rdi = allocation base
            0xB8, 0x26, 0, 0, 0,                     // USER_MEMORY_FREE (38)
            0xCD, 0x80,
            0x5F,
            0xC3
        };
        /* GetModuleHandleA(NULL) returns the current executable. Named A
           lookups remain unsupported. */
        static const uint8_t get_module_handle_a[] = {
            0x48, 0x85, 0xC9,                         // test rcx,rcx
            0x75, 0x0B,                               // nonnull -> NULL
            0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,    // mov rax,image base
            0xC3,
            0x31, 0xC0, 0xC3                          // NULL result
        };
        /* Named UTF-16 lookup is bounded and copied safely by syscall 76;
           NULL continues to return the current executable image base. */
        static const uint8_t get_module_handle_w[] = {
            0xE3, 0x0B,                               // jrcxz: null -> image-base path
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // rdi = module name
            0x6A, 0x4C, 0x58,                         // push syscall 76; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // restore rdi
            0xC3,                                     // return syscall result
            0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,    // mov rax,image base
            0xC3
        };
        /* GetProcAddress delegates bounded name-copy and export validation to
           syscall 77. The loader patches this process's stub-page base in R8. */
        static const uint8_t get_proc_address[] = {
            0x49, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,    // mov r8,stub page
            0x6A, 0x4D, 0x58,                         // push syscall 77; pop rax
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret address / NULL
        };
        constexpr uint32_t GET_PROC_ADDRESS_PAGE_IMMEDIATE_OFFSET = 2;
        /* Module filename stubs support the current executable with a
           sufficiently large output buffer. GetModuleFileNameA reserves Win64
           shadow space and 16-byte stack alignment around the internal call
           to crt_strcpy; GetModuleFileNameW checks capacity before writing the
           terminating NUL unit. */
        static const uint8_t get_module_file_name_a[] = {
            0x48, 0x85, 0xC9,                         // test rcx, rcx
            0x75, 0x2B,                               // jne .fail
            0x48, 0x85, 0xD2,                         // test rdx, rdx
            0x74, 0x26,                               // je .fail
            0x41, 0x81, 0xF8, 0x00, 0x00, 0x00, 0x00, // cmp r8d, path_capacity (patched)
            0x72, 0x1D,                               // jb .fail
            0x48, 0x89, 0xD1,                         // mov rcx, rdx
            0x48, 0x8D, 0x15, 0x63, 0x01, 0x00, 0x00, // lea rdx, [rip + MODULE_PATH_DATA]
            0x48, 0x83, 0xEC, 0x28,                   // sub rsp, 0x28
            0xE8, 0x00, 0x00, 0x00, 0x00,             // call crt_strcpy (patched)
            0x48, 0x83, 0xC4, 0x28,                   // add rsp, 0x28
            0xB8, 0x00, 0x00, 0x00, 0x00,             // mov eax, path_chars (patched)
            0xC3,                                     // ret
            0x31, 0xC0, 0xC3                          // .fail: xor eax, eax; ret
        };
        constexpr uint32_t GET_MODULE_FILE_NAME_A_STRCPY_CALL_OFFSET = 33;
        constexpr uint32_t GET_MODULE_FILE_NAME_A_CHARS_PATCH_OFFSET = 43;
        static const uint8_t get_module_file_name_w[] = {
            0x48, 0x85, 0xC9,                         // test rcx, rcx
            0x75, 0x33,                               // jne .fail
            0x48, 0x85, 0xD2,                         // test rdx, rdx
            0x74, 0x2E,                               // je .fail
            0x45, 0x85, 0xC0,                         // test r8d, r8d
            0x74, 0x29,                               // je .fail
            0x49, 0x89, 0xD1,                         // mov r9, rdx
            0x4C, 0x8D, 0x15, 0xE7, 0x00, 0x00, 0x00, // lea r10, [rip + MODULE_PATH_DATA]
            0x45, 0x31, 0xDB,                         // xor r11d, r11d
            0x45, 0x39, 0xC3,                         // .loop: cmp r11d, r8d
            0x73, 0x17,                               // jae .fail (protects NUL slot too)
            0x43, 0x0F, 0xB6, 0x04, 0x1A,             // movzx eax, byte [r10+r11]
            0x66, 0x43, 0x89, 0x04, 0x59,             // mov word [r9+r11*2], ax
            0x84, 0xC0,                               // test al, al
            0x74, 0x05,                               // jz .done
            0x49, 0xFF, 0xC3,                         // inc r11
            0xEB, 0xE8,                               // jmp .loop
            0x44, 0x89, 0xD8,                         // .done: mov eax, r11d
            0xC3,                                     // ret
            0x31, 0xC0, 0xC3                          // .fail: xor eax, eax; ret
        };

        /* GetFileType(handle): return FILE_TYPE_DISK, CHAR, or UNKNOWN. */
        static const uint8_t get_file_type[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0xB8, 0x2A, 0, 0, 0,                     // mov eax,GET_FILE_TYPE (42)
            0xCD, 0x80,                               // int 0x80
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x13,                               // js .unknown
            0x83, 0xF8, 0x02,                         // cmp eax,FILE_TYPE_CHAR
            0x74, 0x07,                               // je .char
            0xB8, 0x01, 0, 0, 0,                     // FILE_TYPE_DISK
            0x5F, 0xC3,                               // pop rdi; ret
            0xB8, 0x02, 0, 0, 0,                     // .char: FILE_TYPE_CHAR
            0x5F, 0xC3,
            0x31, 0xC0,                               // .unknown: xor eax,eax
            0x5F, 0xC3
        };

        /* GetCurrentProcessId(): expose the scheduler's current process ID. */
        static const uint8_t get_current_process_id[] = {
            0xB8, 0x2B, 0, 0, 0,                     // mov eax,GET_PROCESS_ID (43)
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret (DWORD in eax)
        };

        /* GetProcessAffinityMask(): HeartOS currently schedules on CPU 0 only.
           Bad pointers take the ordinary ring-3 user-fault path. */
        static const uint8_t get_process_affinity_mask[] = {
            0x48, 0x83, 0xF9, 0xFF,                   // cmp rcx,-1
            0x75, 0x1C,                               // jne .invalid_handle
            0x48, 0x85, 0xD2,                         // test rdx,rdx
            0x74, 0x1F,                               // jz .invalid_parameter
            0x4D, 0x85, 0xC0,                         // test r8,r8
            0x74, 0x1A,                               // jz .invalid_parameter
            0x48, 0xC7, 0x02, 0x01, 0, 0, 0,         // mov qword [rdx],1
            0x49, 0xC7, 0x00, 0x01, 0, 0, 0,         // mov qword [r8],1
            0x6A, 0x01, 0x58,                         // push 1; pop rax (TRUE)
            0xC3,                                     // ret
            0x6A, 0xF7, 0x58,                         // .invalid_handle: rax=-EBADF
            0xE9, 0, 0, 0, 0,                        // jmp tail_err_ret0
            0x6A, 0xEA, 0x58,                         // .invalid_parameter: rax=-EINVAL
            0xE9, 0, 0, 0, 0                         // jmp tail_err_ret0
        };
        constexpr uint32_t GET_PROCESS_AFFINITY_MASK_INVALID_HANDLE_JMP = 37;
        constexpr uint32_t GET_PROCESS_AFFINITY_MASK_INVALID_PARAMETER_JMP = 45;
        /* SetProcessAffinityMask validates only HeartOS's active CPU-0 mask. */
        static const uint8_t set_process_affinity_mask[] = {
            0x48, 0x83, 0xF9, 0xFF,                   // cmp rcx,-1
            0x75, 0x0A,                               // jne .invalid_handle
            0x48, 0x83, 0xFA, 0x01,                   // cmp rdx,1
            0x75, 0x0C,                               // jne .invalid_parameter
            0x6A, 0x01, 0x58, 0xC3,                   // TRUE; preserve last error
            0x6A, 0xF7, 0x58,                         // .invalid_handle: -EBADF
            0xE9, 0, 0, 0, 0,                        // jmp tail_err_ret0
            0x6A, 0xEA, 0x58,                         // .invalid_parameter: -EINVAL
            0xE9, 0, 0, 0, 0                         // jmp tail_err_ret0
        };
        constexpr uint32_t SET_PROCESS_AFFINITY_MASK_INVALID_HANDLE_JMP = 19;
        constexpr uint32_t SET_PROCESS_AFFINITY_MASK_INVALID_PARAMETER_JMP = 27;

        /* GetCurrentProcess(): Windows' current-process pseudo-handle. */
        static const uint8_t get_current_process[] = {
            0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, // mov rax,-1
            0xC3                                      // ret
        };

        /* GetCurrentThreadId(): expose the scheduler's current thread ID. */
        static const uint8_t get_current_thread_id[] = {
            0xB8, 0x2C, 0, 0, 0,                     // mov eax,GET_THREAD_ID (44)
            0xCD, 0x80,                               // int 0x80
            0xC3                                      // ret (DWORD in eax)
        };

        /* GetCurrentThread(): Windows' current-thread pseudo-handle. */
        static const uint8_t get_current_thread[] = {
            0x48, 0xC7, 0xC0, 0xFE, 0xFF, 0xFF, 0xFF, // mov rax,-2
            0xC3                                      // ret
        };

        /* GetThreadPriority(handle): accepts -2, 0x200..0x207 thread handles,
           and duplicated local thread handles via GET_THREAD_PRIORITY (119). */
        static const uint8_t get_thread_priority[] = {
            0x57,                                     // preserve nonvolatile rdi
            0x48, 0x89, 0xCF,                         // mov rdi, rcx (handle)
            0x6A, 0x77, 0x58,                         // push 119; pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // restore rdi
            0xC3                                      // ret
        };

        /* Sleep(ms): round up to 100 Hz PIT ticks and wait in the kernel. */
        static const uint8_t sleep[] = {
            0x57,                                     // preserve nonvolatile rdi
            0x89, 0xC8,                               // mov eax,ecx (DWORD milliseconds)
            0x48, 0x83, 0xC0, 0x09,                 // add rax,9
            0x48, 0x31, 0xD2,                         // xor rdx,rdx
            0x48, 0xC7, 0xC1, 0x0A, 0, 0, 0,       // mov rcx,10
            0x48, 0xF7, 0xF1,                         // div rcx
            0x48, 0x89, 0xC7,                         // mov rdi,rax (tick count)
            0xB8, 0x2D, 0, 0, 0,                     // mov eax,SLEEP_TICKS (45)
            0xCD, 0x80,                               // int 0x80
            0x5F, 0xC3                                // pop rdi; ret
        };
        /* IsDBCSLeadByteEx supports CP932 and the common 0x81-0xFE range
           shared by CP936/949/950. Unsupported code pages map -EINVAL to
           ERROR_INVALID_PARAMETER through the existing tail thunk. */
        static const uint8_t is_dbcs_lead_byte_ex[] = {
            0x81, 0xE9, 0xA4, 0x03, 0x00, 0x00,       // sub ecx,932
            0x83, 0xF9, 0x12,                         // cmp ecx,18
            0x77, 0x00,                               // ja unsupported
            0xB8, 0x11, 0x00, 0x06, 0x00,             // supported deltas: 0,4,17,18
            0x0F, 0xA3, 0xC8,                         // bt eax,ecx
            0x73, 0x00,                               // jnc unsupported
            0x85, 0xC9,                               // test ecx,ecx
            0x74, 0x00,                               // jz CP932 range helper
            0xE9, 0x00, 0x00, 0x00, 0x00              // jmp common range helper
        };
        constexpr uint32_t IS_DBCS_UNSUPPORTED_JA_OFFSET = 9;
        constexpr uint32_t IS_DBCS_UNSUPPORTED_JNC_OFFSET = 19;
        constexpr uint32_t IS_DBCS_CP932_JZ_OFFSET = 23;
        constexpr uint32_t IS_DBCS_GENERIC_JMP_OFFSET = 25;
        static const uint8_t is_dbcs_lead_byte_ex_error[] = {
            0x6A, 0xEA, 0x58,                         // -EINVAL
            0xE9, 0x00, 0x00, 0x00, 0x00              // tail_err_ret0 (patched)
        };
        static const uint8_t is_dbcs_lead_byte_ex_cp932[] = {
            0x80, 0xFA, 0x81,                         // cmp dl,0x81
            0x72, 0x00,                               // jb .false
            0x80, 0xFA, 0x9F,                         // cmp dl,0x9F
            0x76, 0x00,                               // jbe .true
            0x80, 0xFA, 0xE0,                         // cmp dl,0xE0
            0x72, 0x00,                               // jb .false
            0x80, 0xFA, 0xFC,                         // cmp dl,0xFC
            0x77, 0x00,                               // ja .false
            0xB8, 0x01, 0x00, 0x00, 0x00,             // .true: mov eax,TRUE
            0xC3,
            0x31, 0xC0,                               // .false: xor eax,eax
            0xC3
        };
        constexpr uint32_t IS_DBCS_CP932_FALSE_OFFSET = 26;
        constexpr uint32_t IS_DBCS_CP932_TRUE_OFFSET = 20;
        static const uint8_t is_dbcs_lead_byte_ex_generic[] = {
            0x31, 0xC0,                               // xor eax,eax
            0x80, 0xFA, 0x81,                         // cmp dl,0x81
            0x0F, 0x93, 0xC0,                         // setae al
            0x80, 0xFA, 0xFE,                         // cmp dl,0xFE
            0x0F, 0x96, 0xC1,                         // setbe cl
            0x20, 0xC8,                               // and al,cl
            0xC3
        };

        static const uint8_t multi_byte_to_wide_char[] = {
            0x57,                                     // push rdi
            0x56,                                     // push rsi
            0x48, 0x8B, 0x7C, 0x24, 0x38,             // mov rdi,[rsp+0x38]
            0x48, 0x8B, 0x74, 0x24, 0x40,             // mov rsi,[rsp+0x40]
            0xB8, 0x4A, 0x00, 0x00, 0x00,             // mov eax,74
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0xC3                                      // ret
        };
        static const uint8_t wide_char_to_multi_byte[] = {
            0x57,                                     // push rdi
            0x56,                                     // push rsi
            0x53,                                     // push rbx
            0x48, 0x8B, 0x7C, 0x24, 0x40,             // mov rdi,[rsp+0x40]
            0x48, 0x8B, 0x74, 0x24, 0x48,             // mov rsi,[rsp+0x48]
            0x48, 0x8B, 0x5C, 0x24, 0x50,             // mov rbx,[rsp+0x50]
            0x4C, 0x8B, 0x54, 0x24, 0x58,             // mov r10,[rsp+0x58]
            0xB8, 0x4B, 0x00, 0x00, 0x00,             // mov eax,75
            0xCD, 0x80,                               // int 0x80
            0x5B, 0x5E, 0x5F,                         // pop rbx; pop rsi; pop rdi
            0xC3                                      // ret
        };

        /* GetFileSize(handle, high): kernel returns low DWORD and safely
           writes the optional high DWORD, or an errno becomes INVALID_FILE_SIZE. */
        static const uint8_t get_file_size[] = {
            0x57,                                     // preserve Win64 nonvolatile rdi
            0x56,                                     // preserve Win64 nonvolatile rsi
            0x48, 0x89, 0xCF,                         // mov rdi,rcx (handle)
            0x48, 0x89, 0xD6,                         // mov rsi,rdx (optional high pointer)
            0xB8, 0x2E, 0x00, 0x00, 0x00,             // mov eax,GET_FILE_SIZE_LOW (46)
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0x48, 0x85, 0xC0,                         // test rax,rax
            0x78, 0x01,                               // js .failure
            0xC3,                                     // ret
            0xE9, 0x00, 0x00, 0x00, 0x00              // .failure: jmp tail_err_ret_dword_m1 (patched)
        };
        constexpr uint32_t GET_FILE_SIZE_ERRNO_JMP_OFFSET = 23;

        /* Bounded VirtualQuery stub.
           Marshals the Win64 calling convention (RCX=lpAddress,
           RDX=lpBuffer, R8=dwLength) into the HeartOS int 0x80 ABI
           (RCX=address, RDX=flags=0, R8=output buffer, R9=dwLength), then
           raises syscall 78. RCX (lpAddress) is preserved; RAX, RDX, R8, R9
           are all Win64-volatile, so nonvolatile registers (RDI, RSI, RBX,
           RBP, R12-R15) are untouched. The kernel sets Win32 last-error on
           failure and preserves it on success. */
        static const uint8_t virtualquery_stub[] = {
            0x4D, 0x89, 0xC1,                     // mov r9, r8   (dwLength)
            0x49, 0x89, 0xD0,                     // mov r8, rdx  (lpBuffer)
            0x31, 0xD2,                           // xor edx, edx (flags = 0)
            0xB8, 0x4E, 0, 0, 0,                  // mov eax, VIRTUALQUERY (78)
            0xCD, 0x80,                           // int 0x80
            0xC3                                  // ret
        };

        /* Bounded VirtualProtect stub.
           Win64 passes (RCX=lpAddress, RDX=dwSize, R8=flNewProtect,
           R9=lpflOldProtect), which map directly onto the HeartOS int 0x80
           ABI (RCX=address, RDX=size, R8=newProtect, R9=oldProtect output),
           so no argument shuffle is needed. Raises syscall 79. Nonvolatile
           registers are untouched. */
        static const uint8_t virtualprotect_stub[] = {
            0xB8, 0x4F, 0, 0, 0,                  // mov eax, VIRTUALPROTECT (79)
            0xCD, 0x80,                           // int 0x80
            0xC3                                  // ret
        };

        /* Convert syscall errno values in RAX and store the Win32 error in the
           current thread's last-error slot. Handles ENOENT (-2), EBADF (-9),
           EACCES (-13), EFAULT (-14), EINVAL (-22), and EMFILE (-24); any
           other errno maps to ERROR_GEN_FAILURE (31). Preserves RDI; clobbers
           only Win64 volatile RAX/RCX/RDX. */
        static const uint8_t set_last_error_from_errno[] = {
            0x57,                                     // preserve rdi
            0x6A, 0x1F, 0x5F,                         // push 31; pop rdi (default ERROR_GEN_FAILURE)
            0x48, 0x8D, 0x0D, 0x1E, 0x00, 0x00, 0x00, // lea rcx, [rip + .table]
            0x48, 0x0F, 0xBE, 0x11,                   // .loop: movsx rdx, byte [rcx]
            0x85, 0xD2,                               // test edx, edx
            0x74, 0x0F,                               // jz .set_error
            0x48, 0x39, 0xD0,                         // cmp rax, rdx
            0x74, 0x06,                               // je .found
            0x48, 0x83, 0xC1, 0x03,                   // add rcx, 3
            0xEB, 0xED,                               // jmp .loop
            0x0F, 0xB7, 0x79, 0x01,                   // .found: movzx edi, word [rcx+1]
            0x6A, 0x30, 0x58,                         // .set_error: push SET_LAST_ERROR (48); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0xC3,                                     // ret
            // .table (offset 41 = 0x29; RIP after lea at 11 = 11 + 0x1E = 41):
            0xFE, 0x02, 0x00,                         // -2  (ENOENT) -> 2   (ERROR_FILE_NOT_FOUND)
            0xF7, 0x06, 0x00,                         // -9  (EBADF)  -> 6   (ERROR_INVALID_HANDLE)
            0xF4, 0x08, 0x00,                         // -12 (ENOMEM) -> 8   (ERROR_NOT_ENOUGH_MEMORY)
            0xF3, 0x05, 0x00,                         // -13 (EACCES) -> 5   (ERROR_ACCESS_DENIED)
            0xF2, 0xE6, 0x03,                         // -14 (EFAULT) -> 998 (ERROR_NOACCESS)
            0xEA, 0x57, 0x00,                         // -22 (EINVAL) -> 87  (ERROR_INVALID_PARAMETER)
            0xE8, 0x04, 0x00,                         // -24 (EMFILE) -> 4   (ERROR_TOO_MANY_OPEN_FILES)
            0x00                                      // terminator
        };

        /* Bounded per-process local string atom stubs (ADD_ATOM / FIND_ATOM /
           GET_ATOM_NAME): kernel validates pointers, enforces 32-slot capacity
           and 255-byte name limit, and preserves last-error on success. */
        static const uint8_t add_atom_a[] = {
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xCF,                         // mov rdi, rcx (lpString)
            0x6A, 0x33, 0x58,                         // push ADD_ATOM (51); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x78, 0x01,                               // js .fail
            0xC3,                                     // ret (ATOM in ax)
            0xE9, 0x00, 0x00, 0x00, 0x00              // .fail: jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t ADD_ATOM_A_ERRNO_JMP_OFFSET = 16;
        static const uint8_t find_atom_a[] = {
            0x57,                                     // preserve rdi
            0x48, 0x89, 0xCF,                         // mov rdi, rcx (lpString)
            0x6A, 0x34, 0x58,                         // push FIND_ATOM (52); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5F,                                     // pop rdi
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x78, 0x01,                               // js .fail
            0xC3,                                     // ret (ATOM in ax)
            0xE9, 0x00, 0x00, 0x00, 0x00              // .fail: jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t FIND_ATOM_A_ERRNO_JMP_OFFSET = 16;
        static const uint8_t get_atom_name_a[] = {
            0x57, 0x56,                               // preserve rdi, rsi
            0x0F, 0xB7, 0xF9,                         // movzx edi, cx (ATOM nAtom)
            0x48, 0x89, 0xD6,                         // mov rsi, rdx (lpBuffer)
            0x49, 0x63, 0xD0,                         // movsxd rdx, r8d (int nSize)
            0x6A, 0x35, 0x58,                         // push GET_ATOM_NAME (53); pop rax
            0xCD, 0x80,                               // int 0x80
            0x5E, 0x5F,                               // pop rsi; pop rdi
            0x48, 0x85, 0xC0,                         // test rax, rax
            0x78, 0x01,                               // js .fail
            0xC3,                                     // ret (UINT copied chars)
            0xE9, 0x00, 0x00, 0x00, 0x00              // .fail: jmp tail_err_ret0 (patched)
        };
        constexpr uint32_t GET_ATOM_NAME_A_ERRNO_JMP_OFFSET = 24;

        /* PE entrypoint return trampoline forwards EAX to ExitProcess. */
        static const uint8_t return_to_exit[] = {
            0x89, 0xC1,                               // mov ecx, eax
            0xE9, 0x00, 0x00, 0x00, 0x00              // jmp ExitProcess (patched)
        };
        constexpr uint32_t RETURN_TO_EXIT_JMP_OFFSET = 2;

        /* Every stub and static data block must fit before the next slot
           begins (strict ascending order across the 4 KiB stub page). */
        static_assert(sizeof(initialize_critical_section) <=
                      DELETE_CRITICAL_SECTION_OFFSET -
                          INITIALIZE_CRITICAL_SECTION_OFFSET,
                      "critical-section initialize stub overlap");
        static_assert(sizeof(delete_critical_section) <=
                      ENTER_CRITICAL_SECTION_OFFSET -
                          DELETE_CRITICAL_SECTION_OFFSET,
                      "critical-section delete stub overlap");
        static_assert(sizeof(enter_critical_section) <=
                      LEAVE_CRITICAL_SECTION_OFFSET -
                          ENTER_CRITICAL_SECTION_OFFSET,
                      "critical-section enter stub overlap");
        static_assert(sizeof(leave_critical_section) <=
                      TRY_ENTER_CRITICAL_SECTION_OFFSET -
                          LEAVE_CRITICAL_SECTION_OFFSET,
                      "critical-section leave stub overlap");
        static_assert(sizeof(try_enter_critical_section) <=
                      SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET -
                          TRY_ENTER_CRITICAL_SECTION_OFFSET,
                      "critical-section try-enter stub overlap");
        static_assert(sizeof(set_critical_section_spin_count) <=
                      CRITICAL_SECTION_FAILFAST_OFFSET -
                          SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET,
                      "critical-section spin-count stub overlap");
        static_assert(CRITICAL_SECTION_FAILFAST_OFFSET +
                          sizeof(critical_section_failfast) <=
                      EXIT_PROCESS_OFFSET,
                      "critical-section fail-fast helper overlap");
        static_assert(CRITICAL_SECTION_FAILFAST_OFFSET +
                          sizeof(critical_section_failfast) <=
                      STUB_PAGE_SIZE,
                      "critical-section helper outside stub page");
        static_assert(sizeof(exit_process) <=
                      GET_STD_HANDLE_OFFSET - EXIT_PROCESS_OFFSET, "stub overlap");
        static_assert(sizeof(get_file_type) <=
                      TERMINATE_PROCESS_OFFSET - GET_FILE_TYPE_OFFSET,
                      "TerminateProcess overlaps GetFileType");
        static_assert(sizeof(terminate_process) <=
                      GET_CURRENT_PROCESS_ID_OFFSET -
                          TERMINATE_PROCESS_OFFSET,
                      "TerminateProcess stub overlap");
        static_assert(TERMINATE_PROCESS_OFFSET + sizeof(terminate_process) <=
                      STUB_PAGE_SIZE, "TerminateProcess outside stub page");
        static_assert(sizeof(get_std_handle) <=
                      TLS_ALLOC_OFFSET - GET_STD_HANDLE_OFFSET,
                      "stub overlap");
        static_assert(sizeof(tls_alloc) <=
                      TLS_GET_VALUE_OFFSET - TLS_ALLOC_OFFSET,
                      "TlsAlloc stub overlap");
        static_assert(sizeof(tls_get_value) <=
                      TLS_SET_VALUE_OFFSET - TLS_GET_VALUE_OFFSET,
                      "TlsGetValue stub overlap");
        static_assert(sizeof(tls_set_value) <=
                      RETURN_TO_EXIT_OFFSET - TLS_SET_VALUE_OFFSET,
                      "TlsSetValue stub overlap");
        static_assert(sizeof(return_to_exit) <=
                      GET_LAST_ERROR_OFFSET - RETURN_TO_EXIT_OFFSET, "stub overlap");
        static_assert(sizeof(get_last_error) <=
                      WRITE_FILE_OFFSET - GET_LAST_ERROR_OFFSET, "stub overlap");
        static_assert(GET_LAST_ERROR_OFFSET + sizeof(get_last_error) <=
                      MULTIBYTE_TO_WIDECHAR_OFFSET, "stub overlap");
        static_assert(WRITE_FILE_OFFSET + sizeof(write_console) <=
                      VIRTUALQUERY_OFFSET,
                      "write_console overlaps virtualquery");
        static_assert(VIRTUALQUERY_OFFSET + sizeof(virtualquery_stub) <=
                      VIRTUAL_ALLOC_OFFSET,
                      "virtualquery overlaps virtual_alloc");
        static_assert(sizeof(virtualquery_stub) <= 256, "stub too large for inline encoding");
        static_assert(CRT_REALLOC_OFFSET + sizeof(crt_realloc) <=
                      VIRTUALPROTECT_OFFSET,
                      "crt_realloc overlaps virtualprotect");
        static_assert(VIRTUALPROTECT_OFFSET + sizeof(virtualprotect_stub) <=
                      STUB_PAGE_SIZE,
                      "virtualprotect outside stub page");
        static_assert(sizeof(virtualprotect_stub) <= 256, "stub too large for inline encoding");
        static_assert(sizeof(multi_byte_to_wide_char) <=
                      WRITE_FILE_OFFSET - MULTIBYTE_TO_WIDECHAR_OFFSET,
                      "stub overlap");
        static_assert(sizeof(write_console) <=
                      VIRTUAL_ALLOC_OFFSET - WRITE_FILE_OFFSET, "stub overlap");
        static_assert(sizeof(virtual_alloc) <=
                      VIRTUAL_FREE_OFFSET - VIRTUAL_ALLOC_OFFSET, "stub overlap");
        static_assert(sizeof(virtual_free) <=
                      GET_PROCESS_HEAP_OFFSET - VIRTUAL_FREE_OFFSET, "stub overlap");
        static_assert(sizeof(get_process_heap) <=
                      GET_SYSTEM_FILETIME_OFFSET - GET_PROCESS_HEAP_OFFSET, "stub overlap");
        static_assert(sizeof(get_system_filetime) <=
                      HEAP_ALLOC_OFFSET - GET_SYSTEM_FILETIME_OFFSET, "stub overlap");
        static_assert(sizeof(heap_alloc) <=
                      HEAP_FREE_OFFSET - HEAP_ALLOC_OFFSET, "stub overlap");
        static_assert(sizeof(heap_free) <=
                      CREATE_FILE_A_OFFSET - HEAP_FREE_OFFSET, "stub overlap");
        static_assert(sizeof(create_file_a) <=
                      READ_FILE_OFFSET - CREATE_FILE_A_OFFSET, "stub overlap");
        static_assert(sizeof(read_file) <=
                      CLOSE_HANDLE_OFFSET - READ_FILE_OFFSET, "stub overlap");
        static_assert(sizeof(close_handle) <=
                      SET_FILE_POINTER_OFFSET - CLOSE_HANDLE_OFFSET, "stub overlap");
        static_assert(sizeof(set_file_pointer) <=
                      CREATE_EVENT_A_OFFSET - SET_FILE_POINTER_OFFSET,
                      "stub overlap");
        static_assert(CREATE_EVENT_A_OFFSET + sizeof(create_event_a) <=
                      WAIT_FOR_MULTIPLE_OBJECTS_OFFSET,
                      "event stub outside slot");
        static_assert(sizeof(wait_for_multiple_objects) <=
                      GET_FILE_SIZE_EX_OFFSET -
                          WAIT_FOR_MULTIPLE_OBJECTS_OFFSET,
                      "multiple-wait stub overlap");
        static_assert(WAIT_FOR_MULTIPLE_OBJECTS_OFFSET +
                          sizeof(wait_for_multiple_objects) <=
                      GET_FILE_SIZE_EX_OFFSET,
                      "multiple-wait stub outside slot");
        static_assert(sizeof(get_file_size_ex) <=
                      GET_FILE_ATTRIBUTES_A_OFFSET - GET_FILE_SIZE_EX_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_file_attributes_a) <=
                      GET_TICK_COUNT64_OFFSET - GET_FILE_ATTRIBUTES_A_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_tick_count64) <=
                      GET_STARTUP_INFO_A_OFFSET - GET_TICK_COUNT64_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_startup_info_a) <=
                      GET_FILE_TYPE_OFFSET - GET_STARTUP_INFO_A_OFFSET,
                      "GetStartupInfoA stub overlap");
        static_assert(GET_STARTUP_INFO_A_OFFSET +
                          sizeof(get_startup_info_a) <= STUB_PAGE_SIZE,
                      "GetStartupInfoA stub outside 4 KiB page");
        static_assert(sizeof(get_file_type) <=
                      GET_CURRENT_PROCESS_ID_OFFSET - GET_FILE_TYPE_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_current_process_id) <=
                      GET_PROCESS_AFFINITY_MASK_OFFSET -
                          GET_CURRENT_PROCESS_ID_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_process_affinity_mask) <=
                      GET_CURRENT_PROCESS_OFFSET -
                          GET_PROCESS_AFFINITY_MASK_OFFSET,
                      "GetProcessAffinityMask stub overlap");
        static_assert(sizeof(set_process_affinity_mask) <=
                      CREATE_MUTEX_A_OFFSET -
                          SET_PROCESS_AFFINITY_MASK_OFFSET,
                      "SetProcessAffinityMask stub overlap");
        static_assert(SET_PROCESS_AFFINITY_MASK_OFFSET +
                          sizeof(set_process_affinity_mask) <= STUB_PAGE_SIZE,
                      "SetProcessAffinityMask stub outside 4 KiB page");
        static_assert(GET_PROCESS_AFFINITY_MASK_OFFSET +
                          sizeof(get_process_affinity_mask) <= STUB_PAGE_SIZE,
                      "GetProcessAffinityMask stub outside 4 KiB page");
        static_assert(sizeof(get_current_process) <=
                      SET_EVENT_OFFSET - GET_CURRENT_PROCESS_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_event) <=
                      GET_CURRENT_THREAD_ID_OFFSET - SET_EVENT_OFFSET,
                      "stub overlap");
        static_assert(SET_EVENT_OFFSET + sizeof(set_event) <=
                      GET_CURRENT_THREAD_ID_OFFSET,
                      "event stub outside slot");
        static_assert(sizeof(get_current_thread_id) <=
                      GET_CURRENT_THREAD_OFFSET - GET_CURRENT_THREAD_ID_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_current_thread) <=
                      GET_THREAD_PRIORITY_OFFSET - GET_CURRENT_THREAD_OFFSET,
                      "GetCurrentThread stub overlap");
        static_assert(sizeof(get_thread_priority) <=
                      SLEEP_OFFSET - GET_THREAD_PRIORITY_OFFSET,
                      "GetThreadPriority stub overlap");
        static_assert(GET_THREAD_PRIORITY_OFFSET +
                          sizeof(get_thread_priority) <= STUB_PAGE_SIZE,
                      "GetThreadPriority stub outside 4 KiB page");
        static_assert(sizeof(sleep) <=
                      GET_FILE_SIZE_OFFSET - SLEEP_OFFSET,
                      "stub overlap");
        static_assert(SLEEP_OFFSET + sizeof(sleep) <=
                          IS_DBCS_LEAD_BYTE_EX_OFFSET &&
                      IS_DBCS_LEAD_BYTE_EX_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex) <=
                          GET_FILE_SIZE_OFFSET,
                      "IsDBCSLeadByteEx entry overlaps neighboring stubs");
        static_assert(GET_FILE_SIZE_OFFSET + sizeof(get_file_size) <=
                          IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET &&
                      IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex_cp932) <=
                          SET_LAST_ERROR_OFFSET,
                      "IsDBCSLeadByteEx CP932 helper overlaps neighboring stubs");
        static_assert(QUERY_PERFORMANCE_COUNTER_OFFSET +
                              sizeof(query_performance_counter) <=
                          IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET &&
                      IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex_generic) <=
                          QUERY_PERFORMANCE_FREQUENCY_OFFSET,
                      "IsDBCSLeadByteEx common helper overlaps neighboring stubs");
        static_assert(SET_EVENT_OFFSET + sizeof(set_event) <=
                          IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET &&
                      IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex_error) <=
                          GET_CURRENT_THREAD_ID_OFFSET,
                      "IsDBCSLeadByteEx error helper overlaps neighboring stubs");
        static_assert(IS_DBCS_LEAD_BYTE_EX_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex) <= STUB_PAGE_SIZE &&
                      IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex_cp932) <=
                          STUB_PAGE_SIZE &&
                      IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex_generic) <=
                          STUB_PAGE_SIZE &&
                      IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET +
                              sizeof(is_dbcs_lead_byte_ex_error) <=
                          STUB_PAGE_SIZE,
                      "IsDBCSLeadByteEx code outside 4 KiB stub page");
        static_assert(sizeof(get_file_size) <=
                      SET_LAST_ERROR_OFFSET - GET_FILE_SIZE_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_last_error) <=
                      SET_LAST_ERROR_FROM_ERRNO_OFFSET - SET_LAST_ERROR_OFFSET,
                      "stub overlap");
        static_assert(sizeof(set_last_error_from_errno) <=
                      GET_TICK_COUNT_OFFSET - SET_LAST_ERROR_FROM_ERRNO_OFFSET,
                      "stub overlap");
        static_assert(sizeof(get_tick_count) <=
                      RESET_EVENT_OFFSET - GET_TICK_COUNT_OFFSET,
                      "stub overlap");
        static_assert(sizeof(reset_event) <=
                      QUERY_PERFORMANCE_COUNTER_OFFSET - RESET_EVENT_OFFSET,
                      "stub overlap");
        static_assert(RESET_EVENT_OFFSET + sizeof(reset_event) <=
                      QUERY_PERFORMANCE_COUNTER_OFFSET,
                      "event stub outside slot");
        static_assert(sizeof(query_performance_counter) <=
                      QUERY_PERFORMANCE_FREQUENCY_OFFSET -
                          QUERY_PERFORMANCE_COUNTER_OFFSET,
                      "stub overlap");
        static_assert(sizeof(query_performance_frequency) <=
                      WAIT_FOR_SINGLE_OBJECT_OFFSET -
                          QUERY_PERFORMANCE_FREQUENCY_OFFSET,
                      "stub overlap");
        static_assert(sizeof(wait_for_single_object) <=
                      SET_FILE_POINTER_EX_OFFSET -
                          WAIT_FOR_SINGLE_OBJECT_OFFSET,
                      "stub overlap");
        static_assert(WAIT_FOR_SINGLE_OBJECT_OFFSET +
                          sizeof(wait_for_single_object) <=
                      SET_FILE_POINTER_EX_OFFSET,
                      "event stub outside slot");
        static_assert(sizeof(create_mutex_a) <=
                      RELEASE_MUTEX_OFFSET - CREATE_MUTEX_A_OFFSET,
                      "mutex create stub overlap");
        static_assert(sizeof(release_mutex) <=
                      CREATE_SEMAPHORE_A_OFFSET - RELEASE_MUTEX_OFFSET,
                      "mutex release stub overlap");
        static_assert(sizeof(create_semaphore_a) <=
                      RELEASE_SEMAPHORE_OFFSET - CREATE_SEMAPHORE_A_OFFSET,
                      "semaphore create stub overlap");
        static_assert(sizeof(release_semaphore) <=
                      GET_FILE_ATTRIBUTES_W_OFFSET - RELEASE_SEMAPHORE_OFFSET,
                      "semaphore release stub overlap");
        static_assert(sizeof(set_file_pointer_ex) <=
                      CRT_MEMCPY_OFFSET - SET_FILE_POINTER_EX_OFFSET,
                      "stub overlap");
        static_assert(sizeof(crt_memcpy) <= CRT_MEMMOVE_OFFSET - CRT_MEMCPY_OFFSET, "stub overlap");
        static_assert(CRT_MEMCPY_OFFSET + sizeof(crt_memcpy) <=
                      WIDECHAR_TO_MULTIBYTE_OFFSET, "stub overlap");
        static_assert(sizeof(wide_char_to_multi_byte) <=
                      CRT_MEMMOVE_OFFSET - WIDECHAR_TO_MULTIBYTE_OFFSET,
                      "stub overlap");
        static_assert(sizeof(crt_memmove) <= CRT_MEMSET_OFFSET - CRT_MEMMOVE_OFFSET, "stub overlap");
        static_assert(sizeof(crt_memset) <= CRT_MEMCMP_OFFSET - CRT_MEMSET_OFFSET, "stub overlap");
        static_assert(sizeof(crt_memcmp) <= CRT_STRLEN_OFFSET - CRT_MEMCMP_OFFSET, "stub overlap");
        static_assert(sizeof(crt_strlen) <= CRT_STRCMP_OFFSET - CRT_STRLEN_OFFSET, "stub overlap");
        static_assert(sizeof(crt_strlen) <=
                      CRT_STRNICMP_OFFSET - CRT_STRLEN_OFFSET,
                      "strlen/_strnicmp stub overlap");
        static_assert(sizeof(crt_strnicmp) <=
                      CRT_STRCMP_OFFSET - CRT_STRNICMP_OFFSET,
                      "_strnicmp/strcmp stub overlap");
        static_assert(sizeof(crt_strcmp) <= CRT_STRCPY_OFFSET - CRT_STRCMP_OFFSET, "stub overlap");
        static_assert(sizeof(crt_strcpy) <= CRT_ISSPACE_OFFSET - CRT_STRCPY_OFFSET,
                      "strcpy/isspace stub overlap");
        static_assert(SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET + sizeof(set_critical_section_spin_count) <= CRT_TOWLOWER_OFFSET &&
                      CRT_TOWLOWER_OFFSET + sizeof(crt_towlower) <= CRITICAL_SECTION_FAILFAST_OFFSET,
                      "towlower stub overlap");
        static_assert(RESET_EVENT_OFFSET + sizeof(reset_event) <= CRT_TOWUPPER_OFFSET &&
                      CRT_TOWUPPER_OFFSET + sizeof(crt_towupper) <= QUERY_PERFORMANCE_COUNTER_OFFSET,
                      "towupper stub overlap");
        static_assert(CRT_MEMSET_OFFSET + sizeof(crt_memset) <= CRT_WCSCOLL_OFFSET &&
                      CRT_WCSCOLL_OFFSET + sizeof(crt_wcscoll) <= CRT_MEMCMP_OFFSET,
                      "wcscoll stub overlap");
        static_assert(HEAP_ALLOC_OFFSET + sizeof(heap_alloc) <= CRT_STRXFRM_OFFSET &&
                      CRT_STRXFRM_OFFSET + sizeof(crt_strxfrm) <= HEAP_FREE_OFFSET,
                      "strxfrm stub overlap");
        static_assert(CRT_FREE_OFFSET + sizeof(crt_free) <= CRT_WCSXFRM_OFFSET &&
                      CRT_WCSXFRM_OFFSET + sizeof(crt_wcsxfrm) <= GET_MODULE_HANDLE_A_OFFSET,
                      "wcsxfrm stub overlap");
        static_assert(sizeof(crt_isspace) <= CRT_MALLOC_OFFSET - CRT_ISSPACE_OFFSET,
                      "isspace/malloc stub overlap");
        static_assert(sizeof(crt_malloc) <= CRT_FREE_OFFSET - CRT_MALLOC_OFFSET, "stub overlap");
        static_assert(sizeof(crt_malloc) <=
                      DUPLICATE_HANDLE_OFFSET - CRT_MALLOC_OFFSET,
                      "malloc/duplicate-handle stub overlap");
        static_assert(sizeof(duplicate_handle) <=
                      CRT_FREE_OFFSET - DUPLICATE_HANDLE_OFFSET,
                      "duplicate-handle/free stub overlap");
        static_assert(sizeof(crt_free) <= GET_MODULE_HANDLE_A_OFFSET - CRT_FREE_OFFSET, "stub overlap");
        static_assert(sizeof(get_module_handle_a) <=
                      CRT_MEMCHR_OFFSET - GET_MODULE_HANDLE_A_OFFSET,
                      "module-handle/CRT memchr overlap");
        static_assert(sizeof(crt_memchr) <=
                      GET_MODULE_HANDLE_W_OFFSET - CRT_MEMCHR_OFFSET,
                      "memchr/module-handle overlap");
        static_assert(sizeof(get_module_handle_w) <=
                      CRT_STRNCMP_OFFSET - GET_MODULE_HANDLE_W_OFFSET,
                      "module-handle/CRT strncmp overlap");
        static_assert(GET_PROC_ADDRESS_OFFSET >= RELEASE_MUTEX_OFFSET +
                          sizeof(release_mutex) &&
                      GET_PROC_ADDRESS_OFFSET + sizeof(get_proc_address) <=
                          CREATE_SEMAPHORE_A_OFFSET,
                      "GetProcAddress overlaps neighbor or exceeds its slot");
        static_assert(GET_PROC_ADDRESS_OFFSET + sizeof(get_proc_address) <=
                          STUB_PAGE_SIZE,
                      "GetProcAddress stub outside 4 KiB page");
        static_assert(sizeof(crt_strncmp) <=
                      GET_MODULE_FILE_NAME_A_OFFSET - CRT_STRNCMP_OFFSET,
                      "strncmp/module-filename overlap");
        static_assert(sizeof(get_module_file_name_a) <=
                      GET_HANDLE_INFORMATION_OFFSET -
                          GET_MODULE_FILE_NAME_A_OFFSET,
                      "module-filename/handle-information overlap");
        static_assert(sizeof(get_handle_information) <=
                      CRT_WCSLEN_OFFSET - GET_HANDLE_INFORMATION_OFFSET,
                      "handle-information/CRT wcslen overlap");
        static_assert(sizeof(crt_wcslen) <=
                      CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET -
                          CRT_WCSLEN_OFFSET,
                      "wcslen/_strnicmp helper overlap");
        static_assert(sizeof(crt_strnicmp_ascii_fold_helper) <=
                      GET_MODULE_FILE_NAME_W_OFFSET -
                          CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET,
                      "_strnicmp helper/module-filename overlap");
        static_assert(sizeof(get_module_file_name_w) <= ADD_ATOM_A_OFFSET - GET_MODULE_FILE_NAME_W_OFFSET, "stub overlap");
        static_assert(sizeof(add_atom_a) <= FIND_ATOM_A_OFFSET - ADD_ATOM_A_OFFSET, "stub overlap");
        static_assert(sizeof(find_atom_a) <= GET_ATOM_NAME_A_OFFSET - FIND_ATOM_A_OFFSET, "stub overlap");
        static_assert(GET_ATOM_NAME_A_OFFSET + sizeof(get_atom_name_a) <= CRT_INITTERM_OFFSET &&
                      CRT_INITTERM_OFFSET + sizeof(crt_initterm) <= GET_COMMAND_LINE_A_OFFSET,
                      "_initterm stub overlap");
        static_assert(sizeof(get_command_line_a) <= GET_COMMAND_LINE_W_OFFSET - GET_COMMAND_LINE_A_OFFSET, "stub overlap");
        static_assert(sizeof(get_command_line_w) <= MODULE_PATH_DATA_OFFSET - GET_COMMAND_LINE_W_OFFSET, "stub overlap");
        static_assert(MODULE_PATH_DATA_OFFSET < MODULE_PATH_WIDE_OFFSET &&
                      MODULE_PATH_WIDE_OFFSET < GET_FILE_ATTRIBUTES_W_OFFSET,
                      "module path buffer overlap");
        static_assert(sizeof(get_file_attributes_w) <=
                      CRT_CALLOC_OFFSET - GET_FILE_ATTRIBUTES_W_OFFSET,
                      "stub overlap");
        static_assert(CRT_MEMCHR_OFFSET + sizeof(crt_memchr) <= STUB_PAGE_SIZE &&
                      CRT_STRNCMP_OFFSET + sizeof(crt_strncmp) <= STUB_PAGE_SIZE &&
                      CRT_STRNICMP_OFFSET + sizeof(crt_strnicmp) <= STUB_PAGE_SIZE &&
                      CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET +
                          sizeof(crt_strnicmp_ascii_fold_helper) <=
                              STUB_PAGE_SIZE &&
                      CRT_WCSLEN_OFFSET + sizeof(crt_wcslen) <= STUB_PAGE_SIZE &&
                      DUPLICATE_HANDLE_OFFSET + sizeof(duplicate_handle) <=
                          STUB_PAGE_SIZE &&
                      GET_HANDLE_INFORMATION_OFFSET +
                          sizeof(get_handle_information) <= STUB_PAGE_SIZE,
                      "CRT string stub outside 4 KiB page");
        static_assert(sizeof(crt_calloc) <=
                      CRT_REALLOC_OFFSET - CRT_CALLOC_OFFSET,
                      "stub overlap");
        static_assert(sizeof(crt_realloc) <=
                      STUB_PAGE_SIZE - CRT_REALLOC_OFFSET,
                      "stub overlap");

        copy_code(page, INITIALIZE_CRITICAL_SECTION_OFFSET,
                  initialize_critical_section,
                  sizeof(initialize_critical_section));
        copy_code(page, DELETE_CRITICAL_SECTION_OFFSET,
                  delete_critical_section, sizeof(delete_critical_section));
        copy_code(page, ENTER_CRITICAL_SECTION_OFFSET,
                  enter_critical_section, sizeof(enter_critical_section));
        copy_code(page, LEAVE_CRITICAL_SECTION_OFFSET,
                  leave_critical_section, sizeof(leave_critical_section));
        copy_code(page, TRY_ENTER_CRITICAL_SECTION_OFFSET,
                  try_enter_critical_section,
                  sizeof(try_enter_critical_section));
        copy_code(page, SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET,
                  set_critical_section_spin_count,
                  sizeof(set_critical_section_spin_count));
        copy_code(page, CRITICAL_SECTION_FAILFAST_OFFSET,
                  critical_section_failfast,
                  sizeof(critical_section_failfast));
        copy_code(page, EXIT_PROCESS_OFFSET, exit_process,
                  sizeof(exit_process));
        copy_code(page, GET_STD_HANDLE_OFFSET, get_std_handle,
                  sizeof(get_std_handle));
        copy_code(page, TLS_ALLOC_OFFSET, tls_alloc, sizeof(tls_alloc));
        copy_code(page, TLS_GET_VALUE_OFFSET, tls_get_value,
                  sizeof(tls_get_value));
        copy_code(page, TLS_SET_VALUE_OFFSET, tls_set_value,
                  sizeof(tls_set_value));
        copy_code(page, WRITE_FILE_OFFSET, write_console,
                  sizeof(write_console));
        copy_code(page, GET_LAST_ERROR_OFFSET, get_last_error,
                  sizeof(get_last_error));
        copy_code(page, VIRTUALQUERY_OFFSET, virtualquery_stub,
                  sizeof(virtualquery_stub));
        copy_code(page, MULTIBYTE_TO_WIDECHAR_OFFSET, multi_byte_to_wide_char,
                  sizeof(multi_byte_to_wide_char));
        copy_code(page, VIRTUAL_ALLOC_OFFSET, virtual_alloc,
                  sizeof(virtual_alloc));
        copy_code(page, VIRTUAL_FREE_OFFSET, virtual_free,
                  sizeof(virtual_free));
        copy_code(page, GET_PROCESS_HEAP_OFFSET, get_process_heap,
                  sizeof(get_process_heap));
        copy_code(page, GET_SYSTEM_FILETIME_OFFSET, get_system_filetime,
                  sizeof(get_system_filetime));
        copy_code(page, HEAP_ALLOC_OFFSET, heap_alloc,
                  sizeof(heap_alloc));
        copy_code(page, HEAP_FREE_OFFSET, heap_free,
                  sizeof(heap_free));
        copy_code(page, CREATE_FILE_A_OFFSET, create_file_a,
                  sizeof(create_file_a));
        copy_code(page, READ_FILE_OFFSET, read_file, sizeof(read_file));
        copy_code(page, CLOSE_HANDLE_OFFSET, close_handle,
                  sizeof(close_handle));
        copy_code(page, SET_FILE_POINTER_OFFSET, set_file_pointer,
                  sizeof(set_file_pointer));
        copy_code(page, CREATE_EVENT_A_OFFSET, create_event_a,
                  sizeof(create_event_a));
        copy_code(page, WAIT_FOR_MULTIPLE_OBJECTS_OFFSET,
                  wait_for_multiple_objects,
                  sizeof(wait_for_multiple_objects));
        copy_code(page, SET_FILE_POINTER_EX_OFFSET, set_file_pointer_ex,
                  sizeof(set_file_pointer_ex));
        copy_code(page, GET_FILE_SIZE_EX_OFFSET, get_file_size_ex,
                  sizeof(get_file_size_ex));
        copy_code(page, GET_STARTUP_INFO_A_OFFSET, get_startup_info_a,
                  sizeof(get_startup_info_a));
        copy_code(page, GET_FILE_ATTRIBUTES_A_OFFSET, get_file_attributes_a,
                  sizeof(get_file_attributes_a));
        copy_code(page, GET_FILE_ATTRIBUTES_W_OFFSET, get_file_attributes_w,
                  sizeof(get_file_attributes_w));
        copy_code(page, GET_HANDLE_INFORMATION_OFFSET,
                  get_handle_information, sizeof(get_handle_information));
        copy_code(page, GET_COMMAND_LINE_A_OFFSET, get_command_line_a,
                  sizeof(get_command_line_a));
        copy_code(page, GET_COMMAND_LINE_W_OFFSET, get_command_line_w,
                  sizeof(get_command_line_w));
        if (stub_page_address != 0 || command_line_page_address != 0)
        {
            if (stub_page_address == 0 || command_line_page_address == 0 ||
                stub_page_address > UINT64_MAX - GET_COMMAND_LINE_A_OFFSET ||
                stub_page_address > UINT64_MAX - GET_COMMAND_LINE_W_OFFSET ||
                command_line_page_address > UINT64_MAX -
                    COMMAND_LINE_WIDE_OFFSET ||
                !patch_rip_relative_pointer(
                    page, GET_COMMAND_LINE_A_OFFSET,
                    stub_page_address + GET_COMMAND_LINE_A_OFFSET,
                    command_line_page_address) ||
                !patch_rip_relative_pointer(
                    page, GET_COMMAND_LINE_W_OFFSET,
                    stub_page_address + GET_COMMAND_LINE_W_OFFSET,
                    command_line_page_address + COMMAND_LINE_WIDE_OFFSET))
                return false;
        }
        copy_code(page, GET_TICK_COUNT64_OFFSET, get_tick_count64,
                  sizeof(get_tick_count64));
        copy_code(page, GET_FILE_TYPE_OFFSET, get_file_type,
                  sizeof(get_file_type));
        copy_code(page, GET_CURRENT_PROCESS_ID_OFFSET,
                  get_current_process_id, sizeof(get_current_process_id));
        copy_code(page, GET_PROCESS_AFFINITY_MASK_OFFSET,
                  get_process_affinity_mask,
                  sizeof(get_process_affinity_mask));
        copy_code(page, SET_PROCESS_AFFINITY_MASK_OFFSET,
                  set_process_affinity_mask,
                  sizeof(set_process_affinity_mask));
        copy_code(page, GET_CURRENT_PROCESS_OFFSET, get_current_process,
                  sizeof(get_current_process));
        copy_code(page, SET_EVENT_OFFSET, set_event, sizeof(set_event));
        copy_code(page, GET_CURRENT_THREAD_ID_OFFSET,
                  get_current_thread_id, sizeof(get_current_thread_id));
        copy_code(page, GET_CURRENT_THREAD_OFFSET, get_current_thread,
                  sizeof(get_current_thread));
        copy_code(page, GET_THREAD_PRIORITY_OFFSET, get_thread_priority,
                  sizeof(get_thread_priority));
        copy_code(page, SLEEP_OFFSET, sleep, sizeof(sleep));
        copy_code(page, IS_DBCS_LEAD_BYTE_EX_OFFSET,
                  is_dbcs_lead_byte_ex, sizeof(is_dbcs_lead_byte_ex));
        copy_code(page, IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET,
                  is_dbcs_lead_byte_ex_error,
                  sizeof(is_dbcs_lead_byte_ex_error));
        copy_code(page, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET,
                  is_dbcs_lead_byte_ex_cp932,
                  sizeof(is_dbcs_lead_byte_ex_cp932));
        copy_code(page, IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET,
                  is_dbcs_lead_byte_ex_generic,
                  sizeof(is_dbcs_lead_byte_ex_generic));
        copy_code(page, GET_FILE_SIZE_OFFSET, get_file_size,
                  sizeof(get_file_size));
        copy_code(page, SET_LAST_ERROR_OFFSET, set_last_error,
                  sizeof(set_last_error));
        copy_code(page, SET_LAST_ERROR_FROM_ERRNO_OFFSET,
                  set_last_error_from_errno, sizeof(set_last_error_from_errno));
        copy_code(page, GET_TICK_COUNT_OFFSET, get_tick_count,
                  sizeof(get_tick_count));
        copy_code(page, RESET_EVENT_OFFSET, reset_event,
                  sizeof(reset_event));
        copy_code(page, QUERY_PERFORMANCE_COUNTER_OFFSET,
                  query_performance_counter, sizeof(query_performance_counter));
        copy_code(page, QUERY_PERFORMANCE_FREQUENCY_OFFSET,
                  query_performance_frequency,
                  sizeof(query_performance_frequency));
        copy_code(page, WAIT_FOR_SINGLE_OBJECT_OFFSET,
                  wait_for_single_object, sizeof(wait_for_single_object));
        copy_code(page, CREATE_MUTEX_A_OFFSET, create_mutex_a,
                  sizeof(create_mutex_a));
        copy_code(page, RELEASE_MUTEX_OFFSET, release_mutex,
                  sizeof(release_mutex));
        copy_code(page, CREATE_SEMAPHORE_A_OFFSET, create_semaphore_a,
                  sizeof(create_semaphore_a));
        copy_code(page, RELEASE_SEMAPHORE_OFFSET, release_semaphore,
                  sizeof(release_semaphore));
        copy_code(page, CRT_MEMCPY_OFFSET, crt_memcpy, sizeof(crt_memcpy));
        copy_code(page, WIDECHAR_TO_MULTIBYTE_OFFSET,
                  wide_char_to_multi_byte, sizeof(wide_char_to_multi_byte));
        copy_code(page, CRT_MEMMOVE_OFFSET, crt_memmove, sizeof(crt_memmove));
        copy_code(page, CRT_MEMSET_OFFSET, crt_memset, sizeof(crt_memset));
        copy_code(page, CRT_MEMCMP_OFFSET, crt_memcmp, sizeof(crt_memcmp));
        copy_code(page, CRT_STRLEN_OFFSET, crt_strlen, sizeof(crt_strlen));
        copy_code(page, CRT_STRCMP_OFFSET, crt_strcmp, sizeof(crt_strcmp));
        copy_code(page, CRT_MEMCHR_OFFSET, crt_memchr, sizeof(crt_memchr));
        copy_code(page, CRT_STRNCMP_OFFSET, crt_strncmp, sizeof(crt_strncmp));
        copy_code(page, CRT_WCSLEN_OFFSET, crt_wcslen, sizeof(crt_wcslen));
        copy_code(page, CRT_STRNICMP_OFFSET, crt_strnicmp,
                  sizeof(crt_strnicmp));
        copy_code(page, CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET,
                  crt_strnicmp_ascii_fold_helper,
                  sizeof(crt_strnicmp_ascii_fold_helper));
        copy_code(page, CRT_STRCPY_OFFSET, crt_strcpy, sizeof(crt_strcpy));
        copy_code(page, CRT_INITTERM_OFFSET, crt_initterm, sizeof(crt_initterm));
        copy_code(page, CRT_TOWLOWER_OFFSET, crt_towlower, sizeof(crt_towlower));
        copy_code(page, CRT_TOWUPPER_OFFSET, crt_towupper, sizeof(crt_towupper));
        copy_code(page, CRT_WCSCOLL_OFFSET, crt_wcscoll, sizeof(crt_wcscoll));
        copy_code(page, CRT_STRXFRM_OFFSET, crt_strxfrm, sizeof(crt_strxfrm));
        copy_code(page, CRT_WCSXFRM_OFFSET, crt_wcsxfrm, sizeof(crt_wcsxfrm));
        copy_code(page, CRT_ISSPACE_OFFSET, crt_isspace, sizeof(crt_isspace));
        copy_code(page, CRT_MALLOC_OFFSET, crt_malloc, sizeof(crt_malloc));
        copy_code(page, DUPLICATE_HANDLE_OFFSET, duplicate_handle,
                  sizeof(duplicate_handle));
        copy_code(page, CRT_CALLOC_OFFSET, crt_calloc, sizeof(crt_calloc));
        copy_code(page, CRT_REALLOC_OFFSET, crt_realloc, sizeof(crt_realloc));
        copy_code(page, VIRTUALPROTECT_OFFSET, virtualprotect_stub,
                  sizeof(virtualprotect_stub));
        copy_code(page, CRT_FREE_OFFSET, crt_free, sizeof(crt_free));
        copy_code(page, GET_MODULE_HANDLE_A_OFFSET, get_module_handle_a,
                  sizeof(get_module_handle_a));
        copy_code(page, GET_MODULE_HANDLE_W_OFFSET, get_module_handle_w,
                  sizeof(get_module_handle_w));
        copy_code(page, GET_PROC_ADDRESS_OFFSET, get_proc_address,
                  sizeof(get_proc_address));
        copy_code(page, GET_MODULE_FILE_NAME_A_OFFSET,
                  get_module_file_name_a, sizeof(get_module_file_name_a));
        copy_code(page, GET_MODULE_FILE_NAME_W_OFFSET,
                  get_module_file_name_w, sizeof(get_module_file_name_w));
        copy_code(page, ADD_ATOM_A_OFFSET, add_atom_a, sizeof(add_atom_a));
        copy_code(page, FIND_ATOM_A_OFFSET, find_atom_a, sizeof(find_atom_a));
        copy_code(page, GET_ATOM_NAME_A_OFFSET, get_atom_name_a,
                  sizeof(get_atom_name_a));
        for (size_t index = 0; index < sizeof(image_base); ++index)
        {
            page[GET_MODULE_HANDLE_A_OFFSET + 7 + index] =
                static_cast<uint8_t>(image_base >> (index * 8));
            page[GET_MODULE_HANDLE_W_OFFSET + 15 + index] =
                static_cast<uint8_t>(image_base >> (index * 8));
            page[GET_PROC_ADDRESS_OFFSET +
                 GET_PROC_ADDRESS_PAGE_IMMEDIATE_OFFSET + index] =
                static_cast<uint8_t>(stub_page_address >> (index * 8));
        }
        size_t path_length = 0;
        if (module_path && module_path[0] == '/')
        {
            page[MODULE_PATH_DATA_OFFSET + path_length++] = 'C';
            page[MODULE_PATH_DATA_OFFSET + path_length++] = ':';
        }
        const size_t ascii_path_cap =
            MODULE_PATH_WIDE_OFFSET - MODULE_PATH_DATA_OFFSET;
        const size_t wide_path_cap =
            (GET_FILE_ATTRIBUTES_W_OFFSET - MODULE_PATH_WIDE_OFFSET) / 2;
        const size_t max_path_bytes =
            ascii_path_cap < wide_path_cap ? ascii_path_cap : wide_path_cap;
        const char* const fallback_path = "C:\\HEARTOS.EXE";
        const char* source_path = module_path ? module_path : fallback_path;
        while (*source_path && path_length + 1 < max_path_bytes)
        {
            const char value = *source_path++;
            if (static_cast<uint8_t>(value) >= 0x80)
                return false;
            page[MODULE_PATH_DATA_OFFSET + path_length++] =
                value == '/' ? '\\' : static_cast<uint8_t>(value);
        }
        if (*source_path)
            return false;
        page[MODULE_PATH_DATA_OFFSET + path_length] = 0;
        for (size_t index = 0; index <= path_length; ++index)
        {
            page[MODULE_PATH_WIDE_OFFSET + index * 2] =
                page[MODULE_PATH_DATA_OFFSET + index];
            page[MODULE_PATH_WIDE_OFFSET + index * 2 + 1] = 0;
        }
        const uint32_t path_chars = static_cast<uint32_t>(path_length);
        const uint32_t path_capacity = path_chars + 1;
        for (size_t index = 0; index < sizeof(path_chars); ++index)
        {
            page[GET_MODULE_FILE_NAME_A_OFFSET + 13 + index] =
                static_cast<uint8_t>(path_capacity >> (index * 8));
            page[GET_MODULE_FILE_NAME_A_OFFSET +
                 GET_MODULE_FILE_NAME_A_CHARS_PATCH_OFFSET + index] =
                static_cast<uint8_t>(path_chars >> (index * 8));
        }
        copy_code(page, TERMINATE_PROCESS_OFFSET, terminate_process,
                  sizeof(terminate_process));
        copy_code(page, RETURN_TO_EXIT_OFFSET, return_to_exit,
                  sizeof(return_to_exit));
        if (!patch_rel32_branch(page,
                                INITIALIZE_CRITICAL_SECTION_OFFSET +
                                    INITIALIZE_CRITICAL_SECTION_FAILFAST_JMP,
                                5, CRITICAL_SECTION_FAILFAST_OFFSET) ||
            !patch_rel32_branch(page,
                                DELETE_CRITICAL_SECTION_OFFSET +
                                    DELETE_CRITICAL_SECTION_FAILFAST_JMP,
                                5, CRITICAL_SECTION_FAILFAST_OFFSET) ||
            !patch_rel32_branch(page,
                                ENTER_CRITICAL_SECTION_OFFSET +
                                    ENTER_CRITICAL_SECTION_FAILFAST_JMP,
                                5, CRITICAL_SECTION_FAILFAST_OFFSET) ||
            !patch_rel32_branch(page,
                                LEAVE_CRITICAL_SECTION_OFFSET +
                                    LEAVE_CRITICAL_SECTION_FAILFAST_JMP,
                                5, CRITICAL_SECTION_FAILFAST_OFFSET) ||
            !patch_rel32_branch(page,
                                TRY_ENTER_CRITICAL_SECTION_OFFSET +
                                    TRY_ENTER_CRITICAL_SECTION_FAILFAST_JMP,
                                5, CRITICAL_SECTION_FAILFAST_OFFSET) ||
            !patch_rel32_branch(page,
                                SET_CRITICAL_SECTION_SPIN_COUNT_OFFSET +
                                    SET_CRITICAL_SECTION_SPIN_COUNT_FAILFAST_JMP,
                                5, CRITICAL_SECTION_FAILFAST_OFFSET) ||
            !patch_rel32_branch(page, TAIL_ERR_RET0_CALL_OFFSET,
                                5, SET_LAST_ERROR_FROM_ERRNO_OFFSET) ||
            !patch_rel32_branch(page, TAIL_ERR_RET_DWORD_M1_CALL_OFFSET,
                                5, SET_LAST_ERROR_FROM_ERRNO_OFFSET) ||
            !patch_rel32_branch(page, TAIL_ERR_RET_QWORD_M1_CALL_OFFSET,
                                5, SET_LAST_ERROR_FROM_ERRNO_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_OFFSET +
                          IS_DBCS_UNSUPPORTED_JA_OFFSET,
                2, IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_OFFSET +
                          IS_DBCS_UNSUPPORTED_JNC_OFFSET,
                2, IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_OFFSET +
                          IS_DBCS_CP932_JZ_OFFSET,
                2, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET) ||
            !patch_rel32_branch(
                page, IS_DBCS_LEAD_BYTE_EX_OFFSET +
                          IS_DBCS_GENERIC_JMP_OFFSET,
                5, IS_DBCS_LEAD_BYTE_EX_GENERIC_OFFSET) ||
            !patch_rel32_branch(
                page, IS_DBCS_LEAD_BYTE_EX_ERROR_OFFSET + 3,
                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 3,
                2, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET +
                       IS_DBCS_CP932_FALSE_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 8,
                2, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET +
                       IS_DBCS_CP932_TRUE_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 13,
                2, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET +
                       IS_DBCS_CP932_FALSE_OFFSET) ||
            !patch_rel8_branch(
                page, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET + 18,
                2, IS_DBCS_LEAD_BYTE_EX_CP932_OFFSET +
                       IS_DBCS_CP932_FALSE_OFFSET) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_OFFSET + 6, 2,
                CRT_STRNICMP_OFFSET + 41) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_OFFSET + 24, 2,
                CRT_STRNICMP_OFFSET + 44) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_OFFSET + 28, 2,
                CRT_STRNICMP_OFFSET + 44) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_OFFSET + 39, 2,
                CRT_STRNICMP_OFFSET + 8) ||
            !patch_rel32_branch(
                page, CRT_STRNICMP_OFFSET + 17, 5,
                CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 2, 2,
                CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 10) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 6, 2,
                CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 10) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 13, 2,
                CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 23) ||
            !patch_rel8_branch(
                page, CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 18, 2,
                CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 23) ||
            !patch_rel32_branch(
                page, CRT_STRNICMP_ASCII_FOLD_HELPER_OFFSET + 25, 5,
                CRT_STRNICMP_OFFSET + 22) ||
            !patch_rel32_branch(
                page, GET_PROCESS_AFFINITY_MASK_OFFSET +
                          GET_PROCESS_AFFINITY_MASK_INVALID_HANDLE_JMP,
                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(
                page, GET_PROCESS_AFFINITY_MASK_OFFSET +
                          GET_PROCESS_AFFINITY_MASK_INVALID_PARAMETER_JMP,
                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(
                page, SET_PROCESS_AFFINITY_MASK_OFFSET +
                          SET_PROCESS_AFFINITY_MASK_INVALID_HANDLE_JMP,
                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(
                page, SET_PROCESS_AFFINITY_MASK_OFFSET +
                          SET_PROCESS_AFFINITY_MASK_INVALID_PARAMETER_JMP,
                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                CREATE_FILE_A_OFFSET +
                                    CREATE_FILE_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_QWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                READ_FILE_OFFSET +
                                    READ_FILE_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                CLOSE_HANDLE_OFFSET +
                                    CLOSE_HANDLE_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                CREATE_EVENT_A_OFFSET +
                                    CREATE_EVENT_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                SET_EVENT_OFFSET + SET_EVENT_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                RESET_EVENT_OFFSET +
                                    RESET_EVENT_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                WAIT_FOR_SINGLE_OBJECT_OFFSET +
                                    WAIT_FOR_SINGLE_OBJECT_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                WAIT_FOR_MULTIPLE_OBJECTS_OFFSET +
                                    WAIT_FOR_MULTIPLE_OBJECTS_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                CREATE_MUTEX_A_OFFSET +
                                    CREATE_MUTEX_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                RELEASE_MUTEX_OFFSET + 25,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                CREATE_SEMAPHORE_A_OFFSET +
                                    CREATE_SEMAPHORE_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                RELEASE_SEMAPHORE_OFFSET +
                                    RELEASE_SEMAPHORE_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                SET_FILE_POINTER_OFFSET +
                                    SET_FILE_POINTER_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                SET_FILE_POINTER_EX_OFFSET +
                                    SET_FILE_POINTER_EX_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                GET_FILE_SIZE_EX_OFFSET +
                                    GET_FILE_SIZE_EX_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                GET_FILE_SIZE_OFFSET +
                                    GET_FILE_SIZE_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                GET_FILE_ATTRIBUTES_A_OFFSET +
                                    GET_FILE_ATTRIBUTES_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                GET_FILE_ATTRIBUTES_W_OFFSET +
                                    GET_FILE_ATTRIBUTES_W_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                GET_MODULE_FILE_NAME_A_OFFSET +
                                    GET_MODULE_FILE_NAME_A_STRCPY_CALL_OFFSET,
                                5, CRT_STRCPY_OFFSET) ||
            !patch_rel32_branch(page,
                                ADD_ATOM_A_OFFSET + ADD_ATOM_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                FIND_ATOM_A_OFFSET +
                                    FIND_ATOM_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                GET_ATOM_NAME_A_OFFSET +
                                    GET_ATOM_NAME_A_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                TLS_ALLOC_OFFSET +
                                    TLS_ALLOC_ERRNO_JMP_OFFSET,
                                5, TAIL_ERR_RET_DWORD_M1_OFFSET) ||
            !patch_rel32_branch(page,
                                TERMINATE_PROCESS_OFFSET +
                                    TERMINATE_PROCESS_EXIT_JMP,
                                5, EXIT_PROCESS_OFFSET) ||
            !patch_rel32_branch(page,
                                TERMINATE_PROCESS_OFFSET +
                                    TERMINATE_PROCESS_ERROR_JMP,
                                5, TAIL_ERR_RET0_OFFSET) ||
            !patch_rel32_branch(page,
                                RETURN_TO_EXIT_OFFSET +
                                    RETURN_TO_EXIT_JMP_OFFSET,
                                5, EXIT_PROCESS_OFFSET))
            return false;
        return true;
    }

    bool build_crt_code_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE) return false;
        for (size_t i = 0; i < STUB_PAGE_SIZE; ++i) page[i] = 0;
        // All code executes in ring 3. RIP-relative references point exactly
        // one page backwards to this process's RW state. No kernel user-copy
        // or syscall is needed; inaccessible non-null outputs fault only the guest.
        // 0x00: lea rax,[errno]; ret. 0x10: lea rax,[doserrno]; ret.
        // 0x20: __getmainargs(int*,char***,char***,int,_startupinfo*).
        // Reject null arguments, wildcard expansion and nonzero newmode;
        // return -1 and set errno=EINVAL without writing any outputs.
        // Otherwise publish argc, argv and the empty env vector, return 0.
        static const uint8_t code[] = {
            0x48, 0x8d, 0x05, 0xf9, 0xef, 0xff, 0xff, 0xc3,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x48, 0x8d, 0x05, 0xed, 0xef, 0xff, 0xff, 0xc3,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x45, 0x85, 0xc9, 0x75, 0x3f, 0x48, 0x85, 0xc9,
            0x74, 0x3a, 0x48, 0x85, 0xd2, 0x74, 0x35, 0x4d,
            0x85, 0xc0, 0x74, 0x30, 0x48, 0x8b, 0x44, 0x24,
            0x28, 0x48, 0x85, 0xc0, 0x74, 0x26, 0x83, 0x38,
            0x00, 0x75, 0x21, 0x4c, 0x8d, 0x15, 0xb6, 0xef,
            0xff, 0xff, 0x41, 0x8b, 0x42, 0x20, 0x89, 0x01,
            0x49, 0x8d, 0x42, 0x40, 0x48, 0x89, 0x02, 0x49,
            0x8d, 0x82, 0x00, 0x06, 0x00, 0x00, 0x49, 0x89,
            0x00, 0x31, 0xc0, 0xc3, 0x4c, 0x8d, 0x15, 0x95,
            0xef, 0xff, 0xff, 0x41, 0xc7, 0x02, 0x16, 0x00,
            0x00, 0x00, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3,
        };
        // iswctype: fixed ASCII C-locale classification, 16-bit wint_t.
        static const uint8_t iswctype_code[] = {
            0x0f, 0xb7, 0xc9, 0x31, 0xc0, 0x83, 0xf9, 0x7f, 0x77, 0x4e, 0xb0, 0x20,
            0x83, 0xf9, 0x20, 0x72, 0x3d, 0x74, 0x37, 0x83, 0xf9, 0x7f, 0x74, 0x40,
            0xb0, 0x84, 0x44, 0x8d, 0x41, 0xd0, 0x41, 0x83, 0xf8, 0x09, 0x76, 0x34,
            0xb0, 0x10, 0x41, 0x89, 0xc8, 0x83, 0xc9, 0x20, 0x83, 0xe9, 0x61, 0x83,
            0xf9, 0x19, 0x77, 0x24, 0xb8, 0x02, 0x01, 0x00, 0x00, 0x41, 0xf6, 0xc0,
            0x20, 0x75, 0x02, 0xff, 0xc8, 0x83, 0xf9, 0x05, 0x77, 0x12, 0x0c, 0x80,
            0xeb, 0x0e, 0xb0, 0x48, 0xeb, 0x0a, 0x83, 0xe9, 0x09, 0x83, 0xf9, 0x04,
            0x77, 0x02, 0x0c, 0x08, 0x21, 0xd0, 0xc3,
        };
        static_assert(sizeof(code) <= CRT_ISWCTYPE_OFFSET - CRT_CODE_OFFSET, "startup/classification overlap");
        static_assert(CRT_ISWCTYPE_OFFSET + sizeof(iswctype_code) <= CRT_LC_CODEPAGE_OFFSET, "classification/codepage overlap");
        copy_code(page, CRT_ISWCTYPE_OFFSET - CRT_CODE_OFFSET, iswctype_code, sizeof(iswctype_code));
        // MSVCRT C locale uses code page zero (no locale-specific code page).
        static const uint8_t lc_codepage[] = {0x31, 0xc0, 0xc3};
        static_assert(sizeof(code) <= CRT_LC_CODEPAGE_OFFSET - CRT_CODE_OFFSET, "CRT locale overlap");
        static_assert(CRT_LC_CODEPAGE_OFFSET + sizeof(lc_codepage) <= CRT_GETENV_OFFSET, "CRT locale bounds");
        // The supported process environment is permanently empty.
        static const uint8_t getenv_empty[] = {0x31, 0xc0, 0xc3};
        static_assert(CRT_GETENV_OFFSET + sizeof(getenv_empty) <= CRT_WRITE_OFFSET, "CRT getenv bounds");
        copy_code(page, CRT_GETENV_OFFSET - CRT_CODE_OFFSET, getenv_empty, sizeof(getenv_empty));
        copy_code(page, CRT_LC_CODEPAGE_OFFSET - CRT_CODE_OFFSET, lc_codepage, sizeof(lc_codepage));
        static_assert(CRT_WRITE_OFFSET - CRT_CODE_OFFSET + sizeof(crt_console_stubs) <= STUB_PAGE_SIZE,
                      "CRT console extension bounds");
        copy_code(page, 0, code, sizeof(code));
        static_assert(CRT_WRITE_OFFSET - CRT_CODE_OFFSET + sizeof(crt_console_stubs) <= 0x400, "CRT extension overlap");
        static_assert(0x400 + sizeof(crt_format_stubs) <= 0x580, "format extension overlap");
        static_assert(0x580 + sizeof(crt_input_stubs) <= 0x700, "input extension overlap");
        static_assert(0x700 + sizeof(crt_line_stubs) <= STUB_PAGE_SIZE, "line extension bounds");
        copy_code(page, CRT_WRITE_OFFSET - CRT_CODE_OFFSET, crt_console_stubs, sizeof(crt_console_stubs));
        // setvbuf: existing unbuffered streams only (_IONBF=4).
        // Calls file status_slot at +0xd00; errors tail-jump to +0x365.
        static const uint8_t setvbuf_code[] = {
            0x41, 0x83, 0xf8, 0x04, 0x75, 0x15, 0x48, 0x83, 0xec, 0x28, 0xe8, 0x21, 0x09, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0x48, 0x85, 0xc0, 0x74, 0x0d, 0x31, 0xc0, 0xc3, 0xb8, 0xea, 0xff, 0xff, 0xff, 0xe9, 0x70, 0xff, 0xff, 0xff, 0xb8, 0xf7, 0xff, 0xff, 0xff, 0xe9, 0x66, 0xff, 0xff, 0xff
        };
        static_assert(0x100 + sizeof(crt_console_stubs) <= 0x3d0, "setvbuf console overlap");
        static_assert(0x3d0 + sizeof(setvbuf_code) <= 0x400, "setvbuf format overlap");
        copy_code(page, 0x3d0, setvbuf_code, sizeof(setvbuf_code));
        copy_code(page, 0x400, crt_format_stubs, sizeof(crt_format_stubs));
        copy_code(page, 0x580, crt_input_stubs, sizeof(crt_input_stubs));
        copy_code(page, 0x700, crt_line_stubs, sizeof(crt_line_stubs));
        // Fixed C locale: category 0..5, query or exact "C" only.
        // localeconv returns the process-local legacy MSVCRT lconv at state+b10.
        static const uint8_t locale_stubs[] = {
            0x83, 0xf9, 0x05, 0x77, 0x18, 0x48, 0x85, 0xd2, 0x74, 0x0b, 0x80, 0x3a,
            0x43, 0x75, 0x0e, 0x80, 0x7a, 0x01, 0x00, 0x75, 0x08, 0x48, 0x8d, 0x05,
            0x04, 0x00, 0x00, 0x00, 0xc3, 0x31, 0xc0, 0xc3, 0x43, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x48, 0x8d, 0x05, 0x49, 0xf3, 0xff, 0xff, 0xc3,
        };
        static_assert(0x700 + sizeof(crt_line_stubs) <= CRT_SETLOCALE_OFFSET - CRT_CODE_OFFSET, "locale/line overlap");
        static_assert(CRT_LOCALECONV_OFFSET == CRT_SETLOCALE_OFFSET + 0x30, "locale entry layout");
        static_assert(CRT_SETLOCALE_OFFSET - CRT_CODE_OFFSET + sizeof(locale_stubs) <= 0x800, "locale/file overlap");
        static_assert(CRT_LCONV == 0xb10, "localeconv RIP displacement");
        copy_code(page, CRT_SETLOCALE_OFFSET - CRT_CODE_OFFSET, locale_stubs, sizeof(locale_stubs));
        // _filelengthi64: GET_FILE_SIZE via existing private syscall thunk.
        static const uint8_t filelength_code[] = {
            0x48, 0x83, 0xec, 0x38, 0x89, 0xc9, 0x48, 0x8d, 0x54, 0x24, 0x20, 0x45, 0x31, 0xc0, 0xb8, 0x27, 0x00, 0x00, 0x00, 0xe8, 0x58, 0x03, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x78, 0x0a, 0x48, 0x8b, 0x44, 0x24, 0x20, 0x48, 0x83, 0xc4, 0x38, 0xc3, 0x48, 0x83, 0xc4, 0x38, 0xe9, 0x65, 0xfb, 0xff, 0xff
        };
        static_assert(0x790 + sizeof(locale_stubs) <= 0x7d0, "locale/length overlap");
        static_assert(0x7d0 + sizeof(filelength_code) <= 0x800, "length/file overlap");
        copy_code(page, 0x7d0, filelength_code, sizeof(filelength_code));
        static_assert(0x800 + sizeof(crt_file_stubs) <= STUB_PAGE_SIZE, "file extension bounds");
        copy_code(page, 0x800, crt_file_stubs, sizeof(crt_file_stubs));
        return true;
    }

    bool build_crt_code2_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE) return false;
        static_assert(sizeof(crt_ext_stubs) == STUB_PAGE_SIZE, "CRT ext page size");
        copy_code(page, 0, crt_ext_stubs, sizeof(crt_ext_stubs));
        return true;
    }

    bool build_phase18_code_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE) return false;
        static_assert(sizeof(phase18_stubs) == STUB_PAGE_SIZE, "Phase 18 stub page size");
        copy_code(page, 0, phase18_stubs, sizeof(phase18_stubs));
        return true;
    }

    bool build_phase19_code_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE) return false;
        static_assert(sizeof(phase19_stubs) == STUB_PAGE_SIZE, "Phase 19 stub page size");
        copy_code(page, 0, phase19_stubs, sizeof(phase19_stubs));
        return true;
    }

    bool build_phase20_user32_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE) return false;
        static_assert(sizeof(phase20_user32_stubs) == STUB_PAGE_SIZE, "Phase 20 USER32 stub page size");
        copy_code(page, 0, phase20_user32_stubs, sizeof(phase20_user32_stubs));
        return true;
    }

    bool build_phase20_gdi32_page(uint8_t* page, size_t page_size)
    {
        if (!page || page_size < STUB_PAGE_SIZE) return false;
        static_assert(sizeof(phase20_gdi32_stubs) == STUB_PAGE_SIZE, "Phase 20 GDI32 stub page size");
        copy_code(page, 0, phase20_gdi32_stubs, sizeof(phase20_gdi32_stubs));
        return true;
    }

    bool build_crt_state_page(uint8_t* page, size_t page_size,
                              const uint8_t* command_line, size_t command_line_size,
                              uint64_t guest_base)
    {
        if (!page || page_size < STUB_PAGE_SIZE || !command_line ||
            (guest_base & (STUB_PAGE_SIZE - 1)) ||
            guest_base > UINT64_MAX - STUB_PAGE_SIZE)
            return false;
        size_t length = 0;
        while (length < command_line_size && length <= COMMAND_LINE_MAX_CHARS &&
               command_line[length])
        {
            if (command_line[length] < 0x20 || command_line[length] > 0x7e)
                return false;
            ++length;
        }
        if (!length || length >= command_line_size || length > COMMAND_LINE_MAX_CHARS)
            return false;
        for (size_t i = 0; i < STUB_PAGE_SIZE; ++i) page[i] = 0;
        auto store = [&](size_t off, uint64_t value, size_t width) {
            for (size_t i = 0; i < width; ++i)
                page[off+i] = static_cast<uint8_t>(value >> (8*i));
        };
        store(8, 0x4000, 4); // _O_TEXT
        store(12, 1, 4); // fixed C locale
        store(16, guest_base + CRT_CMD, 8);
        store(24, guest_base + CRT_ENV, 8);
        // Legacy Win64 lconv: ten pointers followed by eight char fields.
        // Decimal point is "."; all other strings empty; CHAR_MAX (127)
        // marks unavailable monetary formatting fields.
        page[CRT_LCONV_STRINGS] = '.';
        for (size_t i = 0; i < 10; ++i)
            store(CRT_LCONV + i * 8, guest_base + CRT_LCONV_STRINGS + (i ? 2 : 0), 8);
        for (size_t i = 0; i < 8; ++i) page[CRT_LCONV + 80 + i] = 127;
        // Legacy 48-byte FILE slots; only address identity and descriptor are
        // supported. No buffering or file-backed streams are constructed.
        for (size_t fd = 0; fd < 3; ++fd)
        {
            const size_t slot = CRT_IOB + fd * CRT_FILE_SIZE;
            store(slot + 24, fd ? 6 : 5, 4); // _IOWRT/_IOREAD | _IONBF
            store(slot + 28, fd, 4); // _file
        }
        for (size_t i = 0; i <= length; ++i) page[CRT_CMD+i] = command_line[i];
        size_t input = 0, output = CRT_ARGS, argc = 0;
        // The first token is the executable path; quotes group spaces but
        // backslashes are literal. Subsequent tokens follow CRT quote/escape rules.
        while (input < length)
        {
            while (input < length && command_line[input] == ' ') ++input;
            if (input == length) break;
            if (argc >= CRT_MAX_ARGS) return false;
            store(CRT_ARGV + argc * 8, guest_base + output, 8);
            bool quoted = false;
            while (input < length)
            {
                const uint8_t c = command_line[input];
                if (c == ' ' && !quoted) break;
                if (argc == 0)
                {
                    ++input;
                    if (c == '"') quoted = !quoted;
                    else page[output++] = c;
                    continue;
                }
                size_t slashes = 0;
                while (input < length && command_line[input] == '\\')
                { ++input; ++slashes; }
                if (input < length && command_line[input] == '"')
                {
                    for (size_t i = 0; i < slashes / 2; ++i) page[output++] = '\\';
                    ++input;
                    if (slashes & 1) page[output++] = '"';
                    else if (quoted && input < length && command_line[input] == '"')
                    { page[output++] = '"'; ++input; }
                    else quoted = !quoted;
                }
                else
                {
                    for (size_t i = 0; i < slashes; ++i) page[output++] = '\\';
                    if (input < length && (quoted || command_line[input] != ' '))
                        page[output++] = command_line[input++];
                }
            }
            page[output++] = 0;
            ++argc;
        }
        // Parsing consumes delimiters or escapes and cannot expand the input.
        // At most one extra terminator and one pointer per token are needed.
        if (!argc || output > CRT_ARGS + COMMAND_LINE_MAX_CHARS + 1) return false;
        store(CRT_ARGC, argc, 4);
        return true;
    }

    bool build_command_line_page(uint8_t* page, size_t page_size,
                                 const char* module_path,
                                 const char* argument_text)
    {
        if (!page || page_size < STUB_PAGE_SIZE || !module_path ||
            !argument_text)
            return false;
        for (size_t index = 0; index < STUB_PAGE_SIZE; ++index)
            page[index] = 0;

        size_t output_length = 0;
        bool quote_module_path = false;
        for (size_t index = 0; module_path[index] != '\0'; ++index)
        {
            if (module_path[index] == ' ' || module_path[index] == '\t')
                quote_module_path = true;
        }
        if (quote_module_path)
            page[output_length++] = '"';
        if (module_path[0] == '/')
        {
            page[output_length++] = 'C';
            page[output_length++] = ':';
        }
        for (size_t index = 0; module_path[index] != '\0'; ++index)
        {
            const uint8_t value = static_cast<uint8_t>(module_path[index]);
            if (value < 0x20 || value > 0x7E ||
                output_length + 3 >= COMMAND_LINE_WIDE_OFFSET)
                return false;
            page[output_length++] = value == '/' ? '\\' : value;
        }
        if (quote_module_path)
            page[output_length++] = '"';

        size_t argument_length = 0;
        while (argument_text[argument_length] != '\0')
        {
            if (argument_length >= 256)
                return false;
            const uint8_t value =
                static_cast<uint8_t>(argument_text[argument_length]);
            if (value < 0x20 || value > 0x7E)
                return false;
            ++argument_length;
        }
        if (argument_length != 0)
        {
            if (output_length + argument_length + 2 >=
                COMMAND_LINE_WIDE_OFFSET)
                return false;
            page[output_length++] = ' ';
            for (size_t index = 0; index < argument_length; ++index)
                page[output_length++] =
                    static_cast<uint8_t>(argument_text[index]);
        }
        if (output_length > COMMAND_LINE_MAX_CHARS)
            return false;
        page[output_length] = 0;
        if (COMMAND_LINE_WIDE_OFFSET + 2 * (output_length + 1) > page_size)
            return false;
        for (size_t index = 0; index <= output_length; ++index)
        {
            page[COMMAND_LINE_WIDE_OFFSET + index * 2] = page[index];
            page[COMMAND_LINE_WIDE_OFFSET + index * 2 + 1] = 0;
        }
        return true;
    }
}
}
