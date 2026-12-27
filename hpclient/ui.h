#pragma once
#include <windows.h>
#include <cstdint>
#include <string>

struct ConnectionSettings {
    std::string host;
    std::string user;
    std::string password;
    std::string decoder;
    uint16_t port = 5900;
    bool observe = false;
};

constexpr UINT WM_VIEWER_ACTUAL_SIZE = WM_APP + 6;

INT_PTR prompt_connection(HINSTANCE instance, ConnectionSettings& connection);
HWND create_viewer_frame(HINSTANCE instance, HICON icon, HICON smallIcon,
                         const wchar_t* videoClass, HWND& video);
void set_viewer_status(HWND video, const wchar_t* status);
