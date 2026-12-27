#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincred.h>
#include <algorithm>
#include <cwchar>
#include <iterator>
#include <utility>
#include "ui.h"
#include "input.h"
#include "resource.h"

namespace {

constexpr wchar_t profile_key[] = L"Software\\ScreenShare\\Connection";
constexpr wchar_t credential_target[] = L"ScreenShare/Last Mac";

struct DecoderOption {
    const wchar_t* label;
    const char* value;
};

constexpr DecoderOption decoders[] = {
    {L"Direct3D 11", "d3d11va"}, {L"Automatic", "auto"}, {L"Software", "software"},
};

std::wstring read_setting(const wchar_t* name, const wchar_t* fallback) {
    wchar_t text[512]{};
    DWORD bytes = sizeof text;
    if (RegGetValueW(HKEY_CURRENT_USER, profile_key, name, RRF_RT_REG_SZ, nullptr, text, &bytes) != ERROR_SUCCESS) {
        return fallback;
    }
    return text;
}

bool save_settings(const std::wstring& host, const std::wstring& port, const std::wstring& user,
                   int decoder, bool observe) {
    HKEY key;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, profile_key, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const std::pair<const wchar_t*, std::wstring> settings[] = {
        {L"Host", host}, {L"Port", port}, {L"Username", user},
        {L"Decoder", decoders[decoder].label}, {L"ViewOnly", observe ? L"1" : L"0"},
    };
    bool saved = true;
    for (const auto& [name, value] : settings) {
        DWORD bytes = DWORD((value.size() + 1) * sizeof(wchar_t));
        saved &= RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()), bytes) == ERROR_SUCCESS;
    }
    RegCloseKey(key);
    return saved;
}

std::wstring field(HWND dialog, int id) {
    wchar_t text[256]{};
    GetDlgItemTextW(dialog, id, text, int(std::size(text)));
    std::wstring value(text);
    SecureZeroMemory(text, sizeof text);
    return value;
}

std::string utf8(const std::wstring& text) {
    int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr);
    std::string result(length, '\0');
    if (length) {
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), int(text.size()), result.data(), length, nullptr, nullptr);
    }
    return result;
}

std::wstring credential_identity(const std::wstring& host, const std::wstring& port, const std::wstring& user) {
    return host + L"\n" + port + L"\n" + user;
}

bool read_password(const std::wstring& identity, std::wstring* password) {
    PCREDENTIALW credential;
    if (!CredReadW(credential_target, CRED_TYPE_GENERIC, 0, &credential)) {
        return false;
    }
    bool matches = credential->UserName && identity == credential->UserName && credential->CredentialBlobSize &&
                   credential->CredentialBlobSize % sizeof(wchar_t) == 0;
    if (matches && password) {
        password->assign(reinterpret_cast<const wchar_t*>(credential->CredentialBlob),
                         credential->CredentialBlobSize / sizeof(wchar_t));
    }
    if (credential->CredentialBlobSize) {
        SecureZeroMemory(credential->CredentialBlob, credential->CredentialBlobSize);
    }
    CredFree(credential);
    return matches;
}

bool save_password(const std::wstring& identity, std::wstring& password, bool remember) {
    if (!remember) {
        return CredDeleteW(credential_target, CRED_TYPE_GENERIC, 0) || GetLastError() == ERROR_NOT_FOUND;
    }
    CREDENTIALW credential{};
    credential.Type = CRED_TYPE_GENERIC;
    credential.TargetName = const_cast<LPWSTR>(credential_target);
    // Bind this single saved password to the exact address, port, and account.
    credential.UserName = const_cast<LPWSTR>(identity.c_str());
    credential.CredentialBlobSize = DWORD(password.size() * sizeof(wchar_t));
    credential.CredentialBlob = reinterpret_cast<LPBYTE>(password.data());
    credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
    return CredWriteW(&credential, 0);
}

void refresh_password_hint(HWND dialog) {
    const auto identity = credential_identity(field(dialog, IDC_MAC_HOST), field(dialog, IDC_MAC_PORT), field(dialog, IDC_MAC_USER));
    SetDlgItemTextW(dialog, IDC_PASSWORD_HINT,
                    read_password(identity, nullptr) ? L"Leave blank to use the saved password." : L"");
}

INT_PTR CALLBACK connect_dialog(HWND dialog, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtrW(dialog, DWLP_USER, lp);
        for (int id : {IDC_MAC_HOST, IDC_MAC_USER, IDC_MAC_PASSWORD}) {
            SendDlgItemMessageW(dialog, id, EM_SETLIMITTEXT, id == IDC_MAC_HOST ? 255 : 63, 0);
        }
        SendDlgItemMessageW(dialog, IDC_MAC_PORT, EM_SETLIMITTEXT, 5, 0);
        SetDlgItemTextW(dialog, IDC_MAC_HOST, read_setting(L"Host", L"").c_str());
        SetDlgItemTextW(dialog, IDC_MAC_PORT, read_setting(L"Port", L"5900").c_str());
        SetDlgItemTextW(dialog, IDC_MAC_USER, read_setting(L"Username", L"").c_str());
        CheckDlgButton(dialog, IDC_VIEW_ONLY, read_setting(L"ViewOnly", L"0") == L"1" ? BST_CHECKED : BST_UNCHECKED);
        auto selected = read_setting(L"Decoder", L"");
        int decoder = 0;
        for (int i = 0; i < int(std::size(decoders)); ++i) {
            SendDlgItemMessageW(dialog, IDC_DECODER, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(decoders[i].label));
            if (selected == decoders[i].label) {
                decoder = i;
            }
        }
        SendDlgItemMessageW(dialog, IDC_DECODER, CB_SETCURSEL, decoder, 0);
        const auto identity = credential_identity(field(dialog, IDC_MAC_HOST), field(dialog, IDC_MAC_PORT), field(dialog, IDC_MAC_USER));
        CheckDlgButton(dialog, IDC_REMEMBER_PASSWORD, read_password(identity, nullptr) ? BST_CHECKED : BST_UNCHECKED);
        refresh_password_hint(dialog);
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        SetDlgItemTextW(dialog, IDC_MAC_PASSWORD, L"");
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    }
    if (msg != WM_COMMAND) {
        return FALSE;
    }
    int id = LOWORD(wp);
    if (HIWORD(wp) == EN_CHANGE && (id == IDC_MAC_HOST || id == IDC_MAC_PORT || id == IDC_MAC_USER)) {
        refresh_password_hint(dialog);
        return TRUE;
    }
    if (id != IDOK) {
        return FALSE;
    }

    auto host = field(dialog, IDC_MAC_HOST);
    const auto first = host.find_first_not_of(L" \t");
    host = first == std::wstring::npos ? L"" : host.substr(first, host.find_last_not_of(L" \t") - first + 1);
    const auto port = field(dialog, IDC_MAC_PORT);
    const auto user = field(dialog, IDC_MAC_USER);
    unsigned long portNumber = std::wcstoul(port.c_str(), nullptr, 10);
    auto hostUtf8 = utf8(host);
    auto userUtf8 = utf8(user);
    if (hostUtf8.empty() || userUtf8.empty() || userUtf8.size() > 63 ||
        port.find_first_not_of(L"0123456789") != std::wstring::npos || portNumber < 1 || portNumber > 65535) {
        MessageBoxW(dialog, L"Enter a Mac address, a valid username, and a port between 1 and 65535.",
                    L"Screen Sharing", MB_OK | MB_ICONWARNING);
        return TRUE;
    }
    auto password = field(dialog, IDC_MAC_PASSWORD);
    const auto canonicalPort = std::to_wstring(portNumber);
    const auto identity = credential_identity(host, canonicalPort, user);
    if (password.empty()) {
        read_password(identity, &password);
    }
    auto passwordUtf8 = utf8(password);
    if (passwordUtf8.empty() || passwordUtf8.size() > 63) {
        SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
        SecureZeroMemory(passwordUtf8.data(), passwordUtf8.size());
        MessageBoxW(dialog, L"Enter your Mac password (up to 63 UTF-8 bytes).", L"Screen Sharing", MB_OK | MB_ICONWARNING);
        SetFocus(GetDlgItem(dialog, IDC_MAC_PASSWORD));
        return TRUE;
    }
    int decoder = int(SendDlgItemMessageW(dialog, IDC_DECODER, CB_GETCURSEL, 0, 0));
    decoder = std::clamp(decoder, 0, int(std::size(decoders)) - 1);
    bool observe = IsDlgButtonChecked(dialog, IDC_VIEW_ONLY) == BST_CHECKED;
    bool remember = IsDlgButtonChecked(dialog, IDC_REMEMBER_PASSWORD) == BST_CHECKED;
    bool saved = save_settings(host, canonicalPort, user, decoder, observe);
    bool passwordSaved = save_password(identity, password, remember);
    SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));
    SetDlgItemTextW(dialog, IDC_MAC_PASSWORD, L"");
    if (!saved || !passwordSaved) {
        MessageBoxW(dialog, L"Some connection settings could not be saved. You can still connect.",
                    L"Screen Sharing", MB_OK | MB_ICONWARNING);
    }
    auto& connection = *reinterpret_cast<ConnectionSettings*>(GetWindowLongPtrW(dialog, DWLP_USER));
    connection = {std::move(hostUtf8), std::move(userUtf8), std::move(passwordUtf8), decoders[decoder].value,
                  uint16_t(portNumber), observe};
    EndDialog(dialog, IDOK);
    return TRUE;
}

enum { video_id = 2000, status_id, fit_id, actual_id, fullscreen_id, disconnect_id };

struct ToolbarButton {
    int id;
    const wchar_t* label;
    int width;
};

constexpr ToolbarButton buttons[] = {
    {fit_id, L"Fit", 54}, {actual_id, L"Actual Size", 90},
    {fullscreen_id, L"Full Screen", 96}, {disconnect_id, L"Disconnect", 94},
};

void update_font(HWND window) {
    HWND status = GetDlgItem(window, status_id);
    HFONT previous = reinterpret_cast<HFONT>(SendMessageW(status, WM_GETFONT, 0, 0));
    HFONT font = CreateFontW(-MulDiv(13, GetDpiForWindow(window), 96), 0, 0, 0, FW_NORMAL,
                             FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    if (font) {
        SendMessageW(status, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        for (const auto& button : buttons) {
            SendDlgItemMessageW(window, button.id, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        }
        DeleteObject(previous);
    }
}

void layout_viewer(HWND window) {
    RECT client{};
    GetClientRect(window, &client);
    const auto px = [dpi = GetDpiForWindow(window)](int size) { return MulDiv(size, dpi, 96); };
    const int toolbar = px(48);
    int right = client.right - px(12);
    for (auto it = std::rbegin(buttons); it != std::rend(buttons); ++it) {
        int width = px(it->width);
        MoveWindow(GetDlgItem(window, it->id), right - width, px(9), width, px(30), TRUE);
        right -= width + px(5);
    }
    MoveWindow(GetDlgItem(window, status_id), px(14), px(16), std::max(0, right - px(24)), px(20), TRUE);
    MoveWindow(GetDlgItem(window, video_id), 0, toolbar, client.right, std::max(0L, client.bottom - toolbar), TRUE);
}

void draw_toolbar_button(HWND window, const DRAWITEMSTRUCT& item) {
    const bool actual = GetWindowLongPtrW(window, GWLP_USERDATA) != 0;
    const bool fullscreen = !(GetWindowLongW(window, GWL_STYLE) & WS_OVERLAPPEDWINDOW);
    const bool selected = (item.CtlID == fit_id && !actual) || (item.CtlID == actual_id && actual);
    int dc = SaveDC(item.hDC);
    FillRect(item.hDC, &item.rcItem, GetSysColorBrush(COLOR_BTNFACE));
    SelectObject(item.hDC, GetStockObject(DC_BRUSH));
    SelectObject(item.hDC, GetStockObject(DC_PEN));
    bool active = selected || (item.itemState & ODS_SELECTED);
    SetDCBrushColor(item.hDC, GetSysColor(active ? COLOR_HIGHLIGHT : COLOR_WINDOW));
    SetDCPenColor(item.hDC, GetSysColor(active ? COLOR_HIGHLIGHT : COLOR_3DSHADOW));
    RECT rect = item.rcItem;
    const int radius = MulDiv(10, GetDpiForWindow(window), 96);
    RoundRect(item.hDC, rect.left, rect.top, rect.right, rect.bottom, radius, radius);
    wchar_t text[32]{};
    GetWindowTextW(item.hwndItem, text, int(std::size(text)));
    HFONT font = reinterpret_cast<HFONT>(SendMessageW(item.hwndItem, WM_GETFONT, 0, 0));
    if (font) {
        SelectObject(item.hDC, font);
    }
    SetBkMode(item.hDC, TRANSPARENT);
    SetTextColor(item.hDC, GetSysColor(active ? COLOR_HIGHLIGHTTEXT : COLOR_BTNTEXT));
    DrawTextW(item.hDC, item.CtlID == fullscreen_id && fullscreen ? L"Exit Full Screen" : text, -1, &rect,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (item.itemState & ODS_FOCUS) {
        InflateRect(&rect, -3, -3);
        DrawFocusRect(item.hDC, &rect);
    }
    RestoreDC(item.hDC, dc);
}

LRESULT CALLBACK viewer_frame(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto& info = *reinterpret_cast<CREATESTRUCTW*>(lp);
        auto child = [&](const wchar_t* type, const wchar_t* text, DWORD style, int id) {
            return CreateWindowExW(0, type, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0,
                                   window, reinterpret_cast<HMENU>(INT_PTR(id)), info.hInstance, nullptr);
        };
        if (!child(static_cast<const wchar_t*>(info.lpCreateParams), L"", 0, video_id) ||
            !child(L"STATIC", L"Connecting…", SS_ENDELLIPSIS, status_id)) {
            return -1;
        }
        for (const auto& button : buttons) {
            if (!child(L"BUTTON", button.label, BS_OWNERDRAW | WS_TABSTOP, button.id)) {
                return -1;
            }
        }
        update_font(window);
        return 0;
    }
    case WM_SIZE:
        if (wp != SIZE_MINIMIZED) {
            layout_viewer(window);
        }
        return 0;
    case WM_DPICHANGED: {
        auto rect = *reinterpret_cast<const RECT*>(lp);
        if (!(GetWindowLongW(window, GWL_STYLE) & WS_OVERLAPPEDWINDOW)) {
            MONITORINFO monitor{sizeof(MONITORINFO)};
            if (GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST), &monitor)) {
                rect = monitor.rcMonitor;
            }
        }
        update_font(window);
        SetWindowPos(window, nullptr, rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        layout_viewer(window);
        return 0;
    }
    case WM_GETMINMAXINFO: {
        auto& info = *reinterpret_cast<MINMAXINFO*>(lp);
        UINT dpi = GetDpiForWindow(window);
        info.ptMinTrackSize = {MulDiv(540, dpi, 96), MulDiv(290, dpi, 96)};
        return 0;
    }
    case WM_SETFOCUS:
        SetFocus(GetDlgItem(window, video_id));
        return 0;
    case WM_DRAWITEM:
        draw_toolbar_button(window, *reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_COMMAND: {
        int id = LOWORD(wp);
        HWND video = GetDlgItem(window, video_id);
        if (id == fit_id || id == actual_id) {
            SetWindowLongPtrW(window, GWLP_USERDATA, id == actual_id);
            SendMessageW(video, WM_VIEWER_ACTUAL_SIZE, id == actual_id, 0);
            InvalidateRect(GetDlgItem(window, fit_id), nullptr, FALSE);
            InvalidateRect(GetDlgItem(window, actual_id), nullptr, FALSE);
        } else if (id == fullscreen_id) {
            toggle_fullscreen(window);
        } else if (id == disconnect_id) {
            DestroyWindow(window);
            return 0;
        } else {
            break;
        }
        SetFocus(video);
        return 0;
    }
    case WM_STYLECHANGED:
        if (static_cast<INT_PTR>(wp) == GWL_STYLE) {
            InvalidateRect(GetDlgItem(window, fullscreen_id), nullptr, FALSE);
        }
        break;
    case WM_DESTROY:
        DeleteObject(reinterpret_cast<HFONT>(SendDlgItemMessageW(window, status_id, WM_GETFONT, 0, 0)));
        return 0;
    }
    return DefWindowProcW(window, msg, wp, lp);
}

} // namespace

INT_PTR prompt_connection(HINSTANCE instance, ConnectionSettings& connection) {
    return DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_CONNECT), nullptr, connect_dialog,
                           reinterpret_cast<LPARAM>(&connection));
}

HWND create_viewer_frame(HINSTANCE instance, HICON icon, HICON smallIcon,
                         const wchar_t* videoClass, HWND& video) {
    WNDCLASSEXW kind{};
    kind.cbSize = sizeof kind;
    kind.lpfnWndProc = viewer_frame;
    kind.hInstance = instance;
    kind.hIcon = icon;
    kind.hIconSm = smallIcon;
    kind.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    kind.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    kind.lpszClassName = L"ScreenShareViewer";
    if (!RegisterClassExW(&kind)) {
        return nullptr;
    }
    HWND frame = CreateWindowExW(0, kind.lpszClassName, L"Screen Sharing", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                                 CW_USEDEFAULT, CW_USEDEFAULT, 1280, 848, nullptr, nullptr, instance,
                                 const_cast<wchar_t*>(videoClass));
    if (frame) {
        video = GetDlgItem(frame, video_id);
        layout_viewer(frame);
    }
    return frame;
}

void set_viewer_status(HWND video, const wchar_t* status) {
    HWND frame = GetAncestor(video, GA_ROOT);
    std::wstring title = frame == video ? L"HP Screen Sharing" : L"Screen Sharing";
    title += L" — ";
    title += status;
    SetWindowTextW(frame, title.c_str());
    if (frame != video) {
        SetDlgItemTextW(frame, status_id, status);
    }
}
