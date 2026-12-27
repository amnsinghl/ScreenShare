#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objidl.h>
#include <gdiplus.h>
#include <wincred.h>
#include <algorithm>
#include <cwchar>
#include <initializer_list>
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
                    read_password(identity, nullptr) ? L"Saved password available" : L"");
}

struct ConnectionView {
    ConnectionSettings& connection;
    bool editing = true;
    bool advanced = false;
    bool hasMac = false;
    bool hasPassword = false;
    HFONT heading = nullptr;
    HFONT cardTitle = nullptr;
    HFONT button = nullptr;

    ~ConnectionView() {
        DeleteObject(heading);
        DeleteObject(cardTitle);
        DeleteObject(button);
    }
};

constexpr COLORREF ink = RGB(24, 35, 53);
constexpr COLORREF muted = RGB(79, 94, 116);
constexpr COLORREF blue = RGB(22, 99, 211);

RECT dialog_rect(HWND dialog, int x, int y, int width, int height) {
    RECT rect{x, y, x + width, y + height};
    MapDialogRect(dialog, &rect);
    return rect;
}

void move_dialog_item(HWND dialog, int id, int x, int y, int w, int h) {
    RECT rect = dialog_rect(dialog, x, y, w, h);
    MoveWindow(GetDlgItem(dialog, id), rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top, FALSE);
}

void resize_dialog(HWND dialog, int height) {
    RECT desired = dialog_rect(dialog, 0, 0, 320, height);
    AdjustWindowRectExForDpi(&desired, DWORD(GetWindowLongW(dialog, GWL_STYLE)), FALSE,
                             DWORD(GetWindowLongW(dialog, GWL_EXSTYLE)), GetDpiForWindow(dialog));
    RECT bounds{};
    GetWindowRect(dialog, &bounds);
    MONITORINFO monitor{sizeof(MONITORINFO)};
    GetMonitorInfoW(MonitorFromWindow(dialog, MONITOR_DEFAULTTONEAREST), &monitor);
    int pixels = desired.bottom - desired.top;
    int y = std::max(monitor.rcWork.top, std::min(bounds.top, monitor.rcWork.bottom - pixels));
    SetWindowPos(dialog, nullptr, bounds.left, y, desired.right - desired.left, pixels, SWP_NOZORDER | SWP_NOACTIVATE);
}

void load_profile(HWND dialog, ConnectionView& view) {
    auto host = read_setting(L"Host", L"");
    auto user = read_setting(L"Username", L"");
    auto port = read_setting(L"Port", L"5900");
    SetDlgItemTextW(dialog, IDC_MAC_HOST, host.c_str());
    SetDlgItemTextW(dialog, IDC_MAC_PORT, port.c_str());
    SetDlgItemTextW(dialog, IDC_MAC_USER, user.c_str());
    SetDlgItemTextW(dialog, IDC_MAC_PASSWORD, L"");
    SetDlgItemTextW(dialog, IDC_SAVED_ADDRESS, (user + L"  ·  " + host).c_str());
    view.hasMac = !host.empty() && !user.empty();
    view.hasPassword = read_password(credential_identity(host, port, user), nullptr);
    CheckDlgButton(dialog, IDC_REMEMBER_PASSWORD, view.hasPassword ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(dialog, IDC_VIEW_ONLY, read_setting(L"ViewOnly", L"0") == L"1" ? BST_CHECKED : BST_UNCHECKED);
    const auto selected = read_setting(L"Decoder", L"");
    int decoder = 0;
    for (int i = 0; i < int(std::size(decoders)); ++i) {
        if (selected == decoders[i].label) {
            decoder = i;
        }
    }
    SendDlgItemMessageW(dialog, IDC_DECODER, CB_SETCURSEL, decoder, 0);
}

void layout_connection(HWND dialog, const ConnectionView& view) {
    const bool password = view.editing || !view.hasPassword;
    const bool advanced = view.editing && view.advanced;
    const auto show = [dialog](int id, bool visible) { ShowWindow(GetDlgItem(dialog, id), visible ? SW_SHOWNA : SW_HIDE); };
    for (int id : {IDC_HOST_LABEL, IDC_MAC_HOST, IDC_USER_LABEL, IDC_MAC_USER, IDC_ADVANCED, IDC_PASSWORD_HINT}) {
        show(id, view.editing);
    }
    for (int id : {IDC_PORT_LABEL, IDC_MAC_PORT, IDC_DECODER_LABEL, IDC_DECODER, IDC_VIEW_ONLY}) {
        show(id, advanced);
    }
    for (int id : {IDC_PASSWORD_LABEL, IDC_MAC_PASSWORD, IDC_REMEMBER_PASSWORD}) {
        show(id, password);
    }
    for (int id : {IDC_EDIT_CONNECTION, IDC_SAVED_NAME, IDC_SAVED_ADDRESS}) {
        show(id, !view.editing);
    }
    show(IDC_BACK_TO_MAC, view.editing && view.hasMac);

    SetDlgItemTextW(dialog, IDC_HEADING, view.editing ? L"Connect to a Mac" : L"Screen Sharing");
    SetDlgItemTextW(dialog, IDC_SUBHEADING, view.editing ? L"See and control your Mac from this PC." : L"Pick up where you left off.");
    SetDlgItemTextW(dialog, IDC_ADVANCED, advanced ? L"Hide advanced" : L"Advanced  ›");
    const int footer = view.editing ? (advanced ? 250 : 199) : (password ? 193 : 123);
    move_dialog_item(dialog, IDOK, 208, footer - 2, 88, 23);
    move_dialog_item(dialog, IDC_ADVANCED, 24, footer, 77, 20);
    move_dialog_item(dialog, IDC_BACK_TO_MAC, 104, footer, 54, 20);
    move_dialog_item(dialog, IDC_EDIT_CONNECTION, 24, footer, 95, 20);
    move_dialog_item(dialog, IDC_PASSWORD_LABEL, 36, view.editing ? 142 : 129, 245, 11);
    move_dialog_item(dialog, IDC_MAC_PASSWORD, 42, view.editing ? 158 : 145, 236, 12);
    move_dialog_item(dialog, IDC_REMEMBER_PASSWORD, 36, view.editing ? 177 : 164, 247, 13);
    resize_dialog(dialog, footer + 31);
    RedrawWindow(dialog, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void set_connection_fonts(HWND dialog, ConnectionView& view) {
    auto font = [dpi = GetDpiForWindow(dialog)](int size, int weight) {
        return CreateFontW(-MulDiv(size, dpi, 96), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    };
    auto replace = [dialog](HFONT& previous, HFONT next, std::initializer_list<int> items) {
        if (next) {
            for (int id : items) {
                SendDlgItemMessageW(dialog, id, WM_SETFONT, reinterpret_cast<WPARAM>(next), TRUE);
            }
            DeleteObject(previous);
            previous = next;
        }
    };
    replace(view.heading, font(25, FW_SEMIBOLD), {IDC_HEADING});
    replace(view.cardTitle, font(17, FW_SEMIBOLD), {IDC_SAVED_NAME});
    replace(view.button, font(13, FW_SEMIBOLD), {IDOK, IDC_ADVANCED, IDC_BACK_TO_MAC, IDC_EDIT_CONNECTION});
}

void rounded_rect(Gdiplus::Graphics& graphics, RECT rect, int radius, COLORREF fill, COLORREF border) {
    using namespace Gdiplus;
    const int d = radius * 2;
    GraphicsPath path;
    path.AddArc(rect.left, rect.top, d, d, 180, 90);
    path.AddArc(rect.right - d, rect.top, d, d, 270, 90);
    path.AddArc(rect.right - d, rect.bottom - d, d, d, 0, 90);
    path.AddArc(rect.left, rect.bottom - d, d, d, 90, 90);
    path.CloseFigure();
    SolidBrush brush(Color(GetRValue(fill), GetGValue(fill), GetBValue(fill)));
    Pen pen(Color(GetRValue(border), GetGValue(border), GetBValue(border)));
    graphics.FillPath(&brush, &path);
    graphics.DrawPath(&pen, &path);
}

void paint_connection(HWND dialog, const ConnectionView& view, HDC dc) {
    using namespace Gdiplus;
    RECT client{};
    GetClientRect(dialog, &client);
    Graphics graphics(dc);
    graphics.SetSmoothingMode(SmoothingModeAntiAlias);
    LinearGradientBrush backdrop(Rect(0, 0, client.right, client.bottom), Color(233, 241, 253),
                                 Color(248, 250, 254), LinearGradientModeVertical);
    graphics.FillRectangle(&backdrop, 0, 0, client.right, client.bottom);
    const auto px = [dpi = GetDpiForWindow(dialog)](int n) { return MulDiv(n, dpi, 96); };
    const auto card = [&](int y, int h) {
        rounded_rect(graphics, dialog_rect(dialog, 24, y, 272, h), px(17), RGB(255, 255, 255), RGB(212, 224, 241));
    };
    const auto input = [&](int id, int x, int y, int w) {
        bool active = GetFocus() == GetDlgItem(dialog, id);
        rounded_rect(graphics, dialog_rect(dialog, x, y, w, 22), px(8), RGB(255, 255, 255),
                     active ? blue : RGB(179, 195, 218));
    };
    const auto badge = [&](int x, int y, int size) {
        rounded_rect(graphics, dialog_rect(dialog, x, y, size, size), px(10), RGB(214, 231, 253), RGB(213, 229, 251));
        RECT screen = dialog_rect(dialog, x + size / 4, y + size / 4, size / 2, size / 3);
        rounded_rect(graphics, screen, px(3), RGB(241, 247, 255), blue);
        int center = (screen.left + screen.right) / 2;
        Pen pen(Color(22, 99, 211), float(px(2)));
        graphics.DrawLine(&pen, center, screen.bottom, center, screen.bottom + px(5));
        graphics.DrawLine(&pen, center - px(5), screen.bottom + px(5), center + px(5), screen.bottom + px(5));
    };
    badge(24, 17, 32);
    if (view.editing) {
        card(62, view.advanced ? 180 : 132);
        input(IDC_MAC_HOST, 36, 81, 248);
        input(IDC_MAC_USER, 36, 117, 248);
        input(IDC_MAC_PASSWORD, 36, 153, 248);
        if (view.advanced) {
            input(IDC_MAC_PORT, 36, 219, 59);
        }
    } else {
        card(62, 53);
        badge(36, 73, 29);
        if (!view.hasPassword) {
            card(122, 62);
            input(IDC_MAC_PASSWORD, 36, 140, 248);
        }
    }
}

void paint_connection_button(HWND dialog, const DRAWITEMSTRUCT& item) {
    const bool primary = item.CtlID == IDOK;
    const bool pressed = (item.itemState & ODS_SELECTED) != 0;
    const auto fill = primary ? (pressed ? RGB(13, 75, 177) : blue) :
                               (pressed ? RGB(216, 231, 251) : RGB(237, 244, 254));
    RECT rect = item.rcItem;
    Gdiplus::Graphics graphics(item.hDC);
    graphics.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    const int radius = MulDiv(9, GetDpiForWindow(dialog), 96);
    InflateRect(&rect, -1, -1);
    rounded_rect(graphics, rect, radius, fill, fill);
    int previous = SaveDC(item.hDC);
    HFONT font = reinterpret_cast<HFONT>(SendMessageW(item.hwndItem, WM_GETFONT, 0, 0));
    if (font) {
        SelectObject(item.hDC, font);
    }
    wchar_t label[32]{};
    GetWindowTextW(item.hwndItem, label, int(std::size(label)));
    SetBkMode(item.hDC, TRANSPARENT);
    SetTextColor(item.hDC, primary ? RGB(255, 255, 255) : blue);
    DrawTextW(item.hDC, label, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (item.itemState & ODS_FOCUS) {
        InflateRect(&rect, -4, -4);
        DrawFocusRect(item.hDC, &rect);
    }
    RestoreDC(item.hDC, previous);
}

INT_PTR CALLBACK connect_dialog(HWND dialog, UINT msg, WPARAM wp, LPARAM lp) {
    constexpr UINT update_fonts = WM_APP + 8;
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtrW(dialog, DWLP_USER, lp);
        auto& view = *reinterpret_cast<ConnectionView*>(lp);
        auto instance = reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(dialog, GWLP_HINSTANCE));
        SendMessageW(dialog, WM_SETICON, ICON_SMALL,
                     reinterpret_cast<LPARAM>(LoadIconW(instance, MAKEINTRESOURCEW(IDI_APP_ICON))));
        for (int id : {IDC_MAC_HOST, IDC_MAC_USER, IDC_MAC_PASSWORD}) {
            SendDlgItemMessageW(dialog, id, EM_SETLIMITTEXT, id == IDC_MAC_HOST ? 255 : 63, 0);
        }
        SendDlgItemMessageW(dialog, IDC_MAC_PORT, EM_SETLIMITTEXT, 5, 0);
        for (const auto& decoder : decoders) {
            SendDlgItemMessageW(dialog, IDC_DECODER, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(decoder.label));
        }
        SendDlgItemMessageW(dialog, IDC_MAC_HOST, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"name.local or IP address"));
        SendDlgItemMessageW(dialog, IDC_MAC_USER, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"Your Mac account name"));
        load_profile(dialog, view);
        view.editing = !view.hasMac;
        set_connection_fonts(dialog, view);
        refresh_password_hint(dialog);
        layout_connection(dialog, view);
        SendMessageW(dialog, DM_SETDEFID, IDOK, 0);
        SetFocus(GetDlgItem(dialog, view.editing ? IDC_MAC_HOST : (view.hasPassword ? IDOK : IDC_MAC_PASSWORD)));
        return FALSE;
    }
    auto* view = reinterpret_cast<ConnectionView*>(GetWindowLongPtrW(dialog, DWLP_USER));
    if (!view) {
        return FALSE;
    }
    if (msg == WM_DPICHANGED) {
        PostMessageW(dialog, update_fonts, 0, 0);
    } else if (msg == update_fonts) {
        set_connection_fonts(dialog, *view);
        layout_connection(dialog, *view);
        return TRUE;
    } else if (msg == WM_ERASEBKGND) {
        return TRUE;
    } else if (msg == WM_PAINT) {
        PAINTSTRUCT paint{};
        BeginPaint(dialog, &paint);
        paint_connection(dialog, *view, paint.hdc);
        EndPaint(dialog, &paint);
        return TRUE;
    } else if (msg == WM_DRAWITEM) {
        paint_connection_button(dialog, *reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    } else if (msg == WM_CTLCOLORSTATIC || msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORBTN) {
        auto dc = reinterpret_cast<HDC>(wp);
        int id = GetDlgCtrlID(reinterpret_cast<HWND>(lp));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, id == IDC_SUBHEADING || id == IDC_PASSWORD_HINT || id == IDC_SAVED_ADDRESS ? muted : ink);
        if (msg == WM_CTLCOLOREDIT) {
            SetBkColor(dc, RGB(255, 255, 255));
            return reinterpret_cast<INT_PTR>(GetStockObject(WHITE_BRUSH));
        }
        return reinterpret_cast<INT_PTR>(GetStockObject(NULL_BRUSH));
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
    if (id == IDC_ADVANCED || id == IDC_EDIT_CONNECTION || id == IDC_BACK_TO_MAC) {
        if (id == IDC_ADVANCED) {
            view->advanced = !view->advanced;
        } else {
            view->editing = id == IDC_EDIT_CONNECTION;
            view->advanced = false;
            if (!view->editing) {
                load_profile(dialog, *view);
            }
        }
        layout_connection(dialog, *view);
        if (id != IDC_ADVANCED) {
            SetFocus(GetDlgItem(dialog, view->editing ? IDC_MAC_HOST : (view->hasPassword ? IDOK : IDC_MAC_PASSWORD)));
        }
        return TRUE;
    }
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
        if (!view->editing && view->hasPassword) {
            view->hasPassword = false;
            CheckDlgButton(dialog, IDC_REMEMBER_PASSWORD, BST_UNCHECKED);
            layout_connection(dialog, *view);
        }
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
    view->connection = {std::move(hostUtf8), std::move(userUtf8), std::move(passwordUtf8), decoders[decoder].value,
                        uint16_t(portNumber), observe};
    EndDialog(dialog, IDOK);
    return TRUE;
}

enum { video_id = 2000, status_id, fit_id, actual_id, fullscreen_id, disconnect_id, toolbar_id };
constexpr UINT_PTR toolbar_timer = 1;
constexpr COLORREF toolbar_color = RGB(242, 246, 252);

bool is_fullscreen(HWND window) {
    return !(GetWindowLongW(window, GWL_STYLE) & WS_OVERLAPPEDWINDOW);
}

int toolbar_height(HWND window) {
    return MulDiv(50, GetDpiForWindow(window), 96);
}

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
    const int toolbar = toolbar_height(window);
    const int top = is_fullscreen(window) ? 0 : toolbar;
    SetWindowPos(GetDlgItem(window, video_id), HWND_BOTTOM, 0, top, client.right,
                 std::max(0L, client.bottom - top), SWP_NOACTIVATE);
    SetWindowPos(GetDlgItem(window, toolbar_id), HWND_TOP, 0, 0, client.right, toolbar, SWP_NOACTIVATE);
    int right = client.right - px(14);
    for (auto it = std::rbegin(buttons); it != std::rend(buttons); ++it) {
        int width = px(it->width);
        SetWindowPos(GetDlgItem(window, it->id), HWND_TOP, right - width, px(9), width, px(31), SWP_NOACTIVATE);
        right -= width + px(6);
    }
    SetWindowPos(GetDlgItem(window, status_id), HWND_TOP, px(16), px(16), std::max(0, right - px(26)), px(20), SWP_NOACTIVATE);
}

void show_toolbar(HWND window, bool show) {
    HWND background = GetDlgItem(window, toolbar_id);
    if (!background || bool(GetWindowLongW(background, GWL_STYLE) & WS_VISIBLE) == show) {
        return;
    }
    int state = show ? SW_SHOWNA : SW_HIDE;
    ShowWindow(background, state);
    ShowWindow(GetDlgItem(window, status_id), state);
    for (const auto& button : buttons) {
        ShowWindow(GetDlgItem(window, button.id), state);
    }
}

void draw_toolbar_button(HWND window, const DRAWITEMSTRUCT& item) {
    const bool actual = GetWindowLongPtrW(window, GWLP_USERDATA) != 0;
    const bool selected = (item.CtlID == fit_id && !actual) || (item.CtlID == actual_id && actual);
    int dc = SaveDC(item.hDC);
    auto background = static_cast<HBRUSH>(GetStockObject(DC_BRUSH));
    SetDCBrushColor(item.hDC, toolbar_color);
    FillRect(item.hDC, &item.rcItem, background);
    if (item.CtlID == toolbar_id) {
        RECT border = item.rcItem;
        border.top = border.bottom - 1;
        SetDCBrushColor(item.hDC, RGB(202, 218, 238));
        FillRect(item.hDC, &border, background);
        RestoreDC(item.hDC, dc);
        return;
    }
    SelectObject(item.hDC, GetStockObject(DC_BRUSH));
    SelectObject(item.hDC, GetStockObject(DC_PEN));
    bool active = selected || (item.itemState & ODS_SELECTED);
    SetDCBrushColor(item.hDC, active ? RGB(218, 234, 255) : RGB(255, 255, 255));
    SetDCPenColor(item.hDC, active ? RGB(153, 189, 236) : RGB(213, 225, 241));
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
    SetTextColor(item.hDC, active ? blue : ink);
    DrawTextW(item.hDC, text, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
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
        if (!child(static_cast<const wchar_t*>(info.lpCreateParams), L"", WS_CLIPSIBLINGS, video_id) ||
            !child(L"STATIC", L"", SS_OWNERDRAW | WS_CLIPSIBLINGS, toolbar_id) ||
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
        if (is_fullscreen(window)) {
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
    case WM_CTLCOLORSTATIC: {
        auto dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, ink);
        SetBkColor(dc, toolbar_color);
        SetDCBrushColor(dc, toolbar_color);
        return reinterpret_cast<LRESULT>(GetStockObject(DC_BRUSH));
    }
    case WM_DRAWITEM:
        draw_toolbar_button(window, *reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_TIMER:
        if (wp == toolbar_timer) {
            POINT pointer{};
            RECT bounds{};
            GetClientRect(window, &bounds);
            bool nearTop = GetForegroundWindow() == window && GetCursorPos(&pointer) &&
                           ScreenToClient(window, &pointer) && pointer.x >= 0 && pointer.x < bounds.right &&
                           pointer.y >= 0 && pointer.y < toolbar_height(window);
            show_toolbar(window, nearTop);
            return 0;
        }
        break;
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
            bool fullscreen = is_fullscreen(window);
            SetDlgItemTextW(window, fullscreen_id, fullscreen ? L"Exit Full Screen" : L"Full Screen");
            if (fullscreen) {
                SetTimer(window, toolbar_timer, 100, nullptr);
            } else {
                KillTimer(window, toolbar_timer);
                show_toolbar(window, true);
            }
            layout_viewer(window);
        }
        break;
    case WM_DESTROY:
        KillTimer(window, toolbar_timer);
        DeleteObject(reinterpret_cast<HFONT>(SendDlgItemMessageW(window, status_id, WM_GETFONT, 0, 0)));
        return 0;
    }
    return DefWindowProcW(window, msg, wp, lp);
}

} // namespace

INT_PTR prompt_connection(HINSTANCE instance, ConnectionSettings& connection) {
    ULONG_PTR token = 0;
    Gdiplus::GdiplusStartupInput gdiplus;
    if (Gdiplus::GdiplusStartup(&token, &gdiplus, nullptr) != Gdiplus::Ok) {
        return -1;
    }
    ConnectionView view{connection};
    auto result = DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_CONNECT), nullptr, connect_dialog,
                                  reinterpret_cast<LPARAM>(&view));
    Gdiplus::GdiplusShutdown(token);
    return result;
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
