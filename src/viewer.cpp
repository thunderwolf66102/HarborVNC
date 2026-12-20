#include "ids.h"
#include "history.h"
#include "network.h"
#include "tray.h"
#include <commctrl.h>
#include <map>
#include <memory>
#include <windowsx.h>

using namespace rfb;
namespace {
HINSTANCE app;
std::unique_ptr<Session> session;
HWND desktop = nullptr;
bool viewOnly = false, ctrlCommand = false, closing = false;
std::map<unsigned, uint32_t> held;
Byte buttons = 0;
int px = 0, py = 0, wheel = 0;
WINDOWPLACEMENT placement{};

const wchar_t *method(Mode m) {
    switch (m) {
    case Mode::Mac:
        return L"Mac account";
    case Mode::Classic:
        return L"Classic VNC password";
    case Mode::SecureVNC:
        return L"UltraVNC SecureVNC";
    case Mode::Linux:
        return L"Linux / VeNCrypt";
    case Mode::X509Vnc:
        return L"VeNCrypt VNC password";
    default:
        return L"Auto";
    }
}
std::wstring field(HWND dlg, int id) {
    wchar_t text[512]{};
    GetDlgItemText(dlg, id, text, 512);
    std::wstring value = text;
    SecureZeroMemory(text, sizeof(text));
    return value;
}
std::string utf8(std::wstring text) {
    int n =
        WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0, nullptr, nullptr);
    std::string out(n, ' ');
    if (n)
        WideCharToMultiByte(CP_UTF8, 0, text.data(), int(text.size()), out.data(), n, nullptr, nullptr);
    SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t));
    return out;
}
void heading(DRAWITEMSTRUCT *item, const wchar_t *text) {
    HDC dc = item->hDC;
    RECT r = item->rcItem;
    int h = r.bottom;
    HBRUSH navy = CreateSolidBrush(RGB(19, 43, 64)), mint = CreateSolidBrush(RGB(88, 222, 198));
    FillRect(dc, &r, navy);
    RECT outer{h / 3, h * 29 / 100, h * 91 / 100, h * 67 / 100};
    FillRect(dc, &outer, mint);
    InflateRect(&outer, -h / 22, -h / 22);
    FillRect(dc, &outer, navy);
    RECT base{h * 47 / 100, h * 71 / 100, h * 77 / 100, h * 75 / 100};
    FillRect(dc, &base, mint);
    HFONT font = CreateFont(-h / 3, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0,
                            CLEARTYPE_QUALITY, 0, L"Segoe UI");
    auto old = SelectObject(dc, font);
    SetTextColor(dc, RGB(255, 255, 255));
    SetBkMode(dc, TRANSPARENT);
    r.left = h * 115 / 100;
    DrawText(dc, text, -1, &r, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    SelectObject(dc, old);
    DeleteObject(font);
    DeleteObject(mint);
    DeleteObject(navy);
}

INT_PTR CALLBACK signIn(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto login = reinterpret_cast<Login *>(GetWindowLongPtr(dlg, DWLP_USER));
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtr(dlg, DWLP_USER, lp);
        login = reinterpret_cast<Login *>(lp);
        Mode m = login->mode;
        bool account = m == Mode::Mac || m == Mode::Linux;
        SetDlgItemText(dlg, TARGET_TEXT, (session->host + L"   /   " + session->port).c_str());
        std::wstring alternatives;
        for (auto choice : login->offered) {
            if (choice == m || (choice == Mode::Linux && m == Mode::X509Vnc))
                continue;
            if (!alternatives.empty())
                alternatives += L", ";
            alternatives += method(choice);
        }
        if (!alternatives.empty())
            SetDlgItemText(dlg, OTHER_MODES, (L"Also offered by server - " + alternatives).c_str());
        else
            SetDlgItemText(dlg, OTHER_MODES, L"Credentials are used for this session only.");
        if (!account) {
            EnableWindow(GetDlgItem(dlg, USERNAME), FALSE);
            SetDlgItemText(dlg, USERNAME, L"Password only");
        }
        for (int id : {USERNAME, PASS})
            SendDlgItemMessage(dlg, id, EM_SETLIMITTEXT, 255, 0);
        if (m == Mode::SecureVNC)
            SetDlgItemText(dlg, PASS_LABEL, L"&Password / key");
        SetDlgItemText(
            dlg, STATUS_TEXT,
            m == Mode::Mac
                ? L"Use your Mac short name (whoami) and login password. Screen and input are "
                  L"unencrypted. Use a trusted LAN or VPN."
            : m == Mode::Classic ? L"Only the first 8 ASCII characters are used. Screen and input "
                                   L"traffic are unencrypted. Use a trusted LAN or VPN."
            : m == Mode::SecureVNC
                ? L"Enter the UltraVNC password or passphrase. Sign in loads the local SecureVNC "
                  L"plugin. Continue only if you trust the plugin and server."
            : m == Mode::Linux
                ? L"Sign in with your Linux account. VeNCrypt X509Plain protects this session with TLS."
                : L"Only the first 8 ASCII characters are used. VeNCrypt X509Vnc protects this "
                  L"session with TLS.");
        SetFocus(GetDlgItem(dlg, account ? USERNAME : PASS));
        return FALSE;
    }
    if (msg == WM_DRAWITEM && login) {
        heading(reinterpret_cast<DRAWITEMSTRUCT *>(lp), method(login->mode));
        return TRUE;
    }
    if (msg == WM_COMMAND && LOWORD(wp) == IDOK) {
        login->user = utf8(field(dlg, USERNAME));
        login->password = utf8(field(dlg, PASS));
        try {
            login->validate();
        } catch (const std::exception &e) {
            login->clear();
            MessageBoxA(dlg, e.what(), "HarborVNC", MB_OK | MB_ICONWARNING);
            return TRUE;
        }
        SetDlgItemText(dlg, PASS, L"");
        EndDialog(dlg, IDOK);
        return TRUE;
    }
    if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        EndDialog(dlg, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

// Aspect-fit into the client area. Use the same transform for input and paint.
RECT fit(HWND win, int w, int h) {
    RECT r;
    GetClientRect(win, &r);
    int cw = r.right, ch = r.bottom;
    double scale = std::min(double(cw) / w, double(ch) / h);
    int dw = std::max(1, int(scale * w)), dh = std::max(1, int(scale * h));
    int x = (cw - dw) / 2, y = (ch - dh) / 2;
    return {x, y, x + dw, y + dh};
}
void paint(HWND win) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(win, &ps);
    auto &screen = session->screen;
    std::lock_guard<std::mutex> guard(screen.mutex);
    auto r = fit(win, screen.width, screen.height);
    BITMAPINFO bmi{};
    auto &b = bmi.bmiHeader;
    b.biSize = sizeof(b);
    b.biWidth = screen.width;
    b.biHeight = -screen.height;
    b.biPlanes = 1;
    b.biBitCount = 32;
    b.biCompression = BI_RGB;
    SetStretchBltMode(dc, HALFTONE);
    SetBrushOrgEx(dc, 0, 0, nullptr);
    StretchDIBits(dc, r.left, r.top, r.right - r.left, r.bottom - r.top, 0, 0, screen.width,
                  screen.height, screen.pixels.data(), &bmi, DIB_RGB_COLORS, SRCCOPY);
    ExcludeClipRect(dc, r.left, r.top, r.right, r.bottom);
    FillRect(dc, &ps.rcPaint, static_cast<HBRUSH>(GetStockObject(BLACK_BRUSH)));
    EndPaint(win, &ps);
}
void fullscreen(HWND win) {
    if (placement.length) {
        tray::hide(win);
        SetWindowLongPtr(win, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
        SetWindowPlacement(win, &placement);
        placement.length = 0;
        SetWindowPos(win, nullptr, 0, 0, 0, 0,
                     SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);
    } else {
        placement.length = sizeof(placement);
        GetWindowPlacement(win, &placement);
        MONITORINFO info{};
        info.cbSize = sizeof(info);
        GetMonitorInfo(MonitorFromWindow(win, MONITOR_DEFAULTTONEAREST), &info);
        auto r = info.rcMonitor;
        SetWindowLongPtr(win, GWL_STYLE, WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN);
        SetWindowPos(win, HWND_TOP, r.left, r.top, r.right - r.left, r.bottom - r.top,
                     SWP_FRAMECHANGED);
    }
}
uint32_t keysym(unsigned vk, LPARAM flags) {
    bool ext = flags & (1 << 24);
    unsigned scan = (flags >> 16) & 255;
    switch (vk) {
    case VK_SHIFT:
        return scan == 54 ? 0xffe2 : 0xffe1;
    case VK_CONTROL:
        return ctrlCommand ? 0xffe7 : ext ? 0xffe4 : 0xffe3;
    case VK_MENU:
        return ext ? 0xffea : 0xffe9;
    case VK_LWIN:
        return 0xffeb;
    case VK_RWIN:
        return 0xffec;
    case VK_CAPITAL:
        return 0xffe5;
    case VK_RETURN:
        return ext ? 0xff8d : 0xff0d;
    case VK_TAB:
        return 0xff09;
    case VK_BACK:
        return 0xff08;
    case VK_ESCAPE:
        return 0xff1b;
    case VK_DELETE:
        return 0xffff;
    case VK_INSERT:
        return 0xff63;
    case VK_HOME:
        return 0xff50;
    case VK_END:
        return 0xff57;
    case VK_PRIOR:
        return 0xff55;
    case VK_NEXT:
        return 0xff56;
    case VK_LEFT:
        return 0xff51;
    case VK_UP:
        return 0xff52;
    case VK_RIGHT:
        return 0xff53;
    case VK_DOWN:
        return 0xff54;
    }
    if (vk >= VK_F1 && vk <= VK_F24)
        return 0xffbe + (vk - VK_F1);
    BYTE state[256]{};
    GetKeyboardState(state);
    if (!(state[VK_RMENU] & 128))
        state[VK_CONTROL] = state[VK_LCONTROL] = state[VK_RCONTROL] = state[VK_MENU] = state[VK_LMENU] =
            0;
    wchar_t chars[4];
    if (ToUnicode(vk, scan, state, chars, 4, 0) != 1 || chars[0] < 32)
        return 0;
    return chars[0] <= 255 ? chars[0] : 0x01000000u | chars[0];
}
void releaseInput() {
    for (auto &k : held)
        session->queue(key(false, k.second));
    held.clear();
    if (buttons)
        session->queue(pointer(0, px, py));
    buttons = 0;
}
void mouse(HWND win, UINT msg, WPARAM wp, LPARAM lp) {
    POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
    if (msg == WM_MOUSEWHEEL)
        ScreenToClient(win, &pt);
    auto &s = session->screen;
    {
        std::lock_guard<std::mutex> guard(s.mutex);
        auto r = fit(win, s.width, s.height);
        if (!buttons && !PtInRect(&r, pt))
            return;
        px = std::clamp(int((pt.x - r.left) * s.width / (r.right - r.left)), 0, s.width - 1);
        py = std::clamp(int((pt.y - r.top) * s.height / (r.bottom - r.top)), 0, s.height - 1);
    }
    if (msg == WM_MOUSEWHEEL) {
        wheel += GET_WHEEL_DELTA_WPARAM(wp);
        while (std::abs(wheel) >= WHEEL_DELTA) {
            session->queue(pointer(buttons | (wheel > 0 ? 8 : 16), px, py));
            session->queue(pointer(buttons, px, py));
            wheel += wheel > 0 ? -WHEEL_DELTA : WHEEL_DELTA;
        }
        return;
    }
    buttons = ((wp & MK_LBUTTON) ? 1 : 0) | ((wp & MK_MBUTTON) ? 2 : 0) | ((wp & MK_RBUTTON) ? 4 : 0);
    if (buttons)
        SetCapture(win);
    else if (GetCapture() == win)
        ReleaseCapture();
    session->queue(pointer(buttons, px, py));
}

LRESULT CALLBACK viewer(HWND win, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_COMMAND:
        if (!placement.length)
            break;
        tray::hide(win);
        switch (LOWORD(wp)) {
        case tray::Minimize:
            ShowWindow(win, SW_MINIMIZE);
            break;
        case tray::Restore:
            fullscreen(win);
            break;
        case tray::Disconnect:
            PostMessage(win, WM_CLOSE, 0, 0);
            break;
        }
        return 0;
    case WM_ACTIVATE:
        if (LOWORD(wp) == WA_INACTIVE)
            tray::hide(win);
        break;
    case WM_CLOSE:
        session->stop = true;
        ShowWindow(win, SW_HIDE);
        return 0;
    case WM_SIZE:
        if (HWND panel = GetDlgItem(win, tray::PanelId))
            DestroyWindow(panel);
        InvalidateRect(win, nullptr, FALSE);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        paint(win);
        return 0;
    case WM_KILLFOCUS:
    case WM_CANCELMODE:
        releaseInput();
        return 0;
    case WM_KEYDOWN:
    case WM_SYSKEYDOWN:
    case WM_KEYUP:
    case WM_SYSKEYUP: {
        bool down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        if (wp == VK_F11) {
            if (down && !(lp & (1 << 30)))
                fullscreen(win);
            return 0;
        }
        if (wp == VK_F4 && (lp & (1 << 29)))
            return DefWindowProc(win, msg, wp, lp);
        if (viewOnly)
            return 0;
        unsigned id = unsigned(wp) | ((lp >> 8) & 0x1ff00);
        if (down && !held.count(id)) {
            auto sym = keysym(unsigned(wp), lp);
            if (sym)
                held[id] = sym;
        }
        if (held.count(id)) {
            session->queue(key(down, held[id]));
            if (!down)
                held.erase(id);
        }
        return 0;
    }
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
    case WM_MBUTTONDOWN:
    case WM_MBUTTONUP:
    case WM_RBUTTONDOWN:
    case WM_RBUTTONUP:
    case WM_MOUSEMOVE:
    case WM_MOUSEWHEEL: {
        if (placement.length && !buttons) {
            POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            if (msg == WM_MOUSEWHEEL)
                ScreenToClient(win, &pt);
            if (msg == WM_MOUSEMOVE && !(wp & (MK_LBUTTON | MK_MBUTTON | MK_RBUTTON)) &&
                tray::reveal(win, pt, session->host.c_str()))
                return 0;
            if (tray::contains(win, pt))
                return 0;
            if (msg == WM_LBUTTONDOWN || msg == WM_MBUTTONDOWN || msg == WM_RBUTTONDOWN)
                tray::hide(win);
        }
        if (!viewOnly)
            mouse(win, msg, wp, lp);
        return 0;
    }
    }
    return DefWindowProc(win, msg, wp, lp);
}
} // namespace

namespace {
history::Recent recent;
bool historySaved = true;

void populateHistory(HWND dlg) {
    HWND combo = GetDlgItem(dlg, HOST);
    SendMessage(combo, CB_RESETCONTENT, 0, 0);
    for (const auto &e : recent.list())
        SendMessage(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(e.host.c_str()));
}

void drawEndpoint(const DRAWITEMSTRUCT &item) {
    bool selected = item.itemState & ODS_SELECTED;
    HDC dc = item.hDC;
    RECT r = item.rcItem;
    FillRect(dc, &r, GetSysColorBrush(selected ? COLOR_HIGHLIGHT : COLOR_WINDOW));
    if (item.itemID >= recent.list().size())
        return;
    const auto &e = recent.list()[item.itemID];
    int saved = SaveDC(dc);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, GetSysColor(selected ? COLOR_HIGHLIGHTTEXT : COLOR_WINDOWTEXT));
    int pad = (r.bottom - r.top) / 3;
    InflateRect(&r, -pad, 0);
    constexpr UINT flags = DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX;
    DrawText(dc, e.port.c_str(), -1, &r, flags | DT_RIGHT);
    SIZE digits{};
    GetTextExtentPoint32(dc, L"00000", 5, &digits);
    r.right -= digits.cx + pad;
    DrawText(dc, e.host.c_str(), -1, &r, flags | DT_END_ELLIPSIS);
    RestoreDC(dc, saved);
}

void idle(HWND dlg) {
    for (int id : {HOST, PORT, METHOD, WATCH, COMMAND_KEY, IDOK})
        EnableWindow(GetDlgItem(dlg, id), TRUE);
    SetDlgItemText(dlg, IDCANCEL, L"Cancel");
    SetDlgItemText(
        dlg, STATUS_TEXT,
        historySaved
            ? L"Auto checks the server before asking for credentials. Passwords are never saved."
            : L"Could not save connection history. Recent connections are available until you close "
              L"HarborVNC.");
    SetFocus(GetDlgItem(dlg, HOST));
}
void connectTo(HWND dlg) {
    if (session)
        return;
    auto host = field(dlg, HOST);
    BOOL valid = FALSE;
    auto number = GetDlgItemInt(dlg, PORT, &valid, FALSE);
    if (host.size() > 2 && host.front() == L'[' && host.back() == L']')
        host = host.substr(1, host.size() - 2);
    if (host.empty() || host.find_first_of(L" /\\\t\r\n@") != std::wstring::npos || !valid || !number ||
        number > 65535) {
        MessageBox(dlg, L"Enter a computer name or IP address and a port from 1 to 65535.",
                   L"HarborVNC", MB_ICONWARNING);
        return;
    }
    session = std::make_unique<Session>();
    session->host = host;
    session->port = std::to_wstring(number);
    session->owner = dlg;
    session->mode = Mode(SendDlgItemMessage(dlg, METHOD, CB_GETCURSEL, 0, 0));
    viewOnly = IsDlgButtonChecked(dlg, WATCH) == BST_CHECKED;
    ctrlCommand = IsDlgButtonChecked(dlg, COMMAND_KEY) == BST_CHECKED;
    for (int id : {HOST, PORT, METHOD, WATCH, COMMAND_KEY, IDOK})
        EnableWindow(GetDlgItem(dlg, id), FALSE);
    SetDlgItemText(dlg, STATUS_TEXT, L"Connecting and checking available login methods...");
    SetDlgItemText(dlg, IDCANCEL, L"Stop");
    SetFocus(GetDlgItem(dlg, IDCANCEL));
    try {
        session->worker = std::thread(&Session::run, session.get());
    } catch (...) {
        session.reset();
        idle(dlg);
        MessageBox(dlg, L"Unable to start a network thread.", L"HarborVNC", MB_ICONERROR);
    }
}

INT_PTR CALLBACK launch(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_INITDIALOG:
        SetDlgItemText(dlg, PORT, L"5900");
        SendDlgItemMessage(dlg, HOST, CB_LIMITTEXT, history::maxHost, 0);
        SendDlgItemMessage(dlg, HOST, CB_SETMINVISIBLE, history::limit, 0);
        history::load(recent);
        populateHistory(dlg);
        SendDlgItemMessage(dlg, PORT, EM_SETLIMITTEXT, 5, 0);
        for (auto m : {Mode::Auto, Mode::Mac, Mode::Classic, Mode::SecureVNC, Mode::Linux})
            SendDlgItemMessage(dlg, METHOD, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(method(m)));
        SendDlgItemMessage(dlg, METHOD, CB_SETCURSEL, 0, 0);
        idle(dlg);
        return FALSE;
    case WM_DRAWITEM:
        if (wp == HOST)
            drawEndpoint(*reinterpret_cast<DRAWITEMSTRUCT *>(lp));
        else if (wp == HEADER)
            heading(reinterpret_cast<DRAWITEMSTRUCT *>(lp), L"HarborVNC");
        else
            return FALSE;
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == HOST) {
            // Only commit a highlighted port when the dropdown is accepted. Arrow
            // keys also change selection while the dropdown is closed.
            if (HIWORD(wp) == CBN_SELENDOK ||
                (HIWORD(wp) == CBN_SELCHANGE &&
                 !SendDlgItemMessage(dlg, HOST, CB_GETDROPPEDSTATE, 0, 0))) {
                auto index = size_t(SendDlgItemMessage(dlg, HOST, CB_GETCURSEL, 0, 0));
                if (index < recent.list().size())
                    SetDlgItemText(dlg, PORT, recent.list()[index].port.c_str());
            }
            return TRUE;
        }
        if (LOWORD(wp) == IDOK) {
            connectTo(dlg);
            return TRUE;
        }
        if (LOWORD(wp) != IDCANCEL)
            return FALSE;
        [[fallthrough]];
    case WM_CLOSE:
        if (session) {
            closing = msg == WM_CLOSE;
            session->stop = true;
            SetDlgItemText(dlg, STATUS_TEXT, L"Disconnecting...");
        } else
            EndDialog(dlg, 0);
        return TRUE;
    case OfferClassic: {
        bool ok =
            !session->stop &&
            MessageBox(
                dlg,
                L"The server offers no supported VeNCrypt certificate login. "
                L"It also offers Classic VNC, which leaves screen and input traffic unencrypted.\n\n"
                L"Only continue on a trusted LAN or VPN. Reconnect using Classic VNC?",
                L"Classic VNC available", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES;
        SetWindowLongPtr(dlg, DWLP_MSGRESULT, ok);
        return TRUE;
    }
    case CheckCertificate: {
        std::wstring prompt = L"Compare this SHA-256 fingerprint with the certificate on " +
                              session->host + L".\n\n" + reinterpret_cast<const wchar_t *>(lp) +
                              L"\n\nThe certificate authority and host name have not been verified. "
                              L"Does the entire fingerprint match?";
        bool ok = !session->stop && MessageBox(dlg, prompt.c_str(), L"Verify server certificate",
                                               MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES;
        SetWindowLongPtr(dlg, DWLP_MSGRESULT, ok);
        return TRUE;
    }
    case AskLogin: {
        bool ok = !session->stop &&
                  DialogBoxParam(app, MAKEINTRESOURCE(LOGIN_DIALOG), dlg, signIn, lp) == IDOK;
        if (ok)
            SetDlgItemText(dlg, STATUS_TEXT, L"Signing in...");
        SetWindowLongPtr(dlg, DWLP_MSGRESULT, ok);
        return TRUE;
    }
    case Ready: {
        if (session->stop)
            return TRUE;
        placement = {};
        wheel = 0;
        std::wstring title = session->host + L"   |   " + method(Mode(wp)) +
                             (viewOnly ? L"   |   View only" : L"") +
                             L"   |   F11 full screen   |   HarborVNC";
        desktop = CreateWindow(L"HarborDesktop", title.c_str(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT,
                               CW_USEDEFAULT, 1024, 740, nullptr, nullptr, app, nullptr);
        if (!desktop) {
            session->stop = true;
            MessageBox(dlg, L"Could not open the desktop window.", L"HarborVNC", MB_ICONERROR);
        } else {
            ShowWindow(dlg, SW_HIDE);
            if (historySaved)
                history::load(recent);
            recent.remember({session->host, session->port});
            historySaved = history::save(recent);
            populateHistory(dlg);
            SendDlgItemMessage(dlg, HOST, CB_SETCURSEL, 0, 0);
            SetDlgItemText(dlg, PORT, session->port.c_str());
            ShowWindow(desktop, SW_SHOWMAXIMIZED);
            SetFocus(desktop);
        }
        return TRUE;
    }
    case Frame:
        if (desktop)
            InvalidateRect(desktop, nullptr, FALSE);
        return TRUE;
    case Finished: {
        session->worker.join();
        if (desktop) {
            DestroyWindow(desktop);
            desktop = nullptr;
        }
        held.clear();
        buttons = 0;
        auto error = session->stop ? std::string() : session->error;
        session.reset();
        if (closing) {
            EndDialog(dlg, 0);
            return TRUE;
        }
        ShowWindow(dlg, SW_SHOW);
        idle(dlg);
        if (!error.empty())
            MessageBoxA(dlg, error.c_str(), "HarborVNC", MB_ICONWARNING | MB_OK);
        return TRUE;
    }
    }
    return FALSE;
}
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    app = instance;
    SetDllDirectoryW(L"");
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&controls);
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa))
        return 1;
    WNDCLASS wc{};
    wc.hInstance = app;
    wc.lpfnWndProc = viewer;
    wc.lpszClassName = L"HarborDesktop";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    if (!RegisterClass(&wc))
        return 1;
    auto result = DialogBox(app, MAKEINTRESOURCE(MAIN_DIALOG), nullptr, launch);
    WSACleanup();
    return result == -1 ? 1 : 0;
}
