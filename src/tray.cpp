#include "tray.h"
#include <algorithm>
#include <new>
#include <cstdlib>
#include <windowsx.h>

namespace tray {
namespace {
constexpr UINT_PTR timerId = 1;
constexpr DWORD hideDelay = 450;
constexpr COLORREF navy = RGB(19, 43, 64), mint = RGB(88, 222, 198);

int scale(HWND win, int value) {
    HDC dc = GetDC(win);
    int dpi = GetDeviceCaps(dc, LOGPIXELSX);
    ReleaseDC(win, dc);
    return MulDiv(value, dpi, 96);
}

struct Panel {
    HFONT font = nullptr;
    int height = 0;
    int labelWidth = 0;
    int visible = 0;
    DWORD lastInside = 0;
    HWND hot = nullptr;
};

void fill(HDC dc, RECT r, COLORREF color) {
    SetDCBrushColor(dc, color);
    FillRect(dc, &r, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

void label(HDC dc, HWND win, RECT r, HFONT font, COLORREF color, int alignment) {
    wchar_t text[256];
    GetWindowText(win, text, 256);
    auto previous = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawText(dc, text, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS | alignment);
    SelectObject(dc, previous);
}

void drawButton(const DRAWITEMSTRUCT &item, const Panel &p) {
    HDC dc = item.hDC;
    RECT r = item.rcItem;
    bool close = item.CtlID == Disconnect;
    bool hover = item.hwndItem == p.hot;
    bool down = item.itemState & ODS_SELECTED;
    fill(dc, r, navy);
    InflateRect(&r, -2, -2);
    COLORREF color = down ? RGB(53, 99, 120) : hover ? RGB(46, 79, 104) : RGB(30, 56, 78);
    if (close)
        color = down ? RGB(124, 42, 50) : hover ? RGB(182, 62, 70) : RGB(96, 49, 61);
    fill(dc, r, color);
    label(dc, item.hwndItem, r, p.font, close ? RGB(255, 223, 221) : RGB(246, 250, 255), DT_CENTER);
}

bool initialize(HWND win, Panel &p) {
    RECT r;
    GetClientRect(win, &r);
    p.height = r.bottom;
    int pad = p.height / 8;
    int unit = std::min(scale(win, 1'000), MulDiv(r.right - 2 * pad, 1000, 372));
    int width[] = {MulDiv(98, unit, 1000), MulDiv(154, unit, 1000), MulDiv(120, unit, 1000)};
    p.labelWidth = r.right - pad - width[0] - width[1] - width[2];
    p.font = CreateFont(-MulDiv(15, unit, 1000), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                        DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    const wchar_t *labels[] = {L"Minimize", L"Exit full screen", L"Disconnect"};
    int x = p.labelWidth;
    for (int i = 0; i < 3; ++i) {
        HWND button =
            CreateWindow(L"BUTTON", labels[i], WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, x, pad, width[i],
                         p.height - 2 * pad, win, reinterpret_cast<HMENU>(UINT_PTR(Minimize + i)),
                         GetModuleHandle(nullptr), nullptr);
        if (!button)
            return false;
        x += width[i];
    }
    return true;
}

void tick(HWND win, Panel &p) {
    POINT cursor;
    GetCursorPos(&cursor);
    ScreenToClient(win, &cursor);
    RECT r;
    GetClientRect(win, &r);
    // Keep the tray open as the pointer follows it down during the slide.
    cursor.y -= p.height - p.visible;
    bool inside = PtInRect(&r, cursor);
    HWND hover = inside ? ChildWindowFromPoint(win, cursor) : nullptr;
    if (hover == win)
        hover = nullptr;
    if (p.hot != hover) {
        if (p.hot)
            InvalidateRect(p.hot, nullptr, FALSE);
        if (hover)
            InvalidateRect(hover, nullptr, FALSE);
        p.hot = hover;
    }
    if (inside || IsChild(win, GetCapture()))
        p.lastInside = GetTickCount();
    if (GetTickCount() - p.lastInside >= hideDelay) {
        hide(GetParent(win));
        return;
    }
    if (p.visible < p.height) {
        p.visible = std::min(p.height, p.visible + (p.height + 5) / 6);
        RECT client;
        GetClientRect(GetParent(win), &client);
        SetWindowPos(win, HWND_TOP, (client.right - r.right) / 2, p.visible - p.height, 0, 0,
                     SWP_NOACTIVATE | SWP_NOSIZE | SWP_SHOWWINDOW);
        if (p.visible == p.height)
            SetTimer(win, timerId, 50, nullptr);
    }
}

LRESULT CALLBACK proc(HWND win, UINT msg, WPARAM wp, LPARAM lp) {
    auto p = reinterpret_cast<Panel *>(GetWindowLongPtr(win, GWLP_USERDATA));
    switch (msg) {
    case WM_CREATE:
        p = new (std::nothrow) Panel;
        if (!p)
            return -1;
        SetWindowLongPtr(win, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(p));
        return initialize(win, *p) ? 0 : -1;
    case WM_NCDESTROY:
        if (p) {
            DeleteObject(p->font);
            delete p;
            SetWindowLongPtr(win, GWLP_USERDATA, 0);
        }
        break;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(win, &ps);
        RECT r;
        GetClientRect(win, &r);
        fill(dc, r, navy);
        fill(dc, {0, r.bottom - 2, r.right, r.bottom}, mint);
        if (p->labelWidth > p->height) {
            r.left = p->height / 3;
            r.right = p->labelWidth - 8;
            label(dc, win, r, p->font, mint, DT_LEFT);
        }
        EndPaint(win, &ps);
        return 0;
    }
    case WM_DRAWITEM:
        drawButton(*reinterpret_cast<DRAWITEMSTRUCT *>(lp), *p);
        return TRUE;
    case WM_TIMER:
        if (IsWindowVisible(win))
            tick(win, *p);
        return 0;
    case WM_COMMAND:
        if (HIWORD(wp) == BN_CLICKED && lp)
            PostMessage(GetParent(win), WM_COMMAND, LOWORD(wp), 0);
        return 0;
    case WM_MOUSEWHEEL:
        return 0;
    }
    return DefWindowProc(win, msg, wp, lp);
}
} // namespace

bool reveal(HWND viewer, POINT point, const wchar_t *host) {
    if (point.y < 0 || point.y > 3 || GetCapture())
        return false;
    RECT client;
    GetClientRect(viewer, &client);
    if (std::abs(point.x - client.right / 2) > std::min(client.right / 6, LONG(scale(viewer, 96))))
        return false;
    HWND win = GetDlgItem(viewer, PanelId);
    if (!win) {
        WNDCLASS wc{};
        wc.hInstance = GetModuleHandle(nullptr);
        wc.lpfnWndProc = proc;
        wc.lpszClassName = L"HarborSessionTray";
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        if (!RegisterClass(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
            return false;
        int w = std::min(int(client.right), scale(viewer, 592)), h = scale(viewer, 54);
        win = CreateWindow(wc.lpszClassName, host, WS_CHILD | WS_CLIPCHILDREN, 0, -h, w, h, viewer,
                           reinterpret_cast<HMENU>(PanelId), wc.hInstance, nullptr);
        if (!win)
            return false;
    }
    if (!IsWindowVisible(win)) {
        auto p = reinterpret_cast<Panel *>(GetWindowLongPtr(win, GWLP_USERDATA));
        p->lastInside = GetTickCount();
        p->visible = 0;
        p->hot = nullptr;
        if (!SetTimer(win, timerId, 15, nullptr))
            return false;
        tick(win, *p);
    }
    return true;
}

bool contains(HWND viewer, POINT point) {
    HWND win = GetDlgItem(viewer, PanelId);
    if (!win || !IsWindowVisible(win))
        return false;
    RECT r;
    GetWindowRect(win, &r);
    LONG height = r.bottom - r.top;
    POINT origin{};
    ClientToScreen(viewer, &origin);
    r.bottom = origin.y + height;
    ClientToScreen(viewer, &point);
    return PtInRect(&r, point);
}

void hide(HWND viewer) {
    HWND win = GetDlgItem(viewer, PanelId);
    if (win && IsWindowVisible(win)) {
        KillTimer(win, timerId);
        if (IsChild(win, GetFocus()))
            SetFocus(viewer);
        ShowWindow(win, SW_HIDE);
    }
}
} // namespace tray
