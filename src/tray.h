#pragma once
#include <windows.h>

namespace tray {
constexpr int PanelId = 4100;
constexpr UINT Minimize = 4101, Restore = 4102, Disconnect = 4103;
bool reveal(HWND viewer, POINT point, const wchar_t *host);
bool contains(HWND viewer, POINT point);
void hide(HWND viewer);
} // namespace tray
