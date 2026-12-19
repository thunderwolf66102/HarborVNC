#pragma once
#include "rfb.h"
#include <atomic>
#include <deque>
#include <thread>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

constexpr UINT AskLogin = WM_APP + 1, Ready = WM_APP + 2, Frame = WM_APP + 3, Finished = WM_APP + 4,
               CheckCertificate = WM_APP + 5, OfferClassic = WM_APP + 6;

struct Session {
    HWND owner = nullptr;
    std::wstring host, port;
    rfb::Mode mode = rfb::Mode::Auto;
    rfb::Screen screen;
    std::atomic<bool> stop{false};
    std::mutex mutex;
    std::deque<rfb::Bytes> outgoing;
    std::thread worker;
    std::string error;
    void run();
    void queue(rfb::Bytes packet);
};
