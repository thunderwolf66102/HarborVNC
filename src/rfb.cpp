#include "rfb.h"

namespace rfb {
namespace {
Byte hi(int x) {
    return Byte(x >> 8);
}
Byte lo(int x) {
    return Byte(x);
}
constexpr uint32_t desktopSize = 0xffffff21, lastRect = 0xffffff20;
constexpr size_t maxPixels = 32u * 1024 * 1024;
} // namespace

Bytes pointer(Byte buttons, int x, int y) {
    return {5, buttons, hi(x), lo(x), hi(y), lo(y)};
}
Bytes key(bool down, uint32_t sym) {
    return {4, Byte(down), 0, 0, Byte(sym >> 24), Byte(sym >> 16), Byte(sym >> 8), Byte(sym)};
}

void Wire::skip(size_t count) {
    Byte buf[4096];
    while (count) {
        auto n = std::min(count, sizeof(buf));
        read(buf, n);
        count -= n;
    }
}

void Client::resize(int w, int h) {
    require(w && h && w <= 16384 && h <= 16384 && size_t(w) * h <= maxPixels,
            "Unsupported desktop dimensions.");
    std::lock_guard<std::mutex> lock(screen.mutex);
    screen.pixels.assign(size_t(w) * h, 0);
    screen.width = width = w;
    screen.height = height = h;
}
void Client::request(bool incremental) {
    io.send({3, Byte(incremental), 0, 0, 0, 0, hi(width), lo(width), hi(height), lo(height)});
}
void Client::start(Login &login, const Negotiated &selected) {
    authenticate(io, login, selected);
    login.clear();
    io.send({1}); // Shared session
    int w = io.u16();
    int h = io.u16();
    resize(w, h);
    io.skip(16);
    auto nameLength = io.u32();
    require(nameLength <= 65536, "Desktop name is too long.");
    io.skip(nameLength);
    // Little-endian, true-colour BGRX pixels match a 32-bit Windows DIB.
    io.send({0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0});
    io.send({2, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0, 0, 255, 255, 255, 33, 255, 255, 255, 32});
    request(false);
}

void Client::hextile(int w, int h) {
    Pixel bg = 0, fg = 0;
    for (int y = 0; y < h; y += 16)
        for (int x = 0; x < w; x += 16) {
            int tw = std::min(16, w - x), th = std::min(16, h - y);
            Byte flags = io.u8();
            if (flags & 1) {
                for (int j = y; j < y + th; j++)
                    io.read(&patch[j * w + x], tw * 4);
                continue;
            }
            require(flags < 32, "Unknown Hextile flags.");
            if (flags & 2)
                io.read(&bg, 4);
            if (flags & 4)
                io.read(&fg, 4);
            for (int j = y; j < y + th; j++)
                std::fill_n(&patch[j * w + x], tw, bg);
            if (!(flags & 8))
                continue;
            for (int count = io.u8(); count; --count) {
                Pixel color = fg;
                if (flags & 16)
                    io.read(&color, 4);
                Byte xy = io.u8(), wh = io.u8();
                int sx = xy >> 4, sy = xy & 15, sw = (wh >> 4) + 1, sh = (wh & 15) + 1;
                require(sx + sw <= tw && sy + sh <= th, "Hextile subrectangle exceeds its tile.");
                for (int j = 0; j < sh; j++)
                    std::fill_n(&patch[(y + sy + j) * w + x + sx], sw, color);
            }
        }
}

bool Client::update() {
    io.skip(1);
    int count = io.u16();
    bool resized = false;
    for (int i = 0; i < count; ++i) {
        int x = io.u16(), y = io.u16(), w = io.u16(), h = io.u16();
        auto encoding = io.u32();
        if (encoding == lastRect)
            break;
        if (encoding == desktopSize) {
            resize(w, h);
            resized = true;
            continue;
        }
        require(w && h && x + w <= width && y + h <= height, "Rectangle outside the desktop.");
        if (encoding == 1) {
            int sx = io.u16(), sy = io.u16();
            require(sx + w <= width && sy + h <= height, "CopyRect source outside the desktop.");
            std::lock_guard<std::mutex> lock(screen.mutex);
            for (int j = 0; j < h; ++j) {
                int row = y > sy ? h - 1 - j : j;
                std::memmove(&screen.pixels[(y + row) * width + x],
                             &screen.pixels[(sy + row) * width + sx], w * 4);
            }
        } else {
            require(encoding == 0 || encoding == 5, "Unsupported framebuffer encoding.");
            patch.resize(size_t(w) * h);
            if (!encoding)
                io.read(patch.data(), patch.size() * 4);
            else
                hextile(w, h);
            // Never hold the display lock during network reads.
            std::lock_guard<std::mutex> lock(screen.mutex);
            for (int j = 0; j < h; ++j)
                std::copy_n(&patch[j * w], w, &screen.pixels[(y + j) * width + x]);
        }
    }
    request(!resized);
    return count != 0;
}

bool Client::message() {
    switch (io.u8()) {
    case 0:
        return update();
    case 1:
        io.skip(3);
        io.skip(size_t(io.u16()) * 6);
        break;
    case 2:
        break; // Bell
    case 3: {
        io.skip(3);
        auto n = io.u32();
        require(n <= 1024 * 1024, "Clipboard message too large.");
        io.skip(n); // No automatic clipboard sharing
        break;
    }
    default:
        throw std::runtime_error("Unexpected server message.");
    }
    return false;
}
} // namespace rfb
