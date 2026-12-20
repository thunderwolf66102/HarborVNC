#pragma once
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace rfb {
using Byte = uint8_t;
using Bytes = std::vector<Byte>;
using Pixel = uint32_t;

inline void require(bool ok, const char *error) {
    if (!ok)
        throw std::runtime_error(error);
}

enum class Mode { Auto, Mac, Classic, SecureVNC, Linux, X509Vnc };
struct Login {
    Mode mode = Mode::Auto;
    std::vector<Mode> offered;
    std::string user, password;
    std::string_view vncPassword() const { return std::string_view(password).substr(0, 8); }
    void clear();
    ~Login() { clear(); }
    void validate() const;
};

// Reads and writes must transfer the entire buffer or throw.
struct Wire {
    virtual ~Wire() = default;
    virtual void read(void *dst, size_t n) = 0;
    virtual void write(const void *src, size_t n) = 0;
    virtual void tls() { throw std::runtime_error("TLS unavailable."); }
    virtual void secure(const Login &) { throw std::runtime_error("SecureVNC plugin unavailable."); }
    Byte u8() {
        Byte b;
        read(&b, 1);
        return b;
    }
    uint16_t u16() {
        Byte b[2];
        read(b, 2);
        return b[0] * 256 + b[1];
    }
    uint32_t u32() {
        uint32_t hi = u16();
        return (hi << 16) | u16();
    }
    void send(const Bytes &v) { write(v.data(), v.size()); }
    void skip(size_t count);
};

int randomBytes(void *, Byte *, size_t);
struct ClassicAvailable : std::runtime_error {
    ClassicAvailable()
        : std::runtime_error("No supported VeNCrypt subtype. Classic VNC is also available.") {}
};
struct Negotiated {
    Mode mode;
    int minor;
    std::vector<Mode> offered;
};
Negotiated negotiate(Wire &, Mode);
void authenticate(Wire &, const Login &, const Negotiated &);
Bytes pointer(Byte buttons, int x, int y);
Bytes key(bool down, uint32_t sym);

struct Screen {
    std::mutex mutex;
    int width = 0, height = 0;
    std::vector<Pixel> pixels;
};
class Client {
    Wire &io;
    Screen &screen;
    int width = 0, height = 0;
    std::vector<Pixel> patch;
    void resize(int w, int h);
    void request(bool incremental);
    void hextile(int w, int h);
    bool update();

  public:
    Client(Wire &io, Screen &screen) : io(io), screen(screen) {}
    void start(Login &login, const Negotiated &selected);
    bool message();
};
} // namespace rfb
