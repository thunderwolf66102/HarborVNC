#include "dsm.h"
#include <cstdio>
using namespace rfb;

struct Loopback : Wire {
    Bytes input;
    void write(const void *p, size_t n) override {
        auto b = static_cast<const Byte *>(p);
        input.insert(input.end(), b, b + n);
    }
    void read(void *dst, size_t n) override {
        require(n <= input.size(), "Short loopback stream.");
        std::memcpy(dst, input.data(), n);
        input.erase(input.begin(), input.begin() + n);
    }
};

void roundTrip(Byte mode) {
    Plugin server, client;
    auto &peer = server.load();
    Byte *challenge = nullptr;
    int length = 0;
    require(peer.challenge(challenge, length, 0) && length > 0 && length <= 65535,
            "No server challenge.");
    Loopback wire;
    uint16_t size = uint16_t(length);
    wire.write(&size, 2);
    wire.write(challenge, length);
    peer.release(challenge);
    wire.send({mode});
    Login login;
    login.mode = Mode::SecureVNC;
    login.password = "testonly-extra";
    auto expected = mode ? login.password : "testonly";
    client.handshake(wire, login);
    wire.read(&size, 2);
    Bytes response(size);
    wire.read(response.data(), size);
    bool more = false;
    require(peer.accept(response.data(), size, 0, more) && !more, "Rejected plugin response.");
    peer.activate();
    require(wire.input.size() == 2 + expected.size() &&
                std::memcmp(wire.input.data() + 2, "testonly", 8) != 0,
            "Unprotected password.");
    server.read(wire, &size, 2);
    require(size == expected.size(), "Bad password length.");
    Bytes password(size);
    server.read(wire, password.data(), size);
    require(!std::memcmp(password.data(), expected.data(), size), "Wrong decrypted password.");
    Bytes frame(65536, 123), received(frame.size());
    server.write(wire, frame.data(), int(frame.size()));
    require(wire.input != frame, "Unprotected framebuffer.");
    client.read(wire, received.data(), 7);
    client.read(wire, received.data() + 7, int(frame.size() - 7));
    require(received == frame, "Bad decrypted frame.");
}
int main() {
    try {
        SetDllDirectoryW(L"");
        roundTrip(0);
        roundTrip(1);
        puts("SecureVNC handshake and bidirectional stream passed.");
    } catch (const std::exception &e) {
        puts(e.what());
        return 1;
    }
}
