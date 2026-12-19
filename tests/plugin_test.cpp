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

int main() {
    try {
        SetDllDirectoryW(L"");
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
        wire.send({0});
        Login login;
        login.mode = Mode::SecureVNC;
        login.password = "testonly";
        client.handshake(wire, login);
        wire.read(&size, 2);
        Bytes response(size);
        wire.read(response.data(), size);
        bool more = false;
        require(peer.accept(response.data(), size, 0, more) && !more, "Rejected plugin response.");
        peer.activate();
        require(wire.input.size() == 10 && std::memcmp(wire.input.data() + 2, "testonly", 8) != 0,
                "Unprotected password.");
        server.read(wire, &size, 2);
        require(size == 8, "Bad password length.");
        char password[8];
        server.read(wire, password, 8);
        require(!std::memcmp(password, "testonly", 8), "Wrong decrypted password.");
        Bytes frame(65536, 123), received(frame.size());
        server.write(wire, frame.data(), int(frame.size()));
        require(wire.input != frame, "Unprotected framebuffer.");
        client.read(wire, received.data(), 7);
        client.read(wire, received.data() + 7, int(frame.size() - 7));
        require(received == frame, "Bad decrypted frame.");
        puts("SecureVNC handshake and bidirectional stream passed.");
    } catch (const std::exception &e) {
        puts(e.what());
        return 1;
    }
}
