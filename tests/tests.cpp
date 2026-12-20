#include "rfb.h"
#include "history.h"
#include <cassert>
#include <iostream>
#include <mbedtls/dhm.h>

using namespace rfb;
struct Mock : Wire {
    Bytes in, out;
    size_t pos = 0;
    bool protectedStream = false;
    Mock(std::initializer_list<Byte> types, const char *version = "RFB 003.008\n") {
        in.assign(version, version + 12);
        in.insert(in.end(), types);
    }
    void append(std::initializer_list<Byte> data) { in.insert(in.end(), data); }
    void read(void *dst, size_t n) override {
        require(n <= in.size() - pos, "Truncated test data.");
        std::memcpy(dst, in.data() + pos, n);
        pos += n;
    }
    void write(const void *data, size_t n) override {
        auto p = static_cast<const Byte *>(data);
        out.insert(out.end(), p, p + n);
    }
    void tls() override { protectedStream = true; }
    void secure(const Login &) override { protectedStream = true; }
    void challenge() {
        for (int i = 0; i < 16; i++)
            in.push_back(Byte(i));
        append({0, 0, 0, 0});
    }
};

template <class F> void fails(F action) {
    try {
        action();
    } catch (const std::runtime_error &) {
        return;
    }
    throw std::runtime_error("Unexpected success");
}

void negotiation() {
    Mock mac({3, 1, 2, 30}, "RFB 003.889\n");
    auto result = negotiate(mac, Mode::Auto);
    assert(result.mode == Mode::Mac && result.minor == 8 && mac.out.back() == 30);
    Login account;
    account.mode = Mode::Mac;
    account.user = "alice";
    account.password = "fixture";
    mac.append({0, 2, 255, 255});
    fails([&] { authenticate(mac, account, result); });
    assert(mac.out.size() == 13);
    Mock preferred({3, 2, 30, 0x73, 0, 0, 0, 0});
    auto encrypted = negotiate(preferred, Mode::Auto);
    assert(encrypted.mode == Mode::SecureVNC);
    account.mode = encrypted.mode;
    authenticate(preferred, account, encrypted);
    assert(preferred.protectedStream);
    Mock explicitChoice({3, 2, 30, 0x73});
    assert(negotiate(explicitChoice, Mode::Classic).mode == Mode::Classic);
    Mock weak({2, 1, 2});
    fails([&] { negotiate(weak, Mode::SecureVNC); });
    assert(weak.out.size() == 12);
    Mock none({1, 1});
    fails([&] { negotiate(none, Mode::Auto); });
    Mock old({1, 0x72});
    fails([&] { negotiate(old, Mode::Auto); });
    Mock refused({0, 255, 255, 255, 255});
    fails([&] { negotiate(refused, Mode::Auto); });
    Mock malformed({1, 2}, "RFB 003.00X\n");
    fails([&] { negotiate(malformed, Mode::Auto); });
    Mock downgrade({2, 2, 19, 0, 2, 0, 1, 0, 0, 1, 3});
    try {
        negotiate(downgrade, Mode::Auto);
        assert(false);
    } catch (const ClassicAvailable &) {
    }
    Mock pinned({2, 2, 19, 0, 2, 0, 1, 0, 0, 1, 3});
    try {
        negotiate(pinned, Mode::Linux);
        assert(false);
    } catch (const ClassicAvailable &) {
        assert(false);
    } catch (const std::runtime_error &) {
    }
    assert(!downgrade.protectedStream && downgrade.out.size() == 15);
    Mock linuxServer({2, 2, 19, 0, 2, 0, 2, 0, 0, 1, 5, 0, 0, 1, 6, 1, 0, 0, 0, 0});
    auto tls = negotiate(linuxServer, Mode::Auto);
    assert(tls.mode == Mode::Linux && linuxServer.protectedStream);
    account.mode = tls.mode;
    authenticate(linuxServer, account, tls);
    assert(linuxServer.out.size() == 19 + 8 + 5 + 7 && linuxServer.out[22] == 5 &&
           linuxServer.out[26] == 7);
    Mock tlsVnc({1, 19, 0, 2, 0, 1, 0, 0, 1, 5, 1});
    assert(negotiate(tlsVnc, Mode::Auto).mode == Mode::X509Vnc && tlsVnc.protectedStream);
    Mock tlsFail({1, 19, 0, 2, 0, 1, 0, 0, 1, 5, 0});
    fails([&] { negotiate(tlsFail, Mode::Auto); });
}

void macRejection() {
    const Byte group[] = MBEDTLS_DHM_RFC3526_MODP_2048_P_BIN;
    for (bool classic : {false, true}) {
        Mock io({4, 30, 33, 36, Byte(classic ? 2 : 35)}, "RFB 003.889\n");
        auto selected = negotiate(io, Mode::Auto);
        assert(selected.mode == Mode::Mac);
        io.append({0, 2, 1, 0});
        io.in.insert(io.in.end(), std::begin(group), std::end(group));
        io.in.resize(io.in.size() + sizeof(group), 0);
        io.in.back() = 4;
        io.append({0, 0, 0, 1});
        if (classic)
            io.append({0, 0, 0, 6, 'D', 'e', 'n', 'i', 'e', 'd'});
        Login login;
        login.mode = Mode::Mac;
        login.user = "alice";
        login.password = "fixture";
        try {
            authenticate(io, login, selected);
            assert(false);
        } catch (const std::runtime_error &e) {
            std::string message = e.what();
            assert(message.find("Mac account login failed") != std::string::npos);
            assert(message.find("Options") != std::string::npos);
            assert(message.find(classic ? "also offered" : "did not offer") != std::string::npos);
            assert((message.find("Denied") != std::string::npos) == classic);
            assert(message.find(login.password) == std::string::npos);
        }
        assert(io.out.size() == 13 + 128 + sizeof(group));
    }
}

void password() {
    Login login;
    login.mode = Mode::Classic;
    login.password = "password";
    // Independent OpenSSL DES-ECB vector for challenge 00..0f.
    Bytes expected{0xb8, 0x66, 0x92, 0x41, 0x25, 0xc8, 0xee, 0xbb,
                   0x9d, 0xeb, 0xc1, 0xdb, 0x61, 0xc5, 0x38, 0xe2};
    for (auto version : {"RFB 003.003\n", "RFB 003.007\n", "RFB 003.008\n"}) {
        Mock io({}, version);
        if (version[10] == '3')
            io.append({0, 0, 0, 2});
        else
            io.append({1, 2});
        io.challenge();
        authenticate(io, login, negotiate(io, Mode::Auto));
        assert(std::equal(expected.begin(), expected.end(), io.out.end() - 16));
    }
    for (Mode mode : {Mode::Classic, Mode::X509Vnc}) {
        Mock io = mode == Mode::X509Vnc ? Mock({1, 19, 0, 2, 0, 1, 0, 0, 1, 5, 1}) : Mock({1, 2});
        io.challenge();
        login.mode = mode;
        login.password = "password-extra";
        auto selected = negotiate(io, Mode::Auto);
        size_t offset = io.out.size();
        authenticate(io, login, selected);
        assert(Bytes(io.out.begin() + offset, io.out.end()) == expected);
    }
    login.password = "invalid\n";
    fails([&] { login.validate(); });
    login.mode = Mode::Mac;
    login.user = std::string(64, 'x');
    fails([&] { login.validate(); });
    Mock bad({2, 30, 2});
    bad.challenge();
    bad.in.back() = 1;
    bad.append({0, 0, 0, 3, 'b', 'a', 'd'});
    login.mode = Mode::Classic;
    login.password = "fixture";
    fails([&] { authenticate(bad, login, negotiate(bad, Mode::Classic)); });
    assert(bad.out.size() == 29 && bad.pos == bad.in.size());
}

void desktop() {
    Mock io({1, 2});
    io.challenge();
    io.append({0, 3, 0, 3});
    io.in.resize(io.in.size() + 20);
    Screen s;
    Client client(io, s);
    Login login;
    login.mode = Mode::Classic;
    login.password = "password";
    client.start(login, negotiate(io, Mode::Auto));
    assert(login.password.empty() && s.pixels.size() == 9);
    io.append({0, 0, 0, 2, 0, 0, 0, 0, 0, 3, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
               4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 1, 0, 3, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0});
    assert(client.message());
    assert(s.pixels == std::vector<Pixel>({1, 2, 3, 1, 2, 3, 4, 5, 6}));
    io.append(
        {0, 0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 3, 0, 0, 0, 5, 14, 7, 0, 0, 0, 8, 0, 0, 0, 1, 0x11, 0x10});
    assert(client.message());
    assert(s.pixels == std::vector<Pixel>({7, 7, 7, 7, 8, 8, 7, 7, 7}));
    io.append({0,   0,  255, 255, 0, 0, 0, 0, 0, 2, 0,   1,   255, 255,
               255, 33, 0,   0,   0, 0, 0, 0, 0, 0, 255, 255, 255, 32});
    assert(client.message() && s.width == 2 && s.height == 1 && io.out[io.out.size() - 9] == 0);
    io.append({3, 0, 0, 0, 0, 0, 0, 2, 1, 2, 2});
    assert(!client.message() && !client.message());
    auto invalid = [&](std::initializer_list<Byte> data) {
        io.append(data);
        fails([&] { client.message(); });
        assert(io.pos == io.in.size());
    };
    invalid({0, 0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 1, 0, 0, 0, 0});
    invalid({0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0});
    invalid({0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 5, 8, 1, 0, 0x20});
    invalid({0, 0, 0, 1, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 33});
    invalid({3, 0, 0, 0, 255, 255, 255, 255});
    invalid({0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0});
    assert(key(true, 0xffe7) == Bytes({4, 1, 0, 0, 0, 0, 255, 231}));
    assert(pointer(1, 1025, 259) == Bytes({5, 1, 4, 1, 1, 3}));
}

void connectionHistory() {
    history::Recent recent;
    assert(recent.list().empty());
    for (int port = 5900; port < 5909; ++port)
        recent.remember({L"workstation", std::to_wstring(port)});
    assert(recent.list().size() == 8);
    assert(recent.list().back().port == L"5901");
    recent.remember({L"WORKSTATION", L"5903"});
    assert(recent.list().front().port == L"5903");
    assert(recent.list()[1].port == L"5908");
    assert(recent.list().back().port == L"5901");
    recent.remember({L"2001:db8::1", L"65535"});
    recent.remember({L"192.0.2.10", L"5903"});
    assert(recent.list().size() == 8);
    assert(recent.list()[2].host == L"WORKSTATION");
    history::Recent restored;
    auto data = recent.encode();
    assert(data.back() == 0 && data[data.size() - 2] == 0);
    restored.decode(data);
    assert(restored.encode() == data);
    assert(restored.list()[1].host == L"2001:db8::1");
    assert(restored.list()[1].port == L"65535");

    using namespace std::string_literals;
    restored.decode(L"bad\0host\t0\0host\t65536\0\t22\0host\t59x\0desk\t05901\0incomplete"s);
    assert(restored.list().size() == 1);
    assert(restored.list().front().host == L"desk" && restored.list().front().port == L"5901");
    restored.decode(L"");
    assert(restored.list().empty());
}

int main() {
    connectionHistory();
    negotiation();
    macRejection();
    password();
    desktop();
    std::cout << "History, negotiation, authentication, desktop and input tests passed.\n";
}
