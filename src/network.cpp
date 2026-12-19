#include "network.h"
#include "dsm.h"
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <memory>

using namespace rfb;
namespace {
class Socket : public Wire {
    Session &session;
    SOCKET fd = INVALID_SOCKET;
    // Buffer the TCP stream below the security layer. Bytes following the
    // negotiation can already be encrypted even in the same TCP packet.
    Byte raw[65536];
    size_t cursor = 0, available = 0;
    static bool wait(SOCKET s, bool reading, long usec) {
        fd_set set, errors;
        FD_ZERO(&set);
        FD_SET(s, &set);
        errors = set;
        timeval tv{0, usec};
        int status = select(0, reading ? &set : nullptr, reading ? nullptr : &set, &errors, &tv);
        require(status != SOCKET_ERROR, "Socket polling failed.");
        return status > 0;
    }

  public:
    explicit Socket(Session &session) : session(session) {}
    ~Socket() {
        if (fd != INVALID_SOCKET)
            closesocket(fd);
    }
    void open() {
        ADDRINFOW hints{}, *list = nullptr;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        require(!GetAddrInfoW(session.host.c_str(), session.port.c_str(), &hints, &list),
                "Cannot resolve the host. Try its IP address.");
        std::unique_ptr<ADDRINFOW, decltype(&FreeAddrInfoW)> addresses(list, FreeAddrInfoW);
        for (auto a = list; a && !session.stop; a = a->ai_next) {
            fd = socket(a->ai_family, SOCK_STREAM, IPPROTO_TCP);
            if (fd == INVALID_SOCKET)
                continue;
            u_long flag = 1;
            require(!ioctlsocket(fd, FIONBIO, &flag), "Cannot configure socket.");
            bool ok = !connect(fd, a->ai_addr, int(a->ai_addrlen));
            if (!ok && WSAGetLastError() == WSAEWOULDBLOCK) {
                for (int t = 0; t < 80 && !session.stop; ++t) {
                    if (!wait(fd, false, 100000))
                        continue;
                    int e = 0, n = sizeof(e);
                    ok = !getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&e), &n) && !e;
                    break;
                }
            }
            if (ok) {
                flag = 0;
                require(!ioctlsocket(fd, FIONBIO, &flag), "Cannot configure socket.");
                DWORD timeout = 5000;
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<char *>(&timeout),
                           sizeof(timeout));
                BOOL yes = TRUE;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char *>(&yes), sizeof(yes));
                return;
            }
            closesocket(fd);
            fd = INVALID_SOCKET;
        }
        throw std::runtime_error(
            "Cannot connect. Check the address, port and server sharing settings.");
    }
    bool pending() { return available || wait(fd, true, 12000); }
    int receive(void *dst, size_t n) {
        if (!available) {
            if (n >= sizeof(raw))
                return receiveSocket(dst, n);
            available = receiveSocket(raw, sizeof(raw));
            cursor = 0;
        }
        size_t count = std::min(n, available);
        std::memcpy(dst, raw + cursor, count);
        cursor += count;
        available -= count;
        return int(count);
    }
    int receiveSocket(void *dst, size_t n) {
        for (int t = 0; t < 300 && !session.stop; ++t) {
            if (!wait(fd, true, 100000))
                continue;
            int count = recv(fd, static_cast<char *>(dst), int(n), 0);
            require(count > 0, "The server closed the connection.");
            return count;
        }
        throw std::runtime_error("The server stopped responding.");
    }
    void read(void *dst, size_t n) override {
        auto p = static_cast<Byte *>(dst);
        while (n) {
            require(!session.stop, "Disconnected.");
            int count = receive(p, n);
            n -= count;
            p += count;
        }
    }
    void write(const void *src, size_t n) override {
        auto p = static_cast<const char *>(src);
        while (n) {
            int count = ::send(fd, p, int(n), 0);
            require(count > 0, "Failed to send data.");
            p += count;
            n -= count;
        }
    }
};

class Tls {
    mbedtls_ssl_config conf{};
    mbedtls_ssl_context ssl{};
    static int transmit(void *p, const Byte *data, size_t n) {
        try {
            static_cast<Socket *>(p)->write(data, n);
            return int(n);
        } catch (...) {
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
    }
    static int receive(void *p, Byte *data, size_t n) {
        try {
            return static_cast<Socket *>(p)->receive(data, n);
        } catch (...) {
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        }
    }

  public:
    Tls() {
        mbedtls_ssl_config_init(&conf);
        mbedtls_ssl_init(&ssl);
    }
    ~Tls() {
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
    }
    void start(Socket &socket, Session &session) {
        require(!mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                             MBEDTLS_SSL_PRESET_DEFAULT),
                "TLS initialization failed.");
        mbedtls_ssl_conf_rng(&conf, randomBytes, nullptr);
        // Self-signed server certificates are common. Authenticate the exact leaf
        // fingerprint with the user before any application data is sent.
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        require(!mbedtls_ssl_setup(&ssl, &conf), "TLS setup failed.");
        mbedtls_ssl_set_bio(&ssl, &socket, transmit, receive, nullptr);
        require(!mbedtls_ssl_handshake(&ssl),
                "TLS handshake failed. Check the server certificate and TLS settings.");
        const auto *cert = mbedtls_ssl_get_peer_cert(&ssl);
        require(cert && !mbedtls_x509_time_is_past(&cert->valid_to) &&
                    !mbedtls_x509_time_is_future(&cert->valid_from),
                "A current TLS certificate is required.");
        Byte hash[32];
        require(!mbedtls_sha256(cert->raw.p, cert->raw.len, hash, 0),
                "Certificate fingerprint unavailable.");
        std::wstring fingerprint;
        const wchar_t *hex = L"0123456789ABCDEF";
        for (int i = 0; i < 32; i++) {
            if (i)
                fingerprint += i % 16 ? L':' : L'\n';
            fingerprint += hex[hash[i] >> 4];
            fingerprint += hex[hash[i] & 15];
        }
        require(!session.stop && SendMessage(session.owner, CheckCertificate, 0,
                                             reinterpret_cast<LPARAM>(fingerprint.c_str())),
                "Server certificate not confirmed.");
    }
    bool pending() { return mbedtls_ssl_check_pending(&ssl); }
    int read(Byte *p, int n) {
        int k = mbedtls_ssl_read(&ssl, p, n);
        require(k > 0, "TLS connection closed.");
        return k;
    }
    void write(const Byte *p, int n) {
        while (n) {
            int k = mbedtls_ssl_write(&ssl, p, n);
            require(k > 0, "TLS write failed.");
            p += k;
            n -= k;
        }
    }
};

class Connection : public Wire {
    Session &session;
    Socket socket;
    std::unique_ptr<Plugin> plugin;
    std::unique_ptr<Tls> encrypted;

  public:
    explicit Connection(Session &s) : session(s), socket(s) { socket.open(); }
    bool pending() { return (encrypted && encrypted->pending()) || socket.pending(); }
    void secure(const Login &login) override {
        plugin = std::make_unique<Plugin>();
        plugin->handshake(socket, login);
    }
    void tls() override {
        encrypted = std::make_unique<Tls>();
        encrypted->start(socket, session);
    }
    void write(const void *src, size_t n) override {
        if (plugin)
            plugin->write(socket, src, int(n));
        else if (encrypted)
            encrypted->write(static_cast<const Byte *>(src), int(n));
        else
            socket.write(src, n);
    }
    void read(void *dst, size_t n) override {
        if (!plugin && !encrypted)
            return socket.read(dst, n);
        auto p = static_cast<Byte *>(dst);
        while (n) {
            require(!session.stop, "Disconnected.");
            int amount = int(std::min<size_t>(n, 65536));
            if (plugin)
                plugin->read(socket, p, amount);
            else
                amount = encrypted->read(p, amount);
            p += amount;
            n -= amount;
        }
    }
};
} // namespace

void Session::queue(Bytes packet) {
    std::lock_guard<std::mutex> guard(mutex);
    if (outgoing.size() >= 4096) {
        stop = true;
        return;
    }
    if (!outgoing.empty() && packet[0] == 5 && outgoing.back()[0] == 5 &&
        outgoing.back()[1] == packet[1])
        outgoing.back() = std::move(packet);
    else
        outgoing.push_back(std::move(packet));
}

void Session::run() {
    try {
        auto connection = std::make_unique<Connection>(*this);
        Negotiated selected;
        try {
            selected = negotiate(*connection, mode);
        } catch (const ClassicAvailable &) {
            // VeNCrypt subtypes are visible only after committing to type 19.
            // A new connection and an explicit decision are required for type 2.
            connection.reset();
            if (stop || !SendMessage(owner, OfferClassic, 0, 0)) {
                stop = true;
                throw;
            }
            connection = std::make_unique<Connection>(*this);
            selected = negotiate(*connection, Mode::Classic);
        }
        auto &io = *connection;
        if (selected.mode == Mode::SecureVNC) {
            require(GetFileAttributesW(Plugin::path().c_str()) != INVALID_FILE_ATTRIBUTES,
                    "SecureVNC detected. Install the matching official UltraVNC DSM next to "
                    "HarborVNC.exe.");
        }
        Login login;
        login.mode = selected.mode;
        login.offered = selected.offered;
        if (stop || !SendMessage(owner, AskLogin, 0, reinterpret_cast<LPARAM>(&login)))
            stop = true;
        if (!stop) {
            Client client(io, screen);
            client.start(login, selected);
            PostMessage(owner, Ready, WPARAM(selected.mode), 0);
            while (!stop) {
                std::deque<Bytes> input;
                {
                    std::lock_guard<std::mutex> guard(mutex);
                    input.swap(outgoing);
                }
                for (auto &packet : input)
                    io.send(packet);
                if (io.pending() && client.message())
                    PostMessage(owner, Frame, 0, 0);
            }
        }
    } catch (const std::exception &e) {
        error = e.what();
    }
    PostMessage(owner, Finished, 0, 0);
}
