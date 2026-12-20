#include "rfb.h"
#include <mbedtls/aes.h>
#include <mbedtls/des.h>
#include <mbedtls/dhm.h>
#include <mbedtls/md5.h>
#include <mbedtls/platform_util.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <sys/random.h>
#endif

namespace rfb {
void Login::clear() {
    if (!password.empty())
        mbedtls_platform_zeroize(password.data(), password.size());
    password.clear();
}

void Login::validate() const {
    require(!password.empty(), "Enter a password.");
    if (mode == Mode::Linux) {
        require(!user.empty() && user.size() <= 255 && password.size() <= 255,
                "Enter a Linux username and password of up to 255 UTF-8 bytes each.");
    } else if (mode == Mode::Mac) {
        require(!user.empty(), "Enter your Mac account name.");
        require(user.size() <= 63 && password.size() <= 63,
                "Mac credentials must each fit in 63 UTF-8 bytes.");
    } else {
        require(password.size() <= (mode == Mode::SecureVNC ? 255u : 8u),
                mode != Mode::SecureVNC ? "VNC passwords are limited to 8 bytes."
                                        : "Passphrase exceeds 255 bytes.");
        require(std::all_of(password.begin(), password.end(),
                            [](unsigned char c) { return c >= 32 && c <= 126; }),
                "Use printable ASCII for VNC passwords and SecureVNC passphrases.");
    }
}

int randomBytes(void *, Byte *out, size_t n) {
#ifdef _WIN32
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0
               ? 0
               : -1;
#else
    return getrandom(out, n, 0) == static_cast<ssize_t>(n) ? 0 : -1;
#endif
}
namespace {
void check(int status) {
    require(status == 0, "Credential exchange failed. Check the server's security settings.");
}

struct Credentials {
    Byte plain[128]{}, secret[512]{}, key[16]{};
    ~Credentials() { mbedtls_platform_zeroize(this, sizeof(*this)); }
};
struct Exchange {
    mbedtls_dhm_context dh{};
    mbedtls_aes_context aes{};
    mbedtls_mpi prime{}, generator{};
    Exchange() {
        mbedtls_dhm_init(&dh);
        mbedtls_aes_init(&aes);
        mbedtls_mpi_init(&prime);
        mbedtls_mpi_init(&generator);
    }
    ~Exchange() {
        mbedtls_dhm_free(&dh);
        mbedtls_aes_free(&aes);
        mbedtls_mpi_free(&prime);
        mbedtls_mpi_free(&generator);
    }
};

void mac(Wire &io, const Login &login) {
    unsigned g = io.u16();
    size_t n = io.u16();
    require(g >= 2 && n >= 64 && n <= 512, "Unsupported Mac key exchange parameters.");
    Bytes modulus(n), peer(n), response(128 + n);
    io.read(modulus.data(), n);
    io.read(peer.data(), n);
    require(modulus.front() != 0 && (modulus.back() & 1), "Invalid Mac key exchange.");
    Exchange ex;
    check(mbedtls_mpi_read_binary(&ex.prime, modulus.data(), n));
    check(mbedtls_mpi_lset(&ex.generator, g));
    check(mbedtls_dhm_set_group(&ex.dh, &ex.prime, &ex.generator));
    check(mbedtls_dhm_read_public(&ex.dh, peer.data(), n));
    check(mbedtls_dhm_make_public(&ex.dh, int(n), response.data() + 128, n, randomBytes, nullptr));
    Credentials c;
    size_t used = 0;
    check(mbedtls_dhm_calc_secret(&ex.dh, c.secret, n, &used, randomBytes, nullptr));
    // ARD hashes the fixed-width, big-endian shared secret.
    require(used > 0 && used <= n, "Invalid Mac shared secret.");
    std::memmove(c.secret + n - used, c.secret, used);
    std::memset(c.secret, 0, n - used);
    check(mbedtls_md5(c.secret, n, c.key));
    check(randomBytes(nullptr, c.plain, sizeof(c.plain)));
    std::memcpy(c.plain, login.user.c_str(), login.user.size() + 1);
    std::memcpy(c.plain + 64, login.password.c_str(), login.password.size() + 1);
    check(mbedtls_aes_setkey_enc(&ex.aes, c.key, 128));
    for (int i = 0; i < 128; i += 16)
        check(mbedtls_aes_crypt_ecb(&ex.aes, MBEDTLS_AES_ENCRYPT, c.plain + i, response.data() + i));
    io.send(response);
}

void classic(Wire &io, const Login &login) {
    Byte challenge[16], response[16];
    io.read(challenge, 16);
    Credentials c;
    // VNC uses the opposite bit order within each DES key byte.
    for (size_t i = 0; i < login.password.size(); ++i) {
        Byte b = login.password[i];
        for (int j = 0; j < 8; j++, b >>= 1)
            c.key[i] = Byte((c.key[i] << 1) | (b & 1));
    }
    mbedtls_des_context des;
    mbedtls_des_init(&des);
    int status = mbedtls_des_setkey_enc(&des, c.key);
    for (int i = 0; !status && i < 16; i += 8)
        status = mbedtls_des_crypt_ecb(&des, challenge + i, response + i);
    mbedtls_des_free(&des);
    check(status);
    io.write(response, 16);
}

std::string serverReason(Wire &io) {
    auto size = io.u32();
    require(size <= 4096, "Server refused the connection.");
    std::string reason(size, ' ');
    if (size)
        io.read(reason.data(), size);
    for (char &c : reason)
        if (c < 32 || c > 126)
            c = ' ';
    return reason.substr(0, 256);
}

[[noreturn]] void rejected(Wire &io) {
    throw std::runtime_error("Server refused the connection. " + serverReason(io));
}

[[noreturn]] void loginRejected(Wire &io, const Negotiated &selected) {
    std::string message;
    if (selected.mode == Mode::Mac) {
        message = "Mac account login failed.\n\nCheck the short name (run whoami on the Mac) and "
                  "Mac login password. In Sharing > Remote Management, check this user's access "
                  "and Observe and Control permissions.";
        if (std::find(selected.offered.begin(), selected.offered.end(), Mode::Classic) !=
            selected.offered.end())
            message += "\n\nThe Mac also offered Classic VNC password. Select that method manually "
                       "to use the separate VNC password on a trusted LAN or VPN.";
        else
            message += "\n\nThe Mac did not offer Classic VNC password.";
    } else if (selected.mode == Mode::Classic || selected.mode == Mode::X509Vnc) {
        message = "VNC password login failed. Check the separate VNC password configured on the "
                  "server. On a Mac, this is set under 'VNC viewers may control screen with password'.";
    } else {
        message = "Authentication failed. Check the selected mode and credentials.";
    }
    if (selected.minor == 8) {
        // Some servers close immediately after the failure status. Keep the diagnosis.
        try {
            auto reason = serverReason(io);
            if (!reason.empty())
                message += "\n\nServer message: " + reason;
        } catch (const std::runtime_error &) {
        }
    }
    throw std::runtime_error(message);
}
} // namespace

Negotiated negotiate(Wire &io, Mode requested) {
    char banner[12];
    io.read(banner, 12);
    require(!std::memcmp(banner, "RFB 003.", 8) && banner[11] == '\n' &&
                std::all_of(banner + 8, banner + 11, [](char c) { return c >= '0' && c <= '9'; }),
            "Expected an RFB 3.x server.");
    int version = (banner[8] - '0') * 100 + (banner[9] - '0') * 10 + banner[10] - '0';
    require(version >= 3, "RFB 3.3 or newer is required.");
    int minor = version >= 8 ? 8 : version == 7 ? 7 : 3;
    io.write(minor == 8 ? "RFB 003.008\n" : minor == 7 ? "RFB 003.007\n" : "RFB 003.003\n", 12);
    bool offered[256]{};
    if (minor == 3) {
        auto fixed = io.u32();
        if (!fixed)
            rejected(io);
        if (fixed < 256)
            offered[fixed] = true;
    } else {
        auto count = io.u8();
        if (!count)
            rejected(io);
        while (count--)
            offered[io.u8()] = true;
    }
    std::vector<Mode> choices;
    Byte type = 0;
    Mode mode = requested;
    auto consider = [&](Mode candidate, Byte code) {
        if (!offered[code])
            return;
        choices.push_back(candidate);
        if (mode == Mode::Auto)
            mode = candidate;
        if (mode == candidate)
            type = code;
    };
    if (minor >= 7) {
        consider(Mode::SecureVNC, 0x73);
        consider(Mode::Linux, 19);
    }
    consider(Mode::Mac, 30);
    consider(Mode::Classic, 2);
    require(!choices.empty(),
            "No supported login offered. Check Screen Sharing or the VNC server settings.");
    require(
        type != 0,
        "The server does not offer the selected login method. Check server settings or choose Auto.");
    if (minor != 3)
        io.write(&type, 1);
    if (mode == Mode::Linux) {
        require(io.u16() >= 2, "VeNCrypt 0.2 is required.");
        io.send({0, 2});
        require(io.u8() == 0, "VeNCrypt version rejected.");
        bool plain = false, vnc = false;
        for (int n = io.u8(); n; n--) {
            auto sub = io.u32();
            plain |= sub == 262;
            vnc |= sub == 261;
        }
        if (!plain && !vnc && offered[2] && requested == Mode::Auto)
            throw ClassicAvailable();
        require(plain || vnc, offered[2] ? "No X509Plain or X509Vnc. Enable X.509 on the server or "
                                           "select Classic VNC manually on a trusted network."
                                         : "Configure the Linux VNC server for X509Plain or X509Vnc. "
                                           "Anonymous TLS is unsupported.");
        mode = plain ? Mode::Linux : Mode::X509Vnc;
        io.send({0, 0, 1, Byte(plain ? 6 : 5)});
        require(io.u8() == 1, "Server refused certificate-based TLS.");
        io.tls();
    }
    return {mode, minor, choices};
}

void authenticate(Wire &io, const Login &login, const Negotiated &selected) {
    require(login.mode == selected.mode, "Wrong credential type.");
    login.validate();
    switch (login.mode) {
    case Mode::Mac:
        mac(io, login);
        break;
    case Mode::X509Vnc:
    case Mode::Classic:
        classic(io, login);
        break;
    case Mode::SecureVNC:
        io.secure(login);
        break;
    case Mode::Linux:
        io.send({0, 0, 0, Byte(login.user.size()), 0, 0, 0, Byte(login.password.size())});
        io.write(login.user.data(), login.user.size());
        io.write(login.password.data(), login.password.size());
        break;
    default:
        throw std::runtime_error("No authentication method selected.");
    }
    auto result = io.u32();
    if (result == 0xffffffff)
        throw std::runtime_error("Additional authentication such as MS-Logon is unsupported.");
    if (result)
        loginRejected(io, selected);
}
} // namespace rfb
