#include "dsm.h"
namespace rfb {
Plugin::~Plugin() {
    if (api)
        api->destroy(1);
    if (stop)
        stop();
    if (module)
        FreeLibrary(module);
}

template <class F> static F symbol(HMODULE module, const char *name) {
    auto p = GetProcAddress(module, name);
    require(p != nullptr, "The DSM file lacks the integrated SecureVNC interface.");
    F result;
    static_assert(sizeof(result) == sizeof(p));
    std::memcpy(&result, &p, sizeof(p));
    return result;
}

std::wstring Plugin::path() {
    wchar_t path[MAX_PATH];
    auto len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    require(len && len < MAX_PATH, "Cannot locate the application directory.");
    std::wstring file(path, len);
    file.resize(file.find_last_of(L'\\') + 1);
#ifdef _WIN64
    file += L"SecureVNCPlugin64.dsm";
#else
    file += L"SecureVNCPlugin.dsm";
#endif
    return file;
}
PluginABI &Plugin::load() {
    require(!module, "Plugin already initialized.");
    module = LoadLibraryW(path().c_str());
    require(module, "Install the matching UltraVNC SecureVNC plugin next to HarborVNC.exe.");
    auto start = symbol<Lifecycle>(module, "Startup");
    auto shutdown = symbol<Lifecycle>(module, "Shutdown");
    auto factory = symbol<PluginABI *(__cdecl *)()>(module, "CreateIntegratedPluginInterface");
    require(start() >= 0, "SecureVNC initialization failed.");
    stop = shutdown;
    api = factory();
    require(api, "Cannot create SecureVNC interface.");
    return *api;
}

void Plugin::handshake(Wire &raw, const Login &login) {
    auto &plugin = load();
    plugin.password(nullptr, 0);
    // UltraVNC security type 0x73 uses little-endian WORD lengths.
    uint16_t size = 0;
    raw.read(&size, 2);
    require(size > 0, "Empty SecureVNC challenge.");
    Bytes challenge(size);
    raw.read(challenge.data(), size);
    Byte mode = raw.u8();
    require(mode <= 1, "This server requires MS-Logon or has no password. Select VNC password "
                       "authentication on the server.");
    require(mode || login.password.size() <= 8,
            "The UltraVNC server expects a password of up to 8 bytes.");
    bool valid = false, phrase = false, more = false;
    require(plugin.handle(challenge.data(), size, 0, valid, phrase), "Invalid SecureVNC challenge.");
    if (!valid) {
        plugin.password(reinterpret_cast<const Byte *>(login.password.data()),
                        int(login.password.size()));
        require(plugin.handle(challenge.data(), size, 0, valid, phrase) && valid,
                "SecureVNC credentials rejected.");
    }
    Byte *response = nullptr;
    int length = 0;
    bool ok = plugin.response(response, length, 0, more);
    struct Release {
        PluginABI &plugin;
        Byte *data;
        ~Release() {
            if (data)
                plugin.release(data);
        }
    } release{plugin, response};
    require(ok && response && length > 0 && length <= 2024 && !more,
            "Unsupported SecureVNC handshake.");
    size = uint16_t(length);
    raw.write(&size, 2);
    raw.write(response, length);
    plugin.activate();
    size = uint16_t(login.password.size());
    write(raw, &size, 2);
    write(raw, login.password.data(), size);
}

void Plugin::write(Wire &raw, const void *data, int size) {
    int length = 0;
    auto buffer = api->transform(const_cast<Byte *>(static_cast<const Byte *>(data)), size, &length);
    require(buffer && length == size, "SecureVNC encryption failed.");
    raw.write(buffer, length);
}
void Plugin::read(Wire &raw, void *data, int size) {
    int length = 0;
    auto buffer = api->restore(nullptr, size, &length);
    require(buffer && length == size, "SecureVNC stream setup failed.");
    raw.read(buffer, length);
    int restored = 0;
    api->restore(static_cast<Byte *>(data), length, &restored);
    require(restored == size, "SecureVNC decryption failed.");
}
} // namespace rfb
