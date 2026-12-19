#pragma once
#include "rfb.h"
#include <windows.h>

namespace rfb {
// Layout of UltraVNC's Microsoft C++ IIntegratedPlugin interface.
// MinGW's virtual destructor would use two slots. MSVC uses one.
struct PluginABI {
    virtual void destroy(unsigned flags) = 0;
    virtual Byte *transform(Byte *, int, int *) = 0;
    virtual Byte *restore(Byte *, int, int *) = 0;
    virtual void release(void *) = 0;
    virtual const char *error() = 0;
    virtual const char *description() = 0;
    virtual void activate() = 0;
    virtual void reserved7() = 0;
    virtual void reserved8() = 0;
    virtual void identify(const Byte *, int) = 0;
    virtual void options(const char *) = 0;
    virtual void password(const Byte *, int) = 0;
    virtual bool challenge(Byte *&, int &, int) = 0;
    virtual bool accept(const Byte *, int, int, bool &) = 0;
    virtual void viewer(const char *) = 0;
    virtual bool handle(const Byte *, int, int, bool &, bool &) = 0;
    virtual bool response(Byte *&, int &, int, bool &) = 0;

  protected:
    ~PluginABI() = default;
};

class Plugin {
    HMODULE module = nullptr;
    PluginABI *api = nullptr;
    using Lifecycle = int(__cdecl *)();
    Lifecycle stop = nullptr;

  public:
    Plugin() = default;
    Plugin(const Plugin &) = delete;
    Plugin &operator=(const Plugin &) = delete;
    ~Plugin();
    static std::wstring path();
    PluginABI &load();
    void handshake(Wire &raw, const Login &login);
    void read(Wire &raw, void *data, int size);
    void write(Wire &raw, const void *data, int size);
};
} // namespace rfb
