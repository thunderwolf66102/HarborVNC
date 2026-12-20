#include "history.h"
#include <algorithm>
#include <cwctype>
#ifdef _WIN32
#include <windows.h>
#endif

namespace history {
void Recent::remember(Endpoint endpoint) {
    auto matches = [&](const Endpoint &e) {
        return e.port == endpoint.port &&
               std::equal(e.host.begin(), e.host.end(), endpoint.host.begin(), endpoint.host.end(),
                          [](wchar_t a, wchar_t b) { return std::towlower(a) == std::towlower(b); });
    };
    entries.erase(std::remove_if(entries.begin(), entries.end(), matches), entries.end());
    entries.insert(entries.begin(), std::move(endpoint));
    if (entries.size() > limit)
        entries.pop_back();
}

// REG_MULTI_SZ, newest first. A tab separates the two fields without conflicting with IPv6.
std::wstring Recent::encode() const {
    std::wstring data;
    for (const auto &e : entries) {
        data += e.host + L'\t' + e.port;
        data += L'\0';
    }
    data += L'\0';
    return data;
}

void Recent::decode(std::wstring_view data) {
    entries.clear();
    std::vector<Endpoint> valid;
    while (!data.empty() && data.front() && valid.size() < limit) {
        auto end = data.find(L'\0');
        if (end == data.npos)
            break;
        auto row = data.substr(0, end);
        data.remove_prefix(end + 1);
        auto split = row.find(L'\t');
        if (!split || split > maxHost)
            continue;
        auto host = row.substr(0, split);
        auto port = row.substr(split + 1);
        if (host.find_first_of(L" /\\\r\n@") != host.npos || port.empty() || port.size() > 5 ||
            port.find_first_not_of(L"0123456789") != port.npos)
            continue;
        unsigned number = 0;
        for (wchar_t digit : port)
            number = 10 * number + (digit - L'0');
        if (number && number <= 65535)
            valid.push_back({std::wstring(host), std::to_wstring(number)});
    }
    for (auto it = valid.rbegin(); it != valid.rend(); ++it)
        remember(*it);
}

#ifdef _WIN32
constexpr wchar_t key[] = L"Software\\HarborVNC";
constexpr wchar_t value[] = L"RecentConnections";

void load(Recent &recent) {
    wchar_t data[limit * (maxHost + 7) + 1]{};
    DWORD bytes = sizeof(data);
    if (RegGetValueW(HKEY_CURRENT_USER, key, value, RRF_RT_REG_MULTI_SZ, nullptr, data, &bytes) ==
        ERROR_SUCCESS)
        recent.decode({data, bytes / sizeof(wchar_t)});
}

bool save(const Recent &recent) {
    auto data = recent.encode();
    return RegSetKeyValueW(HKEY_CURRENT_USER, key, value, REG_MULTI_SZ, data.data(),
                           DWORD(data.size() * sizeof(wchar_t))) == ERROR_SUCCESS;
}
#endif
} // namespace history
