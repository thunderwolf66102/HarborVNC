#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace history {
constexpr size_t limit = 8;
constexpr size_t maxHost = 253;

struct Endpoint {
    std::wstring host;
    std::wstring port;
};

class Recent {
    std::vector<Endpoint> entries;

  public:
    const std::vector<Endpoint> &list() const { return entries; }
    void remember(Endpoint endpoint);
    std::wstring encode() const;
    void decode(std::wstring_view data);
};

void load(Recent &recent);
bool save(const Recent &recent);
} // namespace history
