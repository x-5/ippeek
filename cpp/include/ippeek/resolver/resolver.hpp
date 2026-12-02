#pragma once

#include "ippeek/core/expected.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/net/interface.hpp"
#include "ippeek/net/ip_addr.hpp"
#include "ippeek/probe/prober.hpp"

#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::resolver {

enum class SourceMode : std::uint8_t {
    Auto = 0,
    Local = 1,
    External = 2,
};

[[nodiscard]] constexpr std::string_view source_mode_name(SourceMode m) noexcept {
    switch (m) {
        case SourceMode::Auto: return "auto";
        case SourceMode::Local: return "local";
        case SourceMode::External: return "external";
    }
    return "auto";
}

[[nodiscard]] bool parse_source_mode(std::string_view s, SourceMode& out) noexcept;

struct ResolveOptions {
    std::string version{"all"};  // "4", "6", "all"
    std::string iface;
    SourceMode source{SourceMode::Auto};
    bool refresh{false};
};

struct IpResult {
    std::string ip;
    std::string source;  // "interface" or "external"
    std::string iface;
    std::string probe;
    bool cached{false};
    std::string error;
    core::ErrorCode error_code{core::ErrorCode::Ok};

    [[nodiscard]] bool has_ip() const noexcept { return !ip.empty(); }
};

struct InterfaceSummary {
    std::uint32_t index{0};
    std::string name;
    bool up{false};
    bool loopback{false};
    bool is_virtual{false};
    bool default_route_v4{false};
    bool default_route_v6{false};
    std::string mac;
    std::vector<net::InterfaceAddr> addrs;
    std::vector<std::string> ipv4;
    std::vector<std::string> ipv6;
};

struct ResolveOutput {
    std::optional<IpResult> ipv4;
    std::optional<IpResult> ipv6;
    std::vector<InterfaceSummary> interfaces;
};

class Resolver {
public:
    Resolver(std::shared_ptr<net::IInterfaceProvider> ifaces,
             std::shared_ptr<probe::IExternalProber> prober,
             std::shared_ptr<core::ThreadPool> pool = nullptr);

    [[nodiscard]] core::Result<ResolveOutput> resolve(const ResolveOptions& opts,
                                                      std::stop_token stop = {}) const;

    // Lists all interfaces with rich metadata (used by /api/v1/interfaces).
    [[nodiscard]] core::Result<std::vector<InterfaceSummary>> list_interfaces(bool include_loopback = false) const;

    // Picks best outbound local IP on a given interface for strict external probing.
    [[nodiscard]] static std::optional<net::IpAddr> pick_outbound_local_ip(const net::NetInterface& iface,
                                                                           net::IpFamily family);

private:
    IpResult resolve_family(net::IpFamily family,
                            const std::vector<net::NetInterface>& candidates,
                            const net::NetInterface* explicit_iface,
                            const ResolveOptions& opts,
                            std::stop_token stop) const;

    IpResult probe_external(net::IpFamily family,
                            const net::NetInterface* explicit_iface,
                            bool refresh,
                            std::stop_token stop) const;

    std::shared_ptr<net::IInterfaceProvider> ifaces_;
    std::shared_ptr<probe::IExternalProber> prober_;
    std::shared_ptr<core::ThreadPool> pool_;
};

}  // namespace ippeek::resolver
