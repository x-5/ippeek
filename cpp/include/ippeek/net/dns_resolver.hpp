#pragma once

#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/net/ip_addr.hpp"
#include "ippeek/net/socket_binder.hpp"

#include <memory>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::net {

class IDnsResolver {
public:
    virtual ~IDnsResolver() = default;

    // Resolves host into IP addresses strictly matching `family` (or V4+V6 if family == IpFamily::None).
    // If host is already an IP literal, returns it directly without network I/O.
    [[nodiscard]] virtual core::Result<std::vector<IpAddr>> resolve(std::string_view host,
                                                                    IpFamily family,
                                                                    const BindOptions& bind_opts,
                                                                    core::SteadyTimePoint deadline,
                                                                    std::stop_token stop = {}) const = 0;
};

// Lightweight non-blocking UDP DNS resolver reading /etc/hosts and /etc/resolv.conf,
// binding DNS sockets with SocketBinder when an interface or local_ip is requested.
class UdpDnsResolver final : public IDnsResolver {
public:
    explicit UdpDnsResolver(std::shared_ptr<ISocketBinder> binder,
                            std::string resolv_conf_path = "/etc/resolv.conf",
                            std::string hosts_path = "/etc/hosts");

    [[nodiscard]] core::Result<std::vector<IpAddr>> resolve(std::string_view host,
                                                            IpFamily family,
                                                            const BindOptions& bind_opts,
                                                            core::SteadyTimePoint deadline,
                                                            std::stop_token stop = {}) const override;

    // Exposed for unit testing of DNS wire format encoding/decoding.
    [[nodiscard]] static std::vector<std::uint8_t> build_query_packet(std::uint16_t txid,
                                                                      std::string_view host,
                                                                      std::uint16_t qtype);
    [[nodiscard]] static core::Result<std::vector<IpAddr>> parse_response_packet(
        const std::uint8_t* data, std::size_t len, std::uint16_t expected_txid, IpFamily family);

private:
    std::shared_ptr<ISocketBinder> binder_;
    std::string resolv_conf_path_;
    std::string hosts_path_;
};

}  // namespace ippeek::net
