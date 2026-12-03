#include "ippeek/net/dns_resolver.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <random>
#include <utility>

namespace ippeek::net {

namespace {

constexpr std::uint16_t kDnsTypeA = 1U;
constexpr std::uint16_t kDnsTypeAaaa = 28U;
constexpr std::uint16_t kDnsClassIn = 1U;
constexpr std::uint16_t kDnsPort = 53U;
constexpr std::size_t kMaxNameservers = 3U;

constexpr char to_lower_ascii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool equals_ci(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return false;
        }
    }
    return true;
}

std::uint16_t read_be16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8U) |
                                      static_cast<std::uint16_t>(p[1]));
}

void append_be16(std::vector<std::uint8_t>& buf, std::uint16_t val) {
    buf.push_back(static_cast<std::uint8_t>((val >> 8U) & 0xFFU));
    buf.push_back(static_cast<std::uint8_t>(val & 0xFFU));
}

bool matches_family(const IpAddr& addr, IpFamily family) noexcept {
    if (!addr.is_valid()) {
        return false;
    }
    return family == IpFamily::None || addr.family() == family;
}

void push_unique_ip(std::vector<IpAddr>& out, const IpAddr& addr) {
    for (const auto& existing : out) {
        if (existing == addr) {
            return;
        }
    }
    out.push_back(addr);
}

// Safely skips a DNS domain name starting at `offset` (advancing `offset` past the wire field),
// validating compression pointers and guarding against pointer loops and out-of-bounds jumps.
bool skip_dns_name(const std::uint8_t* data, std::size_t len, std::size_t& offset) noexcept {
    if (data == nullptr || offset >= len) {
        return false;
    }

    constexpr std::size_t kMaxJumps = 16U;
    constexpr std::size_t kMaxLabels = 128U;

    std::size_t cur = offset;
    std::size_t end_offset = 0U;
    bool jumped = false;
    std::size_t jumps = 0U;
    std::size_t labels = 0U;

    // Keep track of visited pointer targets to detect any cycle immediately.
    std::array<std::size_t, kMaxJumps> visited_targets{};

    while (cur < len) {
        if (++labels > kMaxLabels) {
            return false;
        }

        const std::uint8_t tag = data[cur];
        if (tag == 0U) {
            ++cur;
            if (!jumped) {
                end_offset = cur;
            }
            offset = end_offset;
            return true;
        }

        const std::uint8_t high = static_cast<std::uint8_t>(tag & 0xC0U);
        if (high == 0xC0U) {
            if (cur + 1U >= len) {
                return false;
            }
            const std::size_t ptr =
                ((static_cast<std::size_t>(tag & 0x3FU) << 8U) | static_cast<std::size_t>(data[cur + 1U]));
            if (ptr >= len || ptr == cur) {
                return false;
            }
            for (std::size_t j = 0; j < jumps; ++j) {
                if (visited_targets[j] == ptr) {
                    return false;
                }
            }
            if (jumps >= kMaxJumps) {
                return false;
            }
            visited_targets[jumps++] = ptr;

            if (!jumped) {
                end_offset = cur + 2U;
                jumped = true;
            }
            cur = ptr;
            continue;
        }

        if (high != 0U) {
            // Reserved label types (01 / 10) are invalid in standard DNS responses.
            return false;
        }

        const std::size_t label_len = static_cast<std::size_t>(tag);
        if (cur + 1U + label_len > len) {
            return false;
        }
        cur += 1U + label_len;
    }

    return false;
}

std::vector<IpAddr> lookup_hosts_file(const std::string& path, std::string_view host, IpFamily family) {
    std::vector<IpAddr> results;
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        return results;
    }

    // Strip trailing dot for matching against /etc/hosts entries.
    if (!host.empty() && host.back() == '.') {
        host.remove_suffix(1U);
    }

    std::string line;
    while (std::getline(ifs, line)) {
        const std::size_t hash = line.find('#');
        std::string_view sv = (hash == std::string::npos)
                                  ? std::string_view(line)
                                  : std::string_view(line).substr(0U, hash);

        std::size_t pos = 0U;
        auto next_token = [&]() -> std::string_view {
            while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\r')) {
                ++pos;
            }
            const std::size_t start = pos;
            while (pos < sv.size() && sv[pos] != ' ' && sv[pos] != '\t' && sv[pos] != '\r') {
                ++pos;
            }
            return sv.substr(start, pos - start);
        };

        const std::string_view ip_tok = next_token();
        if (ip_tok.empty()) {
            continue;
        }

        // Strip optional IPv6 %zone suffix in /etc/hosts if present.
        const std::size_t pct = ip_tok.find('%');
        const auto parsed_ip = IpAddr::parse(pct == std::string_view::npos ? ip_tok : ip_tok.substr(0U, pct));
        if (!parsed_ip.has_value() || !matches_family(*parsed_ip, family)) {
            continue;
        }

        for (;;) {
            const std::string_view name_tok = next_token();
            if (name_tok.empty()) {
                break;
            }
            if (equals_ci(name_tok, host)) {
                push_unique_ip(results, *parsed_ip);
                break;
            }
        }
    }

    return results;
}

std::vector<IpAddr> parse_resolv_conf_nameservers(const std::string& path) {
    std::vector<IpAddr> servers;
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        return servers;
    }

    std::string line;
    while (std::getline(ifs, line) && servers.size() < kMaxNameservers) {
        const std::size_t comment = line.find_first_of("#;");
        std::string_view sv = (comment == std::string::npos)
                                  ? std::string_view(line)
                                  : std::string_view(line).substr(0U, comment);

        std::size_t pos = 0U;
        auto next_token = [&]() -> std::string_view {
            while (pos < sv.size() && (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\r')) {
                ++pos;
            }
            const std::size_t start = pos;
            while (pos < sv.size() && sv[pos] != ' ' && sv[pos] != '\t' && sv[pos] != '\r') {
                ++pos;
            }
            return sv.substr(start, pos - start);
        };

        const std::string_view key = next_token();
        if (key != "nameserver") {
            continue;
        }
        const std::string_view ip_tok = next_token();
        if (ip_tok.empty()) {
            continue;
        }
        const auto ip = IpAddr::parse(ip_tok);
        if (ip.has_value()) {
            push_unique_ip(servers, *ip);
        }
    }

    return servers;
}

std::uint16_t next_txid() noexcept {
    static std::atomic<std::uint32_t> counter{[]() {
        std::random_device rd;
        return static_cast<std::uint32_t>(rd());
    }()};
    const std::uint32_t v = counter.fetch_add(0x9E37U, std::memory_order_relaxed);
    return static_cast<std::uint16_t>(v & 0xFFFFU);
}

core::Result<std::vector<IpAddr>> query_single_nameserver(
    const ISocketBinder* binder,
    const IpAddr& ns,
    std::string_view host,
    std::uint16_t qtype,
    IpFamily target_family,
    const BindOptions& bind_opts,
    core::SteadyTimePoint deadline,
    std::stop_token stop) {
    if (stop.stop_requested()) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::Cancelled, "DNS query cancelled");
    }

    // If local_ip is pinned to a different family than this nameserver, skip this nameserver.
    if (bind_opts.local_ip.has_value() && bind_opts.local_ip->is_valid() &&
        bind_opts.local_ip->family() != ns.family()) {
        return core::Result<std::vector<IpAddr>>::fail(
            core::ErrorCode::DnsError, "nameserver IP family incompatible with bound local_ip");
    }

    const std::uint16_t txid = next_txid();
    const auto packet = UdpDnsResolver::build_query_packet(txid, host, qtype);
    if (packet.empty()) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::InvalidArgument,
                                                       "invalid hostname for DNS query");
    }

    const int af = ns.is_v6() ? AF_INET6 : AF_INET;
    ScopedFd sock(::socket(af, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!sock.valid()) {
        return core::Result<std::vector<IpAddr>>::fail(
            core::ErrorCode::SocketError, std::string("DNS UDP socket failed: ") + std::strerror(errno));
    }

    if (binder != nullptr) {
        auto bres = binder->bind_socket(sock.get(), ns.family(), bind_opts);
        if (!bres) {
            return core::Result<std::vector<IpAddr>>::fail(bres.error());
        }
    }

    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    if (ns.is_v4()) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(kDnsPort);
        const auto b = ns.v4_bytes();
        std::memcpy(&sin->sin_addr, b.data(), b.size());
        ss_len = sizeof(sockaddr_in);
    } else {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(kDnsPort);
        sin6->sin6_scope_id = ns.scope_id();
        const auto& b = ns.raw_bytes();
        std::memcpy(&sin6->sin6_addr, b.data(), b.size());
        ss_len = sizeof(sockaddr_in6);
    }

    ssize_t sent = -1;
    do {
        sent = ::sendto(sock.get(), packet.data(), packet.size(), MSG_NOSIGNAL,
                        reinterpret_cast<const sockaddr*>(&ss), ss_len);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0 || static_cast<std::size_t>(sent) != packet.size()) {
        return core::Result<std::vector<IpAddr>>::fail(
            core::ErrorCode::DnsError, std::string("DNS sendto failed: ") + std::strerror(errno));
    }

    std::array<std::uint8_t, 1500> resp_buf{};
    for (;;) {
        auto pres = poll_fd_until(sock.get(), POLLIN, deadline, stop);
        if (!pres) {
            return core::Result<std::vector<IpAddr>>::fail(pres.error());
        }

        sockaddr_storage from{};
        socklen_t from_len = sizeof(from);
        const ssize_t n = ::recvfrom(sock.get(), resp_buf.data(), resp_buf.size(), 0,
                                     reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return core::Result<std::vector<IpAddr>>::fail(
                core::ErrorCode::DnsError, std::string("DNS recvfrom failed: ") + std::strerror(errno));
        }

        // Ignore packets with mismatched transaction ID.
        if (n >= 2 && read_be16(resp_buf.data()) != txid) {
            continue;
        }

        return UdpDnsResolver::parse_response_packet(
            resp_buf.data(), static_cast<std::size_t>(n), txid, target_family);
    }
}

}  // namespace

UdpDnsResolver::UdpDnsResolver(std::shared_ptr<ISocketBinder> binder,
                               std::string resolv_conf_path,
                               std::string hosts_path)
    : binder_(std::move(binder)),
      resolv_conf_path_(std::move(resolv_conf_path)),
      hosts_path_(std::move(hosts_path)) {}

std::vector<std::uint8_t> UdpDnsResolver::build_query_packet(std::uint16_t txid,
                                                             std::string_view host,
                                                             std::uint16_t qtype) {
    if (host.empty()) {
        return {};
    }
    if (host.back() == '.') {
        host.remove_suffix(1U);
    }
    if (host.empty() || host.size() > 253U) {
        return {};
    }

    std::vector<std::uint8_t> pkt;
    pkt.reserve(12U + host.size() + 6U);

    // RFC 1035 Header (12 bytes)
    append_be16(pkt, txid);
    append_be16(pkt, 0x0100U);  // Standard query, RD=1
    append_be16(pkt, 1U);       // QDCOUNT = 1
    append_be16(pkt, 0U);       // ANCOUNT = 0
    append_be16(pkt, 0U);       // NSCOUNT = 0
    append_be16(pkt, 0U);       // ARCOUNT = 0

    // QNAME labels
    std::size_t qname_bytes = 0U;
    std::size_t pos = 0U;
    while (pos < host.size()) {
        std::size_t dot = host.find('.', pos);
        if (dot == std::string_view::npos) {
            dot = host.size();
        }
        const std::size_t label_len = dot - pos;
        if (label_len == 0U || label_len > 63U) {
            return {};
        }
        qname_bytes += 1U + label_len;
        if (qname_bytes + 1U > 255U) {
            return {};
        }
        pkt.push_back(static_cast<std::uint8_t>(label_len));
        for (std::size_t i = pos; i < dot; ++i) {
            const auto ch = static_cast<unsigned char>(host[i]);
            if (ch <= 0x20U || ch >= 0x7FU) {
                return {};
            }
            pkt.push_back(ch);
        }
        pos = (dot < host.size()) ? (dot + 1U) : host.size();
    }
    pkt.push_back(0U);  // Root terminator

    append_be16(pkt, qtype);
    append_be16(pkt, kDnsClassIn);
    return pkt;
}

core::Result<std::vector<IpAddr>> UdpDnsResolver::parse_response_packet(
    const std::uint8_t* data, std::size_t len, std::uint16_t expected_txid, IpFamily family) {
    if (data == nullptr || len < 12U) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                       "DNS response too short");
    }

    const std::uint16_t txid = read_be16(data);
    if (txid != expected_txid) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                       "DNS transaction ID mismatch");
    }

    const std::uint16_t flags = read_be16(data + 2U);
    if ((flags & 0x8000U) == 0U) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                       "DNS packet is not a response");
    }

    const std::uint16_t rcode = static_cast<std::uint16_t>(flags & 0x000FU);
    if (rcode != 0U) {
        return core::Result<std::vector<IpAddr>>::fail(
            core::ErrorCode::DnsError, "DNS server returned error rcode " + std::to_string(rcode));
    }

    const std::uint16_t qdcount = read_be16(data + 4U);
    const std::uint16_t ancount = read_be16(data + 6U);

    std::size_t offset = 12U;
    for (std::uint16_t i = 0; i < qdcount; ++i) {
        if (!skip_dns_name(data, len, offset) || offset + 4U > len) {
            return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                           "malformed DNS question section");
        }
        offset += 4U;
    }

    std::vector<IpAddr> results;
    for (std::uint16_t i = 0; i < ancount; ++i) {
        if (!skip_dns_name(data, len, offset) || offset + 10U > len) {
            return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                           "malformed DNS answer section");
        }
        const std::uint16_t rtype = read_be16(data + offset);
        const std::uint16_t rclass = read_be16(data + offset + 2U);
        const std::uint16_t rdlen = read_be16(data + offset + 8U);
        offset += 10U;

        if (offset + rdlen > len) {
            return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                           "truncated DNS resource record");
        }

        if (rclass == kDnsClassIn) {
            if (rtype == kDnsTypeA && rdlen == 4U && (family == IpFamily::V4 || family == IpFamily::None)) {
                std::array<std::uint8_t, 4> b{};
                std::memcpy(b.data(), data + offset, 4U);
                push_unique_ip(results, IpAddr::from_v4_bytes(b));
            } else if (rtype == kDnsTypeAaaa && rdlen == 16U &&
                       (family == IpFamily::V6 || family == IpFamily::None)) {
                std::array<std::uint8_t, 16> b{};
                std::memcpy(b.data(), data + offset, 16U);
                push_unique_ip(results, IpAddr::from_v6_bytes(b));
            }
        }
        offset += rdlen;
    }

    if (results.empty()) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::DnsError,
                                                       "no matching DNS records found");
    }
    return core::Result<std::vector<IpAddr>>::ok(std::move(results));
}

core::Result<std::vector<IpAddr>> UdpDnsResolver::resolve(std::string_view host,
                                                          IpFamily family,
                                                          const BindOptions& bind_opts,
                                                          core::SteadyTimePoint deadline,
                                                          std::stop_token stop) const {
    if (host.empty()) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::InvalidArgument, "empty hostname");
    }
    if (stop.stop_requested()) {
        return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::Cancelled, "DNS resolution cancelled");
    }

    // 1. Direct IP literal (zero network I/O).
    if (const auto literal = IpAddr::parse(host); literal.has_value()) {
        if (!matches_family(*literal, family)) {
            return core::Result<std::vector<IpAddr>>::fail(
                core::ErrorCode::DnsError, "IP literal does not match requested IP family");
        }
        return core::Result<std::vector<IpAddr>>::ok(std::vector<IpAddr>{*literal});
    }

    // 2. Static /etc/hosts lookup.
    if (!hosts_path_.empty()) {
        auto hosts_res = lookup_hosts_file(hosts_path_, host, family);
        if (!hosts_res.empty()) {
            return core::Result<std::vector<IpAddr>>::ok(std::move(hosts_res));
        }
    }

    // 3. Parse nameservers from /etc/resolv.conf.
    const auto nameservers = parse_resolv_conf_nameservers(resolv_conf_path_);
    if (nameservers.empty()) {
        return core::Result<std::vector<IpAddr>>::fail(
            core::ErrorCode::DnsError, "no nameservers available in " + resolv_conf_path_);
    }

    // Determine query record types.
    std::vector<std::pair<std::uint16_t, IpFamily>> queries;
    if (family == IpFamily::V4) {
        queries.emplace_back(kDnsTypeA, IpFamily::V4);
    } else if (family == IpFamily::V6) {
        queries.emplace_back(kDnsTypeAaaa, IpFamily::V6);
    } else {
        queries.emplace_back(kDnsTypeA, IpFamily::V4);
        queries.emplace_back(kDnsTypeAaaa, IpFamily::V6);
    }

    std::vector<IpAddr> combined;
    core::Error last_err{core::ErrorCode::DnsError, "DNS resolution failed"};

    for (const auto& [qtype, qfam] : queries) {
        bool resolved_this_type = false;
        for (std::size_t idx = 0; idx < nameservers.size(); ++idx) {
            if (stop.stop_requested()) {
                return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::Cancelled,
                                                               "DNS resolution cancelled");
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                if (!combined.empty()) {
                    return core::Result<std::vector<IpAddr>>::ok(std::move(combined));
                }
                return core::Result<std::vector<IpAddr>>::fail(core::ErrorCode::Timeout,
                                                               "DNS resolution timed out");
            }

            const std::size_t remaining_ns = nameservers.size() - idx;
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            auto slice = rem / static_cast<std::int64_t>(remaining_ns);
            if (slice < std::chrono::milliseconds(500)) {
                slice = std::min(rem, std::chrono::milliseconds(500));
            }
            const auto ns_deadline = std::min(deadline, now + slice);

            auto qres = query_single_nameserver(
                binder_.get(), nameservers[idx], host, qtype, qfam, bind_opts, ns_deadline, stop);
            if (qres.has_value()) {
                for (const auto& ip : qres.value()) {
                    push_unique_ip(combined, ip);
                }
                resolved_this_type = true;
                break;
            }

            // Immediately short-circuit on strict interface binding permission denial or cancellation.
            if (qres.error().is(core::ErrorCode::NoRoutableAddress) ||
                qres.error().is(core::ErrorCode::Cancelled)) {
                return core::Result<std::vector<IpAddr>>::fail(qres.error());
            }
            last_err = qres.error();
        }
        (void)resolved_this_type;
    }

    if (!combined.empty()) {
        return core::Result<std::vector<IpAddr>>::ok(std::move(combined));
    }
    return core::Result<std::vector<IpAddr>>::fail(std::move(last_err));
}

}  // namespace ippeek::net
