#include "ippeek/net/ip_addr.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstring>

namespace ippeek::net {

namespace {

constexpr bool is_ascii_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

constexpr bool is_ascii_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

constexpr bool match_v4_prefix(std::uint32_t ip, std::uint32_t net, std::uint8_t bits) noexcept {
    if (bits == 0U) {
        return true;
    }
    const std::uint32_t mask = (bits >= 32U) ? 0xFFFFFFFFU : (0xFFFFFFFFU << (32U - bits));
    return (ip & mask) == (net & mask);
}

bool is_v4_reserved(std::uint32_t ip) noexcept {
    // 0.0.0.0/8 (RFC 1122 "This host on this network"; 0.0.0.0 itself is classified Unspecified first)
    if (match_v4_prefix(ip, 0x00000000U, 8U)) return true;
    // 192.0.0.0/24 (RFC 6890 IETF Protocol Assignments)
    if (match_v4_prefix(ip, 0xC0000000U, 24U)) return true;
    // 192.0.2.0/24 (RFC 5737 TEST-NET-1)
    if (match_v4_prefix(ip, 0xC0000200U, 24U)) return true;
    // 198.18.0.0/15 (RFC 2544 Benchmarking)
    if (match_v4_prefix(ip, 0xC6120000U, 15U)) return true;
    // 198.51.100.0/24 (RFC 5737 TEST-NET-2)
    if (match_v4_prefix(ip, 0xC6336400U, 24U)) return true;
    // 203.0.113.0/24 (RFC 5737 TEST-NET-3)
    if (match_v4_prefix(ip, 0xCB007100U, 24U)) return true;
    // 240.0.0.0/4 (RFC 1112 Reserved for Future Use + 255.255.255.255 Limited Broadcast)
    if (match_v4_prefix(ip, 0xF0000000U, 4U)) return true;
    return false;
}

bool is_v6_reserved(const std::array<std::uint8_t, 16>& b) noexcept {
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    bool v4_mapped = true;
    for (std::size_t i = 0; i < 10U; ++i) {
        if (b[i] != 0U) {
            v4_mapped = false;
            break;
        }
    }
    if (v4_mapped && b[10] == 0xFFU && b[11] == 0xFFU) {
        return true;
    }

    // 64:ff9b::/96 (RFC 6052 Well-Known Prefix NAT64)
    if (b[0] == 0x00U && b[1] == 0x64U && b[2] == 0xFFU && b[3] == 0x9BU) {
        bool zero_mid = true;
        for (std::size_t i = 4U; i < 12U; ++i) {
            if (b[i] != 0U) {
                zero_mid = false;
                break;
            }
        }
        if (zero_mid) {
            return true;
        }
        // 64:ff9b:1::/48 (RFC 8215 Local-Use NAT64)
        if (b[4] == 0x00U && b[5] == 0x01U) {
            return true;
        }
    }

    // 100::/64 (RFC 6666 Discard-Only)
    if (b[0] == 0x01U && b[1] == 0x00U && b[2] == 0x00U && b[3] == 0x00U &&
        b[4] == 0x00U && b[5] == 0x00U && b[6] == 0x00U && b[7] == 0x00U) {
        return true;
    }

    // 2001::/32 (RFC 4380 Teredo)
    if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x00U && b[3] == 0x00U) {
        return true;
    }

    // 2001:2::/48 (RFC 5180 Benchmarking)
    if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x00U && b[3] == 0x02U &&
        b[4] == 0x00U && b[5] == 0x00U) {
        return true;
    }

    // 2001:db8::/32 (RFC 3849 Documentation)
    if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x0DU && b[3] == 0xB8U) {
        return true;
    }

    // 2002::/16 (RFC 3056 6to4)
    if (b[0] == 0x20U && b[1] == 0x02U) {
        return true;
    }

    // 3fff::/20 (RFC 9637 Documentation)
    if (b[0] == 0x3FU && b[1] == 0xFFU && (b[2] & 0xF0U) == 0x00U) {
        return true;
    }

    // fec0::/10 (RFC 3879 Site-Local deprecated)
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0xC0U) {
        return true;
    }

    return false;
}

}  // namespace

std::optional<IpAddr> IpAddr::parse(std::string_view text) noexcept {
    // Reject empty strings or overly long strings (max valid IPv6 literal is 45 chars).
    if (text.empty() || text.size() > 63U) {
        return std::nullopt;
    }

    bool has_colon = false;
    for (char c : text) {
        if (c == ':') {
            has_colon = true;
        } else if (c == '.') {
            // Allowed in IPv4 and IPv4-embedded IPv6 literals.
        } else if (is_ascii_hex(c)) {
            // Allowed in IPv6 (and digits in IPv4).
        } else {
            // Rejects whitespace, NUL, '%zone', brackets, slashes, control chars, etc.
            return std::nullopt;
        }
    }

    char buf[64]{};
    std::memcpy(buf, text.data(), text.size());
    buf[text.size()] = '\0';

    if (has_colon) {
        in6_addr in6{};
        if (::inet_pton(AF_INET6, buf, &in6) != 1) {
            return std::nullopt;
        }
        std::array<std::uint8_t, 16> bytes{};
        std::memcpy(bytes.data(), &in6, bytes.size());
        return from_v6_bytes(bytes);
    }

    // For IPv4, also reject hex letters a-f/A-F upfront.
    for (char c : text) {
        if (!is_ascii_digit(c) && c != '.') {
            return std::nullopt;
        }
    }

    in_addr in4{};
    if (::inet_pton(AF_INET, buf, &in4) != 1) {
        return std::nullopt;
    }
    std::array<std::uint8_t, 4> bytes{};
    std::memcpy(bytes.data(), &in4, bytes.size());
    return from_v4_bytes(bytes);
}

bool IpAddr::is_v4_mapped_v6() const noexcept {
    if (!is_v6()) {
        return false;
    }
    for (std::size_t i = 0; i < 10U; ++i) {
        if (bytes_[i] != 0U) {
            return false;
        }
    }
    return bytes_[10] == 0xFFU && bytes_[11] == 0xFFU;
}

bool IpAddr::is_unspecified() const noexcept {
    if (is_v4()) {
        return v4_host_u32() == 0U;
    }
    if (is_v6()) {
        for (std::uint8_t b : bytes_) {
            if (b != 0U) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool IpAddr::is_loopback() const noexcept {
    if (is_v4()) {
        return bytes_[0] == 127U;
    }
    if (is_v6()) {
        for (std::size_t i = 0; i < 15U; ++i) {
            if (bytes_[i] != 0U) {
                return false;
            }
        }
        return bytes_[15] == 1U;
    }
    return false;
}

bool IpAddr::is_multicast() const noexcept {
    if (is_v4()) {
        return (bytes_[0] & 0xF0U) == 0xE0U;
    }
    if (is_v6()) {
        return bytes_[0] == 0xFFU;
    }
    return false;
}

bool IpAddr::is_link_local_unicast() const noexcept {
    if (is_v4()) {
        return bytes_[0] == 169U && bytes_[1] == 254U;
    }
    if (is_v6()) {
        return bytes_[0] == 0xFEU && (bytes_[1] & 0xC0U) == 0x80U;
    }
    return false;
}

bool IpAddr::is_private() const noexcept {
    if (is_v4()) {
        const std::uint32_t ip = v4_host_u32();
        return match_v4_prefix(ip, 0x0A000000U, 8U) ||   // 10.0.0.0/8
               match_v4_prefix(ip, 0xAC100000U, 12U) ||  // 172.16.0.0/12
               match_v4_prefix(ip, 0xC0A80000U, 16U);    // 192.168.0.0/16
    }
    if (is_v6()) {
        // fc00::/7 (RFC 4193 Unique Local Address)
        return (bytes_[0] & 0xFEU) == 0xFCU;
    }
    return false;
}

bool IpAddr::is_cgnat() const noexcept {
    if (!is_v4()) {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 Shared Address Space)
    return bytes_[0] == 100U && (bytes_[1] & 0xC0U) == 64U;
}

IpScope IpAddr::classify() const noexcept {
    if (!is_valid()) {
        return IpScope::Invalid;
    }
    if (is_unspecified()) {
        return IpScope::Unspecified;
    }
    if (is_loopback()) {
        return IpScope::Loopback;
    }
    if (is_multicast()) {
        return IpScope::Multicast;
    }
    if (is_link_local_unicast()) {
        return IpScope::LinkLocal;
    }
    if (is_private()) {
        return IpScope::Private;
    }
    if (is_cgnat()) {
        return IpScope::Cgnat;
    }
    if (is_v4()) {
        if (is_v4_reserved(v4_host_u32())) {
            return IpScope::Reserved;
        }
        return IpScope::Public;
    }
    if (is_v6_reserved(bytes_)) {
        return IpScope::Reserved;
    }
    return IpScope::Public;
}

bool IpAddr::is_public() const noexcept {
    return classify() == IpScope::Public;
}

std::string IpAddr::to_string() const {
    if (is_v4()) {
        char buf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, bytes_.data(), buf, sizeof(buf)) == nullptr) {
            return {};
        }
        return std::string(buf);
    }
    if (is_v6()) {
        char buf[INET6_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET6, bytes_.data(), buf, sizeof(buf)) == nullptr) {
            return {};
        }
        return std::string(buf);
    }
    return {};
}

std::optional<CidrPrefix> CidrPrefix::parse(std::string_view text) noexcept {
    const std::size_t slash = text.find('/');
    if (slash == std::string_view::npos || slash == 0U || slash + 1U >= text.size()) {
        return std::nullopt;
    }
    // Reject multiple slashes.
    if (text.find('/', slash + 1U) != std::string_view::npos) {
        return std::nullopt;
    }

    const auto ip = IpAddr::parse(text.substr(0U, slash));
    if (!ip.has_value()) {
        return std::nullopt;
    }

    const std::string_view len_str = text.substr(slash + 1U);
    if (len_str.empty() || len_str.size() > 3U) {
        return std::nullopt;
    }
    if (len_str.size() > 1U && len_str[0] == '0') {
        return std::nullopt;
    }

    std::uint32_t prefix_val = 0U;
    for (char c : len_str) {
        if (!is_ascii_digit(c)) {
            return std::nullopt;
        }
        prefix_val = prefix_val * 10U + static_cast<std::uint32_t>(c - '0');
    }

    const std::uint32_t max_bits = ip->is_v4() ? 32U : 128U;
    if (prefix_val > max_bits) {
        return std::nullopt;
    }

    return CidrPrefix(*ip, static_cast<std::uint8_t>(prefix_val));
}

bool CidrPrefix::contains(const IpAddr& addr) const noexcept {
    if (!is_valid() || !addr.is_valid() || family() != addr.family()) {
        return false;
    }

    const std::uint8_t max_bits = network_.is_v4() ? 32U : 128U;
    if (prefix_len_ > max_bits) {
        return false;
    }
    if (prefix_len_ == 0U) {
        return true;
    }

    const std::size_t full_bytes = static_cast<std::size_t>(prefix_len_) / 8U;
    const std::uint8_t rem_bits = static_cast<std::uint8_t>(prefix_len_ % 8U);
    const auto& net_bytes = network_.raw_bytes();
    const auto& addr_bytes = addr.raw_bytes();

    for (std::size_t i = 0; i < full_bytes; ++i) {
        if (net_bytes[i] != addr_bytes[i]) {
            return false;
        }
    }
    if (rem_bits > 0U) {
        const std::uint8_t mask = static_cast<std::uint8_t>(0xFFU << (8U - rem_bits));
        if ((net_bytes[full_bytes] & mask) != (addr_bytes[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

}  // namespace ippeek::net
