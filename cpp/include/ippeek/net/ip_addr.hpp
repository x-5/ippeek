#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ippeek::net {

enum class IpFamily : std::uint8_t {
    None = 0,
    V4 = 4,
    V6 = 6,
};

[[nodiscard]] constexpr std::string_view ip_family_name(IpFamily f) noexcept {
    switch (f) {
        case IpFamily::V4: return "ipv4";
        case IpFamily::V6: return "ipv6";
        case IpFamily::None: return "none";
    }
    return "none";
}

enum class IpScope : std::uint8_t {
    Invalid = 0,
    Public,
    Private,
    Cgnat,
    Loopback,
    LinkLocal,
    Multicast,
    Unspecified,
    Reserved,
};

[[nodiscard]] constexpr std::string_view ip_scope_name(IpScope s) noexcept {
    switch (s) {
        case IpScope::Invalid: return "invalid";
        case IpScope::Public: return "public";
        case IpScope::Private: return "private";
        case IpScope::Cgnat: return "cgnat";
        case IpScope::Loopback: return "loopback";
        case IpScope::LinkLocal: return "link_local";
        case IpScope::Multicast: return "multicast";
        case IpScope::Unspecified: return "unspecified";
        case IpScope::Reserved: return "reserved";
    }
    return "invalid";
}

// Zero-heap-allocation value type representing an IPv4 or IPv6 address in network byte order.
class IpAddr {
public:
    constexpr IpAddr() noexcept = default;

    static constexpr IpAddr from_v4_bytes(std::array<std::uint8_t, 4> b) noexcept {
        IpAddr addr;
        addr.family_ = IpFamily::V4;
        addr.bytes_[0] = b[0];
        addr.bytes_[1] = b[1];
        addr.bytes_[2] = b[2];
        addr.bytes_[3] = b[3];
        return addr;
    }

    static constexpr IpAddr from_v6_bytes(std::array<std::uint8_t, 16> b, std::uint32_t scope_id = 0) noexcept {
        IpAddr addr;
        addr.family_ = IpFamily::V6;
        addr.bytes_ = b;
        addr.scope_id_ = scope_id;
        return addr;
    }

    [[nodiscard]] static std::optional<IpAddr> parse(std::string_view text) noexcept;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return family_ != IpFamily::None; }
    [[nodiscard]] constexpr IpFamily family() const noexcept { return family_; }
    [[nodiscard]] constexpr bool is_v4() const noexcept { return family_ == IpFamily::V4; }
    [[nodiscard]] constexpr bool is_v6() const noexcept { return family_ == IpFamily::V6; }
    [[nodiscard]] constexpr std::uint32_t scope_id() const noexcept { return scope_id_; }
    [[nodiscard]] constexpr IpAddr without_scope() const noexcept {
        IpAddr copy = *this;
        copy.scope_id_ = 0;
        return copy;
    }

    [[nodiscard]] constexpr const std::array<std::uint8_t, 16>& raw_bytes() const noexcept { return bytes_; }
    [[nodiscard]] constexpr std::array<std::uint8_t, 4> v4_bytes() const noexcept {
        return {bytes_[0], bytes_[1], bytes_[2], bytes_[3]};
    }
    [[nodiscard]] constexpr std::uint32_t v4_host_u32() const noexcept {
        return (static_cast<std::uint32_t>(bytes_[0]) << 24) |
               (static_cast<std::uint32_t>(bytes_[1]) << 16) |
               (static_cast<std::uint32_t>(bytes_[2]) << 8) |
               static_cast<std::uint32_t>(bytes_[3]);
    }

    [[nodiscard]] bool is_v4_mapped_v6() const noexcept;
    [[nodiscard]] bool is_unspecified() const noexcept;
    [[nodiscard]] bool is_loopback() const noexcept;
    [[nodiscard]] bool is_multicast() const noexcept;
    [[nodiscard]] bool is_link_local_unicast() const noexcept;
    [[nodiscard]] bool is_private() const noexcept;
    [[nodiscard]] bool is_cgnat() const noexcept;
    [[nodiscard]] bool is_public() const noexcept;
    [[nodiscard]] IpScope classify() const noexcept;

    // Canonical RFC 5952 string representation (without zone suffix).
    [[nodiscard]] std::string to_string() const;

    [[nodiscard]] constexpr bool operator==(const IpAddr& other) const noexcept {
        return family_ == other.family_ && bytes_ == other.bytes_;
    }
    [[nodiscard]] constexpr std::strong_ordering operator<=>(const IpAddr& other) const noexcept {
        if (auto c = family_ <=> other.family_; c != 0) return c;
        return bytes_ <=> other.bytes_;
    }

private:
    IpFamily family_{IpFamily::None};
    std::array<std::uint8_t, 16> bytes_{};
    std::uint32_t scope_id_{0};
};

class CidrPrefix {
public:
    constexpr CidrPrefix() noexcept = default;
    constexpr CidrPrefix(IpAddr network, std::uint8_t prefix_len) noexcept
        : network_(network), prefix_len_(prefix_len) {}

    [[nodiscard]] static std::optional<CidrPrefix> parse(std::string_view text) noexcept;

    [[nodiscard]] constexpr bool is_valid() const noexcept { return network_.is_valid(); }
    [[nodiscard]] constexpr IpFamily family() const noexcept { return network_.family(); }
    [[nodiscard]] constexpr std::uint8_t prefix_len() const noexcept { return prefix_len_; }
    [[nodiscard]] bool contains(const IpAddr& addr) const noexcept;

private:
    IpAddr network_;
    std::uint8_t prefix_len_{0};
};

}  // namespace ippeek::net
