#pragma once

#include "ippeek/core/expected.hpp"
#include "ippeek/net/ip_addr.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::net {

// Linux rtnetlink IFA_F_* bitmask constants (32-bit full flags).
inline constexpr std::uint32_t kIfaFlagTemporary  = 0x01U;  // IFA_F_TEMPORARY / IFA_F_SECONDARY
inline constexpr std::uint32_t kIfaFlagDadFailed  = 0x08U;  // IFA_F_DADFAILED
inline constexpr std::uint32_t kIfaFlagDeprecated = 0x20U;  // IFA_F_DEPRECATED
inline constexpr std::uint32_t kIfaFlagTentative  = 0x40U;  // IFA_F_TENTATIVE
inline constexpr std::uint32_t kIfaFlagPermanent  = 0x80U;  // IFA_F_PERMANENT

struct InterfaceAddr {
    IpAddr addr;
    std::uint8_t prefix_len{0};
    std::uint32_t flags{0};

    [[nodiscard]] bool is_temporary() const noexcept { return (flags & kIfaFlagTemporary) != 0; }
    [[nodiscard]] bool is_deprecated() const noexcept { return (flags & kIfaFlagDeprecated) != 0; }
    [[nodiscard]] bool is_tentative() const noexcept { return (flags & kIfaFlagTentative) != 0; }
    [[nodiscard]] bool is_dad_failed() const noexcept { return (flags & kIfaFlagDadFailed) != 0; }
    [[nodiscard]] bool is_unusable_v6() const noexcept {
        return addr.is_v6() && (is_deprecated() || is_tentative() || is_dad_failed());
    }
};

struct NetInterface {
    std::uint32_t index{0};
    std::string name;
    bool up{false};
    bool loopback{false};
    bool is_virtual{false};
    bool default_route_v4{false};
    bool default_route_v6{false};
    std::string mac;
    std::vector<InterfaceAddr> addrs;
};

[[nodiscard]] bool is_virtual_interface_name(std::string_view name) noexcept;

class IInterfaceProvider {
public:
    virtual ~IInterfaceProvider() = default;
    [[nodiscard]] virtual core::Result<std::vector<NetInterface>> list() = 0;
};

}  // namespace ippeek::net
