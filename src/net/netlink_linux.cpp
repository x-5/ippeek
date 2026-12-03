#include "ippeek/net/netlink_linux.hpp"
#include "ippeek/net/socket_binder.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <utility>

namespace ippeek::net {

namespace {

constexpr std::array<std::string_view, 16> kVirtualIfacePrefixes = {
    "docker", "br-", "veth", "virbr", "cni", "flannel", "podman",
    "kube", "cali", "cilium", "tun", "tap", "utun", "tailscale", "wg", "zt",
};

constexpr char to_lower_ascii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

bool starts_with_ci(std::string_view text, std::string_view prefix) noexcept {
    if (text.size() < prefix.size()) {
        return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (to_lower_ascii(text[i]) != to_lower_ascii(prefix[i])) {
            return false;
        }
    }
    return true;
}

bool parse_hex_nibble(char c, std::uint8_t& out) noexcept {
    if (c >= '0' && c <= '9') {
        out = static_cast<std::uint8_t>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        out = static_cast<std::uint8_t>(c - 'a' + 10);
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        out = static_cast<std::uint8_t>(c - 'A' + 10);
        return true;
    }
    return false;
}

bool parse_hex_byte(char hi, char lo, std::uint8_t& out) noexcept {
    std::uint8_t h = 0U;
    std::uint8_t l = 0U;
    if (!parse_hex_nibble(hi, h) || !parse_hex_nibble(lo, l)) {
        return false;
    }
    out = static_cast<std::uint8_t>((h << 4U) | l);
    return true;
}

bool parse_hex_u32(std::string_view s, std::uint32_t& out) noexcept {
    if (s.empty() || s.size() > 8U) {
        return false;
    }
    std::uint32_t val = 0U;
    for (char c : s) {
        std::uint8_t nib = 0U;
        if (!parse_hex_nibble(c, nib)) {
            return false;
        }
        val = (val << 4U) | static_cast<std::uint32_t>(nib);
    }
    out = val;
    return true;
}

std::string format_mac(const std::uint8_t* data, std::size_t len) {
    if (data == nullptr || len != 6U) {
        return {};
    }
    char buf[18]{};
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  static_cast<unsigned int>(data[0]),
                  static_cast<unsigned int>(data[1]),
                  static_cast<unsigned int>(data[2]),
                  static_cast<unsigned int>(data[3]),
                  static_cast<unsigned int>(data[4]),
                  static_cast<unsigned int>(data[5]));
    return std::string(buf);
}

std::string extract_rta_string(const rtattr* rta) {
    if (rta == nullptr) {
        return {};
    }
    const std::size_t payload = static_cast<std::size_t>(RTA_PAYLOAD(rta));
    if (payload == 0U) {
        return {};
    }
    const auto* raw = static_cast<const char*>(RTA_DATA(rta));
    std::size_t len = 0U;
    while (len < payload && raw[len] != '\0') {
        ++len;
    }
    return std::string(raw, len);
}

std::string lookup_iface_name(std::uint32_t index) {
    if (index == 0U) {
        return {};
    }
    char buf[IF_NAMESIZE]{};
    if (::if_indextoname(index, buf) != nullptr) {
        return std::string(buf);
    }
    return {};
}

void append_unique_addr(NetInterface& iface, const InterfaceAddr& candidate) {
    for (auto& existing : iface.addrs) {
        if (existing.addr == candidate.addr && existing.prefix_len == candidate.prefix_len) {
            existing.flags |= candidate.flags;
            return;
        }
    }
    iface.addrs.push_back(candidate);
}

std::uint8_t netmask_prefix_len(const std::uint8_t* bytes, std::size_t count) noexcept {
    if (bytes == nullptr) {
        return 0U;
    }
    std::uint8_t bits = 0U;
    for (std::size_t i = 0; i < count; ++i) {
        std::uint8_t b = bytes[i];
        if (b == 0xFFU) {
            bits = static_cast<std::uint8_t>(bits + 8U);
            continue;
        }
        while ((b & 0x80U) != 0U) {
            ++bits;
            b = static_cast<std::uint8_t>(b << 1U);
        }
        break;
    }
    return bits;
}

template <typename ReqPayload>
core::Result<void> send_netlink_dump(int fd, std::uint16_t type, std::uint32_t seq, const ReqPayload& payload) {
    struct alignas(NLMSG_ALIGNTO) Packet {
        nlmsghdr nlh{};
        ReqPayload body{};
    } pkt{};

    pkt.nlh.nlmsg_len = static_cast<std::uint32_t>(NLMSG_LENGTH(sizeof(ReqPayload)));
    pkt.nlh.nlmsg_type = type;
    pkt.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    pkt.nlh.nlmsg_seq = seq;
    pkt.nlh.nlmsg_pid = 0U;
    pkt.body = payload;

    sockaddr_nl dst{};
    dst.nl_family = AF_NETLINK;

    for (;;) {
        const ssize_t sent = ::sendto(fd, &pkt, pkt.nlh.nlmsg_len, MSG_NOSIGNAL,
                                      reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            return core::Result<void>::fail(core::ErrorCode::SocketError,
                                            std::string("netlink sendto failed: ") + std::strerror(errno));
        }
        if (static_cast<std::size_t>(sent) != pkt.nlh.nlmsg_len) {
            return core::Result<void>::fail(core::ErrorCode::SocketError, "netlink short write");
        }
        return core::Result<void>::ok();
    }
}

template <typename Handler>
core::Result<void> recv_netlink_dump(int fd, std::uint32_t expected_seq, Handler&& on_msg) {
    std::vector<std::uint8_t> buf(32768U);
    constexpr std::size_t kMaxPackets = 4096U;

    for (std::size_t pkt_count = 0; pkt_count < kMaxPackets; ++pkt_count) {
        sockaddr_nl src{};
        socklen_t src_len = sizeof(src);
        const ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0,
                                     reinterpret_cast<sockaddr*>(&src), &src_len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return core::Result<void>::fail(core::ErrorCode::SocketError,
                                            std::string("netlink recvfrom failed: ") + std::strerror(errno));
        }
        if (n == 0) {
            return core::Result<void>::fail(core::ErrorCode::SocketError, "netlink socket closed");
        }
        if (src.nl_pid != 0U) {
            // Ignore spoofed non-kernel netlink packets.
            continue;
        }

        auto remaining = static_cast<unsigned int>(n);
        const auto* nlh = reinterpret_cast<const nlmsghdr*>(buf.data());
        for (; NLMSG_OK(nlh, remaining); nlh = NLMSG_NEXT(nlh, remaining)) {
            if (nlh->nlmsg_seq != expected_seq) {
                continue;
            }
            if (nlh->nlmsg_type == NLMSG_DONE) {
                return core::Result<void>::ok();
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                if (nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    const auto* err = static_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
                    if (err->error == 0) {
                        return core::Result<void>::ok();
                    }
                    const int err_no = -err->error;
                    return core::Result<void>::fail(core::ErrorCode::SocketError,
                                                    std::string("netlink kernel error: ") + std::strerror(err_no));
                }
                return core::Result<void>::fail(core::ErrorCode::SocketError, "malformed NLMSG_ERROR");
            }
            on_msg(nlh);
        }
    }

    return core::Result<void>::fail(core::ErrorCode::SocketError, "netlink dump exceeded packet limit");
}

core::Result<std::vector<NetInterface>> list_via_netlink() {
    ScopedFd fd(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!fd.valid()) {
        return core::Result<std::vector<NetInterface>>::fail(
            core::ErrorCode::SocketError,
            std::string("netlink socket failed: ") + std::strerror(errno));
    }

    timeval tv{};
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(fd.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
        return core::Result<std::vector<NetInterface>>::fail(
            core::ErrorCode::SocketError,
            std::string("netlink bind failed: ") + std::strerror(errno));
    }

    std::map<std::uint32_t, NetInterface> by_index;
    std::uint32_t seq = 1U;

    // 1. RTM_GETLINK
    {
        ifinfomsg req{};
        req.ifi_family = AF_UNSPEC;
        auto sres = send_netlink_dump(fd.get(), RTM_GETLINK, seq, req);
        if (!sres) {
            return core::Result<std::vector<NetInterface>>::fail(sres.error());
        }
        auto rres = recv_netlink_dump(fd.get(), seq, [&](const nlmsghdr* nlh) {
            if (nlh->nlmsg_type != RTM_NEWLINK || nlh->nlmsg_len < NLMSG_LENGTH(sizeof(ifinfomsg))) {
                return;
            }
            const auto* ifi = static_cast<const ifinfomsg*>(NLMSG_DATA(nlh));
            if (ifi->ifi_index <= 0) {
                return;
            }
            const auto idx = static_cast<std::uint32_t>(ifi->ifi_index);
            auto& ni = by_index[idx];
            ni.index = idx;
            ni.up = (ifi->ifi_flags & IFF_UP) != 0U;
            ni.loopback = (ifi->ifi_flags & IFF_LOOPBACK) != 0U;

            int attr_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(ifinfomsg)));
            for (const rtattr* rta = IFLA_RTA(ifi); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
                if (rta->rta_type == IFLA_IFNAME) {
                    ni.name = extract_rta_string(rta);
                    ni.is_virtual = is_virtual_interface_name(ni.name);
                } else if (rta->rta_type == IFLA_ADDRESS && RTA_PAYLOAD(rta) == 6U) {
                    ni.mac = format_mac(static_cast<const std::uint8_t*>(RTA_DATA(rta)), 6U);
                }
            }
        });
        if (!rres) {
            return core::Result<std::vector<NetInterface>>::fail(rres.error());
        }
        ++seq;
    }

    // 2. RTM_GETADDR
    {
        ifaddrmsg req{};
        req.ifa_family = AF_UNSPEC;
        auto sres = send_netlink_dump(fd.get(), RTM_GETADDR, seq, req);
        if (!sres) {
            return core::Result<std::vector<NetInterface>>::fail(sres.error());
        }
        auto rres = recv_netlink_dump(fd.get(), seq, [&](const nlmsghdr* nlh) {
            if (nlh->nlmsg_type != RTM_NEWADDR || nlh->nlmsg_len < NLMSG_LENGTH(sizeof(ifaddrmsg))) {
                return;
            }
            const auto* ifa = static_cast<const ifaddrmsg*>(NLMSG_DATA(nlh));
            if (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) {
                return;
            }
            auto it = by_index.find(ifa->ifa_index);
            if (it == by_index.end()) {
                return;
            }

            std::uint32_t flags = static_cast<std::uint32_t>(ifa->ifa_flags);
            const rtattr* rta_local = nullptr;
            const rtattr* rta_addr = nullptr;

            int attr_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(ifaddrmsg)));
            for (const rtattr* rta = IFA_RTA(ifa); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
                if (rta->rta_type == IFA_LOCAL) {
                    rta_local = rta;
                } else if (rta->rta_type == IFA_ADDRESS) {
                    rta_addr = rta;
                } else if (rta->rta_type == IFA_FLAGS && RTA_PAYLOAD(rta) >= sizeof(std::uint32_t)) {
                    std::memcpy(&flags, RTA_DATA(rta), sizeof(std::uint32_t));
                }
            }

            // Prefer IFA_LOCAL over IFA_ADDRESS (critical for IPv4 point-to-point / PPPoE links).
            const rtattr* chosen = (rta_local != nullptr) ? rta_local : rta_addr;
            if (chosen == nullptr) {
                return;
            }

            InterfaceAddr entry{};
            entry.prefix_len = ifa->ifa_prefixlen;
            entry.flags = flags;

            if (ifa->ifa_family == AF_INET) {
                if (RTA_PAYLOAD(chosen) != 4U) {
                    return;
                }
                std::array<std::uint8_t, 4> bytes{};
                std::memcpy(bytes.data(), RTA_DATA(chosen), 4U);
                entry.addr = IpAddr::from_v4_bytes(bytes);
                append_unique_addr(it->second, entry);
            } else {
                if (RTA_PAYLOAD(chosen) != 16U) {
                    return;
                }
                std::array<std::uint8_t, 16> bytes{};
                std::memcpy(bytes.data(), RTA_DATA(chosen), 16U);
                IpAddr v6 = IpAddr::from_v6_bytes(bytes);
                if (v6.is_link_local_unicast()) {
                    v6 = IpAddr::from_v6_bytes(bytes, ifa->ifa_index);
                }
                entry.addr = v6;
                append_unique_addr(it->second, entry);
            }
        });
        if (!rres) {
            return core::Result<std::vector<NetInterface>>::fail(rres.error());
        }
        ++seq;
    }

    // 3. RTM_GETROUTE (detect default route interfaces for IPv4 and IPv6)
    {
        rtmsg req{};
        req.rtm_family = AF_UNSPEC;
        auto sres = send_netlink_dump(fd.get(), RTM_GETROUTE, seq, req);
        if (sres) {
            (void)recv_netlink_dump(fd.get(), seq, [&](const nlmsghdr* nlh) {
                if (nlh->nlmsg_type != RTM_NEWROUTE || nlh->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) {
                    return;
                }
                const auto* rtm = static_cast<const rtmsg*>(NLMSG_DATA(nlh));
                if (rtm->rtm_family != AF_INET && rtm->rtm_family != AF_INET6) {
                    return;
                }
                if (rtm->rtm_dst_len != 0U || rtm->rtm_type != RTN_UNICAST) {
                    return;
                }

                std::uint32_t table = static_cast<std::uint32_t>(rtm->rtm_table);
                std::vector<std::uint32_t> oifs;

                int attr_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(rtmsg)));
                for (const rtattr* rta = RTM_RTA(rtm); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
                    if (rta->rta_type == RTA_TABLE && RTA_PAYLOAD(rta) >= sizeof(std::uint32_t)) {
                        std::memcpy(&table, RTA_DATA(rta), sizeof(std::uint32_t));
                    } else if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(std::uint32_t)) {
                        std::uint32_t oif = 0U;
                        std::memcpy(&oif, RTA_DATA(rta), sizeof(std::uint32_t));
                        if (oif != 0U) {
                            oifs.push_back(oif);
                        }
                    } else if (rta->rta_type == RTA_MULTIPATH) {
                        int mp_len = static_cast<int>(RTA_PAYLOAD(rta));
                        const auto* nh = static_cast<const rtnexthop*>(RTA_DATA(rta));
                        while (RTNH_OK(nh, mp_len) && nh->rtnh_len >= sizeof(rtnexthop)) {
                            if (nh->rtnh_ifindex > 0) {
                                oifs.push_back(static_cast<std::uint32_t>(nh->rtnh_ifindex));
                            }
                            nh = RTNH_NEXT(nh);
                        }
                    }
                }

                if (table != RT_TABLE_MAIN) {
                    return;
                }

                for (std::uint32_t oif : oifs) {
                    auto it = by_index.find(oif);
                    if (it != by_index.end()) {
                        if (rtm->rtm_family == AF_INET) {
                            it->second.default_route_v4 = true;
                        } else if (rtm->rtm_family == AF_INET6) {
                            it->second.default_route_v6 = true;
                        }
                    }
                }
            });
        }
    }

    std::vector<NetInterface> out;
    out.reserve(by_index.size());
    for (auto& [idx, ni] : by_index) {
        if (!ni.name.empty()) {
            out.push_back(std::move(ni));
        }
    }
    return core::Result<std::vector<NetInterface>>::ok(std::move(out));
}

std::string read_file_best_effort(const char* path) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        return {};
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

core::Result<std::vector<NetInterface>> list_via_getifaddrs() {
    ifaddrs* raw_list = nullptr;
    if (::getifaddrs(&raw_list) != 0) {
        return core::Result<std::vector<NetInterface>>::fail(
            core::ErrorCode::IoError,
            std::string("getifaddrs failed: ") + std::strerror(errno));
    }

    struct IfAddrsGuard {
        ifaddrs* ptr;
        ~IfAddrsGuard() {
            if (ptr != nullptr) {
                ::freeifaddrs(ptr);
            }
        }
    } guard{raw_list};

    const auto proc_v6_flags = LinuxNetlinkInterfaceProvider::parse_proc_if_inet6(
        read_file_best_effort("/proc/net/if_inet6"));

    std::map<std::string, NetInterface> by_name;
    for (ifaddrs* cur = raw_list; cur != nullptr; cur = cur->ifa_next) {
        if (cur->ifa_name == nullptr) {
            continue;
        }
        const std::string name(cur->ifa_name);
        auto& ni = by_name[name];
        if (ni.name.empty()) {
            ni.name = name;
            ni.index = ::if_nametoindex(cur->ifa_name);
            ni.up = (cur->ifa_flags & IFF_UP) != 0U;
            ni.loopback = (cur->ifa_flags & IFF_LOOPBACK) != 0U;
            ni.is_virtual = is_virtual_interface_name(name);
        }

        if (cur->ifa_addr == nullptr) {
            continue;
        }

        const int fam = cur->ifa_addr->sa_family;
        if (fam == AF_PACKET) {
            const auto* sll = reinterpret_cast<const sockaddr_ll*>(cur->ifa_addr);
            if (sll->sll_halen == 6U) {
                ni.mac = format_mac(sll->sll_addr, 6U);
            }
        } else if (fam == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(cur->ifa_addr);
            std::array<std::uint8_t, 4> bytes{};
            std::memcpy(bytes.data(), &sin->sin_addr, 4U);
            InterfaceAddr entry{};
            entry.addr = IpAddr::from_v4_bytes(bytes);
            if (cur->ifa_netmask != nullptr && cur->ifa_netmask->sa_family == AF_INET) {
                const auto* mask = reinterpret_cast<const sockaddr_in*>(cur->ifa_netmask);
                std::array<std::uint8_t, 4> mb{};
                std::memcpy(mb.data(), &mask->sin_addr, 4U);
                entry.prefix_len = netmask_prefix_len(mb.data(), mb.size());
            }
            append_unique_addr(ni, entry);
        } else if (fam == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(cur->ifa_addr);
            std::array<std::uint8_t, 16> bytes{};
            std::memcpy(bytes.data(), &sin6->sin6_addr, 16U);
            IpAddr v6 = IpAddr::from_v6_bytes(bytes, sin6->sin6_scope_id);

            InterfaceAddr entry{};
            entry.addr = v6;
            if (cur->ifa_netmask != nullptr && cur->ifa_netmask->sa_family == AF_INET6) {
                const auto* mask = reinterpret_cast<const sockaddr_in6*>(cur->ifa_netmask);
                std::array<std::uint8_t, 16> mb{};
                std::memcpy(mb.data(), &mask->sin6_addr, 16U);
                entry.prefix_len = netmask_prefix_len(mb.data(), mb.size());
            }
            if (const auto iface_it = proc_v6_flags.find(name); iface_it != proc_v6_flags.end()) {
                if (const auto addr_it = iface_it->second.find(v6); addr_it != iface_it->second.end()) {
                    entry.flags = addr_it->second;
                }
            }
            append_unique_addr(ni, entry);
        }
    }

    std::vector<NetInterface> out;
    out.reserve(by_name.size());
    for (auto& [k, ni] : by_name) {
        out.push_back(std::move(ni));
    }
    std::sort(out.begin(), out.end(), [](const NetInterface& a, const NetInterface& b) {
        if (a.index != b.index) {
            return a.index < b.index;
        }
        return a.name < b.name;
    });
    return core::Result<std::vector<NetInterface>>::ok(std::move(out));
}

}  // namespace

bool is_virtual_interface_name(std::string_view name) noexcept {
    for (std::string_view prefix : kVirtualIfacePrefixes) {
        if (starts_with_ci(name, prefix)) {
            return true;
        }
    }
    return false;
}

std::map<std::string, std::map<IpAddr, std::uint32_t>> LinuxNetlinkInterfaceProvider::parse_proc_if_inet6(
    std::string_view content) {
    std::map<std::string, std::map<IpAddr, std::uint32_t>> out;
    std::size_t pos = 0U;

    while (pos < content.size()) {
        std::size_t nl = content.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = content.size();
        }
        std::string_view line = content.substr(pos, nl - pos);
        pos = (nl < content.size()) ? (nl + 1U) : content.size();

        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1U);
        }

        // Tokenize by ASCII whitespace.
        std::array<std::string_view, 6> fields{};
        std::size_t field_count = 0U;
        std::size_t i = 0U;
        while (i < line.size() && field_count < fields.size()) {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) {
                ++i;
            }
            if (i >= line.size()) {
                break;
            }
            const std::size_t start = i;
            while (i < line.size() && line[i] != ' ' && line[i] != '\t') {
                ++i;
            }
            fields[field_count++] = line.substr(start, i - start);
        }
        if (field_count < 6U) {
            continue;
        }

        const std::string_view addr_hex = fields[0];
        if (addr_hex.size() != 32U) {
            continue;
        }

        std::array<std::uint8_t, 16> bytes{};
        bool hex_ok = true;
        for (std::size_t b = 0U; b < 16U; ++b) {
            if (!parse_hex_byte(addr_hex[b * 2U], addr_hex[b * 2U + 1U], bytes[b])) {
                hex_ok = false;
                break;
            }
        }
        if (!hex_ok) {
            continue;
        }

        std::uint32_t flags = 0U;
        if (!parse_hex_u32(fields[4], flags)) {
            continue;
        }

        const std::string_view ifname = fields[5];
        if (ifname.empty()) {
            continue;
        }

        out[std::string(ifname)][IpAddr::from_v6_bytes(bytes)] = flags;
    }

    return out;
}

core::Result<std::vector<NetInterface>> LinuxNetlinkInterfaceProvider::list() {
    auto nl_res = list_via_netlink();
    if (nl_res.has_value()) {
        return nl_res;
    }
    return list_via_getifaddrs();
}

NetlinkWatcher::~NetlinkWatcher() {
    stop();
}

core::Result<void> NetlinkWatcher::start(Callback cb) {
    if (running_.load(std::memory_order_acquire) || thread_.joinable()) {
        return core::Result<void>::fail(core::ErrorCode::Conflict, "netlink watcher already running");
    }

    ScopedFd nl_fd(::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!nl_fd.valid()) {
        return core::Result<void>::fail(core::ErrorCode::SocketError,
                                        std::string("netlink watcher socket failed: ") + std::strerror(errno));
    }

    sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = static_cast<std::uint32_t>(
        RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE);
    if (::bind(nl_fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        return core::Result<void>::fail(core::ErrorCode::SocketError,
                                        std::string("netlink watcher bind failed: ") + std::strerror(errno));
    }

    ScopedFd wake_fd(::eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC));
    if (!wake_fd.valid()) {
        return core::Result<void>::fail(core::ErrorCode::IoError,
                                        std::string("eventfd failed: ") + std::strerror(errno));
    }

    const int raw_nl = nl_fd.release();
    const int raw_wake = wake_fd.release();
    wake_fd_ = raw_wake;
    running_.store(true, std::memory_order_release);

    try {
        thread_ = std::thread(&NetlinkWatcher::run_loop, this, raw_nl, raw_wake, std::move(cb));
    } catch (...) {
        running_.store(false, std::memory_order_release);
        ::close(raw_nl);
        ::close(raw_wake);
        wake_fd_ = -1;
        return core::Result<void>::fail(core::ErrorCode::InternalError, "failed to launch netlink watcher thread");
    }

    return core::Result<void>::ok();
}

void NetlinkWatcher::stop() {
    running_.store(false, std::memory_order_release);
    if (wake_fd_ >= 0) {
        const std::uint64_t one = 1U;
        const ssize_t ignored = ::write(wake_fd_, &one, sizeof(one));
        (void)ignored;
    }
    if (thread_.joinable()) {
        thread_.join();
    }
    if (wake_fd_ >= 0) {
        ::close(wake_fd_);
        wake_fd_ = -1;
    }
}

void NetlinkWatcher::run_loop(int nl_fd, int wake_fd, Callback cb) {
    ScopedFd nl_guard(nl_fd);
    std::vector<std::uint8_t> buf(16384U);

    while (running_.load(std::memory_order_acquire)) {
        pollfd pfds[2]{};
        pfds[0].fd = nl_guard.get();
        pfds[0].events = POLLIN;
        pfds[1].fd = wake_fd;
        pfds[1].events = POLLIN;

        const int rc = ::poll(pfds, 2U, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
            std::uint64_t val = 0U;
            while (::read(wake_fd, &val, sizeof(val)) > 0) {
            }
            if (!running_.load(std::memory_order_acquire)) {
                break;
            }
        }

        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            // Drain possible error condition (e.g. ENOBUFS) before checking if fatal.
            const ssize_t probe = ::recv(nl_guard.get(), buf.data(), buf.size(), MSG_DONTWAIT);
            if (probe < 0 && errno != ENOBUFS && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                break;
            }
            continue;
        }

        if ((pfds[0].revents & POLLIN) == 0) {
            continue;
        }

        for (;;) {
            sockaddr_nl src{};
            socklen_t src_len = sizeof(src);
            const ssize_t n = ::recvfrom(nl_guard.get(), buf.data(), buf.size(), 0,
                                         reinterpret_cast<sockaddr*>(&src), &src_len);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == ENOBUFS) {
                    // Kernel queue overflow; continue reading subsequent notifications.
                    continue;
                }
                running_.store(false, std::memory_order_release);
                break;
            }
            if (n == 0) {
                running_.store(false, std::memory_order_release);
                break;
            }
            if (src.nl_pid != 0U) {
                continue;
            }

            auto remaining = static_cast<unsigned int>(n);
            const auto* nlh = reinterpret_cast<const nlmsghdr*>(buf.data());
            for (; NLMSG_OK(nlh, remaining); nlh = NLMSG_NEXT(nlh, remaining)) {
                NetlinkEvent ev{};
                bool emit = false;

                if ((nlh->nlmsg_type == RTM_NEWLINK || nlh->nlmsg_type == RTM_DELLINK) &&
                    nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(ifinfomsg))) {
                    const auto* ifi = static_cast<const ifinfomsg*>(NLMSG_DATA(nlh));
                    ev.kind = NetlinkEvent::Kind::LinkChange;
                    if (ifi->ifi_index > 0) {
                        ev.iface_index = static_cast<std::uint32_t>(ifi->ifi_index);
                    }
                    int attr_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(ifinfomsg)));
                    for (const rtattr* rta = IFLA_RTA(ifi); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
                        if (rta->rta_type == IFLA_IFNAME) {
                            ev.iface_name = extract_rta_string(rta);
                            break;
                        }
                    }
                    if (ev.iface_name.empty()) {
                        ev.iface_name = lookup_iface_name(ev.iface_index);
                    }
                    emit = true;
                } else if ((nlh->nlmsg_type == RTM_NEWADDR || nlh->nlmsg_type == RTM_DELADDR) &&
                           nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(ifaddrmsg))) {
                    const auto* ifa = static_cast<const ifaddrmsg*>(NLMSG_DATA(nlh));
                    ev.kind = NetlinkEvent::Kind::AddrChange;
                    ev.iface_index = ifa->ifa_index;
                    int attr_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(ifaddrmsg)));
                    for (const rtattr* rta = IFA_RTA(ifa); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
                        if (rta->rta_type == IFA_LABEL) {
                            ev.iface_name = extract_rta_string(rta);
                            break;
                        }
                    }
                    if (ev.iface_name.empty()) {
                        ev.iface_name = lookup_iface_name(ev.iface_index);
                    }
                    emit = true;
                } else if ((nlh->nlmsg_type == RTM_NEWROUTE || nlh->nlmsg_type == RTM_DELROUTE) &&
                           nlh->nlmsg_len >= NLMSG_LENGTH(sizeof(rtmsg))) {
                    const auto* rtm = static_cast<const rtmsg*>(NLMSG_DATA(nlh));
                    ev.kind = NetlinkEvent::Kind::RouteChange;
                    int attr_len = static_cast<int>(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(rtmsg)));
                    for (const rtattr* rta = RTM_RTA(rtm); RTA_OK(rta, attr_len); rta = RTA_NEXT(rta, attr_len)) {
                        if (rta->rta_type == RTA_OIF && RTA_PAYLOAD(rta) >= sizeof(std::uint32_t)) {
                            std::memcpy(&ev.iface_index, RTA_DATA(rta), sizeof(std::uint32_t));
                            break;
                        }
                    }
                    ev.iface_name = lookup_iface_name(ev.iface_index);
                    emit = true;
                }

                if (emit && cb && running_.load(std::memory_order_acquire)) {
                    try {
                        cb(ev);
                    } catch (...) {
                        // Never allow callback exception to terminate the watcher thread.
                    }
                }
            }
        }
    }

    running_.store(false, std::memory_order_release);
}

}  // namespace ippeek::net
