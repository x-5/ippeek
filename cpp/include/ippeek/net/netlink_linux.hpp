#pragma once

#include "ippeek/core/expected.hpp"
#include "ippeek/net/interface.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace ippeek::net {

struct NetlinkEvent {
    enum class Kind : std::uint8_t {
        LinkChange = 0,
        AddrChange,
        RouteChange,
    };
    Kind kind{Kind::AddrChange};
    std::uint32_t iface_index{0};
    std::string iface_name;
};

// Linux NETLINK_ROUTE provider (RTM_GETLINK + RTM_GETADDR + RTM_GETROUTE)
// with automatic fallback to getifaddrs() + /proc/net/if_inet6 in restricted sandboxes.
class LinuxNetlinkInterfaceProvider final : public IInterfaceProvider {
public:
    [[nodiscard]] core::Result<std::vector<NetInterface>> list() override;

    // Pure parser exposed for deterministic unit testing of /proc/net/if_inet6 fallback.
    [[nodiscard]] static std::map<std::string, std::map<IpAddr, std::uint32_t>> parse_proc_if_inet6(
        std::string_view content);
};

// Watches Linux NETLINK_ROUTE multicast groups (LINK/ADDR/ROUTE) on a dedicated low-overhead thread
// using a wakeup eventfd for immediate clean shutdown.
class NetlinkWatcher {
public:
    using Callback = std::function<void(const NetlinkEvent&)>;

    NetlinkWatcher() = default;
    ~NetlinkWatcher();

    NetlinkWatcher(const NetlinkWatcher&) = delete;
    NetlinkWatcher& operator=(const NetlinkWatcher&) = delete;

    [[nodiscard]] core::Result<void> start(Callback cb);
    void stop();
    [[nodiscard]] bool running() const noexcept { return running_.load(std::memory_order_acquire); }

private:
    void run_loop(int nl_fd, int wake_fd, Callback cb);

    std::atomic<bool> running_{false};
    int wake_fd_{-1};
    std::thread thread_;
};

}  // namespace ippeek::net
