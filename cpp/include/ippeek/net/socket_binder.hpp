#pragma once

#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/net/ip_addr.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace ippeek::net {

struct BindOptions {
    std::string iface_name;
    std::optional<IpAddr> local_ip;
};

// RAII file descriptor wrapper for safe non-leaking socket handling.
class ScopedFd {
public:
    ScopedFd() noexcept = default;
    explicit ScopedFd(int fd) noexcept : fd_(fd) {}
    ~ScopedFd();

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    ScopedFd(ScopedFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    ScopedFd& operator=(ScopedFd&& other) noexcept;

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    int release() noexcept;
    void reset(int fd = -1) noexcept;

private:
    int fd_{-1};
};

// Injectable abstraction for SO_BINDTODEVICE + bind(local_ip) + non-blocking TCP connect.
class ISocketBinder {
public:
    virtual ~ISocketBinder() = default;

    // Applies SO_BINDTODEVICE and/or local IP binding according to strict anti-leak policy:
    // if iface_name is non-empty and SO_BINDTODEVICE fails with EPERM/EACCES:
    //   - when local_ip is present, safely falls back to local_ip binding;
    //   - when local_ip is absent, returns ErrorCode::NoRoutableAddress (never falls back to default route).
    [[nodiscard]] virtual core::Result<void> bind_socket(int fd, IpFamily family, const BindOptions& opts) const = 0;

    // Creates a SOCK_CLOEXEC|SOCK_NONBLOCK TCP socket, binds it, and connects with deadline + stop_token.
    [[nodiscard]] virtual core::Result<ScopedFd> connect_tcp(const IpAddr& remote_ip,
                                                             std::uint16_t port,
                                                             const BindOptions& opts,
                                                             core::SteadyTimePoint deadline,
                                                             std::stop_token stop = {}) const = 0;
};

class PosixSocketBinder final : public ISocketBinder {
public:
    using BindDeviceFn = std::function<int(int fd, std::string_view iface_name)>;

    explicit PosixSocketBinder(BindDeviceFn bind_device_fn = nullptr);

    [[nodiscard]] core::Result<void> bind_socket(int fd, IpFamily family, const BindOptions& opts) const override;
    [[nodiscard]] core::Result<ScopedFd> connect_tcp(const IpAddr& remote_ip,
                                                     std::uint16_t port,
                                                     const BindOptions& opts,
                                                     core::SteadyTimePoint deadline,
                                                     std::stop_token stop = {}) const override;

private:
    BindDeviceFn bind_device_fn_;
};

// Polls a single fd for readability or writability until deadline or cancellation.
[[nodiscard]] core::Result<void> poll_fd_until(int fd,
                                               short events,
                                               core::SteadyTimePoint deadline,
                                               std::stop_token stop = {});

}  // namespace ippeek::net
