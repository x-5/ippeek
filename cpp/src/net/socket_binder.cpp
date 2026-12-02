#include "ippeek/net/socket_binder.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace ippeek::net {

namespace {

int default_bind_to_device(int fd, std::string_view iface_name) {
    char buf[IFNAMSIZ]{};
    std::memcpy(buf, iface_name.data(), iface_name.size());
    const auto optlen = static_cast<socklen_t>(iface_name.size() + 1U);
    if (::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, buf, optlen) != 0) {
        return errno;
    }
    return 0;
}

}  // namespace

ScopedFd::~ScopedFd() {
    reset(-1);
}

ScopedFd& ScopedFd::operator=(ScopedFd&& other) noexcept {
    if (this != &other) {
        reset(other.release());
    }
    return *this;
}

int ScopedFd::release() noexcept {
    const int tmp = fd_;
    fd_ = -1;
    return tmp;
}

void ScopedFd::reset(int fd) noexcept {
    if (fd_ >= 0 && fd_ != fd) {
        ::close(fd_);
    }
    fd_ = fd;
}

core::Result<void> poll_fd_until(int fd,
                                 short events,
                                 core::SteadyTimePoint deadline,
                                 std::stop_token stop) {
    if (fd < 0) {
        return core::Result<void>::fail(core::ErrorCode::InvalidArgument, "invalid file descriptor");
    }

    for (;;) {
        if (stop.stop_requested()) {
            return core::Result<void>::fail(core::ErrorCode::Cancelled, "operation cancelled");
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return core::Result<void>::fail(core::ErrorCode::Timeout, "socket poll timed out");
        }

        const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int slice_ms = static_cast<int>(std::clamp<std::int64_t>(rem_ms, 1, 50));

        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;

        const int rc = ::poll(&pfd, 1U, slice_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return core::Result<void>::fail(core::ErrorCode::SocketError,
                                            std::string("poll failed: ") + std::strerror(errno));
        }
        if (rc == 0) {
            continue;
        }
        if ((pfd.revents & POLLNVAL) != 0) {
            return core::Result<void>::fail(core::ErrorCode::SocketError, "poll reported invalid fd");
        }
        if ((pfd.revents & (events | POLLERR | POLLHUP)) != 0) {
            return core::Result<void>::ok();
        }
    }
}

PosixSocketBinder::PosixSocketBinder(BindDeviceFn bind_device_fn)
    : bind_device_fn_(std::move(bind_device_fn)) {}

core::Result<void> PosixSocketBinder::bind_socket(int fd, IpFamily family, const BindOptions& opts) const {
    if (fd < 0) {
        return core::Result<void>::fail(core::ErrorCode::InvalidArgument, "invalid socket fd");
    }
    if (family != IpFamily::V4 && family != IpFamily::V6) {
        return core::Result<void>::fail(core::ErrorCode::InvalidArgument, "invalid IP family");
    }

    const bool has_local_ip = opts.local_ip.has_value() && opts.local_ip->is_valid();

    if (!opts.iface_name.empty()) {
        if (opts.iface_name.size() >= IFNAMSIZ ||
            opts.iface_name.find('\0') != std::string::npos) {
            return core::Result<void>::fail(core::ErrorCode::InvalidArgument,
                                            "invalid interface name for SO_BINDTODEVICE");
        }

        int bind_err = 0;
        if (bind_device_fn_) {
            errno = 0;
            const int rc = bind_device_fn_(fd, opts.iface_name);
            if (rc < 0) {
                bind_err = (errno != 0) ? errno : EIO;
            } else {
                bind_err = rc;
            }
        } else {
            bind_err = default_bind_to_device(fd, opts.iface_name);
        }

        if (bind_err != 0) {
            if (bind_err == EPERM || bind_err == EACCES) {
                if (!has_local_ip) {
                    return core::Result<void>::fail(
                        core::ErrorCode::NoRoutableAddress,
                        "interface " + opts.iface_name +
                            ": no routable address (SO_BINDTODEVICE not permitted)");
                }
                // Permission denied for SO_BINDTODEVICE, fall through to bind(local_ip).
            } else {
                return core::Result<void>::fail(
                    core::ErrorCode::SocketError,
                    "SO_BINDTODEVICE(" + opts.iface_name + ") failed: " + std::strerror(bind_err));
            }
        }
    }

    if (opts.local_ip.has_value()) {
        if (!opts.local_ip->is_valid() || opts.local_ip->family() != family) {
            return core::Result<void>::fail(core::ErrorCode::InvalidArgument,
                                            "local_ip family does not match socket family");
        }

        if (family == IpFamily::V4) {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_port = 0U;
            const auto b = opts.local_ip->v4_bytes();
            std::memcpy(&sin.sin_addr, b.data(), b.size());
            if (::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
                return core::Result<void>::fail(
                    core::ErrorCode::SocketError,
                    std::string("bind local IPv4 failed: ") + std::strerror(errno));
            }
        } else {
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_port = 0U;
            sin6.sin6_scope_id = opts.local_ip->scope_id();
            const auto& b = opts.local_ip->raw_bytes();
            std::memcpy(&sin6.sin6_addr, b.data(), b.size());
            if (::bind(fd, reinterpret_cast<const sockaddr*>(&sin6), sizeof(sin6)) != 0) {
                return core::Result<void>::fail(
                    core::ErrorCode::SocketError,
                    std::string("bind local IPv6 failed: ") + std::strerror(errno));
            }
        }
    }

    return core::Result<void>::ok();
}

core::Result<ScopedFd> PosixSocketBinder::connect_tcp(const IpAddr& remote_ip,
                                                      std::uint16_t port,
                                                      const BindOptions& opts,
                                                      core::SteadyTimePoint deadline,
                                                      std::stop_token stop) const {
    if (stop.stop_requested()) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::Cancelled, "connect cancelled");
    }
    if (!remote_ip.is_valid() || port == 0U) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::InvalidArgument, "invalid remote address or port");
    }
    if (std::chrono::steady_clock::now() >= deadline) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::Timeout, "connect deadline already expired");
    }

    const int af = remote_ip.is_v6() ? AF_INET6 : AF_INET;
    ScopedFd sock(::socket(af, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    if (!sock.valid()) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::SocketError,
                                            std::string("socket failed: ") + std::strerror(errno));
    }

    auto bind_res = bind_socket(sock.get(), remote_ip.family(), opts);
    if (!bind_res) {
        return core::Result<ScopedFd>::fail(bind_res.error());
    }

    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    if (remote_ip.is_v4()) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        const auto b = remote_ip.v4_bytes();
        std::memcpy(&sin->sin_addr, b.data(), b.size());
        ss_len = sizeof(sockaddr_in);
    } else {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_scope_id = remote_ip.scope_id();
        const auto& b = remote_ip.raw_bytes();
        std::memcpy(&sin6->sin6_addr, b.data(), b.size());
        ss_len = sizeof(sockaddr_in6);
    }

    int rc = -1;
    do {
        rc = ::connect(sock.get(), reinterpret_cast<const sockaddr*>(&ss), ss_len);
    } while (rc < 0 && errno == EINTR);

    if (rc == 0) {
        return core::Result<ScopedFd>::ok(std::move(sock));
    }
    if (errno != EINPROGRESS) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::SocketError,
                                            std::string("connect failed: ") + std::strerror(errno));
    }

    auto poll_res = poll_fd_until(sock.get(), POLLOUT, deadline, stop);
    if (!poll_res) {
        return core::Result<ScopedFd>::fail(poll_res.error());
    }

    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (::getsockopt(sock.get(), SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::SocketError,
                                            std::string("getsockopt(SO_ERROR) failed: ") + std::strerror(errno));
    }
    if (so_err != 0) {
        return core::Result<ScopedFd>::fail(core::ErrorCode::SocketError,
                                            std::string("connect failed: ") + std::strerror(so_err));
    }

    return core::Result<ScopedFd>::ok(std::move(sock));
}

}  // namespace ippeek::net
