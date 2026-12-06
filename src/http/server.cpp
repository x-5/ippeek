#include "ippeek/http/server.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace ippeek::http {

namespace {

constexpr std::size_t kMaxRequestsPerConn = 100;
constexpr int kEpollWaitMs = 50;

struct ServerBridge {
    std::mutex mu;
    EpollServer* server{nullptr};
    std::stop_source stop_source;
};

std::mutex g_bridges_mu;
std::unordered_map<const EpollServer*, std::shared_ptr<ServerBridge>> g_bridges;

std::shared_ptr<ServerBridge> register_bridge(EpollServer* srv) {
    auto bridge = std::make_shared<ServerBridge>();
    bridge->server = srv;
    std::lock_guard<std::mutex> lock(g_bridges_mu);
    g_bridges[srv] = bridge;
    return bridge;
}

std::shared_ptr<ServerBridge> get_bridge(const EpollServer* srv) {
    std::lock_guard<std::mutex> lock(g_bridges_mu);
    const auto it = g_bridges.find(srv);
    return (it != g_bridges.end()) ? it->second : nullptr;
}

void unregister_bridge(const EpollServer* srv) {
    std::shared_ptr<ServerBridge> bridge;
    {
        std::lock_guard<std::mutex> lock(g_bridges_mu);
        const auto it = g_bridges.find(srv);
        if (it != g_bridges.end()) {
            bridge = std::move(it->second);
            g_bridges.erase(it);
        }
    }
    if (bridge) {
        {
            std::lock_guard<std::mutex> lock(bridge->mu);
            bridge->server = nullptr;
        }
        bridge->stop_source.request_stop();
    }
}

struct ParsedListenAddr {
    std::string host;  // empty => dual-stack wildcard
    std::uint16_t port{0};
    bool is_ipv6_literal{false};
};

[[nodiscard]] bool parse_port_u16(std::string_view s, std::uint16_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    std::uint32_t val = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size() || val > 65535U) {
        return false;
    }
    out = static_cast<std::uint16_t>(val);
    return true;
}

[[nodiscard]] core::Result<ParsedListenAddr> parse_listen_addr(std::string_view spec) {
    if (spec.empty()) {
        return core::Result<ParsedListenAddr>::fail(core::ErrorCode::InvalidConfig, "empty listen address");
    }

    ParsedListenAddr out;
    if (spec.front() == ':') {
        if (!parse_port_u16(spec.substr(1), out.port)) {
            return core::Result<ParsedListenAddr>::fail(core::ErrorCode::InvalidConfig, "invalid listen port");
        }
        return out;
    }

    if (spec.front() == '[') {
        const std::size_t rb = spec.find(']');
        if (rb == std::string_view::npos || rb + 1 >= spec.size() || spec[rb + 1] != ':') {
            return core::Result<ParsedListenAddr>::fail(
                core::ErrorCode::InvalidConfig, "invalid IPv6 listen address syntax");
        }
        out.host.assign(spec.substr(1, rb - 1));
        out.is_ipv6_literal = true;
        if (!parse_port_u16(spec.substr(rb + 2), out.port)) {
            return core::Result<ParsedListenAddr>::fail(core::ErrorCode::InvalidConfig, "invalid listen port");
        }
        return out;
    }

    const std::size_t colon = spec.rfind(':');
    if (colon == std::string_view::npos || spec.find(':') != colon) {
        return core::Result<ParsedListenAddr>::fail(
            core::ErrorCode::InvalidConfig, "listen address must be host:port or [ipv6]:port");
    }
    out.host.assign(spec.substr(0, colon));
    if (!parse_port_u16(spec.substr(colon + 1), out.port)) {
        return core::Result<ParsedListenAddr>::fail(core::ErrorCode::InvalidConfig, "invalid listen port");
    }
    return out;
}

[[nodiscard]] std::string format_peer_ip(const sockaddr_storage& ss) {
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf.data(), static_cast<socklen_t>(buf.size())) != nullptr) {
            return std::string(buf.data());
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            in_addr v4{};
            std::memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));
            if (::inet_ntop(AF_INET, &v4, buf.data(), static_cast<socklen_t>(buf.size())) != nullptr) {
                return std::string(buf.data());
            }
        }
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf.data(), static_cast<socklen_t>(buf.size())) != nullptr) {
            return std::string(buf.data());
        }
    }
    return {};
}

[[nodiscard]] bool bind_v6_socket(const in6_addr& addr,
                                  std::uint16_t port,
                                  bool v6only,
                                  int& out_fd,
                                  int& out_errno) {
    out_fd = -1;
    out_errno = 0;

    const int fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        out_errno = errno;
        return false;
    }

    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int v6o = v6only ? 1 : 0;
    if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6o, sizeof(v6o)) != 0 && !v6only) {
        // If dual-stack disable fails, fall back cleanly to caller's IPv4 path.
        out_errno = errno;
        ::close(fd);
        return false;
    }

    sockaddr_in6 sin6{};
    sin6.sin6_family = AF_INET6;
    sin6.sin6_addr = addr;
    sin6.sin6_port = htons(port);

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&sin6), sizeof(sin6)) != 0) {
        out_errno = errno;
        ::close(fd);
        return false;
    }

    if (::listen(fd, SOMAXCONN) != 0) {
        out_errno = errno;
        ::close(fd);
        return false;
    }

    out_fd = fd;
    return true;
}

[[nodiscard]] bool bind_v4_socket(const in_addr& addr,
                                  std::uint16_t port,
                                  int& out_fd,
                                  int& out_errno) {
    out_fd = -1;
    out_errno = 0;

    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        out_errno = errno;
        return false;
    }

    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr = addr;
    sin.sin_port = htons(port);

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
        out_errno = errno;
        ::close(fd);
        return false;
    }

    if (::listen(fd, SOMAXCONN) != 0) {
        out_errno = errno;
        ::close(fd);
        return false;
    }

    out_fd = fd;
    return true;
}

[[nodiscard]] std::size_t initial_max_global(const std::shared_ptr<config::ConfigStore>& store) {
    if (store) {
        if (auto cfg = store->get()) {
            return cfg->server.max_concurrent_conns;
        }
    }
    return 128;
}

[[nodiscard]] std::size_t initial_max_per_ip(const std::shared_ptr<config::ConfigStore>& store) {
    if (store) {
        if (auto cfg = store->get()) {
            return cfg->server.max_conns_per_ip;
        }
    }
    return 8;
}

[[nodiscard]] int parser_error_http_status(std::string_view reason) noexcept {
    if (reason == "headers_too_large" || reason == "line_too_long" || reason == "too_many_headers") {
        return 413;
    }
    return 400;
}

}  // namespace

EpollServer::EpollServer(std::shared_ptr<config::ConfigStore> config_store,
                         std::shared_ptr<Router> router,
                         std::shared_ptr<core::ThreadPool> pool,
                         std::shared_ptr<core::Logger> logger,
                         std::shared_ptr<core::IClock> clock)
    : config_store_(std::move(config_store)),
      router_(std::move(router)),
      pool_(std::move(pool)),
      logger_(std::move(logger)),
      clock_(clock ? std::move(clock) : core::default_clock()),
      conn_limiter_(initial_max_global(config_store_), initial_max_per_ip(config_store_)) {
    (void)register_bridge(this);
}

EpollServer::~EpollServer() {
    stop();
    unregister_bridge(this);
}

std::string EpollServer::bound_address() const {
    return bound_addr_;
}

void EpollServer::on_config_reloaded() {
    if (!config_store_) {
        return;
    }
    const auto cfg = config_store_->get();
    if (!cfg) {
        return;
    }
    conn_limiter_.reconfigure(cfg->server.max_concurrent_conns, cfg->server.max_conns_per_ip);
}

core::Result<void> EpollServer::start() {
    if (running_.load(std::memory_order_acquire)) {
        return core::Result<void>::fail(core::ErrorCode::Conflict, "server already running");
    }
    if (!config_store_ || !router_ || !pool_) {
        return core::Result<void>::fail(core::ErrorCode::InvalidArgument, "missing server dependencies");
    }

    const auto cfg = config_store_->get();
    auto parsed = parse_listen_addr(cfg->server.listen);
    if (!parsed.has_value()) {
        return core::Result<void>::fail(parsed.error());
    }

    const ParsedListenAddr& addr_spec = parsed.value();
    int lfd = -1;
    int err_no = 0;

    if (addr_spec.host.empty()) {
        // Dual-stack wildcard "::" with fallback to IPv4 "0.0.0.0" if IPv6 is disabled.
        if (!bind_v6_socket(in6addr_any, addr_spec.port, /*v6only=*/false, lfd, err_no)) {
            in_addr v4_any{};
            v4_any.s_addr = htonl(INADDR_ANY);
            if (!bind_v4_socket(v4_any, addr_spec.port, lfd, err_no)) {
                return core::Result<void>::fail(
                    core::ErrorCode::SocketError,
                    std::string("failed to bind listen socket: ") + std::strerror(err_no));
            }
        }
    } else if (addr_spec.is_ipv6_literal) {
        in6_addr v6{};
        if (::inet_pton(AF_INET6, addr_spec.host.c_str(), &v6) != 1) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig, "invalid IPv6 listen host");
        }
        const bool is_any = (std::memcmp(&v6, &in6addr_any, sizeof(v6)) == 0);
        if (!bind_v6_socket(v6, addr_spec.port, /*v6only=*/!is_any, lfd, err_no)) {
            if (!is_any || !bind_v6_socket(v6, addr_spec.port, /*v6only=*/true, lfd, err_no)) {
                return core::Result<void>::fail(
                    core::ErrorCode::SocketError,
                    std::string("failed to bind IPv6 socket: ") + std::strerror(err_no));
            }
        }
    } else {
        in_addr v4{};
        if (::inet_pton(AF_INET, addr_spec.host.c_str(), &v4) != 1) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig, "invalid IPv4 listen host");
        }
        if (!bind_v4_socket(v4, addr_spec.port, lfd, err_no)) {
            return core::Result<void>::fail(
                core::ErrorCode::SocketError,
                std::string("failed to bind IPv4 socket: ") + std::strerror(err_no));
        }
    }

    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    if (::getsockname(lfd, reinterpret_cast<sockaddr*>(&ss), &slen) != 0) {
        const int e = errno;
        ::close(lfd);
        return core::Result<void>::fail(
            core::ErrorCode::SocketError, std::string("getsockname failed: ") + std::strerror(e));
    }

    std::uint16_t actual_port = 0;
    std::string actual_addr;
    std::array<char, INET6_ADDRSTRLEN> ipbuf{};
    if (ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        actual_port = ntohs(sin->sin_port);
        if (::inet_ntop(AF_INET, &sin->sin_addr, ipbuf.data(), static_cast<socklen_t>(ipbuf.size())) != nullptr) {
            actual_addr = std::string(ipbuf.data()) + ":" + std::to_string(actual_port);
        }
    } else if (ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        actual_port = ntohs(sin6->sin6_port);
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf.data(), static_cast<socklen_t>(ipbuf.size())) != nullptr) {
            actual_addr = "[" + std::string(ipbuf.data()) + "]:" + std::to_string(actual_port);
        }
    }

    const int wfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wfd < 0) {
        const int e = errno;
        ::close(lfd);
        return core::Result<void>::fail(
            core::ErrorCode::SocketError, std::string("eventfd failed: ") + std::strerror(e));
    }

    // Re-arm bridge in case server is restarted after a previous stop().
    {
        auto bridge = get_bridge(this);
        if (!bridge) {
            bridge = register_bridge(this);
        } else {
            std::lock_guard<std::mutex> lock(bridge->mu);
            bridge->server = this;
            bridge->stop_source = std::stop_source{};
        }
    }

    listen_fd_ = lfd;
    wake_fd_ = wfd;
    bound_addr_ = std::move(actual_addr);
    bound_port_.store(actual_port, std::memory_order_release);
    stopping_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    loop_thread_ = std::thread(&EpollServer::event_loop, this);
    return core::Result<void>::ok();
}

void EpollServer::stop() {
    stopping_.store(true, std::memory_order_release);
    wake_loop();

    if (loop_thread_.joinable()) {
        loop_thread_.join();
    }

    // Detach server pointer from bridge before closing wake_fd_ or returning so no late worker touches `this`.
    if (auto bridge = get_bridge(this)) {
        {
            std::lock_guard<std::mutex> lock(bridge->mu);
            bridge->server = nullptr;
        }
        bridge->stop_source.request_stop();
    }

    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (wake_fd_ >= 0) {
        ::close(wake_fd_);
        wake_fd_ = -1;
    }

    {
        std::lock_guard<std::mutex> lock(completed_mu_);
        completed_queue_.clear();
    }

    running_.store(false, std::memory_order_release);
}

void EpollServer::wake_loop() noexcept {
    const int wfd = wake_fd_;
    if (wfd < 0) {
        return;
    }
    const std::uint64_t one = 1U;
    for (;;) {
        const ssize_t n = ::write(wfd, &one, sizeof(one));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            // EAGAIN means counter is already non-zero, so epoll will wake anyway.
            return;
        }
        return;
    }
}

void EpollServer::mod_epoll(int epfd, int fd, std::uint32_t events) {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    (void)::epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev);
}

void EpollServer::event_loop() {
    const int epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        if (logger_) {
            logger_->error("epoll_create1_failed", {{"errno", std::to_string(errno)}});
        }
        running_.store(false, std::memory_order_release);
        return;
    }

    auto add_fd = [epfd](int fd, std::uint32_t events) -> bool {
        epoll_event ev{};
        ev.events = events;
        ev.data.fd = fd;
        return ::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0;
    };

    if (!add_fd(listen_fd_, EPOLLIN) || !add_fd(wake_fd_, EPOLLIN)) {
        if (logger_) {
            logger_->error("epoll_ctl_add_failed", {{"errno", std::to_string(errno)}});
        }
        ::close(epfd);
        running_.store(false, std::memory_order_release);
        return;
    }

    bool listen_closed = false;
    bool shutdown_deadline_set = false;
    core::SteadyTimePoint shutdown_deadline{};

    std::array<epoll_event, 64> events{};

    while (true) {
        if (stopping_.load(std::memory_order_acquire)) {
            if (!listen_closed && listen_fd_ >= 0) {
                (void)::epoll_ctl(epfd, EPOLL_CTL_DEL, listen_fd_, nullptr);
                ::close(listen_fd_);
                listen_fd_ = -1;
                listen_closed = true;
            }
            if (!shutdown_deadline_set) {
                const auto cfg = config_store_->get();
                shutdown_deadline = clock_->steady_now() + cfg->server.shutdown_timeout;
                shutdown_deadline_set = true;
            }

            // Immediately close idle connections waiting for headers (not actively Processing/Writing).
            std::vector<std::uint64_t> idle_ids;
            for (const auto& [cid, conn] : conns_by_id_) {
                if (conn->phase == Connection::Phase::ReadingHeaders) {
                    idle_ids.push_back(cid);
                }
            }
            for (const std::uint64_t cid : idle_ids) {
                close_connection(epfd, cid, false, "");
            }

            if (conns_by_id_.empty()) {
                break;
            }

            if (clock_->steady_now() >= shutdown_deadline) {
                if (auto bridge = get_bridge(this)) {
                    bridge->stop_source.request_stop();
                }
                std::vector<std::uint64_t> remaining_ids;
                remaining_ids.reserve(conns_by_id_.size());
                for (const auto& [cid, _] : conns_by_id_) {
                    remaining_ids.push_back(cid);
                }
                for (const std::uint64_t cid : remaining_ids) {
                    close_connection(epfd, cid, false, "");
                }
                break;
            }
        }

        const int n = ::epoll_wait(epfd, events.data(), static_cast<int>(events.size()), kEpollWaitMs);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (logger_) {
                logger_->error("epoll_wait_failed", {{"errno", std::to_string(errno)}});
            }
            break;
        }

        for (int i = 0; i < n; ++i) {
            const int fd = events[static_cast<std::size_t>(i)].data.fd;
            const std::uint32_t ev = events[static_cast<std::size_t>(i)].events;

            if (fd == wake_fd_) {
                std::uint64_t counter = 0;
                for (;;) {
                    const ssize_t r = ::read(wake_fd_, &counter, sizeof(counter));
                    if (r < 0) {
                        if (errno == EINTR) {
                            continue;
                        }
                        break;
                    }
                    if (r == 0) {
                        break;
                    }
                }
                continue;
            }

            if (fd == listen_fd_) {
                if (!stopping_.load(std::memory_order_acquire)) {
                    handle_accept(epfd);
                }
                continue;
            }

            const auto id_it = fd_to_id_.find(fd);
            if (id_it == fd_to_id_.end()) {
                continue;
            }
            const std::uint64_t conn_id = id_it->second;
            auto conn_it = conns_by_id_.find(conn_id);
            if (conn_it == conns_by_id_.end()) {
                continue;
            }

            if ((ev & (EPOLLERR | EPOLLHUP)) != 0U && (ev & (EPOLLIN | EPOLLOUT)) == 0U) {
                close_connection(epfd, conn_id, false, "");
                continue;
            }

            if ((ev & EPOLLIN) != 0U) {
                handle_readable(epfd, *conn_it->second);
                conn_it = conns_by_id_.find(conn_id);
                if (conn_it == conns_by_id_.end()) {
                    continue;
                }
            }

            if ((ev & EPOLLOUT) != 0U) {
                handle_writable(epfd, *conn_it->second);
                conn_it = conns_by_id_.find(conn_id);
                if (conn_it == conns_by_id_.end()) {
                    continue;
                }
            }

            if ((ev & (EPOLLERR | EPOLLHUP)) != 0U) {
                close_connection(epfd, conn_id, false, "");
            }
        }

        drain_completed(epfd);
        sweep_timeouts(epfd);
    }

    // Ensure any remaining connections are cleaned up before closing epfd.
    std::vector<std::uint64_t> leftover;
    leftover.reserve(conns_by_id_.size());
    for (const auto& [cid, _] : conns_by_id_) {
        leftover.push_back(cid);
    }
    for (const std::uint64_t cid : leftover) {
        close_connection(epfd, cid, false, "");
    }

    ::close(epfd);
    running_.store(false, std::memory_order_release);
}

void EpollServer::handle_accept(int epfd) {
    const auto cfg = config_store_->get();
    const core::Milliseconds header_timeout = cfg->server.read_header_timeout;

    for (;;) {
        sockaddr_storage ss{};
        socklen_t slen = sizeof(ss);
        const int cfd = ::accept4(
            listen_fd_, reinterpret_cast<sockaddr*>(&ss), &slen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == ECONNABORTED || errno == EPROTO) {
                continue;
            }
            if (logger_) {
                logger_->warn("accept4_failed", {{"errno", std::to_string(errno)}});
            }
            break;
        }

        const std::string peer_ip = format_peer_ip(ss);
        ConnectionLimiter::RejectReason reject_reason = ConnectionLimiter::RejectReason::None;
        ConnectionLimiter::Guard guard = conn_limiter_.try_acquire(peer_ip, reject_reason);
        if (!guard.acquired()) {
            ::close(cfd);
            if (logger_) {
                const std::string_view reason =
                    (reject_reason == ConnectionLimiter::RejectReason::PerIpLimit)
                        ? "ip_conn_limit"
                        : "global_conn_limit";
                logger_->log_drop(reason, peer_ip, "", "", "");
            }
            continue;
        }

        int nodelay = 1;
        (void)::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = cfd;
        if (::epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
            ::close(cfd);
            continue;
        }

        auto conn = std::make_unique<Connection>();
        conn->fd = cfd;
        conn->id = next_conn_id_++;
        conn->peer_ip = peer_ip;
        conn->conn_guard = std::move(guard);
        conn->phase = Connection::Phase::ReadingHeaders;
        conn->deadline = clock_->steady_now() + header_timeout;

        const std::uint64_t cid = conn->id;
        fd_to_id_[cfd] = cid;
        conns_by_id_.emplace(cid, std::move(conn));
    }
}

void EpollServer::handle_readable(int epfd, Connection& conn) {
    if (conn.phase != Connection::Phase::ReadingHeaders) {
        return;
    }

    const auto cfg = config_store_->get();
    const std::uint64_t conn_id = conn.id;

    auto on_parse_error = [this, epfd, &conn, &cfg, conn_id]() {
        const std::string reason = conn.parser.error_reason();
        if (cfg->server.stealth_mode) {
            close_connection(epfd, conn_id, true, reason);
            return;
        }
        const int status = parser_error_http_status(reason);
        HttpResponse resp = HttpResponse::json_error(status, reason, "malformed HTTP request");
        resp.force_close = true;
        conn.write_buf = resp.serialize(/*head_only=*/false, /*keep_alive=*/false);
        conn.write_offset = 0;
        conn.keep_alive_after_write = false;
        conn.phase = Connection::Phase::Writing;
        conn.deadline = clock_->steady_now() + cfg->server.request_timeout;
        handle_writable(epfd, conn);
    };

    auto on_parse_complete = [this, epfd, &conn, &cfg, conn_id]() {
        HttpRequest req = conn.parser.take_request();
        req.peer_ip = conn.peer_ip;

        const bool head_only = (req.method == "HEAD");
        const bool req_keep_alive = req.keep_alive;
        const std::string peer_ip = req.peer_ip;
        const std::string method = req.method;
        const std::string path = req.path;
        const std::string raw_query = req.raw_query;
        const int cfd = conn.fd;

        conn.phase = Connection::Phase::Processing;
        conn.deadline = clock_->steady_now() + cfg->server.request_timeout + core::Milliseconds{5000};
        mod_epoll(epfd, cfd, 0);

        auto bridge = get_bridge(this);
        auto router = router_;
        inflight_workers_.fetch_add(1, std::memory_order_acq_rel);

        const bool posted = pool_->try_post(
            [bridge = std::move(bridge),
             router = std::move(router),
             req = std::move(req),
             conn_id,
             cfd,
             head_only,
             req_keep_alive,
             peer_ip,
             method,
             path,
             raw_query](std::stop_token pool_st) mutable {
                // Combine ThreadPool stop_token and EpollServer shutdown stop_source.
                std::stop_source req_stop_src;
                std::stop_callback cb_pool(pool_st, [&req_stop_src]() { req_stop_src.request_stop(); });
                std::stop_token srv_st = bridge ? bridge->stop_source.get_token() : std::stop_token{};
                std::stop_callback cb_srv(srv_st, [&req_stop_src]() { req_stop_src.request_stop(); });

                HttpResponse resp;
                try {
                    resp = router->handle(req, req_stop_src.get_token());
                } catch (...) {
                    resp = HttpResponse::json_error(500, "internal_error", "internal server error");
                    resp.force_close = true;
                }

                if (!bridge) {
                    return;
                }
                std::lock_guard<std::mutex> bridge_lock(bridge->mu);
                EpollServer* srv = bridge->server;
                if (srv != nullptr) {
                    CompletedWork work;
                    work.conn_id = conn_id;
                    work.fd = cfd;
                    work.head_only = head_only;
                    work.req_keep_alive = req_keep_alive;
                    work.peer_ip = !req.client_ip.empty() ? std::move(req.client_ip) : std::move(peer_ip);
                    work.method = std::move(method);
                    work.path = std::move(path);
                    work.raw_query = std::move(raw_query);
                    work.response = std::move(resp);
                    {
                        std::lock_guard<std::mutex> qlock(srv->completed_mu_);
                        srv->completed_queue_.push_back(std::move(work));
                    }
                    srv->inflight_workers_.fetch_sub(1, std::memory_order_acq_rel);
                    srv->wake_loop();
                }
            });

        if (!posted) {
            inflight_workers_.fetch_sub(1, std::memory_order_acq_rel);
            if (cfg->server.stealth_mode) {
                close_connection(epfd, conn_id, true, "server_busy");
                return;
            }
            HttpResponse resp = HttpResponse::json_error(503, "server_busy", "worker queue full");
            resp.force_close = true;
            conn.write_buf = resp.serialize(head_only, /*keep_alive=*/false);
            conn.write_offset = 0;
            conn.keep_alive_after_write = false;
            conn.phase = Connection::Phase::Writing;
            conn.deadline = clock_->steady_now() + cfg->server.request_timeout;
            handle_writable(epfd, conn);
        }
    };

    // First consume any leftover pipelined bytes buffered from a prior request.
    if (!conn.read_overflow.empty()) {
        std::size_t consumed = 0;
        const HttpRequestParser::Status st = conn.parser.feed(conn.read_overflow, consumed);
        conn.read_overflow.erase(0, consumed);
        if (st == HttpRequestParser::Status::Error) {
            on_parse_error();
            return;
        }
        if (st == HttpRequestParser::Status::Complete) {
            on_parse_complete();
            return;
        }
    }

    std::array<char, HttpRequestParser::kMaxHeaderBytes> buf{};
    for (;;) {
        const ssize_t n = ::recv(conn.fd, buf.data(), buf.size(), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            close_connection(epfd, conn_id, false, "");
            return;
        }
        if (n == 0) {
            close_connection(epfd, conn_id, false, "");
            return;
        }

        // Tighten deadline on keep-alive connections once new request bytes arrive to prevent Slowloris.
        if (conn.requests_served > 0) {
            const core::SteadyTimePoint tightened = clock_->steady_now() + cfg->server.read_header_timeout;
            if (tightened < conn.deadline) {
                conn.deadline = tightened;
            }
        }

        const std::string_view chunk(buf.data(), static_cast<std::size_t>(n));
        std::size_t consumed = 0;
        const HttpRequestParser::Status st = conn.parser.feed(chunk, consumed);
        if (st == HttpRequestParser::Status::Error) {
            on_parse_error();
            return;
        }
        if (st == HttpRequestParser::Status::Complete) {
            if (consumed < chunk.size()) {
                conn.read_overflow.append(chunk.substr(consumed));
            }
            on_parse_complete();
            return;
        }
    }
}

void EpollServer::drain_completed(int epfd) {
    std::deque<CompletedWork> batch;
    {
        std::lock_guard<std::mutex> lock(completed_mu_);
        batch.swap(completed_queue_);
    }

    if (batch.empty()) {
        return;
    }

    const auto cfg = config_store_->get();
    for (auto& work : batch) {
        const auto it = conns_by_id_.find(work.conn_id);
        if (it == conns_by_id_.end()) {
            continue;
        }
        Connection& conn = *it->second;

        if (work.response.drop_444) {
            if (logger_) {
                logger_->log_drop(
                    work.response.drop_reason, work.peer_ip, work.method, work.path, work.raw_query);
            }
            close_connection(epfd, work.conn_id, false, "");
            continue;
        }

        const bool keep_alive = work.req_keep_alive &&
                                !work.response.force_close &&
                                !stopping_.load(std::memory_order_acquire) &&
                                (conn.requests_served + 1 < kMaxRequestsPerConn);

        conn.write_buf = work.response.serialize(work.head_only, keep_alive);
        conn.write_offset = 0;
        conn.keep_alive_after_write = keep_alive;
        conn.phase = Connection::Phase::Writing;
        conn.deadline = clock_->steady_now() + cfg->server.request_timeout;

        handle_writable(epfd, conn);
    }
}

void EpollServer::handle_writable(int epfd, Connection& conn) {
    if (conn.phase != Connection::Phase::Writing) {
        return;
    }

    const std::uint64_t conn_id = conn.id;

    while (conn.write_offset < conn.write_buf.size()) {
        const std::size_t remaining = conn.write_buf.size() - conn.write_offset;
        const ssize_t n = ::send(
            conn.fd, conn.write_buf.data() + conn.write_offset, remaining, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                mod_epoll(epfd, conn.fd, EPOLLOUT);
                return;
            }
            close_connection(epfd, conn_id, false, "");
            return;
        }
        if (n == 0) {
            close_connection(epfd, conn_id, false, "");
            return;
        }
        conn.write_offset += static_cast<std::size_t>(n);
    }

    conn.write_buf.clear();
    conn.write_offset = 0;
    ++conn.requests_served;

    if (conn.keep_alive_after_write &&
        conn.requests_served < kMaxRequestsPerConn &&
        !stopping_.load(std::memory_order_acquire)) {
        const auto cfg = config_store_->get();
        conn.parser.reset();
        conn.phase = Connection::Phase::ReadingHeaders;
        conn.deadline = clock_->steady_now() +
                        (conn.read_overflow.empty() ? cfg->server.idle_timeout
                                                    : cfg->server.read_header_timeout);
        mod_epoll(epfd, conn.fd, EPOLLIN);

        if (!conn.read_overflow.empty()) {
            handle_readable(epfd, conn);
        }
        return;
    }

    close_connection(epfd, conn_id, false, "");
}

void EpollServer::sweep_timeouts(int epfd) {
    if (conns_by_id_.empty()) {
        return;
    }
    const core::SteadyTimePoint now = clock_->steady_now();

    struct Expired {
        std::uint64_t id{0};
        bool log_drop{false};
        std::string_view reason;
    };
    std::vector<Expired> expired;

    for (const auto& [cid, conn] : conns_by_id_) {
        if (now >= conn->deadline) {
            const bool is_initial_slowloris =
                (conn->phase == Connection::Phase::ReadingHeaders && conn->requests_served == 0);
            expired.push_back(Expired{
                cid,
                is_initial_slowloris,
                is_initial_slowloris ? std::string_view("read_header_timeout") : std::string_view{},
            });
        }
    }

    for (const auto& e : expired) {
        close_connection(epfd, e.id, e.log_drop, e.reason);
    }
}

void EpollServer::close_connection(int epfd,
                                   std::uint64_t conn_id,
                                   bool log_drop,
                                   std::string_view reason) {
    const auto it = conns_by_id_.find(conn_id);
    if (it == conns_by_id_.end()) {
        return;
    }
    Connection& conn = *it->second;

    if (log_drop && logger_) {
        const auto& req = conn.parser.request();
        logger_->log_drop(reason, conn.peer_ip, req.method, req.path, req.raw_query);
    }

    if (conn.fd >= 0) {
        (void)::epoll_ctl(epfd, EPOLL_CTL_DEL, conn.fd, nullptr);
        fd_to_id_.erase(conn.fd);
        ::close(conn.fd);
        conn.fd = -1;
    }

    conns_by_id_.erase(it);
}

}  // namespace ippeek::http
