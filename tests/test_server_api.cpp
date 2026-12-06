#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/json.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/http/router.hpp"
#include "ippeek/http/server.hpp"
#include "ippeek/net/interface.hpp"
#include "ippeek/probe/prober.hpp"
#include "ippeek/reporter/reporter.hpp"
#include "ippeek/resolver/resolver.hpp"
#include "test_framework.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace ippeek;
using namespace ippeek::http;

namespace {

class StubInterfaceProvider final : public net::IInterfaceProvider {
public:
    explicit StubInterfaceProvider(std::vector<net::NetInterface> ifaces = {})
        : ifaces_(std::move(ifaces)) {}

    core::Result<std::vector<net::NetInterface>> list() override {
        std::lock_guard<std::mutex> lock(mu_);
        return ifaces_;
    }

    void set_interfaces(std::vector<net::NetInterface> ifaces) {
        std::lock_guard<std::mutex> lock(mu_);
        ifaces_ = std::move(ifaces);
    }

private:
    mutable std::mutex mu_;
    std::vector<net::NetInterface> ifaces_;
};

class StubProber final : public probe::IExternalProber {
public:
    core::Result<probe::ProbeResult> probe(net::IpFamily family,
                                           std::string_view /*iface_name*/,
                                           std::optional<net::IpAddr> /*local_ip*/,
                                           bool refresh,
                                           std::stop_token stop) override {
        if (delay_ms_.load(std::memory_order_acquire) > 0) {
            const int total = delay_ms_.load(std::memory_order_acquire);
            for (int waited = 0; waited < total && !stop.stop_requested(); waited += 10) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            if (stop.stop_requested()) {
                return core::Result<probe::ProbeResult>::fail(core::ErrorCode::Cancelled, "cancelled");
            }
        }

        std::lock_guard<std::mutex> lock(mu_);
        ++probe_calls_;
        last_refresh_ = refresh;

        if (family == net::IpFamily::V4) {
            if (!v4_ip_.empty()) {
                return probe::ProbeResult{v4_ip_, "http://4.stub", !refresh};
            }
            return core::Result<probe::ProbeResult>::fail(core::ErrorCode::ProbeFailed, "v4 probe failed");
        }
        if (family == net::IpFamily::V6) {
            if (!v6_ip_.empty()) {
                return probe::ProbeResult{v6_ip_, "http://6.stub", !refresh};
            }
            return core::Result<probe::ProbeResult>::fail(core::ErrorCode::ProbeFailed, "v6 probe failed");
        }
        return core::Result<probe::ProbeResult>::fail(core::ErrorCode::InvalidArgument, "unknown family");
    }

    void invalidate(std::string_view /*iface_name*/) override {}

    probe::ProberMetrics metrics() const override {
        probe::ProberMetrics m;
        m.cache_hits = 7;
        m.cache_misses = 3;
        m.coalesced_requests = 2;
        m.cache_entries = 1;
        m.sources.push_back(probe::ProbeSourceStatus{
            "http://4.stub", net::IpFamily::V4, 10, 1, 0, false, ""});
        return m;
    }

    void set_ips(std::string v4, std::string v6) {
        std::lock_guard<std::mutex> lock(mu_);
        v4_ip_ = std::move(v4);
        v6_ip_ = std::move(v6);
    }

    void set_delay_ms(int ms) { delay_ms_.store(ms, std::memory_order_release); }

    bool last_refresh() const {
        std::lock_guard<std::mutex> lock(mu_);
        return last_refresh_;
    }

    int probe_calls() const {
        std::lock_guard<std::mutex> lock(mu_);
        return probe_calls_;
    }

private:
    mutable std::mutex mu_;
    std::string v4_ip_;
    std::string v6_ip_;
    bool last_refresh_{false};
    int probe_calls_{0};
    std::atomic<int> delay_ms_{0};
};

class StubReporterControl final : public reporter::IReporterControl {
public:
    std::vector<reporter::TargetStatus> status_snapshot() const override {
        reporter::TargetStatus st;
        st.name = "primary";
        st.redacted_url = "https://hook.example.com/report?token=***";
        st.seq = 4;
        st.last_event = "heartbeat";
        st.last_ipv4 = "203.0.113.10";
        st.last_ipv6 = "2001:db8::10";
        st.total_successes = 4;
        return {st};
    }

    std::vector<reporter::TriggerTargetResult> trigger_now(std::string_view target_name) override {
        if (!target_name.empty() && target_name != "primary") {
            return {};
        }
        return {reporter::TriggerTargetResult{"primary", true, 200, 5, ""}};
    }
};

std::vector<net::NetInterface> make_sample_interfaces() {
    net::NetInterface eth0;
    eth0.index = 2;
    eth0.name = "eth0";
    eth0.up = true;
    eth0.loopback = false;
    eth0.is_virtual = false;
    eth0.default_route_v4 = true;
    eth0.default_route_v6 = true;
    eth0.mac = "aa:bb:cc:dd:ee:ff";
    if (auto v4 = net::IpAddr::parse("1.2.3.4")) {
        eth0.addrs.push_back(net::InterfaceAddr{*v4, 24, net::kIfaFlagPermanent});
    }
    if (auto v6 = net::IpAddr::parse("2400:3200::1")) {
        eth0.addrs.push_back(net::InterfaceAddr{*v6, 64, net::kIfaFlagPermanent});
    }

    net::NetInterface lo;
    lo.index = 1;
    lo.name = "lo";
    lo.up = true;
    lo.loopback = true;
    lo.is_virtual = false;
    if (auto v4 = net::IpAddr::parse("127.0.0.1")) {
        lo.addrs.push_back(net::InterfaceAddr{*v4, 8, net::kIfaFlagPermanent});
    }
    if (auto v6 = net::IpAddr::parse("::1")) {
        lo.addrs.push_back(net::InterfaceAddr{*v6, 128, net::kIfaFlagPermanent});
    }

    return {eth0, lo};
}

struct ScopedFd {
    int fd{-1};
    ScopedFd() = default;
    explicit ScopedFd(int f) : fd(f) {}
    ~ScopedFd() { reset(); }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&& o) noexcept : fd(o.fd) { o.fd = -1; }
    void reset() {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
};

ScopedFd connect_loopback(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    REQUIRE(fd >= 0);

    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    REQUIRE_EQ(::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr), 1);

    REQUIRE_EQ(::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)), 0);
    return ScopedFd(fd);
}

void write_all(int fd, std::string_view data) {
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
        REQUIRE(n > 0);
        off += static_cast<std::size_t>(n);
    }
}

std::string read_until_eof(int fd, int timeout_ms = 2000) {
    std::string out;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    char buf[2048];
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }
        const int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, std::max(1, rem_ms));
        if (pr <= 0) {
            break;
        }
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

std::string send_and_read_all(std::uint16_t port, std::string_view req, int timeout_ms = 2000) {
    auto conn = connect_loopback(port);
    write_all(conn.fd, req);
    return read_until_eof(conn.fd, timeout_ms);
}

struct ParsedHttpResp {
    int status{0};
    std::map<std::string, std::string> headers;
    std::string body;
    std::size_t total_bytes{0};
};

ParsedHttpResp read_one_http_response(int fd, std::string& carry_buf, int timeout_ms = 2000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    char buf[2048];

    auto poll_read = [&]() -> bool {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return false;
        }
        const int rem_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, std::max(1, rem_ms)) <= 0) {
            return false;
        }
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            return false;
        }
        carry_buf.append(buf, static_cast<std::size_t>(n));
        return true;
    };

    std::size_t hdr_end = std::string::npos;
    while ((hdr_end = carry_buf.find("\r\n\r\n")) == std::string::npos) {
        if (!poll_read()) {
            break;
        }
    }
    REQUIRE(hdr_end != std::string::npos);

    ParsedHttpResp resp;
    const std::string_view hdr_block(carry_buf.data(), hdr_end);
    const std::size_t first_crlf = hdr_block.find("\r\n");
    const std::string_view status_line =
        (first_crlf == std::string_view::npos) ? hdr_block : hdr_block.substr(0, first_crlf);
    const std::size_t sp1 = status_line.find(' ');
    REQUIRE(sp1 != std::string_view::npos);
    const std::size_t sp2 = status_line.find(' ', sp1 + 1);
    REQUIRE(sp2 != std::string_view::npos);
    resp.status = std::stoi(std::string(status_line.substr(sp1 + 1, sp2 - sp1 - 1)));

    std::size_t pos = (first_crlf == std::string_view::npos) ? hdr_block.size() : first_crlf + 2;
    while (pos < hdr_block.size()) {
        const std::size_t eol = hdr_block.find("\r\n", pos);
        const std::string_view line = (eol == std::string_view::npos)
                                          ? hdr_block.substr(pos)
                                          : hdr_block.substr(pos, eol - pos);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            std::string k(line.substr(0, colon));
            for (char& ch : k) {
                if (ch >= 'A' && ch <= 'Z') {
                    ch = static_cast<char>(ch + ('a' - 'A'));
                }
            }
            std::string_view v = line.substr(colon + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
                v.remove_prefix(1);
            }
            resp.headers[std::move(k)] = std::string(v);
        }
        if (eol == std::string_view::npos) {
            break;
        }
        pos = eol + 2;
    }

    std::size_t content_len = 0;
    if (auto it = resp.headers.find("content-length"); it != resp.headers.end()) {
        content_len = static_cast<std::size_t>(std::stoull(it->second));
    }

    const std::size_t body_start = hdr_end + 4;
    while (carry_buf.size() < body_start + content_len) {
        if (!poll_read()) {
            break;
        }
    }
    REQUIRE(carry_buf.size() >= body_start + content_len);
    resp.body = carry_buf.substr(body_start, content_len);
    resp.total_bytes = body_start + content_len;
    carry_buf.erase(0, resp.total_bytes);
    return resp;
}

ParsedHttpResp parse_full_response(const std::string& raw, bool is_head = false) {
    const std::size_t hdr_end = raw.find("\r\n\r\n");
    REQUIRE(hdr_end != std::string::npos);

    ParsedHttpResp resp;
    const std::string_view hdr_block(raw.data(), hdr_end);
    const std::size_t first_crlf = hdr_block.find("\r\n");
    const std::string_view status_line =
        (first_crlf == std::string_view::npos) ? hdr_block : hdr_block.substr(0, first_crlf);
    const std::size_t sp1 = status_line.find(' ');
    REQUIRE(sp1 != std::string_view::npos);
    const std::size_t sp2 = status_line.find(' ', sp1 + 1);
    REQUIRE(sp2 != std::string_view::npos);
    resp.status = std::stoi(std::string(status_line.substr(sp1 + 1, sp2 - sp1 - 1)));

    std::size_t pos = (first_crlf == std::string_view::npos) ? hdr_block.size() : first_crlf + 2;
    while (pos < hdr_block.size()) {
        const std::size_t eol = hdr_block.find("\r\n", pos);
        const std::string_view line = (eol == std::string_view::npos)
                                          ? hdr_block.substr(pos)
                                          : hdr_block.substr(pos, eol - pos);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            std::string k(line.substr(0, colon));
            for (char& ch : k) {
                if (ch >= 'A' && ch <= 'Z') {
                    ch = static_cast<char>(ch + ('a' - 'A'));
                }
            }
            std::string_view v = line.substr(colon + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) {
                v.remove_prefix(1);
            }
            resp.headers[std::move(k)] = std::string(v);
        }
        if (eol == std::string_view::npos) {
            break;
        }
        pos = eol + 2;
    }

    resp.body = raw.substr(hdr_end + 4);
    if (is_head) {
        REQUIRE(resp.body.empty());
    }
    return resp;
}

struct TestHarness {
    std::mutex log_mu;
    std::string logs;

    std::shared_ptr<core::Logger> logger;
    std::shared_ptr<StubInterfaceProvider> ifaces;
    std::shared_ptr<StubProber> prober;
    std::shared_ptr<StubReporterControl> reporter_ctrl;
    std::shared_ptr<core::ThreadPool> pool;
    std::shared_ptr<resolver::Resolver> resolver;
    std::shared_ptr<config::ConfigStore> config_store;
    std::shared_ptr<Router> router;
    std::unique_ptr<EpollServer> server;

    explicit TestHarness(config::AppConfig cfg,
                         std::vector<net::NetInterface> initial_ifaces = make_sample_interfaces(),
                         bool attach_reporter = false) {
        cfg.server.listen = "127.0.0.1:0";
        if (cfg.server.tokens.empty()) {
            cfg.server.tokens = {"secret-primary", "secret-secondary"};
        }
        logger = std::make_shared<core::Logger>(
            core::LogLevel::Debug, core::LogFormat::Text, core::default_clock(),
            [this](std::string_view line) {
                std::lock_guard<std::mutex> lock(log_mu);
                logs.append(line);
                logs.push_back('\n');
            });
        logger->set_quiet_drops(cfg.server.quiet_drops);

        ifaces = std::make_shared<StubInterfaceProvider>(std::move(initial_ifaces));
        prober = std::make_shared<StubProber>();
        prober->set_ips("8.8.4.4", "2606:4700:4700::1111");
        if (attach_reporter) {
            reporter_ctrl = std::make_shared<StubReporterControl>();
        }
        pool = std::make_shared<core::ThreadPool>(4, 128);
        resolver = std::make_shared<resolver::Resolver>(ifaces, prober, nullptr);
        config_store = std::make_shared<config::ConfigStore>(std::move(cfg));
        router = std::make_shared<Router>(
            config_store, resolver, prober, logger, core::default_clock(), reporter_ctrl);
        server = std::make_unique<EpollServer>(config_store, router, pool, logger);
        auto started = server->start();
        REQUIRE(started.has_value());
        REQUIRE(server->bound_port() != 0);
    }

    ~TestHarness() {
        if (server) {
            server->stop();
        }
        if (pool) {
            pool->shutdown();
        }
    }

    std::uint16_t port() const { return server->bound_port(); }

    std::string captured_logs() {
        std::lock_guard<std::mutex> lock(log_mu);
        return logs;
    }
};

}  // namespace

TEST_CASE("server_stealth_444_drops_and_log_token_redaction") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.qps_per_ip = 0.0;
    cfg.server.qps_burst = 0;
    TestHarness h(cfg);

    const std::vector<std::string> drop_requests = {
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /.env HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /%69%70?token=secret-primary HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "POST /ip?token=secret-primary HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        "GET /api/v1/report/trigger?token=secret-primary HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token= HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=wrong-secret-xyz&v=4 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /api/v1/ip HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n",
        "GET /ip?token=secret-primary&v=9 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary&format=xml HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary&source=dns HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary&refresh=yes HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary&foo=bar HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /api/v1/ip/v4?token=secret-primary&v=6 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary&v=4&v=6 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary&bad=%ZZ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "GET /ip?token=secret-primary HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET /ip?token=secret-primary HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n",
        "GET /ip?token=secret-primary HTTP/1.1\rHost: localhost\r\n\r\n",
        "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
    };

    for (const auto& raw : drop_requests) {
        const std::string reply = send_and_read_all(h.port(), raw);
        REQUIRE_EQ(reply.size(), static_cast<std::size_t>(0));
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    const std::string logs = h.captured_logs();
    REQUIRE_NOT_CONTAINS(logs, "secret-primary");
    REQUIRE_NOT_CONTAINS(logs, "wrong-secret-xyz");
    REQUIRE_CONTAINS(logs, "token=***");
}

TEST_CASE("server_three_channel_auth_and_query_token_toggle") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.allow_query_token = true;
    cfg.server.qps_per_ip = 0.0;
    TestHarness h(cfg);

    // Channel 1: Authorization: Bearer (primary token)
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
    }

    // Channel 2: X-API-Key (secondary rotation token)
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nX-API-Key: secret-secondary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
    }

    // Channel 3: Query ?token=
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health?token=secret-primary HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
    }

    // Disable allow_query_token via hot reload.
    config::AppConfig next_cfg = *h.config_store->get();
    next_cfg.server.allow_query_token = false;
    h.config_store->update(std::move(next_cfg));
    h.router->on_config_reloaded();

    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health?token=secret-primary HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        REQUIRE_EQ(raw.size(), static_cast<std::size_t>(0));
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
    }
}

TEST_CASE("server_legacy_ip_route_go_compatibility") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.enable_legacy_route = true;
    cfg.server.qps_per_ip = 0.0;
    TestHarness h(cfg);

    // 1. Default /ip returns OverviewResponse JSON.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        REQUIRE_EQ(resp.headers.at("cache-control"), "no-store");
        auto json = core::JsonValue::parse(resp.body);
        REQUIRE(json.has_value());
        REQUIRE(json.value().find("version") != nullptr);
        REQUIRE(json.value().find("timestamp") != nullptr);
        REQUIRE_EQ(json.value().find("client_ip")->as_string(), "127.0.0.1");
        REQUIRE_EQ(json.value().find("ipv4")->find("ip")->as_string(), "1.2.3.4");
        REQUIRE_EQ(json.value().find("ipv6")->find("ip")->as_string(), "2400:3200::1");
        REQUIRE(json.value().find("interfaces") != nullptr);
    }

    // 2. v=4 default text (no trailing newline) + HEAD
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary&v=4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        REQUIRE_EQ(resp.body, "1.2.3.4");
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "HEAD /ip?token=secret-primary&v=4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw, /*is_head=*/true);
        REQUIRE_EQ(resp.status, 200);
        REQUIRE_EQ(resp.headers.at("content-length"), "7");
    }

    // 3. v=all&format=text
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary&v=all&format=text HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        REQUIRE_EQ(resp.body, "ipv4: 1.2.3.4\nipv6: 2400:3200::1");
    }

    // 4. Nonexistent iface => 404
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary&iface=nonexistent0 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 404);
    }

    // 5. No IP available: text returns 503, JSON still returns 200 with error fields.
    h.ifaces->set_interfaces({});
    h.prober->set_ips("", "");
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary&v=4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 503);
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary&v=all&format=text HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 503);
        REQUIRE_EQ(resp.body, "no ip address available");
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary&v=all&format=json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto json = core::JsonValue::parse(resp.body);
        REQUIRE(json.has_value());
        REQUIRE(json.value().find("ipv4")->find("error") != nullptr);
        REQUIRE(json.value().find("ipv6")->find("error") != nullptr);
    }
}

TEST_CASE("server_v1_endpoints_accept_negotiation_and_reporter_trigger") {
    config::AppConfig cfg;
    cfg.mode = config::RunMode::Hybrid;
    cfg.node_id = "node-test-01";
    cfg.server.stealth_mode = false;
    cfg.server.public_health = true;
    cfg.server.trust_proxy = true;
    cfg.server.trusted_proxies = {"127.0.0.1/32"};
    cfg.server.qps_per_ip = 0.0;
    TestHarness h(cfg, make_sample_interfaces(), /*attach_reporter=*/true);

    // 1. Public /api/v1/health without credentials.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("status")->as_string(), "ok");
        REQUIRE_EQ(j.value().find("api_version")->as_string(), "v1");
        REQUIRE(j.value().find("uptime_sec") != nullptr);
    }

    // 2. /api/v1/ip with TrustedProxy X-Forwarded-For & default JSON.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/ip HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\n"
            "X-Forwarded-For: 198.51.100.77, 127.0.0.1\r\n"
            "Connection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("api_version")->as_string(), "v1");
        REQUIRE_EQ(j.value().find("node_id")->as_string(), "node-test-01");
        REQUIRE_EQ(j.value().find("client_ip")->as_string(), "198.51.100.77");
        REQUIRE_EQ(j.value().find("ipv4")->find("ip")->as_string(), "1.2.3.4");
        REQUIRE_EQ(j.value().find("ipv6")->find("ip")->as_string(), "2400:3200::1");
    }

    // 3. /api/v1/ip/v4 defaults to text/plain; Accept: application/json switches to JSON; format=json overrides Accept.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/ip/v4 HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        REQUIRE_EQ(resp.body, "1.2.3.4");
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/ip/v4 HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\n"
            "Accept: application/json\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("ipv4")->find("ip")->as_string(), "1.2.3.4");
        REQUIRE(j.value().find("ipv6") == nullptr);
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/ip/v6?format=json HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\n"
            "Accept: text/plain\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("ipv6")->find("ip")->as_string(), "2400:3200::1");
        REQUIRE(j.value().find("ipv4") == nullptr);
    }

    // 4. /api/v1/interfaces with include_loopback=0 vs 1.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/interfaces HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        const auto& arr = j.value().find("interfaces")->as_array();
        REQUIRE_EQ(arr.size(), static_cast<std::size_t>(1));
        REQUIRE_EQ(arr[0].find("name")->as_string(), "eth0");
        REQUIRE_EQ(arr[0].find("default_route_v4")->as_bool(), true);
        REQUIRE(arr[0].find("addrs")->as_array().size() == 2);
        REQUIRE_EQ(arr[0].find("addrs")->as_array()[0].find("scope")->as_string(), "public");
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/interfaces?include_loopback=1 HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("interfaces")->as_array().size(), static_cast<std::size_t>(2));
    }

    // 5. /api/v1/status
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("mode")->as_string(), "hybrid");
        REQUIRE_EQ(j.value().find("node_id")->as_string(), "node-test-01");
        REQUIRE_EQ(j.value().find("prober")->find("cache_hits")->as_uint(), static_cast<std::uint64_t>(7));
        REQUIRE_EQ(j.value().find("reporter")->find("enabled")->as_bool(), true);
        REQUIRE_EQ(j.value().find("reporter")->find("targets")->as_array().size(), static_cast<std::size_t>(1));
    }

    // 6. POST /api/v1/report/trigger (success & unknown target 404)
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "POST /api/v1/report/trigger?target=primary HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("triggered")->as_bool(), true);
        REQUIRE_EQ(j.value().find("results")->as_array().size(), static_cast<std::size_t>(1));
    }
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "POST /api/v1/report/trigger?target=nonexistent HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
        const auto resp = parse_full_response(raw);
        REQUIRE_EQ(resp.status, 404);
    }

    // 7. Non-stealth standard RESTful error codes: 404, 405, 401, 400.
    {
        const auto r404 = parse_full_response(send_and_read_all(
            h.port(), "GET /nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(r404.status, 404);

        const auto r405 = parse_full_response(send_and_read_all(
            h.port(), "DELETE /api/v1/ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(r405.status, 405);
        REQUIRE_CONTAINS(r405.headers.at("allow"), "GET");

        const auto r401 = parse_full_response(send_and_read_all(
            h.port(), "GET /api/v1/ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(r401.status, 401);

        const auto r400 = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/ip?v=invalid HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(r400.status, 400);
    }

    // 8. In Server mode, POST /api/v1/report/trigger returns 409 Conflict.
    {
        config::AppConfig srv_cfg = *h.config_store->get();
        srv_cfg.mode = config::RunMode::Server;
        h.config_store->update(std::move(srv_cfg));
        const auto r409 = parse_full_response(send_and_read_all(
            h.port(),
            "POST /api/v1/report/trigger HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(r409.status, 409);
    }
}

TEST_CASE("server_qps_limit_and_refresh_cooldown_throttling") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.drop_on_rate_limit = false;
    cfg.server.qps_per_ip = 1.0;
    cfg.server.qps_burst = 2;
    cfg.server.refresh_cooldown = core::Milliseconds{60000};
    TestHarness h(cfg);

    // Burst of 2 allowed, 3rd gets 429 + Retry-After.
    for (int i = 0; i < 2; ++i) {
        const auto resp = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/ip/v4?source=external&refresh=1 HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(resp.status, 200);
        if (i == 0) {
            REQUIRE(h.prober->last_refresh());
            REQUIRE(resp.headers.find("x-ippeek-refresh-throttled") == resp.headers.end());
        } else {
            // Second refresh within cooldown falls back to cached probe and sets header.
            REQUIRE(!h.prober->last_refresh());
            REQUIRE_EQ(resp.headers.at("x-ippeek-refresh-throttled"), "1");
        }
    }

    const auto r429 = parse_full_response(send_and_read_all(
        h.port(),
        "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
        "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n"));
    REQUIRE_EQ(r429.status, 429);
    REQUIRE(r429.headers.find("retry-after") != r429.headers.end());

    // Switch drop_on_rate_limit = true => rate-limited request dropped with 0 bytes.
    config::AppConfig next_cfg = *h.config_store->get();
    next_cfg.server.drop_on_rate_limit = true;
    h.config_store->update(std::move(next_cfg));

    const std::string dropped = send_and_read_all(
        h.port(),
        "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
        "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");
    REQUIRE_EQ(dropped.size(), static_cast<std::size_t>(0));
}

TEST_CASE("server_keep_alive_pipelining_conn_limit_and_slowloris") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.qps_per_ip = 0.0;
    cfg.server.max_conns_per_ip = 2;
    cfg.server.read_header_timeout = core::Milliseconds{150};
    cfg.server.idle_timeout = core::Milliseconds{5000};
    TestHarness h(cfg);

    // 1. Keep-Alive reuse (sequential + pipelined) on a single TCP connection.
    {
        auto conn = connect_loopback(h.port());
        std::string carry;

        write_all(conn.fd,
                  "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
                  "Authorization: Bearer secret-primary\r\n\r\n");
        const auto r1 = read_one_http_response(conn.fd, carry);
        REQUIRE_EQ(r1.status, 200);
        REQUIRE_EQ(r1.headers.at("connection"), "keep-alive");

        // Send 2 pipelined requests in a single write (second asks Connection: close).
        write_all(conn.fd,
                  "GET /ip?token=secret-primary&v=4 HTTP/1.1\r\nHost: localhost\r\n\r\n"
                  "GET /ip?token=secret-primary&v=6 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const auto r2 = read_one_http_response(conn.fd, carry);
        REQUIRE_EQ(r2.status, 200);
        REQUIRE_EQ(r2.body, "1.2.3.4");

        const auto r3 = read_one_http_response(conn.fd, carry);
        REQUIRE_EQ(r3.status, 200);
        REQUIRE_EQ(r3.body, "2400:3200::1");
        REQUIRE_EQ(r3.headers.at("connection"), "close");
    }

    // 2. Per-IP connection limit (max_conns_per_ip = 2): 3rd connection dropped with 0 bytes.
    {
        auto c1 = connect_loopback(h.port());
        auto c2 = connect_loopback(h.port());
        // Wait briefly so accept loop registers both connections.
        std::this_thread::sleep_for(std::chrono::milliseconds(30));

        const std::string reply = send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n",
            500);
        REQUIRE_EQ(reply.size(), static_cast<std::size_t>(0));
    }

    // Wait for prior connections to be fully reaped.
    std::this_thread::sleep_for(std::chrono::milliseconds(40));

    // 3. Slowloris: partial header stalls past read_header_timeout (150ms) => 0-byte drop.
    {
        auto slow = connect_loopback(h.port());
        write_all(slow.fd, "GET /ip?token=secret-primary ");
        const auto t0 = std::chrono::steady_clock::now();
        const std::string reply = read_until_eof(slow.fd, 1500);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        REQUIRE_EQ(reply.size(), static_cast<std::size_t>(0));
        REQUIRE(elapsed_ms >= 100 && elapsed_ms < 1200);
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    const std::string logs = h.captured_logs();
    REQUIRE_CONTAINS(logs, "ip_conn_limit");
    REQUIRE_CONTAINS(logs, "read_header_timeout");
}

TEST_CASE("server_hot_reload_token_rotation") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.tokens = {"old-token-only"};
    cfg.server.qps_per_ip = 0.0;
    TestHarness h(cfg);

    {
        const auto resp = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer old-token-only\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(resp.status, 200);
    }

    // Hot-reload tokens without restarting server.
    config::AppConfig reloaded = *h.config_store->get();
    reloaded.server.tokens = {"new-rotated-token"};
    h.config_store->update(std::move(reloaded));
    h.router->on_config_reloaded();
    h.server->on_config_reloaded();

    // Old token is now rejected with 444 drop.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer old-token-only\r\nConnection: close\r\n\r\n");
        REQUIRE_EQ(raw.size(), static_cast<std::size_t>(0));
    }

    // New token immediately works.
    {
        const auto resp = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer new-rotated-token\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(resp.status, 200);
    }
}

TEST_CASE("server_bounded_graceful_shutdown") {
    config::AppConfig cfg;
    cfg.server.stealth_mode = true;
    cfg.server.qps_per_ip = 0.0;
    cfg.server.shutdown_timeout = core::Milliseconds{200};
    cfg.server.read_header_timeout = core::Milliseconds{5000};
    TestHarness h(cfg);

    // Simulate a slow 4s external probe in-flight while an idle connection is also open.
    h.prober->set_delay_ms(4000);

    auto idle_conn = connect_loopback(h.port());
    auto active_conn = connect_loopback(h.port());
    write_all(active_conn.fd,
              "GET /api/v1/ip/v4?source=external HTTP/1.1\r\nHost: localhost\r\n"
              "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n");

    // Allow request to enter worker Processing phase.
    std::this_thread::sleep_for(std::chrono::milliseconds(60));

    const auto t0 = std::chrono::steady_clock::now();
    h.server->stop();
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();

    REQUIRE(!h.server->running());
    // Must complete bounded by shutdown_timeout (200ms) rather than waiting 4000ms.
    REQUIRE(elapsed_ms < 1200);

    // Idempotent second stop() is safe.
    h.server->stop();
}

TEST_CASE("server_cloudflare_tunnel_client_ip_and_spoofing_protection") {
    // Use default ServerConfig (trust_proxy=true, trusted_proxies={"127.0.0.0/8", "::1/128"})
    // to verify Cloudflare Tunnel works out-of-the-box without explicit proxy flags.
    config::AppConfig cfg;
    cfg.server.qps_per_ip = 0.0;
    TestHarness h(cfg);

    // 1. Direct loopback access with no proxy headers => stays 127.0.0.1.
    {
        const auto resp = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/ip HTTP/1.1\r\nHost: localhost\r\n"
            "Authorization: Bearer secret-primary\r\nConnection: close\r\n\r\n"));
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("client_ip")->as_string(), "127.0.0.1");
    }

    // 2. Cloudflare Tunnel IPv4 visitor (CF-Connecting-IP overrides spoofed XFF leftmost IP)
    //    verified on both /api/v1/ip and legacy /ip routes, plus access log remote field.
    {
        const auto resp_v1 = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/ip HTTP/1.1\r\nHost: ip.example.com\r\n"
            "Authorization: Bearer secret-primary\r\n"
            "CF-Connecting-IP: 203.0.113.88\r\n"
            "X-Forwarded-For: 1.1.1.1, 203.0.113.88\r\n"
            "Connection: close\r\n\r\n"));
        REQUIRE_EQ(resp_v1.status, 200);
        auto j1 = core::JsonValue::parse(resp_v1.body);
        REQUIRE(j1.has_value());
        REQUIRE_EQ(j1.value().find("client_ip")->as_string(), "203.0.113.88");

        const auto resp_leg = parse_full_response(send_and_read_all(
            h.port(),
            "GET /ip?token=secret-primary HTTP/1.1\r\nHost: ip.example.com\r\n"
            "CF-Connecting-IP: 203.0.113.88\r\n"
            "X-Forwarded-For: 1.1.1.1, 203.0.113.88\r\n"
            "Connection: close\r\n\r\n"));
        REQUIRE_EQ(resp_leg.status, 200);
        auto j2 = core::JsonValue::parse(resp_leg.body);
        REQUIRE(j2.has_value());
        REQUIRE_EQ(j2.value().find("client_ip")->as_string(), "203.0.113.88");
    }

    // 3. Cloudflare Tunnel IPv6 visitor via CF-Connecting-IP.
    {
        const auto resp = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/ip HTTP/1.1\r\nHost: ip.example.com\r\n"
            "Authorization: Bearer secret-primary\r\n"
            "CF-Connecting-IP: 2408:8207::abcd\r\n"
            "Connection: close\r\n\r\n"));
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("client_ip")->as_string(), "2408:8207::abcd");
    }

    // 4. Unauthorized request behind cloudflared => 444 drop & logs real remote IP.
    {
        const std::string raw = send_and_read_all(
            h.port(),
            "GET /api/v1/ip HTTP/1.1\r\nHost: ip.example.com\r\n"
            "CF-Connecting-IP: 198.51.100.66\r\n"
            "Connection: close\r\n\r\n");
        REQUIRE_EQ(raw.size(), static_cast<std::size_t>(0));
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    const std::string logs = h.captured_logs();
    REQUIRE_CONTAINS(logs, "remote=203.0.113.88");
    REQUIRE_CONTAINS(logs, "remote=2408:8207::abcd");
    REQUIRE_CONTAINS(logs, "remote=198.51.100.66");

    // 5. Disabling trust_proxy via hot reload reverts to peer_ip (127.0.0.1).
    config::AppConfig next_cfg = *h.config_store->get();
    next_cfg.server.trust_proxy = false;
    h.config_store->update(std::move(next_cfg));
    h.router->on_config_reloaded();

    {
        const auto resp = parse_full_response(send_and_read_all(
            h.port(),
            "GET /api/v1/ip HTTP/1.1\r\nHost: ip.example.com\r\n"
            "Authorization: Bearer secret-primary\r\n"
            "CF-Connecting-IP: 203.0.113.88\r\n"
            "Connection: close\r\n\r\n"));
        REQUIRE_EQ(resp.status, 200);
        auto j = core::JsonValue::parse(resp.body);
        REQUIRE(j.has_value());
        REQUIRE_EQ(j.value().find("client_ip")->as_string(), "127.0.0.1");
    }
}

IPPEEK_TEST_MAIN()
