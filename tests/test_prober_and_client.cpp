#include "test_framework.hpp"

#include "ippeek/core/clock.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/net/dns_resolver.hpp"
#include "ippeek/net/http_client.hpp"
#include "ippeek/net/socket_binder.hpp"
#include "ippeek/probe/prober.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace ippeek;
using namespace ippeek::net;
using namespace ippeek::probe;

IpAddr must_ip(std::string_view s) {
    auto p = IpAddr::parse(s);
    REQUIRE(p.has_value());
    return *p;
}

// Tiny loopback TCP mock server for deterministic real-socket HTTP client & prober testing.
class MockTcpServer {
public:
    using Handler = std::function<void(int client_fd, const std::string& request_data)>;

    explicit MockTcpServer(Handler handler) : handler_(std::move(handler)) {
        listen_fd_.reset(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        REQUIRE(listen_fd_.valid());

        int one = 1;
        (void)::setsockopt(listen_fd_.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        REQUIRE_EQ(::bind(listen_fd_.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)), 0);
        REQUIRE_EQ(::listen(listen_fd_.get(), 16), 0);

        socklen_t len = sizeof(sin);
        REQUIRE_EQ(::getsockname(listen_fd_.get(), reinterpret_cast<sockaddr*>(&sin), &len), 0);
        port_ = ntohs(sin.sin_port);

        thread_ = std::thread([this]() { run(); });
    }

    ~MockTcpServer() {
        stop_.store(true, std::memory_order_release);
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    std::uint16_t port() const noexcept { return port_; }
    std::string url(std::string_view path = "/") const {
        return "http://127.0.0.1:" + std::to_string(port_) + std::string(path);
    }

private:
    void run() {
        while (!stop_.load(std::memory_order_acquire)) {
            pollfd pfd{listen_fd_.get(), POLLIN, 0};
            const int rc = ::poll(&pfd, 1, 20);
            if (rc <= 0) {
                continue;
            }
            ScopedFd client(::accept4(listen_fd_.get(), nullptr, nullptr, SOCK_CLOEXEC));
            if (!client.valid()) {
                continue;
            }

            timeval tv{};
            tv.tv_sec = 2;
            (void)::setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)::setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            std::string req;
            char buf[2048];
            while (req.find("\r\n\r\n") == std::string::npos && req.size() < 8192U) {
                const ssize_t n = ::recv(client.get(), buf, sizeof(buf), 0);
                if (n <= 0) {
                    break;
                }
                req.append(buf, static_cast<std::size_t>(n));
            }
            // Read optional request body if Content-Length header present.
            if (const auto hdr_end = req.find("\r\n\r\n"); hdr_end != std::string::npos) {
                const auto cl_pos = req.find("Content-Length:");
                if (cl_pos != std::string::npos && cl_pos < hdr_end) {
                    const auto eol = req.find("\r\n", cl_pos);
                    const std::size_t cl =
                        static_cast<std::size_t>(std::stoull(req.substr(cl_pos + 15U, eol - cl_pos - 15U)));
                    const std::size_t total_needed = hdr_end + 4U + cl;
                    while (req.size() < total_needed) {
                        const ssize_t n = ::recv(client.get(), buf, sizeof(buf), 0);
                        if (n <= 0) {
                            break;
                        }
                        req.append(buf, static_cast<std::size_t>(n));
                    }
                }
            }

            handler_(client.get(), req);
        }
    }

    ScopedFd listen_fd_;
    std::uint16_t port_{0};
    Handler handler_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

void send_all_raw(int fd, std::string_view data) {
    std::size_t off = 0U;
    while (off < data.size()) {
        const ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
        if (n <= 0) {
            break;
        }
        off += static_cast<std::size_t>(n);
    }
}

class MockHttpClient final : public IHttpClient {
public:
    using Fn = std::function<core::Result<HttpClientResponse>(const HttpClientRequest&, std::stop_token)>;
    explicit MockHttpClient(Fn fn) : fn_(std::move(fn)) {}

    core::Result<HttpClientResponse> send(const HttpClientRequest& req, std::stop_token stop) const override {
        return fn_(req, stop);
    }

private:
    Fn fn_;
};

}  // namespace

TEST_CASE("PosixSocketBinder strict anti-leak policy on EPERM/EACCES") {
    // Case 1: EPERM without local_ip => MUST return NoRoutableAddress (never leak to default route).
    {
        PosixSocketBinder binder([](int, std::string_view) { return EPERM; });
        ScopedFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        REQUIRE(fd.valid());

        BindOptions opts;
        opts.iface_name = "eth0";
        auto res = binder.bind_socket(fd.get(), IpFamily::V4, opts);
        REQUIRE(!res.has_value());
        REQUIRE_EQ(core::error_code_name(res.error().code), std::string_view("no_routable_address"));
    }

    // Case 2: EACCES with valid local_ip (127.0.0.1) => safely falls back to local_ip bind.
    {
        PosixSocketBinder binder([](int, std::string_view) {
            errno = EACCES;
            return -1;
        });
        ScopedFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        REQUIRE(fd.valid());

        BindOptions opts;
        opts.iface_name = "eth0";
        opts.local_ip = must_ip("127.0.0.1");
        auto res = binder.bind_socket(fd.get(), IpFamily::V4, opts);
        REQUIRE(res.has_value());
    }

    // Case 3: interface name >= IFNAMSIZ rejected as InvalidArgument.
    {
        PosixSocketBinder binder([](int, std::string_view) { return 0; });
        ScopedFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        REQUIRE(fd.valid());

        BindOptions opts;
        opts.iface_name = "0123456789abcdef";  // 16 chars == IFNAMSIZ
        auto res = binder.bind_socket(fd.get(), IpFamily::V4, opts);
        REQUIRE(!res.has_value());
        REQUIRE_EQ(core::error_code_name(res.error().code), std::string_view("invalid_argument"));
    }

    // Case 4: other errors (ENODEV) return SocketError; family mismatch returns InvalidArgument.
    {
        PosixSocketBinder binder([](int, std::string_view) { return ENODEV; });
        ScopedFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        REQUIRE(fd.valid());

        BindOptions opts;
        opts.iface_name = "eth99";
        auto res = binder.bind_socket(fd.get(), IpFamily::V4, opts);
        REQUIRE(!res.has_value());
        REQUIRE_EQ(core::error_code_name(res.error().code), std::string_view("socket_error"));

        BindOptions opts_mismatch;
        opts_mismatch.local_ip = must_ip("::1");
        auto res2 = binder.bind_socket(fd.get(), IpFamily::V4, opts_mismatch);
        REQUIRE(!res2.has_value());
        REQUIRE_EQ(core::error_code_name(res2.error().code), std::string_view("invalid_argument"));
    }
}

TEST_CASE("UdpDnsResolver wire format encoding, decoding, and compression pointer loop guard") {
    const auto q = UdpDnsResolver::build_query_packet(0x1234U, "api.example.com", 1U);
    REQUIRE(q.size() > 12U);
    REQUIRE_EQ(q[0], std::uint8_t{0x12U});
    REQUIRE_EQ(q[1], std::uint8_t{0x34U});
    // Invalid domain names rejected
    REQUIRE(UdpDnsResolver::build_query_packet(1U, "", 1U).empty());
    REQUIRE(UdpDnsResolver::build_query_packet(1U, "a..b", 1U).empty());

    // Valid DNS response with compression pointer (0xC0 0x0C) returning A 203.0.113.5 and AAAA 2001:db8::9
    std::vector<std::uint8_t> resp = {
        0x12, 0x34,  // TXID
        0x81, 0x80,  // Flags: QR=1, RD=1, RA=1, RCODE=0
        0x00, 0x01,  // QDCOUNT=1
        0x00, 0x02,  // ANCOUNT=2
        0x00, 0x00,  // NSCOUNT=0
        0x00, 0x00,  // ARCOUNT=0
        // Question at offset 12: example.com
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01,  // QTYPE=A
        0x00, 0x01,  // QCLASS=IN
        // Answer 1: pointer -> offset 12, A record
        0xC0, 0x0C,
        0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x04,
        203, 0, 113, 5,
        // Answer 2: pointer -> offset 12, AAAA record
        0xC0, 0x0C,
        0x00, 0x1C, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x10,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
    };

    auto v4_parsed = UdpDnsResolver::parse_response_packet(resp.data(), resp.size(), 0x1234U, IpFamily::V4);
    REQUIRE(v4_parsed.has_value());
    REQUIRE_EQ(v4_parsed.value().size(), std::size_t{1});
    REQUIRE_EQ(v4_parsed.value()[0].to_string(), std::string("203.0.113.5"));

    auto v6_parsed = UdpDnsResolver::parse_response_packet(resp.data(), resp.size(), 0x1234U, IpFamily::V6);
    REQUIRE(v6_parsed.has_value());
    REQUIRE_EQ(v6_parsed.value().size(), std::size_t{1});
    REQUIRE_EQ(v6_parsed.value()[0].to_string(), std::string("2001:db8::9"));

    // TXID mismatch rejected
    auto bad_tx = UdpDnsResolver::parse_response_packet(resp.data(), resp.size(), 0x9999U, IpFamily::V4);
    REQUIRE(!bad_tx.has_value());

    // Malicious self-looping compression pointer (0xC0 0x0C at offset 12)
    std::vector<std::uint8_t> loop_pkt = {
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
    };
    auto loop_res = UdpDnsResolver::parse_response_packet(loop_pkt.data(), loop_pkt.size(), 0x1234U, IpFamily::V4);
    REQUIRE(!loop_res.has_value());
    REQUIRE_EQ(core::error_code_name(loop_res.error().code), std::string_view("dns_error"));

    // Malicious mutual 2-node cycle (offset 12 -> offset 14 -> offset 12)
    std::vector<std::uint8_t> cycle_pkt = {
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
    };
    auto cycle_res = UdpDnsResolver::parse_response_packet(cycle_pkt.data(), cycle_pkt.size(), 0x1234U, IpFamily::V4);
    REQUIRE(!cycle_res.has_value());
    REQUIRE_EQ(core::error_code_name(cycle_res.error().code), std::string_view("dns_error"));

    // Direct IP literal, custom hosts file, and DNS short-circuit on NoRoutableAddress
    const std::string hosts_file = "/tmp/ippeek_test_hosts_" + std::to_string(::getpid());
    const std::string resolv_file = "/tmp/ippeek_test_resolv_" + std::to_string(::getpid());
    {
        std::ofstream ofs(hosts_file);
        ofs << "# test hosts\n127.0.0.1 my-local.test\n::1 my-local.test\n";
    }
    {
        std::ofstream ofs(resolv_file);
        ofs << "nameserver 127.0.0.1\nnameserver 127.0.0.2\n";
    }
    auto binder = std::make_shared<PosixSocketBinder>();
    UdpDnsResolver resolver(binder, resolv_file, hosts_file);
    const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(2);

    auto lit = resolver.resolve("1.1.1.1", IpFamily::V4, {}, dl);
    REQUIRE(lit.has_value());
    REQUIRE_EQ(lit.value()[0].to_string(), std::string("1.1.1.1"));

    auto lit_mismatch = resolver.resolve("1.1.1.1", IpFamily::V6, {}, dl);
    REQUIRE(!lit_mismatch.has_value());

    auto hosts_v6 = resolver.resolve("MY-LOCAL.TEST", IpFamily::V6, {}, dl);
    REQUIRE(hosts_v6.has_value());
    REQUIRE_EQ(hosts_v6.value()[0].to_string(), std::string("::1"));

    // Verify DNS immediately short-circuits on NoRoutableAddress without trying subsequent nameservers.
    std::atomic<int> bind_calls{0};
    auto strict_binder = std::make_shared<PosixSocketBinder>([&](int, std::string_view) {
        ++bind_calls;
        return EPERM;
    });
    UdpDnsResolver strict_dns(strict_binder, resolv_file, hosts_file);
    BindOptions strict_opts;
    strict_opts.iface_name = "eth0";
    auto short_res = strict_dns.resolve("unknown.invalid", IpFamily::V4, strict_opts, dl);
    REQUIRE(!short_res.has_value());
    REQUIRE_EQ(core::error_code_name(short_res.error().code), std::string_view("no_routable_address"));
    REQUIRE_EQ(bind_calls.load(), 1);

    (void)std::remove(hosts_file.c_str());
    (void)std::remove(resolv_file.c_str());
}

TEST_CASE("parse_http_url handles query-without-slash, IPv6 brackets, and rejects injection") {
    // Original Go tiny bug fix: http://host?a=1 => host="host", path_and_query="/?a=1"
    auto u1 = parse_http_url("http://example.com?a=1&b=2");
    REQUIRE(u1.has_value());
    REQUIRE_EQ(u1.value().scheme, std::string("http"));
    REQUIRE_EQ(u1.value().host, std::string("example.com"));
    REQUIRE_EQ(u1.value().port, std::uint16_t{80});
    REQUIRE_EQ(u1.value().path_and_query, std::string("/?a=1&b=2"));
    REQUIRE_EQ(u1.value().host_header, std::string("example.com"));

    auto u2 = parse_http_url("https://[::1]:8443/api/v1?x=1#frag");
    REQUIRE(u2.has_value());
    REQUIRE_EQ(u2.value().scheme, std::string("https"));
    REQUIRE_EQ(u2.value().host, std::string("::1"));
    REQUIRE_EQ(u2.value().port, std::uint16_t{8443});
    REQUIRE_EQ(u2.value().path_and_query, std::string("/api/v1?x=1"));
    REQUIRE_EQ(u2.value().host_header, std::string("[::1]:8443"));

    REQUIRE(!parse_http_url("ftp://example.com/").has_value());
    REQUIRE(!parse_http_url("http://example.com\r\nX-Inject: 1/").has_value());
    REQUIRE(!parse_http_url("http://::1/").has_value());
    REQUIRE(!parse_http_url("http://example.com:0/").has_value());
    REQUIRE(!parse_http_url("http://example.com:65536/").has_value());
    REQUIRE(!parse_http_url("http://user:pass@example.com/").has_value());
}

TEST_CASE("HttpClient Keep-Alive Content-Length, Redirect blocking, Chunked 64-bit cap, and header limit") {
    auto binder = std::make_shared<PosixSocketBinder>();
    auto dns = std::make_shared<UdpDnsResolver>(binder);
    HttpClient client(binder, dns);

    // 1. Keep-Alive server that ignores Connection: close and keeps socket open after sending Content-Length bytes.
    {
        std::atomic<bool> release_server{false};
        MockTcpServer srv([&](int fd, const std::string&) {
            send_all_raw(fd,
                         "HTTP/1.1 200 OK\r\n"
                         "Connection: keep-alive\r\n"
                         "Content-Length: 9\r\n"
                         "\r\n"
                         "1.2.3.4\r\n");
            // Intentionally keep socket open until test signals completion.
            for (int i = 0; i < 100 && !release_server.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        });

        HttpClientRequest req;
        req.url = srv.url("/ip");
        req.timeout = core::Milliseconds{2000};
        const auto t0 = std::chrono::steady_clock::now();
        auto res = client.send(req);
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        release_server.store(true);

        REQUIRE(res.has_value());
        REQUIRE_EQ(res.value().status_code, 200);
        REQUIRE_EQ(res.value().body, std::string("1.2.3.4\r\n"));
        REQUIRE(elapsed < 800);
    }

    // 2. Redirect blocking (302 -> RedirectBlocked)
    {
        MockTcpServer srv([](int fd, const std::string&) {
            send_all_raw(fd,
                         "HTTP/1.1 302 Found\r\n"
                         "Location: http://169.254.169.254/latest/meta-data/\r\n"
                         "Content-Length: 0\r\n"
                         "\r\n");
        });

        HttpClientRequest req;
        req.url = srv.url("/");
        req.reject_redirects = true;
        auto res = client.send(req);
        REQUIRE(!res.has_value());
        REQUIRE_EQ(core::error_code_name(res.error().code), std::string_view("redirect_blocked"));
    }

    // 3. Chunked decoding: normal multi-chunk with extension AND 64-bit >4GB chunk size (0x100000000) anti-truncation
    {
        MockTcpServer srv([](int fd, const std::string& req_data) {
            if (req_data.find("GET /normal ") != std::string::npos) {
                send_all_raw(fd,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "4;ext=foo\r\n"
                             "203.\r\n"
                             "7\r\n"
                             "0.113.9\r\n"
                             "0\r\n\r\n");
            } else {
                // 0x100000000 == 4GiB, which truncates to 0 if cast to 32-bit int!
                send_all_raw(fd,
                             "HTTP/1.1 200 OK\r\n"
                             "Transfer-Encoding: chunked\r\n"
                             "\r\n"
                             "100000000\r\n"
                             "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
            }
        });

        HttpClientRequest req1;
        req1.url = srv.url("/normal");
        req1.max_response_bytes = 64;
        auto r1 = client.send(req1);
        REQUIRE(r1.has_value());
        REQUIRE_EQ(r1.value().body, std::string("203.0.113.9"));

        HttpClientRequest req2;
        req2.url = srv.url("/overflow");
        req2.max_response_bytes = 16;
        auto r2 = client.send(req2);
        REQUIRE(r2.has_value());
        REQUIRE_EQ(r2.value().body.size(), std::size_t{16});
        REQUIRE_EQ(r2.value().body, std::string("ABCDEFGHIJKLMNOP"));
    }

    // 4. Excessive header count (>64 headers) rejected upfront
    {
        MockTcpServer srv([](int fd, const std::string&) {
            std::string resp = "HTTP/1.1 200 OK\r\n";
            for (int i = 0; i < 70; ++i) {
                resp += "X-Hdr-" + std::to_string(i) + ": value\r\n";
            }
            resp += "\r\n";
            send_all_raw(fd, resp);
        });

        HttpClientRequest req;
        req.url = srv.url("/many-headers");
        auto res = client.send(req);
        REQUIRE(!res.has_value());
        REQUIRE_EQ(core::error_code_name(res.error().code), std::string_view("http_error"));
    }

    // 5. POST request with custom headers and JSON body
    {
        std::string captured_req;
        std::mutex cap_mu;
        MockTcpServer srv([&](int fd, const std::string& req_data) {
            {
                std::lock_guard<std::mutex> lk(cap_mu);
                captured_req = req_data;
            }
            send_all_raw(fd, "HTTP/1.1 204 No Content\r\n\r\n");
        });

        HttpClientRequest req;
        req.method = "POST";
        req.url = srv.url("/report?a=1");
        req.headers.emplace("X-Custom", "hello");
        req.body = "{\"ip\":\"1.1.1.1\"}";
        auto res = client.send(req);
        REQUIRE(res.has_value());
        REQUIRE_EQ(res.value().status_code, 204);
        REQUIRE(res.value().body.empty());
        {
            std::lock_guard<std::mutex> lk(cap_mu);
            REQUIRE_CONTAINS(captured_req, "POST /report?a=1 HTTP/1.1");
            REQUIRE_CONTAINS(captured_req, "X-Custom: hello");
            REQUIRE_CONTAINS(captured_req, "{\"ip\":\"1.1.1.1\"}");
        }
    }
}

TEST_CASE("parse_probe_ip validates format, family, and rejects unusable addresses") {
    auto ok4 = parse_probe_ip("  1.2.3.4 \r\n", IpFamily::V4);
    REQUIRE(ok4.has_value());
    REQUIRE_EQ(ok4.value().to_string(), std::string("1.2.3.4"));

    auto ok6 = parse_probe_ip("\t2001:4860:4860::8888\n", IpFamily::V6);
    REQUIRE(ok6.has_value());
    REQUIRE_EQ(ok6.value().to_string(), std::string("2001:4860:4860::8888"));

    REQUIRE(!parse_probe_ip("1.2.3.4", IpFamily::V6).has_value());
    REQUIRE(!parse_probe_ip("2001:4860:4860::8888", IpFamily::V4).has_value());
    REQUIRE(!parse_probe_ip("0.0.0.0", IpFamily::V4).has_value());
    REQUIRE(!parse_probe_ip("::", IpFamily::V6).has_value());
    REQUIRE(!parse_probe_ip("224.0.0.1", IpFamily::V4).has_value());
    REQUIRE(!parse_probe_ip("::ffff:1.2.3.4", IpFamily::V6).has_value());
    REQUIRE(!parse_probe_ip("not-an-ip", IpFamily::V4).has_value());
}

TEST_CASE("Prober Singleflight 8-way cold start, concurrent refresh coalescing, and isolated cancellation") {
    std::atomic<int> http_calls{0};
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool allow_finish = false;
    bool entered = false;

    auto mock_http = std::make_shared<MockHttpClient>(
        [&](const HttpClientRequest&, std::stop_token) -> core::Result<HttpClientResponse> {
            const int call_no = ++http_calls;
            {
                std::lock_guard<std::mutex> lk(gate_mu);
                entered = true;
            }
            gate_cv.notify_all();
            {
                std::unique_lock<std::mutex> lk(gate_mu);
                gate_cv.wait_for(lk, std::chrono::seconds(3), [&]() { return allow_finish; });
            }
            HttpClientResponse r;
            r.status_code = 200;
            r.body = (call_no == 1) ? "198.51.100.1\n" : "198.51.100.2\n";
            return core::Result<HttpClientResponse>::ok(std::move(r));
        });

    config::ProbeConfig cfg;
    cfg.v4_probes = {"http://mock-probe-1"};
    cfg.cache_ttl = core::Milliseconds{60000};
    cfg.timeout = core::Milliseconds{3000};
    cfg.total_budget = core::Milliseconds{5000};

    auto pool = std::make_shared<core::ThreadPool>(4, 64);
    auto clock = std::make_shared<core::FakeClock>();
    auto prober = std::make_shared<Prober>(cfg, mock_http, pool, clock);

    // 1. 8 concurrent cold-start requests + 1 cancelled waiter (must NOT abort shared task!)
    constexpr int kWorkers = 8;
    std::vector<std::thread> threads;
    std::vector<core::Result<ProbeResult>> results(kWorkers, core::Error{core::ErrorCode::InternalError, ""});

    for (int i = 0; i < kWorkers; ++i) {
        threads.emplace_back([&, i]() {
            results[static_cast<std::size_t>(i)] = prober->probe(IpFamily::V4, "", std::nullopt, false);
        });
    }

    // Wait until the singleflight HTTP call is in progress, then launch a cancellable waiter.
    {
        std::unique_lock<std::mutex> lk(gate_mu);
        REQUIRE(gate_cv.wait_for(lk, std::chrono::seconds(2), [&]() { return entered; }));
    }

    std::stop_source cancel_src;
    std::atomic<bool> cancelled_returned{false};
    core::Result<ProbeResult> cancelled_res{core::Error{core::ErrorCode::InternalError, ""}};
    std::thread cancel_thread([&]() {
        cancelled_res = prober->probe(IpFamily::V4, "", std::nullopt, false, cancel_src.get_token());
        cancelled_returned.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    cancel_src.request_stop();
    cancel_thread.join();
    REQUIRE(cancelled_returned.load());
    REQUIRE(!cancelled_res.has_value());
    REQUIRE_EQ(core::error_code_name(cancelled_res.error().code), std::string_view("cancelled"));

    // Release the single shared HTTP call.
    {
        std::lock_guard<std::mutex> lk(gate_mu);
        allow_finish = true;
    }
    gate_cv.notify_all();

    for (auto& t : threads) {
        t.join();
    }

    REQUIRE_EQ(http_calls.load(), 1);
    for (int i = 0; i < kWorkers; ++i) {
        REQUIRE(results[static_cast<std::size_t>(i)].has_value());
        REQUIRE_EQ(results[static_cast<std::size_t>(i)].value().ip, std::string("198.51.100.1"));
    }

    const auto m1 = prober->metrics();
    REQUIRE_EQ(m1.cache_misses, std::uint64_t{1});
    REQUIRE(m1.coalesced_requests >= std::uint64_t{kWorkers});

    // 2. Concurrent refresh=true calls also coalesce into a single HTTP request
    {
        std::lock_guard<std::mutex> lk(gate_mu);
        entered = false;
        allow_finish = false;
    }
    constexpr int kRefreshWorkers = 6;
    std::vector<std::thread> rthreads;
    std::vector<core::Result<ProbeResult>> rresults(
        kRefreshWorkers, core::Error{core::ErrorCode::InternalError, ""});
    for (int i = 0; i < kRefreshWorkers; ++i) {
        rthreads.emplace_back([&, i]() {
            rresults[static_cast<std::size_t>(i)] = prober->probe(IpFamily::V4, "", std::nullopt, true);
        });
    }
    {
        std::unique_lock<std::mutex> lk(gate_mu);
        REQUIRE(gate_cv.wait_for(lk, std::chrono::seconds(2), [&]() { return entered; }));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        allow_finish = true;
    }
    gate_cv.notify_all();
    for (auto& t : rthreads) {
        t.join();
    }

    REQUIRE_EQ(http_calls.load(), 2);
    for (int i = 0; i < kRefreshWorkers; ++i) {
        REQUIRE(rresults[static_cast<std::size_t>(i)].has_value());
        REQUIRE_EQ(rresults[static_cast<std::size_t>(i)].value().ip, std::string("198.51.100.2"));
    }
}

TEST_CASE("Prober TTL, LRU eviction, invalidation, source cooldown backoff, and E2E mock server") {
    auto clock = std::make_shared<core::FakeClock>();
    std::atomic<int> seq{0};
    std::vector<std::string> requested_urls;
    std::mutex req_mu;
    bool fail_source1 = true;

    auto mock_http = std::make_shared<MockHttpClient>(
        [&](const HttpClientRequest& req, std::stop_token) -> core::Result<HttpClientResponse> {
            {
                std::lock_guard<std::mutex> lk(req_mu);
                requested_urls.push_back(req.url);
            }
            if (req.url == "http://src1" && fail_source1) {
                return core::Result<HttpClientResponse>::fail(core::ErrorCode::Timeout, "src1 down");
            }
            HttpClientResponse r;
            r.status_code = 200;
            r.body = "1.2.3." + std::to_string(++seq);
            return core::Result<HttpClientResponse>::ok(std::move(r));
        });

    config::ProbeConfig cfg;
    cfg.v4_probes = {"http://src1", "http://src2"};
    cfg.cache_ttl = core::Milliseconds{10000};
    cfg.max_cache_entries = 2;

    auto prober = std::make_shared<Prober>(cfg, mock_http, nullptr, clock);

    // First probe on eth0: src1 fails (enters cooldown), falls back to src2 and succeeds.
    auto r1 = prober->probe(IpFamily::V4, "eth0", std::nullopt, false);
    REQUIRE(r1.has_value());
    REQUIRE_EQ(r1.value().probe_url, std::string("http://src2"));
    REQUIRE(!r1.value().cached);

    // Cached hit for eth0
    auto r1_cached = prober->probe(IpFamily::V4, "eth0", std::nullopt, false);
    REQUIRE(r1_cached.has_value());
    REQUIRE(r1_cached.value().cached);
    REQUIRE_EQ(r1_cached.value().ip, r1.value().ip);

    // Probe on eth1 while src1 is cooling down => MUST try src2 directly first (skipping src1)!
    {
        std::lock_guard<std::mutex> lk(req_mu);
        requested_urls.clear();
    }
    auto r2 = prober->probe(IpFamily::V4, "eth1", std::nullopt, false);
    REQUIRE(r2.has_value());
    {
        std::lock_guard<std::mutex> lk(req_mu);
        REQUIRE_EQ(requested_urls.size(), std::size_t{1});
        REQUIRE_EQ(requested_urls[0], std::string("http://src2"));
    }

    // LRU capacity=2: touch eth0 so eth1 becomes LRU, then insert eth2 => eth1 evicted!
    REQUIRE(prober->probe(IpFamily::V4, "eth0", std::nullopt, false).value().cached);
    auto r3 = prober->probe(IpFamily::V4, "eth2", std::nullopt, false);
    REQUIRE(r3.has_value());
    {
        const auto m_lru = prober->metrics();
        REQUIRE_EQ(m_lru.cache_entries, std::size_t{2});
    }

    // eth0 is still cached, eth1 was evicted (cache miss => cached == false)
    REQUIRE(prober->probe(IpFamily::V4, "eth0", std::nullopt, false).value().cached);
    REQUIRE(!prober->probe(IpFamily::V4, "eth1", std::nullopt, false).value().cached);

    // Invalidate specific interface
    prober->invalidate("eth0");
    REQUIRE(!prober->probe(IpFamily::V4, "eth0", std::nullopt, false).value().cached);

    // Advance FakeClock past TTL (10s) and past src1 cooldown (5s); restore src1 health.
    fail_source1 = false;
    clock->advance(core::Milliseconds{15000});
    {
        std::lock_guard<std::mutex> lk(req_mu);
        requested_urls.clear();
    }
    auto r_recovered = prober->probe(IpFamily::V4, "eth0", std::nullopt, false);
    REQUIRE(r_recovered.has_value());
    REQUIRE_EQ(r_recovered.value().probe_url, std::string("http://src1"));
    {
        const auto m = prober->metrics();
        REQUIRE_EQ(m.sources[0].consecutive_failures, std::uint32_t{0});
        REQUIRE(!m.sources[0].cooling_down);
    }

    // End-to-end test with real loopback MockTcpServer + real HttpClient + real Prober
    MockTcpServer srv([](int fd, const std::string&) {
        send_all_raw(fd,
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: text/plain\r\n"
                     "Content-Length: 10\r\n"
                     "\r\n"
                     "8.8.8.8 \r\n");
    });
    auto binder = std::make_shared<PosixSocketBinder>();
    auto dns = std::make_shared<UdpDnsResolver>(binder);
    auto real_http = std::make_shared<HttpClient>(binder, dns);

    config::ProbeConfig e2e_cfg;
    e2e_cfg.v4_probes = {srv.url("/ip")};
    auto e2e_prober = std::make_shared<Prober>(e2e_cfg, real_http, nullptr);
    auto e2e_res = e2e_prober->probe(IpFamily::V4, "", std::nullopt, false);
    REQUIRE(e2e_res.has_value());
    REQUIRE_EQ(e2e_res.value().ip, std::string("8.8.8.8"));

    // Short-circuit immediately on NoRoutableAddress without trying source 2 or penalizing health
    std::atomic<int> nr_calls{0};
    auto nr_http = std::make_shared<MockHttpClient>(
        [&](const HttpClientRequest&, std::stop_token) -> core::Result<HttpClientResponse> {
            ++nr_calls;
            return core::Result<HttpClientResponse>::fail(core::ErrorCode::NoRoutableAddress,
                                                          "SO_BINDTODEVICE denied");
        });
    auto nr_prober = std::make_shared<Prober>(cfg, nr_http, nullptr, clock);
    auto nr_res = nr_prober->probe(IpFamily::V4, "eth9", std::nullopt, false);
    REQUIRE(!nr_res.has_value());
    REQUIRE_EQ(core::error_code_name(nr_res.error().code), std::string_view("no_routable_address"));
    REQUIRE_EQ(nr_calls.load(), 1);
    {
        const auto nr_m = nr_prober->metrics();
        REQUIRE_EQ(nr_m.sources[0].failures, std::uint64_t{0});
    }
}

IPPEEK_TEST_MAIN()
