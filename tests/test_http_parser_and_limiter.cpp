#include "ippeek/core/clock.hpp"
#include "ippeek/core/json.hpp"
#include "ippeek/http/parser.hpp"
#include "ippeek/http/rate_limiter.hpp"
#include "ippeek/http/types.hpp"
#include "test_framework.hpp"

#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

using namespace ippeek;
using namespace ippeek::http;

TEST_CASE("http_types_reason_and_response_serialization") {
    REQUIRE_EQ(default_reason_phrase(200), "OK");
    REQUIRE_EQ(default_reason_phrase(400), "Bad Request");
    REQUIRE_EQ(default_reason_phrase(401), "Unauthorized");
    REQUIRE_EQ(default_reason_phrase(404), "Not Found");
    REQUIRE_EQ(default_reason_phrase(405), "Method Not Allowed");
    REQUIRE_EQ(default_reason_phrase(409), "Conflict");
    REQUIRE_EQ(default_reason_phrase(413), "Payload Too Large");
    REQUIRE_EQ(default_reason_phrase(429), "Too Many Requests");
    REQUIRE_EQ(default_reason_phrase(500), "Internal Server Error");
    REQUIRE_EQ(default_reason_phrase(503), "Service Unavailable");

    const auto drop_resp = HttpResponse::drop("scanner");
    REQUIRE(drop_resp.drop_444);
    REQUIRE(drop_resp.force_close);
    REQUIRE_EQ(drop_resp.status_code, 444);
    REQUIRE_EQ(drop_resp.drop_reason, "scanner");

    const auto text_resp = HttpResponse::text(200, "1.2.3.4");
    const std::string wire_get = text_resp.serialize(/*head_only=*/false, /*keep_alive=*/true);
    REQUIRE_CONTAINS(wire_get, "HTTP/1.1 200 OK\r\n");
    REQUIRE_CONTAINS(wire_get, "Content-Type: text/plain; charset=utf-8\r\n");
    REQUIRE_CONTAINS(wire_get, "Cache-Control: no-store\r\n");
    REQUIRE_CONTAINS(wire_get, "Content-Length: 7\r\n");
    REQUIRE_CONTAINS(wire_get, "Connection: keep-alive\r\n\r\n1.2.3.4");

    const std::string wire_head = text_resp.serialize(/*head_only=*/true, /*keep_alive=*/false);
    REQUIRE_CONTAINS(wire_head, "Content-Length: 7\r\n");
    REQUIRE_CONTAINS(wire_head, "Connection: close\r\n\r\n");
    REQUIRE_NOT_CONTAINS(wire_head, "1.2.3.4");

    auto err_resp = HttpResponse::json_error(401, "unauthorized", "bad token");
    err_resp.force_close = true;
    const std::string wire_err = err_resp.serialize(/*head_only=*/false, /*keep_alive=*/true);
    REQUIRE_CONTAINS(wire_err, "HTTP/1.1 401 Unauthorized\r\n");
    REQUIRE_CONTAINS(wire_err, "Content-Type: application/json; charset=utf-8\r\n");
    REQUIRE_CONTAINS(wire_err, "Cache-Control: no-store\r\n");
    REQUIRE_CONTAINS(wire_err, "Connection: close\r\n");
    auto parsed = core::JsonValue::parse(err_resp.body);
    REQUIRE(parsed.has_value());
    REQUIRE_EQ(parsed.value().find("code")->as_string(), "unauthorized");
    REQUIRE_EQ(parsed.value().find("error")->as_string(), "bad token");
}

TEST_CASE("http_types_strict_query_parsing") {
    {
        auto res = parse_strict_query("");
        REQUIRE(res.has_value());
        REQUIRE(res.value().empty());
    }
    {
        // Preserves '+' literally so tokens/Base64 are not corrupted, while decoding valid %XX.
        auto res = parse_strict_query("%74oken=abc+def%2B123&v=4&iface=eth0%2E1");
        REQUIRE(res.has_value());
        REQUIRE_EQ(res.value().at("token"), "abc+def+123");
        REQUIRE_EQ(res.value().at("v"), "4");
        REQUIRE_EQ(res.value().at("iface"), "eth0.1");
    }
    {
        auto res = parse_strict_query("v=4&empty=");
        REQUIRE(res.has_value());
        REQUIRE_EQ(res.value().at("empty"), "");
    }

    const std::vector<std::string_view> bad_queries = {
        "&v=4",
        "v=4&",
        "v=4&&format=json",
        "v=4;format=json",
        "v=4&v=6",
        "%76=4&v=6",
        "=novalue",
        "bad=%ZZ",
        "bad=%2",
        "%ZZ=1",
    };
    for (const auto q : bad_queries) {
        auto res = parse_strict_query(q);
        REQUIRE(!res.has_value());
    }
}

TEST_CASE("http_types_accept_content_negotiation") {
    REQUIRE(!accept_prefers_text(""));
    REQUIRE(!accept_prefers_json(""));
    REQUIRE(!accept_prefers_text("*/*"));
    REQUIRE(!accept_prefers_json("*/*"));
    REQUIRE(!accept_prefers_text("text/html,application/xhtml+xml,*/*;q=0.8"));
    REQUIRE(!accept_prefers_json("text/html,application/xhtml+xml,*/*;q=0.8"));

    REQUIRE(accept_prefers_text("text/plain"));
    REQUIRE(!accept_prefers_json("text/plain"));
    REQUIRE(accept_prefers_text("text/plain; charset=utf-8"));

    REQUIRE(accept_prefers_json("application/json"));
    REQUIRE(!accept_prefers_text("application/json"));

    REQUIRE(accept_prefers_json("text/plain;q=0.5, application/json;q=0.9"));
    REQUIRE(!accept_prefers_text("text/plain;q=0.5, application/json;q=0.9"));

    REQUIRE(accept_prefers_text("text/plain;q=0.9, application/json;q=0.4"));
    REQUIRE(!accept_prefers_json("text/plain;q=0.9, application/json;q=0.4"));

    REQUIRE(!accept_prefers_text("text/plain;q=0"));
    REQUIRE(accept_prefers_json("text/plain;q=0, application/json;q=0.5"));

    // Equal weight prefers earlier entry.
    REQUIRE(accept_prefers_text("text/plain, application/json"));
    REQUIRE(accept_prefers_json("application/json, text/plain"));
}

TEST_CASE("http_parser_byte_by_byte_and_pipelining") {
    const std::string req1 =
        "GET /api/v1/ip?v=4&format=text HTTP/1.1\r\n"
        "Host: localhost:8080\r\n"
        "Authorization: Bearer tok-123\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
    const std::string req2 =
        "HEAD /api/v1/health HTTP/1.0\r\n"
        "Connection: keep-alive\r\n"
        "\r\n";

    // 1. Feed req1 one byte at a time.
    HttpRequestParser parser;
    for (std::size_t i = 0; i < req1.size(); ++i) {
        std::size_t consumed = 0;
        const auto st = parser.feed(std::string_view(req1.data() + i, 1), consumed);
        REQUIRE_EQ(consumed, static_cast<std::size_t>(1));
        if (i + 1 < req1.size()) {
            REQUIRE(st == HttpRequestParser::Status::Incomplete);
        } else {
            REQUIRE(st == HttpRequestParser::Status::Complete);
        }
    }
    const auto r1 = parser.take_request();
    REQUIRE_EQ(r1.method, "GET");
    REQUIRE_EQ(r1.path, "/api/v1/ip");
    REQUIRE_EQ(r1.raw_query, "v=4&format=text");
    REQUIRE_EQ(r1.version, "HTTP/1.1");
    REQUIRE(r1.keep_alive);
    REQUIRE_EQ(r1.header("host"), "localhost:8080");
    REQUIRE_EQ(r1.header("authorization"), "Bearer tok-123");

    // 2. Feed pipelined req1 + req2 in one chunk.
    const std::string combined = req1 + req2;
    parser.reset();
    std::size_t consumed1 = 0;
    REQUIRE(parser.feed(combined, consumed1) == HttpRequestParser::Status::Complete);
    REQUIRE_EQ(consumed1, req1.size());

    parser.reset();
    std::size_t consumed2 = 0;
    const std::string_view leftover(combined.data() + consumed1, combined.size() - consumed1);
    REQUIRE(parser.feed(leftover, consumed2) == HttpRequestParser::Status::Complete);
    REQUIRE_EQ(consumed2, req2.size());
    const auto r2 = parser.take_request();
    REQUIRE_EQ(r2.method, "HEAD");
    REQUIRE_EQ(r2.path, "/api/v1/health");
    REQUIRE_EQ(r2.version, "HTTP/1.0");
    REQUIRE(r2.keep_alive);
}

TEST_CASE("http_parser_keep_alive_semantics") {
    {
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed("GET /ip HTTP/1.1\r\nHost: a\r\nConnection: Close\r\n\r\n", c) ==
                HttpRequestParser::Status::Complete);
        REQUIRE(!p.request().keep_alive);
    }
    {
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed("GET /ip HTTP/1.0\r\n\r\n", c) == HttpRequestParser::Status::Complete);
        REQUIRE(!p.request().keep_alive);
    }
    {
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed("GET /ip HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", c) ==
                HttpRequestParser::Status::Complete);
        REQUIRE(p.request().keep_alive);
    }
}

TEST_CASE("http_parser_security_and_smuggling_rejections") {
    struct BadCase {
        std::string name;
        std::string raw;
        std::string expected_reason;  // empty => any error accepted
    };

    const std::vector<BadCase> cases = {
        {"transfer_encoding_chunked",
         "GET /ip HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
         "body_header"},
        {"content_length_nonzero",
         "POST /api/v1/report/trigger HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\n",
         "body_header"},
        {"content_length_duplicate",
         "GET /ip HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
         "body_header"},
        {"content_length_non_numeric",
         "GET /ip HTTP/1.1\r\nHost: a\r\nContent-Length: +0\r\n\r\n",
         "body_header"},
        {"content_length_overflow",
         "GET /ip HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
         "body_header"},
        {"bare_cr_in_request_line", "GET /ip HTTP/1.1\rHost: a\r\n\r\n", "bare_cr"},
        {"bare_cr_in_header", "GET /ip HTTP/1.1\r\nHost: a\rb\r\n\r\n", "bare_cr"},
        {"missing_host_http11", "GET /ip HTTP/1.1\r\nUser-Agent: x\r\n\r\n", "missing_host"},
        {"empty_host_http11", "GET /ip HTTP/1.1\r\nHost:   \r\n\r\n", "empty_host"},
        {"duplicate_host", "GET /ip HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "duplicate_host"},
        {"extra_spaces_req_line", "GET  /ip HTTP/1.1\r\nHost: a\r\n\r\n", ""},
        {"http2_version", "GET /ip HTTP/2.0\r\nHost: a\r\n\r\n", ""},
        {"absolute_uri_target", "GET http://example.com/ip HTTP/1.1\r\nHost: a\r\n\r\n", ""},
        {"fragment_in_target", "GET /ip#frag HTTP/1.1\r\nHost: a\r\n\r\n", ""},
        {"header_no_colon", "GET /ip HTTP/1.1\r\nHost: a\r\nInvalidHeaderLine\r\n\r\n", ""},
        {"header_space_before_colon", "GET /ip HTTP/1.1\r\nHost : a\r\n\r\n", ""},
        {"header_ctl_in_value", std::string("GET /ip HTTP/1.1\r\nHost: a\r\nX-Test: a\x01b\r\n\r\n"), ""},
    };

    for (const auto& tc : cases) {
        HttpRequestParser p;
        std::size_t consumed = 0;
        const auto st = p.feed(tc.raw, consumed);
        REQUIRE(st == HttpRequestParser::Status::Error);
        if (!tc.expected_reason.empty()) {
            REQUIRE_EQ(p.error_reason(), tc.expected_reason);
        }
    }

    // Cross-chunk bare CR detection: chunk 1 ends with '\r', chunk 2 starts with 'X' (not '\n').
    {
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed("GET /ip HTTP/1.1\r", c) == HttpRequestParser::Status::Incomplete);
        REQUIRE(p.feed("Host: a\r\n\r\n", c) == HttpRequestParser::Status::Error);
        REQUIRE_EQ(p.error_reason(), "bare_cr");
    }

    // Header line count limit: 64 headers allowed, 65 rejected.
    {
        std::string req_ok = "GET /ip HTTP/1.1\r\nHost: a\r\n";
        for (int i = 0; i < 63; ++i) {
            req_ok += "X-H" + std::to_string(i) + ": 1\r\n";
        }
        req_ok += "\r\n";
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed(req_ok, c) == HttpRequestParser::Status::Complete);
    }
    {
        std::string req_too_many = "GET /ip HTTP/1.1\r\nHost: a\r\n";
        for (int i = 0; i < 64; ++i) {
            req_too_many += "X-H" + std::to_string(i) + ": 1\r\n";
        }
        req_too_many += "\r\n";
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed(req_too_many, c) == HttpRequestParser::Status::Error);
        REQUIRE_EQ(p.error_reason(), "too_many_headers");
    }

    // Single line > kMaxLineBytes (1024) rejected.
    {
        std::string long_line = "GET /ip HTTP/1.1\r\nHost: a\r\nX-Big: " + std::string(1030, 'a') + "\r\n\r\n";
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed(long_line, c) == HttpRequestParser::Status::Error);
        REQUIRE_EQ(p.error_reason(), "line_too_long");
    }

    // Total header bytes > kMaxHeaderBytes (4096) rejected.
    {
        std::string huge = "GET /ip HTTP/1.1\r\nHost: a\r\n";
        for (int i = 0; i < 10; ++i) {
            huge += "X-Pad-" + std::to_string(i) + ": " + std::string(500, 'x') + "\r\n";
        }
        huge += "\r\n";
        HttpRequestParser p;
        std::size_t c = 0;
        REQUIRE(p.feed(huge, c) == HttpRequestParser::Status::Error);
        REQUIRE_EQ(p.error_reason(), "headers_too_large");
    }
}

TEST_CASE("trusted_proxy_matcher_cidr_and_fallbacks") {
    // Disabled => always returns peer_ip.
    TrustedProxyMatcher disabled(false, {"127.0.0.1/32", "10.0.0.0/8"});
    REQUIRE(!disabled.is_trusted_peer("127.0.0.1"));
    REQUIRE_EQ(disabled.extract_client_ip("127.0.0.1", "203.0.113.5", "198.51.100.7"), "127.0.0.1");

    // Enabled with IPv4 & IPv6 CIDRs.
    TrustedProxyMatcher matcher(true, {"127.0.0.1/32", "10.0.0.0/8", "::1/128", "fd00::/8"});
    REQUIRE(matcher.is_trusted_peer("127.0.0.1"));
    REQUIRE(matcher.is_trusted_peer("10.23.45.67"));
    REQUIRE(matcher.is_trusted_peer("::1"));
    REQUIRE(matcher.is_trusted_peer("::ffff:127.0.0.1"));
    REQUIRE(!matcher.is_trusted_peer("192.168.1.1"));

    // Trusted peer => walks X-Forwarded-For right-to-left skipping trusted hops.
    REQUIRE_EQ(matcher.extract_client_ip("10.1.2.3", "203.0.113.9, 10.1.2.3", "198.51.100.1"), "203.0.113.9");
    // Client-spoofed left entry inside XFF does not fool right-to-left resolution.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1", "1.1.1.1, 203.0.113.55", ""), "203.0.113.55");
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1", "1.1.1.1, 198.51.100.20, 10.1.2.3", ""), "198.51.100.20");
    // Invalid XFF falls back to valid X-Real-IP.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1", "not-an-ip, 10.0.0.1", "2001:db8::42"), "2001:db8::42");
    // Both invalid => falls back to peer_ip.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1", "garbage", "also-garbage"), "127.0.0.1");
    // Untrusted peer => ignores spoofed headers.
    REQUIRE_EQ(matcher.extract_client_ip("198.51.100.99", "1.1.1.1", "8.8.8.8"), "198.51.100.99");
}

TEST_CASE("trusted_proxy_matcher_cloudflare_and_rfc7239_forwarded") {
    TrustedProxyMatcher matcher(true, {"127.0.0.0/8", "10.0.0.0/8", "::1/128"});

    // Cloudflare Tunnel (cloudflared on 127.0.0.1 / ::1): CF-Connecting-IP wins over spoofed XFF.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1",
                                         ProxyHeaders{
                                             .cf_connecting_ip = "203.0.113.55",
                                             .x_forwarded_for = "1.1.1.1, 203.0.113.55",
                                             .x_real_ip = "198.51.100.2",
                                         }),
               "203.0.113.55");
    REQUIRE_EQ(matcher.extract_client_ip("::1",
                                         ProxyHeaders{
                                             .cf_connecting_ip = "2408:8207::1234",
                                         }),
               "2408:8207::1234");
    REQUIRE_EQ(matcher.extract_client_ip("::ffff:127.0.0.1",
                                         ProxyHeaders{
                                             .cf_connecting_ip = "::ffff:198.51.100.77",
                                         }),
               "198.51.100.77");

    // True-Client-IP and IPv4:port / [IPv6]:port parsing.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1",
                                         ProxyHeaders{
                                             .true_client_ip = "203.0.113.77:54321",
                                         }),
               "203.0.113.77");
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1",
                                         ProxyHeaders{
                                             .cf_connecting_ip = "\"[2001:db8:cafe::17]:443\"",
                                         }),
               "2001:db8:cafe::17");

    // Comma-joined forged/duplicate CF-Connecting-IP is rejected and safely falls back to XFF.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1",
                                         ProxyHeaders{
                                             .cf_connecting_ip = "1.1.1.1, 2.2.2.2",
                                             .x_forwarded_for = "198.51.100.44",
                                         }),
               "198.51.100.44");

    // RFC 7239 Forwarded right-to-left parsing.
    REQUIRE_EQ(matcher.extract_client_ip("127.0.0.1",
                                         ProxyHeaders{
                                             .forwarded = "for=1.1.1.1, for=\"[2001:db8:cafe::17]:4711\";proto=https, for=10.1.2.3",
                                         }),
               "2001:db8:cafe::17");

    // Direct internet peer cannot spoof CF-Connecting-IP.
    REQUIRE_EQ(matcher.extract_client_ip("198.51.100.99",
                                         ProxyHeaders{
                                             .cf_connecting_ip = "8.8.8.8",
                                             .x_forwarded_for = "1.1.1.1",
                                         }),
               "198.51.100.99");
}

TEST_CASE("connection_limiter_per_ip_global_and_raii") {
    ConnectionLimiter limiter(/*max_global=*/3, /*max_per_ip=*/2);
    ConnectionLimiter::RejectReason reason = ConnectionLimiter::RejectReason::None;

    auto g1 = limiter.try_acquire("1.1.1.1", reason);
    REQUIRE(g1.acquired());
    REQUIRE(reason == ConnectionLimiter::RejectReason::None);

    auto g2 = limiter.try_acquire("1.1.1.1", reason);
    REQUIRE(g2.acquired());
    REQUIRE_EQ(limiter.active_for_ip("1.1.1.1"), static_cast<std::size_t>(2));
    REQUIRE_EQ(limiter.active_global(), static_cast<std::size_t>(2));

    // Third connection from same IP hits PerIpLimit before GlobalLimit.
    auto g3_fail = limiter.try_acquire("1.1.1.1", reason);
    REQUIRE(!g3_fail.acquired());
    REQUIRE(reason == ConnectionLimiter::RejectReason::PerIpLimit);

    // Different IP gets 3rd global slot.
    auto g3 = limiter.try_acquire("2.2.2.2", reason);
    REQUIRE(g3.acquired());
    REQUIRE_EQ(limiter.active_global(), static_cast<std::size_t>(3));

    // Fourth connection from new IP hits GlobalLimit.
    auto g4_fail = limiter.try_acquire("3.3.3.3", reason);
    REQUIRE(!g4_fail.acquired());
    REQUIRE(reason == ConnectionLimiter::RejectReason::GlobalLimit);

    // Move semantics + idempotent release.
    auto g2_moved = std::move(g2);
    REQUIRE(!g2.acquired());
    REQUIRE(g2_moved.acquired());
    g2_moved.release();
    g2_moved.release();  // idempotent
    REQUIRE_EQ(limiter.active_for_ip("1.1.1.1"), static_cast<std::size_t>(1));
    REQUIRE_EQ(limiter.active_global(), static_cast<std::size_t>(2));

    g1.release();
    REQUIRE_EQ(limiter.active_for_ip("1.1.1.1"), static_cast<std::size_t>(0));
    g3.release();
    REQUIRE_EQ(limiter.active_global(), static_cast<std::size_t>(0));
}

TEST_CASE("qps_rate_limiter_token_bucket_and_eviction") {
    auto clock = std::make_shared<core::FakeClock>();

    // Disabled when qps <= 0 or burst <= 0.
    {
        QpsRateLimiter disabled(0.0, 0, clock);
        for (int i = 0; i < 50; ++i) {
            REQUIRE(disabled.allow("10.0.0.1"));
        }
    }

    // 2 QPS, burst 3, max tracked 2 IPs.
    QpsRateLimiter limiter(2.0, 3, clock, /*max_tracked_ips=*/2);
    REQUIRE(limiter.allow("10.0.0.1"));
    REQUIRE(limiter.allow("10.0.0.1"));
    REQUIRE(limiter.allow("10.0.0.1"));

    core::Milliseconds retry{0};
    REQUIRE(!limiter.allow("10.0.0.1", &retry));
    REQUIRE(retry.count() >= 450 && retry.count() <= 550);

    // Advance 500ms => +1 token => allowed once, then limited again.
    clock->advance(core::Milliseconds{500});
    REQUIRE(limiter.allow("10.0.0.1"));
    REQUIRE(!limiter.allow("10.0.0.1", &retry));

    // Track second IP, advance 100ms, touch IP2 so IP1 is oldest, then insert IP3 => evicts IP1.
    clock->advance(core::Milliseconds{100});
    REQUIRE(limiter.allow("10.0.0.2"));
    clock->advance(core::Milliseconds{100});
    REQUIRE(limiter.allow("10.0.0.3"));
    // IP1 was evicted, so its next request starts with a fresh full burst.
    REQUIRE(limiter.allow("10.0.0.1"));
    REQUIRE(limiter.allow("10.0.0.1"));
}

TEST_CASE("refresh_cooldown_per_key_and_expiry") {
    auto clock = std::make_shared<core::FakeClock>();

    {
        RefreshCooldown disabled(core::Milliseconds{0}, clock);
        REQUIRE(disabled.try_consume("4:"));
        REQUIRE(disabled.try_consume("4:"));
    }

    RefreshCooldown cd(core::Milliseconds{5000}, clock, /*max_keys=*/2);
    core::Milliseconds retry{0};

    REQUIRE(cd.try_consume("4:eth0", &retry));
    REQUIRE_EQ(retry.count(), static_cast<std::int64_t>(0));

    clock->advance(core::Milliseconds{2000});
    REQUIRE(!cd.try_consume("4:eth0", &retry));
    REQUIRE_EQ(retry.count(), static_cast<std::int64_t>(3000));

    // Different key is independent.
    REQUIRE(cd.try_consume("6:eth0", &retry));

    // After cooldown expires, key is permitted again.
    clock->advance(core::Milliseconds{3000});
    REQUIRE(cd.try_consume("4:eth0", &retry));

    // Capacity bound evicts expired/oldest cleanly.
    clock->advance(core::Milliseconds{6000});
    REQUIRE(cd.try_consume("all:", &retry));
}

IPPEEK_TEST_MAIN()
