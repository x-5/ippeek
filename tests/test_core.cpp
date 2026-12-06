#include "test_framework.hpp"

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/crypto.hpp"
#include "ippeek/core/json.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/core/toml.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace ippeek::core;
using namespace ippeek::config;

namespace {

struct ScopedTempFile {
    std::string path;
    explicit ScopedTempFile(const std::string& content) {
        path = "/tmp/ippeek_test_cfg_" + std::to_string(::getpid()) + "_" + random_hex(8) + ".toml";
        std::ofstream ofs(path, std::ios::binary);
        ofs << content;
        ofs.flush();
    }
    ~ScopedTempFile() {
        if (!path.empty()) {
            std::remove(path.c_str());
        }
    }
};

}  // namespace

// ============================================================================
// Clock tests
// ============================================================================

TEST_CASE("clock: format_rfc3339_utc and to_unix_seconds") {
    const SystemTimePoint epoch{};
    REQUIRE_EQ(to_unix_seconds(epoch), static_cast<std::int64_t>(0));
    REQUIRE_EQ(format_rfc3339_utc(epoch), "1970-01-01T00:00:00Z");

    // 2025-02-03T04:05:06Z => 1738555506
    const SystemTimePoint tp{std::chrono::seconds{1738555506}};
    REQUIRE_EQ(to_unix_seconds(tp), static_cast<std::int64_t>(1738555506));
    REQUIRE_EQ(format_rfc3339_utc(tp), "2025-02-03T04:05:06Z");
}

TEST_CASE("clock: FakeClock advance, set, and thread safety") {
    const SteadyTimePoint s0{std::chrono::seconds{100}};
    const SystemTimePoint w0{std::chrono::seconds{1700000000}};
    FakeClock clk(s0, w0);

    REQUIRE_EQ(clk.steady_now().time_since_epoch().count(), s0.time_since_epoch().count());
    REQUIRE_EQ(to_unix_seconds(clk.system_now()), static_cast<std::int64_t>(1700000000));

    clk.advance(Milliseconds{2500});
    REQUIRE_EQ(std::chrono::duration_cast<Milliseconds>(clk.steady_now() - s0).count(),
               static_cast<std::int64_t>(2500));
    REQUIRE_EQ(to_unix_seconds(clk.system_now()), static_cast<std::int64_t>(1700000002));

    // Concurrent advances from multiple threads
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&clk]() {
            for (int j = 0; j < 250; ++j) {
                clk.advance(Milliseconds{1});
                (void)clk.steady_now();
                (void)clk.system_now();
            }
        });
    }
    for (auto& t : threads) {
        t.join();
    }
    REQUIRE_EQ(std::chrono::duration_cast<Milliseconds>(clk.steady_now() - s0).count(),
               static_cast<std::int64_t>(3500));

    clk.set(s0, w0);
    REQUIRE_EQ(to_unix_seconds(clk.system_now()), static_cast<std::int64_t>(1700000000));
    REQUIRE(default_clock() != nullptr);
}

// ============================================================================
// JSON tests
// ============================================================================

TEST_CASE("json: serialization, escaping, and non-finite doubles") {
    JsonValue obj = JsonValue::object();
    obj.set("null_v", nullptr);
    obj.set("bool_t", true);
    obj.set("bool_f", false);
    obj.set("neg", static_cast<std::int64_t>(-42));
    obj.set("big", static_cast<std::uint64_t>(18446744073709551615ULL));
    obj.set("pi", 3.25);
    obj.set("nan_v", std::numeric_limits<double>::quiet_NaN());
    obj.set("inf_v", std::numeric_limits<double>::infinity());
    obj.set("ninf_v", -std::numeric_limits<double>::infinity());
    obj.set("html", "<a&b>");

    std::string ctrl = "quote:\" slash:\\ b:\b f:\f n:\n r:\r t:\t nul:";
    ctrl.push_back('\0');
    ctrl.push_back('\x1f');
    obj.set("escaped", ctrl);

    // Overwrite existing key preserves position
    obj.set("neg", static_cast<std::int64_t>(-7));

    const std::string dumped = obj.dump();
    REQUIRE_CONTAINS(dumped, "\"null_v\":null");
    REQUIRE_CONTAINS(dumped, "\"bool_t\":true");
    REQUIRE_CONTAINS(dumped, "\"bool_f\":false");
    REQUIRE_CONTAINS(dumped, "\"neg\":-7");
    REQUIRE_CONTAINS(dumped, "\"big\":18446744073709551615");
    REQUIRE_CONTAINS(dumped, "\"pi\":3.25");
    REQUIRE_CONTAINS(dumped, "\"nan_v\":null");
    REQUIRE_CONTAINS(dumped, "\"inf_v\":null");
    REQUIRE_CONTAINS(dumped, "\"ninf_v\":null");
    // Must not escape <, >, &
    REQUIRE_CONTAINS(dumped, "\"html\":\"<a&b>\"");
    REQUIRE_CONTAINS(dumped,
                     "\"escaped\":\"quote:\\\" slash:\\\\ b:\\b f:\\f n:\\n r:\\r t:\\t "
                     "nul:\\u0000\\u001f\"");

    // Round-trip parse
    auto reparsed = JsonValue::parse(dumped);
    REQUIRE(reparsed.has_value());
    REQUIRE(reparsed.value().is_object());
    REQUIRE_EQ(reparsed.value().find("neg")->as_int(), static_cast<std::int64_t>(-7));
    REQUIRE_EQ(reparsed.value().find("big")->as_uint(),
               static_cast<std::uint64_t>(18446744073709551615ULL));
    REQUIRE_EQ(reparsed.value().find("escaped")->as_string(), ctrl);
    REQUIRE_EQ(reparsed.value().find("html")->as_string(), "<a&b>");
    REQUIRE(reparsed.value().find("nan_v")->is_null());
}

TEST_CASE("json: parse unicode escapes including UTF-16 surrogate pairs") {
    auto res = JsonValue::parse(R"({"ascii":"\u0041","cjk":"\u4E2D","emoji":"\uD83D\uDE00"})");
    REQUIRE(res.has_value());
    REQUIRE_EQ(res.value().find("ascii")->as_string(), "A");
    REQUIRE_EQ(res.value().find("cjk")->as_string(), "\xE4\xB8\xAD");
    REQUIRE_EQ(res.value().find("emoji")->as_string(), "\xF0\x9F\x98\x80");
}

TEST_CASE("json: max depth and malformed inputs rejected") {
    // Depth limit check: max_depth = 3 accepts 3 nested arrays, rejects 4
    REQUIRE(JsonValue::parse("[[[]]]", 3).has_value());
    auto too_deep = JsonValue::parse("[[[[]]]]", 3);
    REQUIRE(!too_deep.has_value());
    REQUIRE(too_deep.error().is(ErrorCode::ParseError));

    REQUIRE(JsonValue::parse(R"({"a":{"b":{}}})", 3).has_value());
    REQUIRE(!JsonValue::parse(R"({"a":{"b":{"c":{}}}})", 3).has_value());

    const std::vector<std::string> invalid_inputs = {
        "",
        "   ",
        "true false",
        "{} trailing",
        "[1, 2,]",
        R"({"a":1,})",
        "[1 2]",
        "01",
        "-01",
        "1.",
        ".5",
        "1e",
        "1e+",
        "\"unterminated",
        "\"bad\\xescape\"",
        "\"raw\nnewline\"",
        "\"\\uD83D\"",
        "\"\\uDC00\"",
        "\"\\uD83D\\u0041\"",
        "{1: 2}",
        R"({"a" 1})",
        "[1, 2",
        "{\"a\": 1",
        "nul",
        "tru",
    };
    for (const auto& bad : invalid_inputs) {
        auto r = JsonValue::parse(bad);
        REQUIRE(!r.has_value());
        REQUIRE(r.error().is(ErrorCode::ParseError));
    }
}

// ============================================================================
// TOML & Duration tests
// ============================================================================

TEST_CASE("toml: full features including array-of-tables with headers subtable") {
    const std::string doc = R"(
# Top-level comment
mode = "hybrid" # trailing comment
node_id = 'edge-node-\raw'
worker_threads = 8

[server]
listen = "0.0.0.0:8080"
tokens = [
    "tok-1", # inline comment inside multi-line array
    "tok-2",
]
qps_per_ip = 12.5
max_concurrent_conns = 1_024
stealth_mode = true

[probe.nested]
flag = false
hex_val = 0x10_ff
sci = 1.5e2

[[report.targets]]
name = "primary"
url = "https://a.example.com/hook#not-a-comment"
method = "POST"
max_retries = 3

[report.targets.headers]
X-Env = "prod"
"X-Custom-Key" = "val-1"

[[report.targets]]
name = "backup"
url = "https://b.example.com/hook"
method = "PUT"

[report.targets.headers]
X-Env = "dr"
Authorization = "Custom xyz"
)";

    auto res = parse_toml(doc);
    REQUIRE(res.has_value());
    const TomlTable& root = res.value();

    REQUIRE_EQ(root.at("mode").as_string(), "hybrid");
    REQUIRE_EQ(root.at("node_id").as_string(), "edge-node-\\raw");
    REQUIRE_EQ(root.at("worker_threads").as_int(), static_cast<std::int64_t>(8));

    const auto& srv = root.at("server").as_table();
    REQUIRE_EQ(srv.at("listen").as_string(), "0.0.0.0:8080");
    REQUIRE_EQ(srv.at("tokens").as_array().size(), static_cast<std::size_t>(2));
    REQUIRE_EQ(srv.at("tokens").as_array()[0].as_string(), "tok-1");
    REQUIRE_EQ(srv.at("tokens").as_array()[1].as_string(), "tok-2");
    REQUIRE_EQ(srv.at("max_concurrent_conns").as_int(), static_cast<std::int64_t>(1024));
    REQUIRE_EQ(srv.at("qps_per_ip").as_double(), 12.5);
    REQUIRE_EQ(srv.at("stealth_mode").as_bool(), true);

    const auto& nested = root.at("probe").as_table().at("nested").as_table();
    REQUIRE_EQ(nested.at("flag").as_bool(), false);
    REQUIRE_EQ(nested.at("hex_val").as_int(), static_cast<std::int64_t>(0x10ff));
    REQUIRE_EQ(nested.at("sci").as_double(), 150.0);

    const auto& targets = root.at("report").as_table().at("targets").as_array();
    REQUIRE_EQ(targets.size(), static_cast<std::size_t>(2));

    const auto& t0 = targets[0].as_table();
    REQUIRE_EQ(t0.at("name").as_string(), "primary");
    REQUIRE_EQ(t0.at("url").as_string(), "https://a.example.com/hook#not-a-comment");
    const auto& h0 = t0.at("headers").as_table();
    REQUIRE_EQ(h0.size(), static_cast<std::size_t>(2));
    REQUIRE_EQ(h0.at("X-Env").as_string(), "prod");
    REQUIRE_EQ(h0.at("X-Custom-Key").as_string(), "val-1");

    const auto& t1 = targets[1].as_table();
    REQUIRE_EQ(t1.at("name").as_string(), "backup");
    REQUIRE_EQ(t1.at("method").as_string(), "PUT");
    const auto& h1 = t1.at("headers").as_table();
    REQUIRE_EQ(h1.size(), static_cast<std::size_t>(2));
    REQUIRE_EQ(h1.at("X-Env").as_string(), "dr");
    REQUIRE_EQ(h1.at("Authorization").as_string(), "Custom xyz");
}

TEST_CASE("toml: rejects invalid syntax") {
    REQUIRE(!parse_toml("a = 1\na = 2\n").has_value());
    REQUIRE(!parse_toml("a = \"unclosed\n").has_value());
    REQUIRE(!parse_toml("[unclosed\na = 1\n").has_value());
    REQUIRE(!parse_toml("a = 01\n").has_value());
    REQUIRE(!parse_toml("a = 1__2\n").has_value());
    REQUIRE(!parse_toml("a = [1, 2\n").has_value());
    REQUIRE(!parse_toml("a = 1\n[a]\nb = 2\n").has_value());
}

TEST_CASE("toml: parse_duration valid and invalid cases") {
    REQUIRE_EQ(parse_duration("0").value().count(), static_cast<std::int64_t>(0));
    REQUIRE_EQ(parse_duration("0s").value().count(), static_cast<std::int64_t>(0));
    REQUIRE_EQ(parse_duration("500ms").value().count(), static_cast<std::int64_t>(500));
    REQUIRE_EQ(parse_duration("3s").value().count(), static_cast<std::int64_t>(3000));
    REQUIRE_EQ(parse_duration("1m30s").value().count(), static_cast<std::int64_t>(90000));
    REQUIRE_EQ(parse_duration("2h").value().count(), static_cast<std::int64_t>(7200000));
    REQUIRE_EQ(parse_duration("1h2m3s4ms").value().count(), static_cast<std::int64_t>(3723004));
    REQUIRE_EQ(parse_duration("0.57s").value().count(), static_cast<std::int64_t>(570));
    REQUIRE_EQ(parse_duration("1.5s").value().count(), static_cast<std::int64_t>(1500));

    REQUIRE(!parse_duration("").has_value());
    REQUIRE(!parse_duration("-1s").has_value());
    REQUIRE(!parse_duration("-0").has_value());
    REQUIRE(!parse_duration("10").has_value());
    REQUIRE(!parse_duration("5d").has_value());
    REQUIRE(!parse_duration("5foo").has_value());
    REQUIRE(!parse_duration("ms").has_value());
}

// ============================================================================
// Crypto tests (SHA-256 + RFC 4231 HMAC-SHA256 + constant_time_equals + random_hex)
// ============================================================================

TEST_CASE("crypto: constant_time_equals") {
    REQUIRE(constant_time_equals("", ""));
    REQUIRE(constant_time_equals("secret-token", "secret-token"));
    REQUIRE(!constant_time_equals("secret-token", "secret-tokeN"));
    REQUIRE(!constant_time_equals("short", "much-longer-string"));
    REQUIRE(!constant_time_equals("much-longer-string", "short"));
    REQUIRE(!constant_time_equals("", "a"));

    std::string bin_a("a\0b", 3);
    std::string bin_b("a\0c", 3);
    std::string bin_a2("a\0b", 3);
    REQUIRE(constant_time_equals(bin_a, bin_a2));
    REQUIRE(!constant_time_equals(bin_a, bin_b));
}

TEST_CASE("crypto: SHA-256 NIST test vectors") {
    REQUIRE_EQ(to_hex_lower(sha256("")),
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    REQUIRE_EQ(to_hex_lower(sha256("abc")),
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    REQUIRE_EQ(to_hex_lower(sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST_CASE("crypto: HMAC-SHA256 RFC 4231 test cases 1, 2, 3, 4, 6, 7") {
    // Test Case 1
    {
        const std::string key(20, '\x0b');
        const std::string data = "Hi There";
        REQUIRE_EQ(to_hex_lower(hmac_sha256(key, data)),
                   "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }
    // Test Case 2
    {
        const std::string key = "Jefe";
        const std::string data = "what do ya want for nothing?";
        REQUIRE_EQ(to_hex_lower(hmac_sha256(key, data)),
                   "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }
    // Test Case 3
    {
        const std::string key(20, static_cast<char>(0xaa));
        const std::string data(50, static_cast<char>(0xdd));
        REQUIRE_EQ(to_hex_lower(hmac_sha256(key, data)),
                   "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    }
    // Test Case 4
    {
        std::string key;
        for (int i = 1; i <= 25; ++i) {
            key.push_back(static_cast<char>(i));
        }
        const std::string data(50, static_cast<char>(0xcd));
        REQUIRE_EQ(to_hex_lower(hmac_sha256(key, data)),
                   "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    }
    // Test Case 6
    {
        const std::string key(131, static_cast<char>(0xaa));
        const std::string data = "Test Using Larger Than Block-Size Key - Hash Key First";
        REQUIRE_EQ(to_hex_lower(hmac_sha256(key, data)),
                   "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }
    // Test Case 7
    {
        const std::string key(131, static_cast<char>(0xaa));
        const std::string data =
            "This is a test using a larger than block-size key and a larger than block-size data. "
            "The key needs to be hashed before being used by the HMAC algorithm.";
        REQUIRE_EQ(to_hex_lower(hmac_sha256(key, data)),
                   "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
    }
}

TEST_CASE("crypto: random_hex") {
    REQUIRE_EQ(random_hex(0), "");
    const std::string r1 = random_hex(16);
    const std::string r2 = random_hex(16);
    REQUIRE_EQ(r1.size(), static_cast<std::size_t>(32));
    REQUIRE_EQ(r2.size(), static_cast<std::size_t>(32));
    REQUIRE_NE(r1, r2);
    for (char c : r1) {
        REQUIRE((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }
}

// ============================================================================
// Log & redaction & DropLogLimiter tests
// ============================================================================

TEST_CASE("log: percent_decode_best_effort, redact_query, redact_url, sanitize_log_field") {
    REQUIRE_EQ(percent_decode_best_effort("%74oken+ok%ZZ%2"), "token ok%ZZ%2");

    REQUIRE_EQ(redact_query("v=4&%74oken=SECRET&format=json"), "v=4&token=***&format=json");
    REQUIRE_EQ(redact_query("TOKEN=abc;Key=123;secret=s;password=p;api_key=k1;apikey=k2;auth=a;"
                            "access_token=at;safe=ok"),
               "token=***;key=***;secret=***;password=***;api_key=***;apikey=***;auth=***;"
               "access_token=***;safe=ok");

    REQUIRE_EQ(redact_url("https://alice:s3cr3t@example.com:8443/hook?%74oken=xyz&v=4#top"),
               "https://***@example.com:8443/hook?token=***&v=4#top");
    REQUIRE_EQ(redact_url("http://example.com/user@path?key=999"),
               "http://example.com/user@path?key=***");

    std::string dirty = "hello\r\n\t\x1f\x7fworld";
    dirty.push_back('\0');
    dirty.append("end");
    REQUIRE_EQ(sanitize_log_field(dirty), "hello?????world?end");
    REQUIRE_EQ(sanitize_log_field("abcdefghij", 5), "abcde");
    // UTF-8 bytes >= 0x80 must be preserved intact
    REQUIRE_EQ(sanitize_log_field("中文OK"), "中文OK");
}

TEST_CASE("log: DropLogLimiter token bucket with FakeClock") {
    auto clk = std::make_shared<FakeClock>(SteadyTimePoint{std::chrono::seconds{10}},
                                           SystemTimePoint{std::chrono::seconds{1700000000}});
    DropLogLimiter limiter(2, Milliseconds{200}, clk);

    auto d1 = limiter.allow();
    REQUIRE(d1.allow);
    REQUIRE_EQ(d1.suppressed, static_cast<std::uint64_t>(0));

    auto d2 = limiter.allow();
    REQUIRE(d2.allow);
    REQUIRE_EQ(d2.suppressed, static_cast<std::uint64_t>(0));

    // Bucket empty -> suppressed
    for (int i = 0; i < 3; ++i) {
        auto dn = limiter.allow();
        REQUIRE(!dn.allow);
        REQUIRE_EQ(dn.suppressed, static_cast<std::uint64_t>(0));
    }

    // Advance 100ms -> still < 1 token
    clk->advance(Milliseconds{100});
    REQUIRE(!limiter.allow().allow);

    // Advance another 100ms -> 1 token available, reports 4 suppressed
    clk->advance(Milliseconds{100});
    auto d3 = limiter.allow();
    REQUIRE(d3.allow);
    REQUIRE_EQ(d3.suppressed, static_cast<std::uint64_t>(4));

    // Next immediate call denied
    REQUIRE(!limiter.allow().allow);

    // Advance 10 seconds -> capped at burst (2)
    clk->advance(Milliseconds{10000});
    auto d4 = limiter.allow();
    REQUIRE(d4.allow);
    REQUIRE_EQ(d4.suppressed, static_cast<std::uint64_t>(1));
    auto d5 = limiter.allow();
    REQUIRE(d5.allow);
    REQUIRE_EQ(d5.suppressed, static_cast<std::uint64_t>(0));
    REQUIRE(!limiter.allow().allow);
}

TEST_CASE("log: Logger text, JSON, level filter, and log_drop") {
    auto clk = std::make_shared<FakeClock>(SteadyTimePoint{std::chrono::seconds{10}},
                                           SystemTimePoint{std::chrono::seconds{1738555506}});
    std::vector<std::string> lines;
    Logger logger(LogLevel::Info, LogFormat::Text, clk,
                  [&lines](std::string_view line) { lines.emplace_back(line); });

    logger.debug("ignored_debug", {{"k", "v"}});
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(0));

    logger.info("startup", {{"listen", ":8080"}, {"note", "line1\nline2"}});
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(1));
    REQUIRE_CONTAINS(lines[0], "[ippeek] ts=2025-02-03T04:05:06Z level=info event=startup");
    REQUIRE_CONTAINS(lines[0], "listen=:8080");
    REQUIRE_CONTAINS(lines[0], "note=line1?line2");

    // Switch to JSON format
    logger.set_format(LogFormat::Json);
    logger.error("probe_err", {{"url", "http://example.com"}});
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(2));
    auto parsed = JsonValue::parse(lines[1]);
    REQUIRE(parsed.has_value());
    REQUIRE_EQ(parsed.value().find("ts")->as_string(), "2025-02-03T04:05:06Z");
    REQUIRE_EQ(parsed.value().find("level")->as_string(), "error");
    REQUIRE_EQ(parsed.value().find("event")->as_string(), "probe_err");
    REQUIRE_EQ(parsed.value().find("url")->as_string(), "http://example.com");

    // log_drop redacts query & sanitizes path, respects quiet_drops & limiter
    logger.set_format(LogFormat::Text);
    logger.log_drop("bad_token", "1.2.3.4", "GET", "/ip\r\n", "%74oken=SUPERSECRET&v=4");
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(3));
    REQUIRE_CONTAINS(lines[2], "event=drop_444");
    REQUIRE_CONTAINS(lines[2], "path=/ip??");
    REQUIRE_CONTAINS(lines[2], "query=token=***&v=4");
    REQUIRE_NOT_CONTAINS(lines[2], "SUPERSECRET");

    // Exhaust remaining 29 burst tokens + 2 suppressed
    for (int i = 0; i < 31; ++i) {
        logger.log_drop("scan", "1.2.3.4", "GET", "/", "token=x");
    }
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(32));  // 3 + 29

    // Advance clock to refill 1 token and verify suppressed=2 appears
    clk->advance(Milliseconds{200});
    logger.log_drop("scan", "1.2.3.4", "GET", "/", "token=x");
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(33));
    REQUIRE_CONTAINS(lines.back(), "suppressed=2");

    // quiet_drops suppresses all drop logs
    logger.set_quiet_drops(true);
    clk->advance(Milliseconds{1000});
    logger.log_drop("scan", "1.2.3.4", "GET", "/", "token=x");
    REQUIRE_EQ(lines.size(), static_cast<std::size_t>(33));
}

// ============================================================================
// ThreadPool tests
// ============================================================================

TEST_CASE("thread_pool: concurrent execution, bounded queue rejection, clean shutdown") {
    // 1. Concurrent execution
    {
        ThreadPool pool(4, 128);
        REQUIRE_EQ(pool.thread_count(), static_cast<std::size_t>(4));
        std::atomic<int> sum{0};
        std::atomic<int> done{0};
        constexpr int kTasks = 64;
        for (int i = 1; i <= kTasks; ++i) {
            REQUIRE(pool.try_post([i, &sum, &done](std::stop_token) {
                sum.fetch_add(i, std::memory_order_relaxed);
                done.fetch_add(1, std::memory_order_release);
            }));
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (done.load(std::memory_order_acquire) < kTasks &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(Milliseconds{2});
        }
        REQUIRE_EQ(done.load(), kTasks);
        REQUIRE_EQ(sum.load(), kTasks * (kTasks + 1) / 2);
        pool.shutdown();
        pool.shutdown();  // idempotent
        REQUIRE(!pool.try_post([](std::stop_token) {}));
    }

    // 2. Bounded queue rejection + stop_token cancellation
    {
        ThreadPool pool(1, 2);
        std::atomic<bool> started{false};
        std::atomic<bool> observed_stop{false};

        REQUIRE(pool.try_post([&started, &observed_stop](std::stop_token st) {
            started.store(true, std::memory_order_release);
            while (!st.stop_requested()) {
                std::this_thread::sleep_for(Milliseconds{2});
            }
            observed_stop.store(true, std::memory_order_release);
        }));

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!started.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(Milliseconds{1});
        }
        REQUIRE(started.load());

        // Fill max_queue=2
        REQUIRE(pool.try_post([](std::stop_token) {}));
        REQUIRE(pool.try_post([](std::stop_token) {}));
        // 3rd queued task must be rejected
        REQUIRE(!pool.try_post([](std::stop_token) {}));

        // Shutdown signals stop_token, drops queued tasks, and joins cleanly
        pool.shutdown();
        REQUIRE(observed_stop.load());
    }
}

// ============================================================================
// Config & ConfigStore tests
// ============================================================================

TEST_CASE("config: precedence Defaults < TOML < Env < CLI and multi-token") {
    const std::string toml_text = R"(
mode = "server"
node_id = "from-toml"
log_level = "warn"
log_format = "json"

[server]
listen = "127.0.0.1:9000"
tokens = ["toml-tok-1", "toml-tok-2"]
stealth_mode = false
public_health = true

[probe]
cache_ttl = "120s"
timeout = "4s"
total_budget = "12s"
)";
    ScopedTempFile tmp(toml_text);

    // 1. TOML only (isolated empty env)
    {
        std::map<std::string, std::string> env;
        auto res = load_config({"-c", tmp.path}, &env);
        REQUIRE(res.has_value());
        const auto& c = res.value();
        REQUIRE_EQ(c.node_id, "from-toml");
        REQUIRE(c.log_level == LogLevel::Warn);
        REQUIRE(c.log_format == LogFormat::Json);
        REQUIRE_EQ(c.server.listen, "127.0.0.1:9000");
        REQUIRE_EQ(c.server.tokens.size(), static_cast<std::size_t>(2));
        REQUIRE_EQ(c.server.tokens[0], "toml-tok-1");
        REQUIRE_EQ(c.server.tokens[1], "toml-tok-2");
        REQUIRE_EQ(c.server.stealth_mode, false);
        REQUIRE_EQ(c.server.public_health, true);
        REQUIRE_EQ(c.probe.cache_ttl.count(), static_cast<std::int64_t>(120000));
        REQUIRE_EQ(c.probe.timeout.count(), static_cast<std::int64_t>(4000));
    }

    // 2. Env overrides TOML, CLI overrides Env
    {
        std::map<std::string, std::string> env = {
            {"IPPEEK_CONFIG", tmp.path},
            {"IPPEEK_LISTEN", "0.0.0.0:9100"},
            {"IPPEEK_TOKEN", "env-tok-1, env-tok-2"},
            {"IPPEEK_NODE_ID", "from-env"},
            {"IPPEEK_STEALTH", "true"},
            {"IPPEEK_CACHE_TTL", "45s"},
        };
        auto res = load_config({"-listen", ":9200", "--token=cli-a,cli-b,cli-c", "-stealth=false"},
                               &env);
        REQUIRE(res.has_value());
        const auto& c = res.value();
        REQUIRE_EQ(c.node_id, "from-env");              // from Env (overrides TOML)
        REQUIRE_EQ(c.server.listen, ":9200");           // from CLI (overrides Env)
        REQUIRE_EQ(c.server.tokens.size(), static_cast<std::size_t>(3));
        REQUIRE_EQ(c.server.tokens[0], "cli-a");
        REQUIRE_EQ(c.server.tokens[2], "cli-c");
        REQUIRE_EQ(c.server.stealth_mode, false);       // from CLI (overrides Env)
        REQUIRE_EQ(c.probe.cache_ttl.count(), static_cast<std::int64_t>(45000));  // from Env
        REQUIRE_EQ(c.probe.timeout.count(), static_cast<std::int64_t>(4000));     // from TOML
    }
}

TEST_CASE("config: Agent mode without server.tokens, Server missing token, -version, -help") {
    std::map<std::string, std::string> empty_env;

    // Help
    {
        auto res = load_config({"--help"}, &empty_env);
        REQUIRE(!res.has_value());
        REQUIRE(res.error().is(ErrorCode::HelpRequested));
        REQUIRE_CONTAINS(res.error().message, "Usage:");
    }

    // -version bypasses token validation
    {
        auto res = load_config({"-version"}, &empty_env);
        REQUIRE(res.has_value());
        REQUIRE(res.value().show_version);
    }
    {
        auto res = load_config({"-version=false"}, &empty_env);
        REQUIRE(!res.has_value());
        REQUIRE(res.error().is(ErrorCode::InvalidConfig));
    }

    // Server mode missing token must fail
    {
        auto res = load_config({}, &empty_env);
        REQUIRE(!res.has_value());
        REQUIRE(res.error().is(ErrorCode::InvalidConfig));
    }

    // Agent mode does NOT require server.tokens
    {
        auto res = load_config({"-mode", "agent", "-report-url", "https://hook.example.com/ip",
                                "-report-interval", "30s", "-report-token", "bearer-123",
                                "-report-hmac-secret", "hmac-xyz"},
                               &empty_env);
        REQUIRE(res.has_value());
        const auto& c = res.value();
        REQUIRE(c.mode == RunMode::Agent);
        REQUIRE(c.server.tokens.empty());
        REQUIRE(c.report.enabled);
        REQUIRE_EQ(c.report.targets.size(), static_cast<std::size_t>(1));
        REQUIRE_EQ(c.report.targets[0].name, "cli");
        REQUIRE_EQ(c.report.targets[0].url, "https://hook.example.com/ip");
        REQUIRE_EQ(c.report.targets[0].auth_bearer, "bearer-123");
        REQUIRE_EQ(c.report.targets[0].hmac_secret, "hmac-xyz");
        REQUIRE_EQ(c.report.targets[0].check_interval.count(), static_cast<std::int64_t>(30000));
    }

    // Shortcut -report-url without explicit mode or token auto-selects Agent
    {
        auto res = load_config({"-report-url", "https://hook.example.com/auto"}, &empty_env);
        REQUIRE(res.has_value());
        REQUIRE(res.value().mode == RunMode::Agent);
        REQUIRE(res.value().report.enabled);
        REQUIRE_EQ(res.value().report.targets[0].name, "cli");
    }

    // Agent mode via TOML with multiple targets & headers, no server.tokens
    {
        const std::string agent_toml = R"(
mode = "agent"
node_id = "router-1"

[[report.targets]]
name = "ddns"
url = "https://ddns.example.com/update"
method = "PUT"
ip_version = "4"
source = "external"

[report.targets.headers]
X-Cluster = "home"

[[report.targets]]
name = "audit"
url = "http://127.0.0.1:9999/hook"
method = "POST"
ip_version = "all"
source = "auto"
heartbeat_interval = "0"

[report.targets.headers]
X-Role = "audit"
)";
        auto res = load_config_from_toml(agent_toml);
        REQUIRE(res.has_value());
        const auto& c = res.value();
        REQUIRE(c.mode == RunMode::Agent);
        REQUIRE(c.report.enabled);
        REQUIRE_EQ(c.report.targets.size(), static_cast<std::size_t>(2));
        REQUIRE_EQ(c.report.targets[0].headers.at("X-Cluster"), "home");
        REQUIRE_EQ(c.report.targets[1].headers.at("X-Role"), "audit");
        REQUIRE(c.report.targets[1].heartbeat_explicit);
        REQUIRE_EQ(c.report.targets[1].heartbeat_interval.count(), static_cast<std::int64_t>(0));
    }
}

TEST_CASE("config: rejects invalid flags and invalid config values") {
    std::map<std::string, std::string> empty_env;

    // Invalid CLI flags
    REQUIRE(!load_config({"positional"}, &empty_env).has_value());
    REQUIRE(!load_config({"---foo"}, &empty_env).has_value());
    REQUIRE(!load_config({"-"}, &empty_env).has_value());
    REQUIRE(!load_config({"--"}, &empty_env).has_value());
    REQUIRE(!load_config({"-unknown-flag"}, &empty_env).has_value());
    REQUIRE(!load_config({"-token"}, &empty_env).has_value());
    REQUIRE(!load_config({"-config"}, &empty_env).has_value());
    REQUIRE(!load_config({"-token", "s", "-cache-ttl", "-5s"}, &empty_env).has_value());

    // Invalid probe.total_budget < probe.timeout
    {
        const std::string bad_budget = R"(
mode = "server"
[server]
tokens = ["abc"]
[probe]
timeout = "5s"
total_budget = "2s"
)";
        auto res = load_config_from_toml(bad_budget);
        REQUIRE(!res.has_value());
        REQUIRE(res.error().is(ErrorCode::InvalidConfig));
    }

    // Invalid report target URL / method / ip_version / source
    {
        AppConfig base;
        base.mode = RunMode::Agent;
        ReportTargetConfig t;
        t.url = "ftp://invalid.example.com";
        base.report.targets.push_back(t);
        REQUIRE(!validate_config(base).has_value());

        base.report.targets[0].url = "https://ok.example.com";
        base.report.targets[0].method = "DELETE";
        REQUIRE(!validate_config(base).has_value());

        base.report.targets[0].method = "POST";
        base.report.targets[0].ip_version = "5";
        REQUIRE(!validate_config(base).has_value());

        base.report.targets[0].ip_version = "6";
        base.report.targets[0].source = "magic";
        REQUIRE(!validate_config(base).has_value());

        base.report.targets[0].source = "local";
        REQUIRE(validate_config(base).has_value());
    }
}

TEST_CASE("config: ConfigStore atomic snapshot update and concurrency") {
    AppConfig initial;
    initial.node_id = "v1";
    initial.server.tokens = {"tok1"};
    ConfigStore store(initial);

    auto snap1 = store.get();
    REQUIRE_EQ(snap1->node_id, "v1");

    AppConfig next = initial;
    next.node_id = "v2";
    next.server.tokens = {"tok2"};
    store.update(next);

    auto snap2 = store.get();
    REQUIRE_EQ(snap2->node_id, "v2");
    REQUIRE_EQ(snap1->node_id, "v1");  // Previous snapshot remains immutable

    std::atomic<bool> stop{false};
    std::thread writer([&]() {
        for (int i = 0; i < 200; ++i) {
            AppConfig c = initial;
            c.node_id = "node-" + std::to_string(i);
            store.update(std::move(c));
        }
        stop.store(true, std::memory_order_release);
    });
    std::thread reader([&]() {
        while (!stop.load(std::memory_order_acquire)) {
            auto s = store.get();
            REQUIRE(!s->node_id.empty());
        }
    });
    writer.join();
    reader.join();
    REQUIRE_EQ(store.get()->node_id, "node-199");
}

TEST_CASE("config: trust_proxy defaults, trusted_proxies env/CLI precedence, and CIDR validation") {
    std::map<std::string, std::string> env = {
        {"IPPEEK_TOKEN", "tok-1"},
    };

    // Defaults: trust_proxy enabled for loopback 127.0.0.0/8 and ::1/128.
    {
        auto res = load_config({}, &env);
        REQUIRE(res.has_value());
        const auto& c = res.value();
        REQUIRE_EQ(c.server.trust_proxy, true);
        REQUIRE_EQ(c.server.trusted_proxies.size(), static_cast<std::size_t>(2));
        REQUIRE_EQ(c.server.trusted_proxies[0], "127.0.0.0/8");
        REQUIRE_EQ(c.server.trusted_proxies[1], "::1/128");
    }

    // Env IPPEEK_TRUSTED_PROXIES and CLI -trusted-proxies / -trust-proxy=false overrides.
    {
        std::map<std::string, std::string> env2 = {
            {"IPPEEK_TOKEN", "tok-1"},
            {"IPPEEK_TRUSTED_PROXIES", "172.16.0.0/12, 10.0.0.0/8"},
        };
        auto r_env = load_config({}, &env2);
        REQUIRE(r_env.has_value());
        REQUIRE_EQ(r_env.value().server.trusted_proxies.size(), static_cast<std::size_t>(2));
        REQUIRE_EQ(r_env.value().server.trusted_proxies[0], "172.16.0.0/12");
        REQUIRE_EQ(r_env.value().server.trusted_proxies[1], "10.0.0.0/8");

        auto r_cli = load_config({"-trusted-proxies", "192.168.1.0/24, ::1", "-trust-proxy=false"}, &env2);
        REQUIRE(r_cli.has_value());
        REQUIRE_EQ(r_cli.value().server.trust_proxy, false);
        REQUIRE_EQ(r_cli.value().server.trusted_proxies.size(), static_cast<std::size_t>(2));
        REQUIRE_EQ(r_cli.value().server.trusted_proxies[0], "192.168.1.0/24");
        REQUIRE_EQ(r_cli.value().server.trusted_proxies[1], "::1");
    }

    // Invalid trusted_proxies entries rejected.
    REQUIRE(!load_config({"-trusted-proxies", "bad-cidr"}, &env).has_value());
    REQUIRE(!load_config({"-trusted-proxies", "127.0.0.1/33"}, &env).has_value());
}

IPPEEK_TEST_MAIN()
