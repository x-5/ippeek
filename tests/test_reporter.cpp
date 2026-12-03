#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/crypto.hpp"
#include "ippeek/core/json.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/net/dns_resolver.hpp"
#include "ippeek/net/http_client.hpp"
#include "ippeek/net/interface.hpp"
#include "ippeek/net/socket_binder.hpp"
#include "ippeek/probe/prober.hpp"
#include "ippeek/reporter/reporter.hpp"
#include "ippeek/resolver/resolver.hpp"
#include "ippeek/version.hpp"
#include "test_framework.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using namespace ippeek;

class MockInterfaceProvider final : public net::IInterfaceProvider {
public:
    void set_ips(std::string v4, std::string v6 = "", std::string iface_name = "eth0") {
        std::lock_guard<std::mutex> lock(mu_);
        net::NetInterface iface;
        iface.index = 2;
        iface.name = std::move(iface_name);
        iface.up = true;
        iface.loopback = false;
        iface.is_virtual = false;
        iface.default_route_v4 = !v4.empty();
        iface.default_route_v6 = !v6.empty();
        iface.mac = "00:11:22:33:44:55";

        if (!v4.empty()) {
            auto addr = net::IpAddr::parse(v4);
            REQUIRE(addr.has_value());
            net::InterfaceAddr ia;
            ia.addr = *addr;
            ia.prefix_len = 24;
            ia.flags = net::kIfaFlagPermanent;
            iface.addrs.push_back(ia);
        }
        if (!v6.empty()) {
            auto addr = net::IpAddr::parse(v6);
            REQUIRE(addr.has_value());
            net::InterfaceAddr ia;
            ia.addr = *addr;
            ia.prefix_len = 64;
            ia.flags = net::kIfaFlagPermanent;
            iface.addrs.push_back(ia);
        }

        ifaces_.clear();
        ifaces_.push_back(std::move(iface));
    }

    core::Result<std::vector<net::NetInterface>> list() override {
        std::lock_guard<std::mutex> lock(mu_);
        return core::Result<std::vector<net::NetInterface>>::ok(ifaces_);
    }

private:
    std::mutex mu_;
    std::vector<net::NetInterface> ifaces_;
};

class MockExternalProber final : public probe::IExternalProber {
public:
    core::Result<probe::ProbeResult> probe(net::IpFamily family,
                                           std::string_view /*iface_name*/,
                                           std::optional<net::IpAddr> /*local_ip*/,
                                           bool /*refresh*/,
                                           std::stop_token /*stop*/) override {
        std::lock_guard<std::mutex> lock(mu_);
        if (family == net::IpFamily::V4 && !v4_ip_.empty()) {
            return probe::ProbeResult{v4_ip_, "http://mock-v4.test", false};
        }
        if (family == net::IpFamily::V6 && !v6_ip_.empty()) {
            return probe::ProbeResult{v6_ip_, "http://mock-v6.test", false};
        }
        return core::Result<probe::ProbeResult>::fail(core::ErrorCode::ProbeFailed, "no mock external ip");
    }

    void invalidate(std::string_view /*iface_name*/) override {}
    probe::ProberMetrics metrics() const override { return {}; }

private:
    std::mutex mu_;
    std::string v4_ip_;
    std::string v6_ip_;
};

class MockHttpClient final : public net::IHttpClient {
public:
    using Handler = std::function<core::Result<net::HttpClientResponse>(const net::HttpClientRequest&)>;

    void set_handler(Handler fn) {
        std::lock_guard<std::mutex> lock(mu_);
        handler_ = std::move(fn);
    }

    core::Result<net::HttpClientResponse> send(const net::HttpClientRequest& req,
                                               std::stop_token /*stop*/) const override {
        Handler fn;
        {
            std::lock_guard<std::mutex> lock(mu_);
            requests_.push_back(req);
            fn = handler_;
        }
        cv_.notify_all();

        if (fn) {
            return fn(req);
        }
        net::HttpClientResponse resp;
        resp.status_code = 200;
        resp.body = "ok";
        return resp;
    }

    bool wait_for_requests(std::size_t count, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000}) {
        std::unique_lock<std::mutex> lock(mu_);
        return cv_.wait_for(lock, timeout, [&]() { return requests_.size() >= count; });
    }

    std::size_t request_count() const {
        std::lock_guard<std::mutex> lock(mu_);
        return requests_.size();
    }

    std::vector<net::HttpClientRequest> requests() const {
        std::lock_guard<std::mutex> lock(mu_);
        return requests_;
    }

private:
    mutable std::mutex mu_;
    mutable std::condition_variable cv_;
    mutable std::vector<net::HttpClientRequest> requests_;
    Handler handler_;
};

class LogCollector {
public:
    core::LogSink make_sink() {
        return [this](std::string_view line) {
            std::lock_guard<std::mutex> lock(mu_);
            lines_.emplace_back(line);
        };
    }

    std::vector<std::string> lines() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lines_;
    }

private:
    mutable std::mutex mu_;
    std::vector<std::string> lines_;
};

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000}) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return pred();
}

config::AppConfig make_base_agent_config(config::ReportTargetConfig target) {
    config::AppConfig cfg;
    cfg.mode = config::RunMode::Agent;
    cfg.node_id = "test-node-01";
    cfg.log_level = core::LogLevel::Debug;
    cfg.log_format = core::LogFormat::Text;
    cfg.report.enabled = true;
    cfg.report.watch_netlink = false;
    cfg.report.debounce = core::Milliseconds{3000};
    cfg.report.default_check_interval = core::Milliseconds{60000};
    cfg.report.default_heartbeat_interval = core::Milliseconds{1800000};
    cfg.report.report_on_startup = true;
    cfg.report.targets.push_back(std::move(target));
    return cfg;
}

config::ReportTargetConfig make_default_target(std::string name = "primary",
                                               std::string url = "http://webhook.test/report") {
    config::ReportTargetConfig t;
    t.name = std::move(name);
    t.url = std::move(url);
    t.method = "POST";
    t.ip_version = "all";
    t.source = "local";
    t.check_interval = core::Milliseconds{10000};
    t.heartbeat_interval = core::Milliseconds{60000};
    t.heartbeat_explicit = true;
    t.timeout = core::Milliseconds{3000};
    t.max_retries = 5;
    t.retry_base_delay = core::Milliseconds{2000};
    t.retry_max_delay = core::Milliseconds{20000};
    return t;
}

core::JsonValue parse_json_or_fail(std::string_view text) {
    auto res = core::JsonValue::parse(text);
    REQUIRE(res.has_value());
    return std::move(res.value());
}

std::string find_header_ci(const std::map<std::string, std::string>& headers, std::string_view key) {
    for (const auto& [k, v] : headers) {
        if (k.size() == key.size()) {
            bool eq = true;
            for (std::size_t i = 0; i < k.size(); ++i) {
                const auto c1 = static_cast<unsigned char>(k[i]);
                const auto c2 = static_cast<unsigned char>(key[i]);
                if (std::tolower(c1) != std::tolower(c2)) {
                    eq = false;
                    break;
                }
            }
            if (eq) {
                return v;
            }
        }
    }
    return {};
}

}  // namespace

TEST_CASE("reporter.build_webhook_payload_and_hmac_verification") {
    config::AppConfig app_cfg;
    app_cfg.node_id = "edge-gw-01";

    config::ReportTargetConfig target = make_default_target("main", "https://collector.test/hook");
    target.include_interfaces = true;
    target.auth_bearer = "bearer-secret-token";
    target.hmac_secret = "hmac-super-secret-key";
    target.headers["X-Env"] = "staging";
    target.headers["X-Region"] = "ap-east";

    reporter::Reporter::IpSnapshot prev;
    prev.ipv4 = "1.1.1.1";
    prev.ipv6 = "2606:4700:4700::1111";

    reporter::Reporter::IpSnapshot curr;
    curr.ipv4 = "8.8.8.8";
    curr.ipv4_source = "external";
    curr.ipv4_iface = "eth0";
    curr.ipv4_probe = "http://4.ipw.cn";
    curr.ipv6 = "2606:4700:4700::2222";
    curr.ipv6_source = "interface";
    curr.ipv6_iface = "eth0";

    resolver::InterfaceSummary ifc;
    ifc.index = 2;
    ifc.name = "eth0";
    ifc.up = true;
    ifc.default_route_v4 = true;
    ifc.mac = "aa:bb:cc:dd:ee:ff";
    ifc.ipv4 = {"8.8.8.8"};
    ifc.ipv6 = {"2606:4700:4700::2222"};
    curr.interfaces.push_back(ifc);

    const core::SystemTimePoint fixed_now{std::chrono::seconds{1700000000}};
    const auto built = reporter::Reporter::build_webhook_payload(
        app_cfg, target, "change", 42, "host-local", curr, prev, {"ipv4", "ipv6"}, fixed_now);

    // Verify headers
    REQUIRE_EQ(built.headers.at("Content-Type"), "application/json; charset=utf-8");
    REQUIRE_EQ(built.headers.at("User-Agent"), "ippeek/" + std::string(ippeek::kVersion));
    REQUIRE_EQ(built.headers.at("X-IPPeek-Event"), "change");
    REQUIRE_EQ(built.headers.at("X-IPPeek-Seq"), "42");
    REQUIRE_EQ(built.headers.at("X-Env"), "staging");
    REQUIRE_EQ(built.headers.at("X-Region"), "ap-east");
    REQUIRE_EQ(built.headers.at("Authorization"), "Bearer bearer-secret-token");

    const std::string ts = built.headers.at("X-IPPeek-Timestamp");
    const std::string nonce = built.headers.at("X-IPPeek-Nonce");
    const std::string sig = built.headers.at("X-IPPeek-Signature");
    REQUIRE_EQ(ts, "1700000000");
    REQUIRE_EQ(nonce.size(), std::size_t{32});

    const std::string signing_input = ts + "." + nonce + "." + built.body;
    const std::string expected_sig =
        "sha256=" + core::to_hex_lower(core::hmac_sha256(target.hmac_secret, signing_input));
    REQUIRE(core::constant_time_equals(sig, expected_sig));

    // Verify JSON structure
    const auto doc = parse_json_or_fail(built.body);
    REQUIRE(doc.is_object());
    REQUIRE_EQ(doc.find("schema_version")->as_string(), "1");
    REQUIRE_EQ(doc.find("event")->as_string(), "change");
    REQUIRE_EQ(doc.find("seq")->as_uint(), std::uint64_t{42});
    REQUIRE_EQ(doc.find("node_id")->as_string(), "edge-gw-01");
    REQUIRE_EQ(doc.find("hostname")->as_string(), "host-local");
    REQUIRE_EQ(doc.find("version")->as_string(), std::string(ippeek::kVersion));
    REQUIRE_EQ(doc.find("timestamp")->as_string(), core::format_rfc3339_utc(fixed_now));

    const auto* changed = doc.find("changed");
    REQUIRE(changed != nullptr && changed->is_array());
    REQUIRE_EQ(changed->as_array().size(), std::size_t{2});
    REQUIRE_EQ(changed->as_array()[0].as_string(), "ipv4");
    REQUIRE_EQ(changed->as_array()[1].as_string(), "ipv6");

    const auto* v4 = doc.find("ipv4");
    REQUIRE(v4 != nullptr && v4->is_object());
    REQUIRE_EQ(v4->find("ip")->as_string(), "8.8.8.8");
    REQUIRE_EQ(v4->find("previous_ip")->as_string(), "1.1.1.1");
    REQUIRE_EQ(v4->find("source")->as_string(), "external");
    REQUIRE_EQ(v4->find("iface")->as_string(), "eth0");
    REQUIRE_EQ(v4->find("probe")->as_string(), "http://4.ipw.cn");

    const auto* v6 = doc.find("ipv6");
    REQUIRE(v6 != nullptr && v6->is_object());
    REQUIRE_EQ(v6->find("ip")->as_string(), "2606:4700:4700::2222");
    REQUIRE_EQ(v6->find("previous_ip")->as_string(), "2606:4700:4700::1111");
    REQUIRE_EQ(v6->find("source")->as_string(), "interface");
    REQUIRE_EQ(v6->find("iface")->as_string(), "eth0");
    REQUIRE(v6->find("probe") == nullptr);

    const auto* ifaces = doc.find("interfaces");
    REQUIRE(ifaces != nullptr && ifaces->is_array());
    REQUIRE_EQ(ifaces->as_array().size(), std::size_t{1});
    REQUIRE_EQ(ifaces->as_array()[0].find("name")->as_string(), "eth0");

    // Verify node_id falls back to hostname when empty and interfaces omitted when include_interfaces == false
    app_cfg.node_id.clear();
    target.include_interfaces = false;
    target.auth_bearer.clear();
    target.hmac_secret.clear();
    const auto built_fallback = reporter::Reporter::build_webhook_payload(
        app_cfg, target, "startup", 1, "fallback-host", curr, {}, {"ipv4"}, fixed_now);
    const auto doc2 = parse_json_or_fail(built_fallback.body);
    REQUIRE_EQ(doc2.find("node_id")->as_string(), "fallback-host");
    REQUIRE(doc2.find("interfaces") == nullptr);
    REQUIRE(doc2.find("ipv4")->find("previous_ip") == nullptr);
    REQUIRE(built_fallback.headers.find("Authorization") == built_fallback.headers.end());
    REQUIRE(built_fallback.headers.find("X-IPPeek-Signature") == built_fallback.headers.end());
}

TEST_CASE("reporter.startup_and_no_duplicate_when_ip_unchanged") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1", "2606:4700:4700::1111");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto target = make_default_target();
    target.check_interval = core::Milliseconds{10000};
    target.heartbeat_interval = core::Milliseconds{0};  // disable heartbeat
    target.heartbeat_explicit = true;

    auto cfg_store = std::make_shared<config::ConfigStore>(make_base_agent_config(target));
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(1));

    const auto reqs = http->requests();
    REQUIRE_EQ(reqs.size(), std::size_t{1});
    const auto doc = parse_json_or_fail(reqs[0].body);
    REQUIRE_EQ(doc.find("event")->as_string(), "startup");
    REQUIRE_EQ(doc.find("seq")->as_uint(), std::uint64_t{1});
    REQUIRE_EQ(doc.find("ipv4")->find("ip")->as_string(), "1.1.1.1");
    REQUIRE_EQ(doc.find("ipv6")->find("ip")->as_string(), "2606:4700:4700::1111");

    // Advance multiple check intervals with unchanged IPs -> must not send duplicates
    for (int i = 0; i < 4; ++i) {
        clock->advance(core::Milliseconds{10000});
        std::this_thread::sleep_for(std::chrono::milliseconds{30});
    }
    REQUIRE_EQ(http->request_count(), std::size_t{1});

    rep.stop();
}

TEST_CASE("reporter.ip_change_triggers_change_report_with_previous_ip") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1", "2606:4700:4700::1111");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto target = make_default_target();
    target.check_interval = core::Milliseconds{10000};
    target.heartbeat_interval = core::Milliseconds{0};
    target.heartbeat_explicit = true;

    auto cfg_store = std::make_shared<config::ConfigStore>(make_base_agent_config(target));
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(1));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 1;
    }));

    // Change IPv4 only
    ifaces->set_ips("8.8.8.8", "2606:4700:4700::1111");
    clock->advance(core::Milliseconds{10000});
    REQUIRE(http->wait_for_requests(2));

    auto reqs = http->requests();
    const auto doc2 = parse_json_or_fail(reqs[1].body);
    REQUIRE_EQ(doc2.find("event")->as_string(), "change");
    REQUIRE_EQ(doc2.find("seq")->as_uint(), std::uint64_t{2});
    REQUIRE_EQ(doc2.find("changed")->as_array().size(), std::size_t{1});
    REQUIRE_EQ(doc2.find("changed")->as_array()[0].as_string(), "ipv4");
    REQUIRE_EQ(doc2.find("ipv4")->find("ip")->as_string(), "8.8.8.8");
    REQUIRE_EQ(doc2.find("ipv4")->find("previous_ip")->as_string(), "1.1.1.1");

    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 2;
    }));

    // Change both IPv4 and IPv6
    ifaces->set_ips("9.9.9.9", "2606:4700:4700::2222");
    clock->advance(core::Milliseconds{10000});
    REQUIRE(http->wait_for_requests(3));

    reqs = http->requests();
    const auto doc3 = parse_json_or_fail(reqs[2].body);
    REQUIRE_EQ(doc3.find("event")->as_string(), "change");
    REQUIRE_EQ(doc3.find("seq")->as_uint(), std::uint64_t{3});
    REQUIRE_EQ(doc3.find("changed")->as_array().size(), std::size_t{2});
    REQUIRE_EQ(doc3.find("ipv4")->find("previous_ip")->as_string(), "8.8.8.8");
    REQUIRE_EQ(doc3.find("ipv6")->find("previous_ip")->as_string(), "2606:4700:4700::1111");

    rep.stop();
}

TEST_CASE("reporter.heartbeat_triggers_periodically") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto target = make_default_target();
    target.check_interval = core::Milliseconds{60000};
    target.heartbeat_interval = core::Milliseconds{30000};
    target.heartbeat_explicit = true;

    auto cfg_store = std::make_shared<config::ConfigStore>(make_base_agent_config(target));
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(1));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 1;
    }));

    // Before heartbeat deadline -> no heartbeat yet
    clock->advance(core::Milliseconds{20000});
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    REQUIRE_EQ(http->request_count(), std::size_t{1});

    // Cross heartbeat deadline (30s total)
    clock->advance(core::Milliseconds{10000});
    REQUIRE(http->wait_for_requests(2));

    const auto doc2 = parse_json_or_fail(http->requests()[1].body);
    REQUIRE_EQ(doc2.find("event")->as_string(), "heartbeat");
    REQUIRE_EQ(doc2.find("changed")->as_array().size(), std::size_t{0});
    REQUIRE_EQ(doc2.find("ipv4")->find("ip")->as_string(), "1.1.1.1");

    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 2 && st[0].last_event == "heartbeat";
    }));

    // Next heartbeat cycle
    clock->advance(core::Milliseconds{30000});
    REQUIRE(http->wait_for_requests(3));
    const auto doc3 = parse_json_or_fail(http->requests()[2].body);
    REQUIRE_EQ(doc3.find("event")->as_string(), "heartbeat");

    rep.stop();
}

TEST_CASE("reporter.debounce_coalesces_burst_network_changes") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto target = make_default_target();
    target.check_interval = core::Milliseconds{600000};
    target.heartbeat_interval = core::Milliseconds{0};
    target.heartbeat_explicit = true;

    auto cfg = make_base_agent_config(target);
    cfg.report.debounce = core::Milliseconds{3000};
    auto cfg_store = std::make_shared<config::ConfigStore>(cfg);
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(1));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 1;
    }));

    // Fire 5 rapid network change notifications spaced 1s apart (< 3s debounce window)
    const std::vector<std::string> sequence{"1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "9.9.9.9"};
    for (const auto& ip : sequence) {
        ifaces->set_ips(ip);
        rep.notify_network_change("eth0");
        clock->advance(core::Milliseconds{1000});
        std::this_thread::sleep_for(std::chrono::milliseconds{25});
    }

    // Debounce timer was reset each time; after 1s since last notify, still within 3s debounce -> no report yet
    REQUIRE_EQ(http->request_count(), std::size_t{1});

    // Advance remaining 2s to complete the 3s debounce window after the last notification
    clock->advance(core::Milliseconds{2000});
    REQUIRE(http->wait_for_requests(2));
    std::this_thread::sleep_for(std::chrono::milliseconds{30});

    // Exactly ONE coalesced change report carrying final IP 9.9.9.9
    REQUIRE_EQ(http->request_count(), std::size_t{2});
    const auto doc = parse_json_or_fail(http->requests()[1].body);
    REQUIRE_EQ(doc.find("event")->as_string(), "change");
    REQUIRE_EQ(doc.find("ipv4")->find("ip")->as_string(), "9.9.9.9");
    REQUIRE_EQ(doc.find("ipv4")->find("previous_ip")->as_string(), "1.1.1.1");

    rep.stop();
}

TEST_CASE("reporter.exponential_backoff_retry_on_503_and_recovery") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    std::atomic<int> call_num{0};
    http->set_handler([&](const net::HttpClientRequest&) -> core::Result<net::HttpClientResponse> {
        const int n = ++call_num;
        net::HttpClientResponse resp;
        resp.status_code = (n <= 2) ? 503 : 200;
        resp.body = (n <= 2) ? "unavailable" : "ok";
        return resp;
    });

    auto target = make_default_target();
    target.check_interval = core::Milliseconds{600000};
    target.heartbeat_interval = core::Milliseconds{0};
    target.heartbeat_explicit = true;
    target.retry_base_delay = core::Milliseconds{2000};
    target.retry_max_delay = core::Milliseconds{20000};
    target.max_retries = 5;

    auto cfg_store = std::make_shared<config::ConfigStore>(make_base_agent_config(target));
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(1));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_failures == 1 && st[0].consecutive_failures == 1 && st[0].retry_pending;
    }));

    // Advancing less than minimum jitter (0.8 * 2000ms = 1600ms) must NOT retry yet
    clock->advance(core::Milliseconds{1000});
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    REQUIRE_EQ(http->request_count(), std::size_t{1});

    // Advancing past 2000ms triggers retry #1 (returns 503)
    clock->advance(core::Milliseconds{1000});
    REQUIRE(http->wait_for_requests(2));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_failures == 2 && st[0].consecutive_failures == 2 && st[0].retry_pending;
    }));

    // Retry #2 backoff is in [0.8*4000, 4000] = [3200, 4000]ms; advancing 2000ms must not trigger yet
    clock->advance(core::Milliseconds{2000});
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    REQUIRE_EQ(http->request_count(), std::size_t{2});

    // Advancing another 2000ms (total 4000ms) triggers retry #2 (returns 200 -> recovery)
    clock->advance(core::Milliseconds{2000});
    REQUIRE(http->wait_for_requests(3));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 1 && st[0].consecutive_failures == 0 && !st[0].retry_pending;
    }));

    const auto st = rep.status_snapshot();
    REQUIRE_EQ(st[0].total_failures, std::uint64_t{2});
    REQUIRE_EQ(st[0].total_successes, std::uint64_t{1});
    REQUIRE_EQ(st[0].consecutive_failures, 0);
    REQUIRE(st[0].last_error.empty());
    REQUIRE_EQ(st[0].last_ipv4, "1.1.1.1");

    // Non-retryable 400 should immediately abandon retry without backoff loop
    http->set_handler([](const net::HttpClientRequest&) -> core::Result<net::HttpClientResponse> {
        net::HttpClientResponse resp;
        resp.status_code = 400;
        resp.body = "bad request";
        return resp;
    });
    ifaces->set_ips("8.8.8.8");
    rep.notify_network_change("eth0");
    clock->advance(core::Milliseconds{3000});
    REQUIRE(http->wait_for_requests(4));
    REQUIRE(wait_until([&]() {
        const auto snap = rep.status_snapshot();
        return !snap.empty() && snap[0].total_failures == 3 && !snap[0].retry_pending;
    }));

    clock->advance(core::Milliseconds{10000});
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    REQUIRE_EQ(http->request_count(), std::size_t{4});

    rep.stop();
}

TEST_CASE("reporter.latest_wins_coalescing_during_backoff") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    std::atomic<int> status_code{200};
    http->set_handler([&](const net::HttpClientRequest&) -> core::Result<net::HttpClientResponse> {
        net::HttpClientResponse resp;
        resp.status_code = status_code.load();
        resp.body = "resp";
        return resp;
    });

    auto target = make_default_target();
    target.check_interval = core::Milliseconds{600000};
    target.heartbeat_interval = core::Milliseconds{0};
    target.heartbeat_explicit = true;
    target.retry_base_delay = core::Milliseconds{30000};
    target.retry_max_delay = core::Milliseconds{60000};

    auto cfg = make_base_agent_config(target);
    cfg.report.debounce = core::Milliseconds{1000};
    auto cfg_store = std::make_shared<config::ConfigStore>(cfg);
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    // 1. Initial startup succeeds with 1.1.1.1
    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(1));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 1;
    }));

    // 2. Webhook begins returning 503; IP changes to stale intermediate 8.8.8.8
    status_code.store(503);
    ifaces->set_ips("8.8.8.8");
    rep.notify_network_change("eth0");
    clock->advance(core::Milliseconds{1000});
    REQUIRE(http->wait_for_requests(2));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].consecutive_failures == 1 && st[0].retry_pending;
    }));

    // 3. While still waiting inside 30s backoff, IP changes again to 9.9.9.9 and webhook recovers to 200
    status_code.store(200);
    ifaces->set_ips("9.9.9.9");
    rep.notify_network_change("eth0");
    clock->advance(core::Milliseconds{1000});

    // Latest-Wins must immediately deliver 9.9.9.9 without waiting 30s and discard stale 8.8.8.8
    REQUIRE(http->wait_for_requests(3));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return !st.empty() && st[0].total_successes == 2 && st[0].consecutive_failures == 0 && !st[0].retry_pending;
    }));

    const auto reqs = http->requests();
    REQUIRE_EQ(reqs.size(), std::size_t{3});
    const auto doc3 = parse_json_or_fail(reqs[2].body);
    REQUIRE_EQ(doc3.find("event")->as_string(), "change");
    REQUIRE_EQ(doc3.find("ipv4")->find("ip")->as_string(), "9.9.9.9");
    REQUIRE_EQ(doc3.find("ipv4")->find("previous_ip")->as_string(), "1.1.1.1");

    // Advance past old 30s backoff window -> stale 8.8.8.8 must NEVER be sent
    clock->advance(core::Milliseconds{35000});
    std::this_thread::sleep_for(std::chrono::milliseconds{30});
    REQUIRE_EQ(http->request_count(), std::size_t{3});

    rep.stop();
}

TEST_CASE("reporter.multi_target_isolation") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    http->set_handler([](const net::HttpClientRequest& req) -> core::Result<net::HttpClientResponse> {
        if (req.url.find("target-a") != std::string::npos) {
            net::HttpClientResponse fail;
            fail.status_code = 503;
            return fail;
        }
        net::HttpClientResponse ok;
        ok.status_code = 200;
        ok.body = "ok";
        return ok;
    });

    auto ta = make_default_target("target-a", "http://target-a.test/hook");
    ta.check_interval = core::Milliseconds{10000};
    ta.heartbeat_interval = core::Milliseconds{0};
    ta.heartbeat_explicit = true;
    ta.retry_base_delay = core::Milliseconds{60000};

    auto tb = make_default_target("target-b", "http://target-b.test/hook");
    tb.check_interval = core::Milliseconds{10000};
    tb.heartbeat_interval = core::Milliseconds{0};
    tb.heartbeat_explicit = true;

    auto cfg = make_base_agent_config(ta);
    cfg.report.targets.push_back(tb);
    auto cfg_store = std::make_shared<config::ConfigStore>(cfg);
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(2));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return st.size() == 2 && st[0].total_failures == 1 && st[1].total_successes == 1;
    }));

    // Trigger IP change -> target-b succeeds independently even while target-a continues failing
    ifaces->set_ips("8.8.8.8");
    clock->advance(core::Milliseconds{10000});
    REQUIRE(http->wait_for_requests(4));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return st.size() == 2 && st[0].total_failures == 2 && st[1].total_successes == 2;
    }));

    const auto st = rep.status_snapshot();
    REQUIRE_EQ(st[0].name, "target-a");
    REQUIRE_EQ(st[0].total_successes, std::uint64_t{0});
    REQUIRE_EQ(st[0].consecutive_failures, 2);
    REQUIRE_EQ(st[1].name, "target-b");
    REQUIRE_EQ(st[1].total_successes, std::uint64_t{2});
    REQUIRE_EQ(st[1].consecutive_failures, 0);
    REQUIRE_EQ(st[1].last_ipv4, "8.8.8.8");

    rep.stop();
}

TEST_CASE("reporter.trigger_now_and_status_snapshot") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto t1 = make_default_target("alpha", "http://alpha.test/hook?token=abc");
    auto t2 = make_default_target("beta", "http://beta.test/hook");
    auto cfg = make_base_agent_config(t1);
    cfg.report.report_on_startup = false;
    cfg.report.targets.push_back(t2);
    auto cfg_store = std::make_shared<config::ConfigStore>(cfg);
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());

    // Trigger single target
    const auto r_single = rep.trigger_now("beta");
    REQUIRE_EQ(r_single.size(), std::size_t{1});
    REQUIRE_EQ(r_single[0].name, "beta");
    REQUIRE(r_single[0].ok);
    REQUIRE_EQ(r_single[0].http_status, 200);
    REQUIRE_EQ(r_single[0].seq, std::uint64_t{1});

    // Trigger nonexistent target -> empty vector
    const auto r_missing = rep.trigger_now("does-not-exist");
    REQUIRE(r_missing.empty());

    // Trigger all targets
    ifaces->set_ips("8.8.8.8");
    const auto r_all = rep.trigger_now("");
    REQUIRE_EQ(r_all.size(), std::size_t{2});
    REQUIRE_EQ(r_all[0].name, "alpha");
    REQUIRE(r_all[0].ok);
    REQUIRE_EQ(r_all[0].seq, std::uint64_t{1});
    REQUIRE_EQ(r_all[1].name, "beta");
    REQUIRE(r_all[1].ok);
    REQUIRE_EQ(r_all[1].seq, std::uint64_t{2});

    const auto snap = rep.status_snapshot();
    REQUIRE_EQ(snap.size(), std::size_t{2});
    REQUIRE_EQ(snap[0].name, "alpha");
    REQUIRE_EQ(snap[0].seq, std::uint64_t{1});
    REQUIRE_EQ(snap[0].last_event, "manual");
    REQUIRE_EQ(snap[0].last_ipv4, "8.8.8.8");
    REQUIRE_EQ(snap[0].total_successes, std::uint64_t{1});
    REQUIRE_NOT_CONTAINS(snap[0].redacted_url, "abc");

    REQUIRE_EQ(snap[1].name, "beta");
    REQUIRE_EQ(snap[1].seq, std::uint64_t{2});
    REQUIRE_EQ(snap[1].last_event, "manual");
    REQUIRE_EQ(snap[1].total_successes, std::uint64_t{2});

    rep.stop();
}

TEST_CASE("reporter.config_reload_preserves_seq_and_last_reported") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto primary = make_default_target("primary", "http://primary.test/v1");
    primary.check_interval = core::Milliseconds{10000};
    primary.heartbeat_interval = core::Milliseconds{0};
    primary.heartbeat_explicit = true;

    auto obsolete = make_default_target("obsolete", "http://obsolete.test/v1");
    obsolete.check_interval = core::Milliseconds{10000};
    obsolete.heartbeat_interval = core::Milliseconds{0};
    obsolete.heartbeat_explicit = true;

    auto cfg = make_base_agent_config(primary);
    cfg.report.targets.push_back(obsolete);
    auto cfg_store = std::make_shared<config::ConfigStore>(cfg);
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    REQUIRE(rep.start().has_value());
    REQUIRE(http->wait_for_requests(2));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return st.size() == 2 && st[0].seq == 1 && st[1].seq == 1 && st[0].total_successes == 1;
    }));

    // Change IP so primary reaches seq == 2, last_ipv4 == 8.8.8.8
    ifaces->set_ips("8.8.8.8");
    clock->advance(core::Milliseconds{10000});
    REQUIRE(http->wait_for_requests(4));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return st.size() == 2 && st[0].seq == 2 && st[0].last_ipv4 == "8.8.8.8";
    }));

    // Hot reload: update primary URL/header, remove obsolete, add secondary
    auto primary_v2 = primary;
    primary_v2.url = "http://primary.test/v2";
    primary_v2.headers["X-Reloaded"] = "true";

    auto secondary = make_default_target("secondary", "http://secondary.test/v1");
    secondary.check_interval = core::Milliseconds{10000};
    secondary.heartbeat_interval = core::Milliseconds{0};
    secondary.heartbeat_explicit = true;

    config::AppConfig next_cfg = cfg;
    next_cfg.report.targets = {primary_v2, secondary};
    cfg_store->update(next_cfg);
    rep.on_config_reloaded();

    // Only secondary should immediately fire startup (seq=1); primary keeps seq=2 and does NOT re-send startup
    REQUIRE(http->wait_for_requests(5));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return st.size() == 2 && st[0].name == "primary" && st[1].name == "secondary" && st[1].total_successes == 1;
    }));

    const auto st_after_reload = rep.status_snapshot();
    REQUIRE_EQ(st_after_reload[0].name, "primary");
    REQUIRE_EQ(st_after_reload[0].seq, std::uint64_t{2});
    REQUIRE_EQ(st_after_reload[0].last_ipv4, "8.8.8.8");
    REQUIRE_EQ(st_after_reload[1].name, "secondary");
    REQUIRE_EQ(st_after_reload[1].seq, std::uint64_t{1});
    REQUIRE_EQ(st_after_reload[1].last_ipv4, "8.8.8.8");

    // Next IP change -> primary continues monotonically at seq == 3 using new URL & header
    ifaces->set_ips("9.9.9.9");
    clock->advance(core::Milliseconds{10000});
    REQUIRE(http->wait_for_requests(7));
    REQUIRE(wait_until([&]() {
        const auto st = rep.status_snapshot();
        return st.size() == 2 && st[0].seq == 3 && st[1].seq == 2;
    }));

    bool saw_primary_v2_seq3 = false;
    for (const auto& r : http->requests()) {
        if (r.url == "http://primary.test/v2") {
            const auto d = parse_json_or_fail(r.body);
            REQUIRE_EQ(d.find("seq")->as_uint(), std::uint64_t{3});
            REQUIRE_EQ(d.find("ipv4")->find("previous_ip")->as_string(), "8.8.8.8");
            REQUIRE_EQ(r.headers.at("X-Reloaded"), "true");
            saw_primary_v2_seq3 = true;
        }
    }
    REQUIRE(saw_primary_v2_seq3);

    rep.stop();
}

TEST_CASE("reporter.logs_and_status_never_leak_secrets") {
    auto clock = std::make_shared<core::FakeClock>(
        core::SteadyTimePoint{std::chrono::seconds{1000}},
        core::SystemTimePoint{std::chrono::seconds{1700000000}});
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto http = std::make_shared<MockHttpClient>();

    LogCollector logs;
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Debug, core::LogFormat::Json, clock, logs.make_sink());

    const std::string kBearer = "SECRET_BEARER_TOKEN_98765";
    const std::string kHmac = "SECRET_HMAC_KEY_54321";
    const std::string kQueryTok = "SECRET_URL_TOKEN_11111";
    const std::string kApiKey = "SECRET_URL_APIKEY_22222";
    const std::string kRawUrl =
        "https://user:TOPSECRET_PASS@hook.test/ingest?token=" + kQueryTok + "&api_key=" + kApiKey + "&mode=fast";

    auto target = make_default_target("secure-target", kRawUrl);
    target.auth_bearer = kBearer;
    target.hmac_secret = kHmac;
    target.check_interval = core::Milliseconds{600000};
    target.heartbeat_interval = core::Milliseconds{0};
    target.heartbeat_explicit = true;

    // First call fails with transport error echoing raw URL, second call returns 500, third succeeds 200
    std::atomic<int> attempt{0};
    http->set_handler([&](const net::HttpClientRequest&) -> core::Result<net::HttpClientResponse> {
        const int n = ++attempt;
        if (n == 1) {
            return core::Result<net::HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                               "connect failed to " + kRawUrl);
        }
        net::HttpClientResponse resp;
        resp.status_code = (n == 2) ? 500 : 200;
        resp.body = "ok";
        return resp;
    });

    auto cfg_store = std::make_shared<config::ConfigStore>(make_base_agent_config(target));
    reporter::Reporter rep(cfg_store, resolver, http, logger, clock);

    const auto r1 = rep.trigger_now("secure-target");
    REQUIRE_EQ(r1.size(), std::size_t{1});
    REQUIRE(!r1[0].ok);
    REQUIRE_NOT_CONTAINS(r1[0].error, kQueryTok);
    REQUIRE_NOT_CONTAINS(r1[0].error, kApiKey);
    REQUIRE_NOT_CONTAINS(r1[0].error, "TOPSECRET_PASS");

    const auto r2 = rep.trigger_now("secure-target");
    REQUIRE_EQ(r2.size(), std::size_t{1});
    REQUIRE(!r2[0].ok);

    const auto r3 = rep.trigger_now("secure-target");
    REQUIRE_EQ(r3.size(), std::size_t{1});
    REQUIRE(r3[0].ok);

    const auto snap = rep.status_snapshot();
    REQUIRE_EQ(snap.size(), std::size_t{1});
    REQUIRE_EQ(snap[0].redacted_url, core::redact_url(kRawUrl));
    REQUIRE_CONTAINS(snap[0].redacted_url, "***");
    REQUIRE_CONTAINS(snap[0].redacted_url, "mode=fast");
    REQUIRE_NOT_CONTAINS(snap[0].redacted_url, kQueryTok);
    REQUIRE_NOT_CONTAINS(snap[0].redacted_url, kApiKey);
    REQUIRE_NOT_CONTAINS(snap[0].redacted_url, "TOPSECRET_PASS");

    const auto all_logs = logs.lines();
    REQUIRE(!all_logs.empty());
    for (const auto& line : all_logs) {
        REQUIRE_NOT_CONTAINS(line, kBearer);
        REQUIRE_NOT_CONTAINS(line, kHmac);
        REQUIRE_NOT_CONTAINS(line, kQueryTok);
        REQUIRE_NOT_CONTAINS(line, kApiKey);
        REQUIRE_NOT_CONTAINS(line, "TOPSECRET_PASS");
    }
}

TEST_CASE("reporter.e2e_loopback_tcp_webhook_delivery") {
    // Spin up a minimal non-blocking loopback HTTP webhook receiver on 127.0.0.1:0
    net::ScopedFd listen_fd(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    REQUIRE(listen_fd.valid());

    int reuse = 1;
    REQUIRE_EQ(::setsockopt(listen_fd.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)), 0);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    REQUIRE_EQ(::bind(listen_fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0);
    REQUIRE_EQ(::listen(listen_fd.get(), 4), 0);

    sockaddr_in bound{};
    socklen_t bound_len = sizeof(bound);
    REQUIRE_EQ(::getsockname(listen_fd.get(), reinterpret_cast<sockaddr*>(&bound), &bound_len), 0);
    const std::uint16_t port = ::ntohs(bound.sin_port);
    REQUIRE(port > 0);

    std::string received_raw;
    std::thread server_thread([&]() {
        struct pollfd pfd{};
        pfd.fd = listen_fd.get();
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 3000) <= 0) {
            return;
        }
        net::ScopedFd client_fd(::accept4(listen_fd.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
        if (!client_fd.valid()) {
            return;
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{3};
        std::size_t expected_total = 0;
        bool headers_done = false;

        while (std::chrono::steady_clock::now() < deadline) {
            struct pollfd cpfd{};
            cpfd.fd = client_fd.get();
            cpfd.events = POLLIN;
            const int rc = ::poll(&cpfd, 1, 200);
            if (rc > 0 && (cpfd.revents & POLLIN) != 0) {
                char buf[2048];
                const ssize_t n = ::recv(client_fd.get(), buf, sizeof(buf), 0);
                if (n <= 0) {
                    break;
                }
                received_raw.append(buf, static_cast<std::size_t>(n));
                if (!headers_done) {
                    const auto sep = received_raw.find("\r\n\r\n");
                    if (sep != std::string::npos) {
                        headers_done = true;
                        std::size_t content_len = 0;
                        const std::string_view hdrs(received_raw.data(), sep);
                        std::size_t pos = 0;
                        while (pos < hdrs.size()) {
                            auto end = hdrs.find("\r\n", pos);
                            if (end == std::string_view::npos) {
                                end = hdrs.size();
                            }
                            const std::string_view line = hdrs.substr(pos, end - pos);
                            if (line.size() > 15 &&
                                (line.substr(0, 15) == "Content-Length:" || line.substr(0, 15) == "content-length:")) {
                                std::string_view val = line.substr(15);
                                while (!val.empty() && val.front() == ' ') {
                                    val.remove_prefix(1);
                                }
                                content_len = static_cast<std::size_t>(std::stoull(std::string(val)));
                            }
                            pos = (end < hdrs.size()) ? (end + 2) : hdrs.size();
                        }
                        expected_total = sep + 4 + content_len;
                    }
                }
                if (headers_done && received_raw.size() >= expected_total) {
                    break;
                }
            }
        }

        const std::string_view resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        std::size_t sent = 0;
        while (sent < resp.size()) {
            const ssize_t n = ::send(client_fd.get(), resp.data() + sent, resp.size() - sent, MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            sent += static_cast<std::size_t>(n);
        }
    });

    auto clock = core::default_clock();
    auto binder = std::make_shared<net::PosixSocketBinder>();
    auto dns = std::make_shared<net::UdpDnsResolver>(binder);
    auto real_http = std::make_shared<net::HttpClient>(binder, dns, clock);
    auto ifaces = std::make_shared<MockInterfaceProvider>();
    ifaces->set_ips("1.1.1.1");
    auto prober = std::make_shared<MockExternalProber>();
    auto resolver = std::make_shared<resolver::Resolver>(ifaces, prober);
    auto logger = std::make_shared<core::Logger>(core::LogLevel::Error, core::LogFormat::Text, clock, [](std::string_view) {});

    auto target = make_default_target("loopback", "http://127.0.0.1:" + std::to_string(port) + "/webhook");
    target.auth_bearer = "e2e-token";
    target.hmac_secret = "e2e-hmac-secret";
    target.headers["X-Custom"] = "loopback-ok";

    auto cfg = make_base_agent_config(target);
    cfg.report.report_on_startup = false;
    auto cfg_store = std::make_shared<config::ConfigStore>(cfg);
    reporter::Reporter rep(cfg_store, resolver, real_http, logger, clock);

    const auto results = rep.trigger_now("loopback");
    server_thread.join();

    REQUIRE_EQ(results.size(), std::size_t{1});
    REQUIRE(results[0].ok);
    REQUIRE_EQ(results[0].http_status, 200);

    // Parse raw HTTP headers and body received by loopback server
    const auto sep = received_raw.find("\r\n\r\n");
    REQUIRE(sep != std::string::npos);
    const std::string hdr_block = received_raw.substr(0, sep);
    const std::string body = received_raw.substr(sep + 4);

    std::map<std::string, std::string> rx_headers;
    std::size_t pos = hdr_block.find("\r\n");
    REQUIRE(pos != std::string::npos);
    pos += 2;
    while (pos < hdr_block.size()) {
        auto end = hdr_block.find("\r\n", pos);
        if (end == std::string::npos) {
            end = hdr_block.size();
        }
        const std::string line = hdr_block.substr(pos, end - pos);
        const auto colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = line.substr(0, colon);
            std::string v = line.substr(colon + 1);
            while (!v.empty() && v.front() == ' ') {
                v.erase(v.begin());
            }
            rx_headers[std::move(k)] = std::move(v);
        }
        pos = (end < hdr_block.size()) ? (end + 2) : hdr_block.size();
    }

    REQUIRE_EQ(find_header_ci(rx_headers, "Authorization"), "Bearer e2e-token");
    REQUIRE_EQ(find_header_ci(rx_headers, "X-Custom"), "loopback-ok");
    REQUIRE_EQ(find_header_ci(rx_headers, "X-IPPeek-Event"), "manual");
    REQUIRE_EQ(find_header_ci(rx_headers, "X-IPPeek-Seq"), "1");

    const std::string ts = find_header_ci(rx_headers, "X-IPPeek-Timestamp");
    const std::string nonce = find_header_ci(rx_headers, "X-IPPeek-Nonce");
    const std::string sig = find_header_ci(rx_headers, "X-IPPeek-Signature");
    REQUIRE(!ts.empty());
    REQUIRE_EQ(nonce.size(), std::size_t{32});
    const std::string expected_sig =
        "sha256=" + core::to_hex_lower(core::hmac_sha256("e2e-hmac-secret", ts + "." + nonce + "." + body));
    REQUIRE(core::constant_time_equals(sig, expected_sig));

    const auto doc = parse_json_or_fail(body);
    REQUIRE_EQ(doc.find("event")->as_string(), "manual");
    REQUIRE_EQ(doc.find("ipv4")->find("ip")->as_string(), "1.1.1.1");
}

IPPEEK_TEST_MAIN()
