#pragma once

#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/core/log.hpp"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::config {

enum class RunMode : std::uint8_t {
    Server = 0,
    Agent = 1,
    Hybrid = 2,
};

[[nodiscard]] std::string_view run_mode_name(RunMode m) noexcept;
[[nodiscard]] bool parse_run_mode(std::string_view s, RunMode& out) noexcept;

struct ServerConfig {
    std::string listen{":8080"};
    std::vector<std::string> tokens;
    bool stealth_mode{true};
    bool enable_legacy_route{true};
    bool allow_query_token{true};
    bool public_health{false};
    bool trust_proxy{false};
    std::vector<std::string> trusted_proxies{"127.0.0.1/32", "::1/128"};
    bool quiet_drops{false};

    core::Milliseconds read_header_timeout{2000};
    core::Milliseconds request_timeout{10000};
    core::Milliseconds idle_timeout{30000};
    core::Milliseconds shutdown_timeout{5000};

    std::size_t max_concurrent_conns{128};
    std::size_t max_conns_per_ip{8};
    double qps_per_ip{10.0};
    int qps_burst{20};
    bool drop_on_rate_limit{false};
    core::Milliseconds refresh_cooldown{5000};
};

struct ProbeConfig {
    core::Milliseconds cache_ttl{60000};
    core::Milliseconds timeout{3000};
    core::Milliseconds total_budget{9000};
    std::size_t max_cache_entries{256};
    std::vector<std::string> v4_probes{
        "http://4.ipw.cn",
        "http://ip.3322.net",
        "http://api4.ipify.org",
        "http://ipv4.icanhazip.com",
    };
    std::vector<std::string> v6_probes{
        "http://6.ipw.cn",
        "http://api6.ipify.org",
        "http://ipv6.icanhazip.com",
    };
};

struct ReportTargetConfig {
    std::string name{"default"};
    std::string url;
    std::string method{"POST"};
    std::string iface;
    std::string egress_iface;
    std::string ip_version{"all"};  // all | 4 | 6
    std::string source{"auto"};     // auto | local | external
    bool include_interfaces{false};
    std::string auth_bearer;
    std::string hmac_secret;
    std::map<std::string, std::string> headers;

    core::Milliseconds check_interval{0};      // 0 => use ReportConfig::default_check_interval
    core::Milliseconds heartbeat_interval{0};  // 0 => use ReportConfig::default_heartbeat_interval (-1 => disable)
    bool heartbeat_explicit{false};
    core::Milliseconds timeout{5000};
    int max_retries{5};
    core::Milliseconds retry_base_delay{2000};
    core::Milliseconds retry_max_delay{60000};
    bool tls_verify{true};
    std::string ca_file;
};

struct ReportConfig {
    bool enabled{false};
    bool watch_netlink{true};
    core::Milliseconds debounce{3000};
    core::Milliseconds default_check_interval{60000};
    core::Milliseconds default_heartbeat_interval{1800000};  // 30m
    bool report_on_startup{true};
    std::vector<ReportTargetConfig> targets;
};

struct AppConfig {
    RunMode mode{RunMode::Server};
    std::string config_file;
    std::string node_id;
    core::LogLevel log_level{core::LogLevel::Info};
    core::LogFormat log_format{core::LogFormat::Text};
    bool show_version{false};
    std::size_t worker_threads{4};

    ServerConfig server;
    ProbeConfig probe;
    ReportConfig report;
};

// Loads config with precedence: Defaults < TOML file < Environment variables < CLI arguments.
[[nodiscard]] core::Result<AppConfig> load_config(const std::vector<std::string>& args,
                                                  const std::map<std::string, std::string>* env_override = nullptr);

// Loads config directly from a TOML string (useful for unit tests and SIGHUP reload testing).
[[nodiscard]] core::Result<AppConfig> load_config_from_toml(std::string_view toml_text);

// Validates a complete AppConfig.
[[nodiscard]] core::Result<void> validate_config(const AppConfig& cfg);

[[nodiscard]] std::string usage_text();

// Thread-safe hot-reloadable configuration snapshot store.
class ConfigStore {
public:
    explicit ConfigStore(AppConfig initial);

    [[nodiscard]] std::shared_ptr<const AppConfig> get() const;
    void update(AppConfig next);

private:
    mutable std::mutex mu_;
    std::shared_ptr<const AppConfig> current_;
};

}  // namespace ippeek::config
