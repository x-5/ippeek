#pragma once

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/net/http_client.hpp"
#include "ippeek/resolver/resolver.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace ippeek::reporter {

struct TargetStatus {
    std::string name;
    std::string redacted_url;
    std::uint64_t seq{0};
    std::string last_event;
    std::string last_ipv4;
    std::string last_ipv6;
    std::string last_success_at;
    std::string last_attempt_at;
    std::string last_error;
    std::uint64_t total_successes{0};
    std::uint64_t total_failures{0};
    int consecutive_failures{0};
    bool retry_pending{false};
};

struct TriggerTargetResult {
    std::string name;
    bool ok{false};
    int http_status{0};
    std::uint64_t seq{0};
    std::string error;
};

// Lightweight interface exposed to HTTP Router (/api/v1/status & /api/v1/report/trigger).
class IReporterControl {
public:
    virtual ~IReporterControl() = default;
    [[nodiscard]] virtual std::vector<TargetStatus> status_snapshot() const = 0;
    [[nodiscard]] virtual std::vector<TriggerTargetResult> trigger_now(std::string_view target_name = "") = 0;
};

// Active IP Reporter engine:
// - Event-driven Netlink change notification with debounce window
// - Periodic change detection + heartbeat keepalive
// - Multi-target HTTP/HTTPS JSON webhooks with Bearer, custom headers, and HMAC-SHA256 replay-proof signing
// - Exponential backoff with jitter and Latest-Wins snapshot coalescing
// - Live SIGHUP config reload preserving sequence numbers and last reported IPs
class Reporter final : public IReporterControl {
public:
    Reporter(std::shared_ptr<config::ConfigStore> config_store,
             std::shared_ptr<resolver::Resolver> resolver,
             std::shared_ptr<net::IHttpClient> http_client,
             std::shared_ptr<core::Logger> logger,
             std::shared_ptr<core::IClock> clock = core::default_clock());

    ~Reporter() override;

    Reporter(const Reporter&) = delete;
    Reporter& operator=(const Reporter&) = delete;

    [[nodiscard]] core::Result<void> start();
    void stop();

    // Called by NetlinkWatcher (or unit tests) when a link/address/route change occurs.
    void notify_network_change(std::string_view iface_name = "");

    // Called on SIGHUP to smoothly adopt updated target definitions.
    void on_config_reloaded();

    [[nodiscard]] std::vector<TargetStatus> status_snapshot() const override;
    [[nodiscard]] std::vector<TriggerTargetResult> trigger_now(std::string_view target_name = "") override;

    // Builds the canonical signed webhook payload and headers (exposed for deterministic unit testing).
    struct BuiltWebhook {
        std::string body;
        std::map<std::string, std::string> headers;
    };

    struct IpSnapshot {
        std::string ipv4;
        std::string ipv4_source;
        std::string ipv4_iface;
        std::string ipv4_probe;
        std::string ipv6;
        std::string ipv6_source;
        std::string ipv6_iface;
        std::string ipv6_probe;
        std::vector<resolver::InterfaceSummary> interfaces;
    };

    [[nodiscard]] static BuiltWebhook build_webhook_payload(const config::AppConfig& app_cfg,
                                                            const config::ReportTargetConfig& target,
                                                            std::string_view event,
                                                            std::uint64_t seq,
                                                            std::string_view hostname,
                                                            const IpSnapshot& current,
                                                            const IpSnapshot& previous,
                                                            const std::vector<std::string>& changed_families,
                                                            core::SystemTimePoint now);

private:
    struct PendingReport {
        std::string event;
        IpSnapshot snapshot;
        std::vector<std::string> changed;
    };

    struct TargetState {
        config::ReportTargetConfig cfg;
        std::uint64_t seq{0};
        bool has_reported{false};
        IpSnapshot last_reported;

        std::string last_event;
        std::string last_success_at;
        std::string last_attempt_at;
        std::string last_error;
        std::uint64_t total_successes{0};
        std::uint64_t total_failures{0};
        int consecutive_failures{0};

        core::SteadyTimePoint next_check_at{};
        core::SteadyTimePoint next_heartbeat_at{};
        core::SteadyTimePoint next_retry_at{};
        std::optional<PendingReport> pending;
    };

    void scheduler_loop();
    void sync_targets_locked(const config::AppConfig& cfg);
    core::Result<IpSnapshot> collect_snapshot(const config::ReportTargetConfig& target,
                                              bool force_refresh,
                                              std::stop_token stop);
    TriggerTargetResult deliver_report(const config::AppConfig& app_cfg,
                                       TargetState& st,
                                       const PendingReport& report,
                                       std::stop_token stop);
    core::Milliseconds compute_backoff(const config::ReportTargetConfig& target, int attempt) const;

    std::shared_ptr<config::ConfigStore> config_store_;
    std::shared_ptr<resolver::Resolver> resolver_;
    std::shared_ptr<net::IHttpClient> http_client_;
    std::shared_ptr<core::Logger> logger_;
    std::shared_ptr<core::IClock> clock_;
    std::string hostname_;

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::vector<TargetState> targets_;
    bool debounce_pending_{false};
    core::SteadyTimePoint debounce_due_{};

    std::atomic<bool> running_{false};
    bool stop_requested_{false};
    std::stop_source stop_source_;
    std::thread thread_;
};

}  // namespace ippeek::reporter
