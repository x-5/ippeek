#include "ippeek/reporter/reporter.hpp"

#include "ippeek/core/crypto.hpp"
#include "ippeek/core/json.hpp"
#include "ippeek/version.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <random>
#include <unistd.h>
#include <utility>

namespace ippeek::reporter {

namespace {

constexpr core::Milliseconds kFallbackCheckInterval{60000};
constexpr core::Milliseconds kFallbackHttpTimeout{5000};
constexpr core::Milliseconds kSchedulerPollSlice{15};
constexpr std::size_t kMaxWebhookResponseBytes = 4096;

std::string detect_hostname() {
    std::array<char, 256> buf{};
    if (::gethostname(buf.data(), buf.size() - 1) == 0) {
        buf.back() = '\0';
        std::string host(buf.data());
        if (!host.empty()) {
            return host;
        }
    }
    return "unknown";
}

core::Milliseconds effective_check_interval(const config::ReportConfig& rcfg,
                                            const config::ReportTargetConfig& target) noexcept {
    if (target.check_interval.count() > 0) {
        return target.check_interval;
    }
    if (rcfg.default_check_interval.count() > 0) {
        return rcfg.default_check_interval;
    }
    return kFallbackCheckInterval;
}

// Returns 0ms when heartbeat is disabled.
core::Milliseconds effective_heartbeat_interval(const config::ReportConfig& rcfg,
                                                const config::ReportTargetConfig& target) noexcept {
    if (target.heartbeat_explicit) {
        return target.heartbeat_interval.count() > 0 ? target.heartbeat_interval : core::Milliseconds{0};
    }
    if (target.heartbeat_interval.count() < 0) {
        return core::Milliseconds{0};
    }
    if (target.heartbeat_interval.count() > 0) {
        return target.heartbeat_interval;
    }
    if (rcfg.default_heartbeat_interval.count() > 0) {
        return rcfg.default_heartbeat_interval;
    }
    return core::Milliseconds{0};
}

bool same_ip_values(const Reporter::IpSnapshot& a, const Reporter::IpSnapshot& b) noexcept {
    return a.ipv4 == b.ipv4 && a.ipv6 == b.ipv6;
}

std::vector<std::string> compute_changed_families(const Reporter::IpSnapshot& current,
                                                  const Reporter::IpSnapshot& previous) {
    std::vector<std::string> changed;
    if (current.ipv4 != previous.ipv4) {
        changed.emplace_back("ipv4");
    }
    if (current.ipv6 != previous.ipv6) {
        changed.emplace_back("ipv6");
    }
    return changed;
}

bool contains_crlf(std::string_view sv) noexcept {
    return sv.find('\r') != std::string_view::npos || sv.find('\n') != std::string_view::npos;
}

core::JsonValue interface_summary_to_json(const resolver::InterfaceSummary& ifc) {
    auto obj = core::JsonValue::object();
    obj.set("index", static_cast<std::uint64_t>(ifc.index));
    obj.set("name", ifc.name);
    obj.set("up", ifc.up);
    obj.set("loopback", ifc.loopback);
    obj.set("is_virtual", ifc.is_virtual);
    obj.set("default_route_v4", ifc.default_route_v4);
    obj.set("default_route_v6", ifc.default_route_v6);
    if (!ifc.mac.empty()) {
        obj.set("mac", ifc.mac);
    }

    auto v4_arr = core::JsonValue::array();
    for (const auto& ip : ifc.ipv4) {
        v4_arr.push_back(ip);
    }
    obj.set("ipv4", std::move(v4_arr));

    auto v6_arr = core::JsonValue::array();
    for (const auto& ip : ifc.ipv6) {
        v6_arr.push_back(ip);
    }
    obj.set("ipv6", std::move(v6_arr));
    return obj;
}

std::string redact_error_message(std::string_view raw_msg,
                                 std::string_view raw_url,
                                 std::string_view redacted_url) {
    std::string msg = core::sanitize_log_field(raw_msg, 256);
    if (!raw_url.empty() && raw_url != redacted_url) {
        std::size_t pos = 0;
        while ((pos = msg.find(raw_url, pos)) != std::string::npos) {
            msg.replace(pos, raw_url.size(), redacted_url);
            pos += redacted_url.size();
        }
    }
    return msg;
}

}  // namespace

Reporter::Reporter(std::shared_ptr<config::ConfigStore> config_store,
                   std::shared_ptr<resolver::Resolver> resolver,
                   std::shared_ptr<net::IHttpClient> http_client,
                   std::shared_ptr<core::Logger> logger,
                   std::shared_ptr<core::IClock> clock)
    : config_store_(std::move(config_store)),
      resolver_(std::move(resolver)),
      http_client_(std::move(http_client)),
      logger_(std::move(logger)),
      clock_(clock ? std::move(clock) : core::default_clock()),
      hostname_(detect_hostname()) {}

Reporter::~Reporter() {
    stop();
}

Reporter::BuiltWebhook Reporter::build_webhook_payload(const config::AppConfig& app_cfg,
                                                       const config::ReportTargetConfig& target,
                                                       std::string_view event,
                                                       std::uint64_t seq,
                                                       std::string_view hostname,
                                                       const IpSnapshot& current,
                                                       const IpSnapshot& previous,
                                                       const std::vector<std::string>& changed_families,
                                                       core::SystemTimePoint now) {
    auto root = core::JsonValue::object();
    root.set("schema_version", "1");
    root.set("event", event);
    root.set("seq", seq);
    root.set("node_id", app_cfg.node_id.empty() ? std::string(hostname) : app_cfg.node_id);
    root.set("hostname", hostname);
    root.set("version", ippeek::kVersion);
    root.set("timestamp", core::format_rfc3339_utc(now));

    auto changed_arr = core::JsonValue::array();
    for (const auto& fam : changed_families) {
        changed_arr.push_back(fam);
    }
    root.set("changed", std::move(changed_arr));

    if (!current.ipv4.empty() || !previous.ipv4.empty()) {
        auto v4 = core::JsonValue::object();
        v4.set("ip", current.ipv4);
        if (!previous.ipv4.empty()) {
            v4.set("previous_ip", previous.ipv4);
        }
        v4.set("source", current.ipv4_source);
        v4.set("iface", current.ipv4_iface);
        if (!current.ipv4_probe.empty()) {
            v4.set("probe", current.ipv4_probe);
        }
        root.set("ipv4", std::move(v4));
    }

    if (!current.ipv6.empty() || !previous.ipv6.empty()) {
        auto v6 = core::JsonValue::object();
        v6.set("ip", current.ipv6);
        if (!previous.ipv6.empty()) {
            v6.set("previous_ip", previous.ipv6);
        }
        v6.set("source", current.ipv6_source);
        v6.set("iface", current.ipv6_iface);
        if (!current.ipv6_probe.empty()) {
            v6.set("probe", current.ipv6_probe);
        }
        root.set("ipv6", std::move(v6));
    }

    if (target.include_interfaces) {
        auto ifaces_arr = core::JsonValue::array();
        for (const auto& ifc : current.interfaces) {
            ifaces_arr.push_back(interface_summary_to_json(ifc));
        }
        root.set("interfaces", std::move(ifaces_arr));
    }

    BuiltWebhook built;
    built.body = root.dump();

    built.headers["Content-Type"] = "application/json; charset=utf-8";
    built.headers["User-Agent"] = "ippeek/" + std::string(ippeek::kVersion);
    built.headers["X-IPPeek-Event"] = std::string(event);
    built.headers["X-IPPeek-Seq"] = std::to_string(seq);

    for (const auto& [k, v] : target.headers) {
        if (!k.empty() && !contains_crlf(k) && !contains_crlf(v)) {
            built.headers[k] = v;
        }
    }

    if (!target.auth_bearer.empty()) {
        built.headers["Authorization"] = "Bearer " + target.auth_bearer;
    }

    if (!target.hmac_secret.empty()) {
        const std::string ts = std::to_string(core::to_unix_seconds(now));
        const std::string nonce = core::random_hex(16);
        std::string signing_input;
        signing_input.reserve(ts.size() + 1 + nonce.size() + 1 + built.body.size());
        signing_input.append(ts);
        signing_input.push_back('.');
        signing_input.append(nonce);
        signing_input.push_back('.');
        signing_input.append(built.body);

        const std::string sig = "sha256=" + core::to_hex_lower(core::hmac_sha256(target.hmac_secret, signing_input));
        built.headers["X-IPPeek-Timestamp"] = ts;
        built.headers["X-IPPeek-Nonce"] = nonce;
        built.headers["X-IPPeek-Signature"] = sig;
    }

    return built;
}

core::Result<void> Reporter::start() {
    if (!config_store_ || !resolver_ || !http_client_) {
        return core::Result<void>::fail(core::ErrorCode::InternalError, "reporter missing required dependencies");
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        if (running_.load(std::memory_order_acquire)) {
            return core::Result<void>::ok();
        }
        stop_requested_ = false;
        stop_source_ = std::stop_source{};
        debounce_pending_ = false;
        debounce_due_ = core::SteadyTimePoint{};

        const auto cfg = config_store_->get();
        sync_targets_locked(*cfg);
        running_.store(true, std::memory_order_release);
    }

    thread_ = std::thread([this]() { scheduler_loop(); });
    return core::Result<void>::ok();
}

void Reporter::stop() {
    std::thread to_join;
    {
        std::lock_guard<std::mutex> lock(mu_);
        stop_requested_ = true;
        stop_source_.request_stop();
        if (thread_.joinable()) {
            to_join = std::move(thread_);
        }
    }
    cv_.notify_all();
    if (to_join.joinable()) {
        to_join.join();
    }
    running_.store(false, std::memory_order_release);
}

void Reporter::notify_network_change(std::string_view iface_name) {
    if (!config_store_) {
        return;
    }
    const auto cfg = config_store_->get();
    const auto debounce = cfg->report.debounce.count() >= 0 ? cfg->report.debounce : core::Milliseconds{0};

    {
        std::lock_guard<std::mutex> lock(mu_);
        debounce_pending_ = true;
        debounce_due_ = clock_->steady_now() + debounce;
    }
    cv_.notify_all();

    if (logger_) {
        logger_->debug("reporter_network_change_queued",
                       {{"iface", core::sanitize_log_field(iface_name)},
                        {"debounce_ms", std::to_string(debounce.count())}});
    }
}

void Reporter::on_config_reloaded() {
    if (!config_store_) {
        return;
    }
    const auto cfg = config_store_->get();
    {
        std::lock_guard<std::mutex> lock(mu_);
        sync_targets_locked(*cfg);
    }
    cv_.notify_all();

    if (logger_) {
        logger_->info("reporter_config_reloaded",
                      {{"targets", std::to_string(cfg->report.targets.size())}});
    }
}

std::vector<TargetStatus> Reporter::status_snapshot() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<TargetStatus> out;
    out.reserve(targets_.size());
    for (const auto& st : targets_) {
        TargetStatus ts;
        ts.name = st.cfg.name;
        ts.redacted_url = core::redact_url(st.cfg.url);
        ts.seq = st.seq;
        ts.last_event = st.last_event;
        ts.last_ipv4 = st.last_reported.ipv4;
        ts.last_ipv6 = st.last_reported.ipv6;
        ts.last_success_at = st.last_success_at;
        ts.last_attempt_at = st.last_attempt_at;
        ts.last_error = st.last_error;
        ts.total_successes = st.total_successes;
        ts.total_failures = st.total_failures;
        ts.consecutive_failures = st.consecutive_failures;
        ts.retry_pending = st.pending.has_value();
        out.push_back(std::move(ts));
    }
    return out;
}

std::vector<TriggerTargetResult> Reporter::trigger_now(std::string_view target_name) {
    std::vector<TriggerTargetResult> results;
    if (!config_store_ || !resolver_ || !http_client_) {
        return results;
    }

    const auto cfg = config_store_->get();
    std::vector<TargetState> selected;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (targets_.empty() && !cfg->report.targets.empty()) {
            sync_targets_locked(*cfg);
        }
        for (const auto& st : targets_) {
            if (target_name.empty() || st.cfg.name == target_name) {
                selected.push_back(st);
            }
        }
    }

    const auto stop = stop_source_.get_token();
    for (auto& local_st : selected) {
        auto snap_res = collect_snapshot(local_st.cfg, /*force_refresh=*/true, stop);
        if (!snap_res.has_value()) {
            TriggerTargetResult fail_res;
            fail_res.name = local_st.cfg.name;
            fail_res.ok = false;
            fail_res.http_status = 0;
            fail_res.seq = local_st.seq;
            fail_res.error = snap_res.error().message;

            const std::string attempt_ts = core::format_rfc3339_utc(clock_->system_now());
            {
                std::lock_guard<std::mutex> lock(mu_);
                for (auto& st : targets_) {
                    if (st.cfg.name == local_st.cfg.name) {
                        st.last_attempt_at = attempt_ts;
                        st.last_error = fail_res.error;
                        st.total_failures += 1;
                        st.consecutive_failures += 1;
                        break;
                    }
                }
            }
            if (logger_) {
                logger_->warn("reporter_manual_collect_failed",
                              {{"target", core::sanitize_log_field(local_st.cfg.name)},
                               {"url", core::redact_url(local_st.cfg.url)},
                               {"error", core::sanitize_log_field(fail_res.error)}});
            }
            results.push_back(std::move(fail_res));
            continue;
        }

        PendingReport report;
        report.event = "manual";
        report.snapshot = std::move(snap_res.value());
        report.changed = compute_changed_families(report.snapshot, local_st.last_reported);

        auto deliver_res = deliver_report(*cfg, local_st, report, stop);
        const auto now_steady = clock_->steady_now();
        const auto hb_iv = effective_heartbeat_interval(cfg->report, local_st.cfg);

        {
            std::lock_guard<std::mutex> lock(mu_);
            for (auto& st : targets_) {
                if (st.cfg.name != local_st.cfg.name) {
                    continue;
                }
                st.seq = std::max(st.seq, local_st.seq);
                st.last_attempt_at = local_st.last_attempt_at;
                if (deliver_res.ok) {
                    st.has_reported = true;
                    st.last_reported = report.snapshot;
                    st.last_event = report.event;
                    st.last_success_at = local_st.last_success_at;
                    st.last_error.clear();
                    st.total_successes += 1;
                    st.consecutive_failures = 0;
                    if (st.pending.has_value() && same_ip_values(st.pending->snapshot, report.snapshot)) {
                        st.pending.reset();
                    }
                    if (hb_iv.count() > 0) {
                        st.next_heartbeat_at = now_steady + hb_iv;
                    }
                } else {
                    st.total_failures += 1;
                    st.consecutive_failures += 1;
                    st.last_error = deliver_res.error;
                }
                break;
            }
        }
        results.push_back(std::move(deliver_res));
    }

    return results;
}

void Reporter::sync_targets_locked(const config::AppConfig& cfg) {
    const auto now = clock_->steady_now();

    std::map<std::string, TargetState> existing;
    for (auto& old_st : targets_) {
        existing.emplace(old_st.cfg.name, std::move(old_st));
    }

    std::vector<TargetState> next_targets;
    next_targets.reserve(cfg.report.targets.size());

    for (const auto& tcfg : cfg.report.targets) {
        const auto check_iv = effective_check_interval(cfg.report, tcfg);
        const auto hb_iv = effective_heartbeat_interval(cfg.report, tcfg);

        auto it = existing.find(tcfg.name);
        if (it != existing.end()) {
            TargetState st = std::move(it->second);
            const bool had_hb = (st.next_heartbeat_at != core::SteadyTimePoint{});
            st.cfg = tcfg;
            if (st.next_check_at > now + check_iv) {
                st.next_check_at = now + check_iv;
            }

            if (hb_iv.count() <= 0) {
                st.next_heartbeat_at = core::SteadyTimePoint{};
            } else if (!had_hb) {
                st.next_heartbeat_at = now + hb_iv;
            } else if (st.next_heartbeat_at > now + hb_iv) {
                st.next_heartbeat_at = now + hb_iv;
            }
            next_targets.push_back(std::move(st));
        } else {
            TargetState st;
            st.cfg = tcfg;
            st.next_check_at = cfg.report.report_on_startup ? now : (now + check_iv);
            st.next_heartbeat_at = (hb_iv.count() > 0) ? (now + hb_iv) : core::SteadyTimePoint{};
            next_targets.push_back(std::move(st));
        }
    }

    targets_ = std::move(next_targets);
}

core::Result<Reporter::IpSnapshot> Reporter::collect_snapshot(const config::ReportTargetConfig& target,
                                                              bool force_refresh,
                                                              std::stop_token stop) {
    if (!resolver_) {
        return core::Result<IpSnapshot>::fail(core::ErrorCode::InternalError, "resolver not available");
    }

    resolver::ResolveOptions opts;
    opts.version = target.ip_version.empty() ? "all" : target.ip_version;
    opts.iface = target.iface;
    opts.refresh = force_refresh;

    resolver::SourceMode src_mode = resolver::SourceMode::Auto;
    if (!target.source.empty()) {
        if (!resolver::parse_source_mode(target.source, src_mode)) {
            src_mode = resolver::SourceMode::Auto;
        }
    }
    opts.source = src_mode;

    auto res = resolver_->resolve(opts, stop);
    if (!res.has_value()) {
        return core::Result<IpSnapshot>::fail(res.error());
    }

    IpSnapshot snap;
    const auto& out = res.value();

    if (out.ipv4.has_value() && out.ipv4->has_ip()) {
        snap.ipv4 = out.ipv4->ip;
        snap.ipv4_source = out.ipv4->source;
        snap.ipv4_iface = out.ipv4->iface;
        snap.ipv4_probe = out.ipv4->probe;
    }
    if (out.ipv6.has_value() && out.ipv6->has_ip()) {
        snap.ipv6 = out.ipv6->ip;
        snap.ipv6_source = out.ipv6->source;
        snap.ipv6_iface = out.ipv6->iface;
        snap.ipv6_probe = out.ipv6->probe;
    }

    if (snap.ipv4.empty() && snap.ipv6.empty()) {
        std::string err_msg;
        if (out.ipv4.has_value() && !out.ipv4->error.empty()) {
            err_msg += "ipv4: " + out.ipv4->error;
        }
        if (out.ipv6.has_value() && !out.ipv6->error.empty()) {
            if (!err_msg.empty()) {
                err_msg += "; ";
            }
            err_msg += "ipv6: " + out.ipv6->error;
        }
        if (err_msg.empty()) {
            err_msg = "no IP address available for target";
        }
        return core::Result<IpSnapshot>::fail(core::ErrorCode::NoAddressAvailable, std::move(err_msg));
    }

    if (target.include_interfaces) {
        if (!out.interfaces.empty()) {
            snap.interfaces = out.interfaces;
        } else {
            auto ifaces_res = resolver_->list_interfaces(/*include_loopback=*/false);
            if (ifaces_res.has_value()) {
                snap.interfaces = std::move(ifaces_res.value());
            } else if (logger_) {
                logger_->warn("reporter_list_interfaces_failed",
                              {{"target", core::sanitize_log_field(target.name)},
                               {"error", core::sanitize_log_field(ifaces_res.error().message)}});
            }
        }
    }

    return core::Result<IpSnapshot>::ok(std::move(snap));
}

TriggerTargetResult Reporter::deliver_report(const config::AppConfig& app_cfg,
                                             TargetState& st,
                                             const PendingReport& report,
                                             std::stop_token stop) {
    TriggerTargetResult result;
    result.name = st.cfg.name;

    const auto now_sys = clock_->system_now();
    st.seq += 1;
    st.last_attempt_at = core::format_rfc3339_utc(now_sys);
    result.seq = st.seq;

    const auto built = build_webhook_payload(app_cfg,
                                             st.cfg,
                                             report.event,
                                             st.seq,
                                             hostname_,
                                             report.snapshot,
                                             st.last_reported,
                                             report.changed,
                                             now_sys);

    net::HttpClientRequest req;
    req.method = st.cfg.method.empty() ? "POST" : st.cfg.method;
    req.url = st.cfg.url;
    req.headers = built.headers;
    req.body = built.body;
    req.force_family = net::IpFamily::None;
    req.bind.iface_name = st.cfg.egress_iface;
    req.timeout = st.cfg.timeout.count() > 0 ? st.cfg.timeout : kFallbackHttpTimeout;
    req.max_response_bytes = kMaxWebhookResponseBytes;
    req.reject_redirects = true;
    req.tls_verify = st.cfg.tls_verify;
    req.ca_file = st.cfg.ca_file;

    const std::string safe_url = core::redact_url(st.cfg.url);
    auto http_res = http_client_->send(req, stop);

    if (!http_res.has_value()) {
        result.ok = false;
        result.http_status = 0;
        result.error = redact_error_message(http_res.error().message, st.cfg.url, safe_url);
        st.last_error = result.error;
        if (logger_) {
            logger_->warn("report_delivery_failed",
                          {{"target", core::sanitize_log_field(st.cfg.name)},
                           {"event", core::sanitize_log_field(report.event)},
                           {"seq", std::to_string(st.seq)},
                           {"url", safe_url},
                           {"error", result.error}});
        }
        return result;
    }

    const int status = http_res.value().status_code;
    result.http_status = status;

    if (status >= 200 && status < 300) {
        result.ok = true;
        st.has_reported = true;
        st.last_reported = report.snapshot;
        st.last_event = report.event;
        st.last_success_at = core::format_rfc3339_utc(clock_->system_now());
        st.last_error.clear();
        if (logger_) {
            logger_->info("report_delivered",
                          {{"target", core::sanitize_log_field(st.cfg.name)},
                           {"event", core::sanitize_log_field(report.event)},
                           {"seq", std::to_string(st.seq)},
                           {"status", std::to_string(status)},
                           {"url", safe_url},
                           {"ipv4", report.snapshot.ipv4},
                           {"ipv6", report.snapshot.ipv6}});
        }
        return result;
    }

    result.ok = false;
    result.error = "HTTP status " + std::to_string(status);
    st.last_error = result.error;
    if (logger_) {
        logger_->warn("report_delivery_http_error",
                      {{"target", core::sanitize_log_field(st.cfg.name)},
                       {"event", core::sanitize_log_field(report.event)},
                       {"seq", std::to_string(st.seq)},
                       {"status", std::to_string(status)},
                       {"url", safe_url}});
    }
    return result;
}

core::Milliseconds Reporter::compute_backoff(const config::ReportTargetConfig& target, int attempt) const {
    const std::int64_t base_ms = std::max<std::int64_t>(1, target.retry_base_delay.count());
    const std::int64_t max_ms = std::max<std::int64_t>(base_ms, target.retry_max_delay.count());
    const int exp = std::clamp(attempt - 1, 0, 30);

    std::int64_t delay_ms = base_ms;
    for (int i = 0; i < exp; ++i) {
        if (delay_ms >= max_ms / 2) {
            delay_ms = max_ms;
            break;
        }
        delay_ms *= 2;
    }
    delay_ms = std::min(delay_ms, max_ms);

    // Apply bounded jitter in [0.80, 1.00] to avoid thundering herds while keeping upper bound deterministic.
    thread_local std::mt19937_64 rng{std::random_device{}()};
    std::uniform_real_distribution<double> dist(0.80, 1.00);
    const auto jittered = static_cast<std::int64_t>(static_cast<double>(delay_ms) * dist(rng));
    return core::Milliseconds{std::max<std::int64_t>(1, jittered)};
}

void Reporter::scheduler_loop() {
    struct DueCheck {
        config::ReportTargetConfig cfg;
        bool heartbeat_triggered{false};
    };

    struct DueDelivery {
        TargetState state_copy;
        PendingReport report;
    };

    while (true) {
        std::shared_ptr<const config::AppConfig> cfg;
        bool debounce_triggered = false;
        std::vector<DueCheck> due_checks;

        {
            std::unique_lock<std::mutex> lock(mu_);
            if (stop_requested_ || stop_source_.stop_requested()) {
                break;
            }

            cfg = config_store_->get();
            const auto now = clock_->steady_now();

            if (debounce_pending_ && now >= debounce_due_) {
                debounce_pending_ = false;
                debounce_triggered = true;
            }

            for (auto& st : targets_) {
                const auto check_iv = effective_check_interval(cfg->report, st.cfg);
                const auto hb_iv = effective_heartbeat_interval(cfg->report, st.cfg);
                const bool check_due = (now >= st.next_check_at);
                const bool hb_due = (hb_iv.count() > 0 && st.has_reported &&
                                     st.next_heartbeat_at != core::SteadyTimePoint{} &&
                                     now >= st.next_heartbeat_at);
                if (debounce_triggered || check_due || hb_due) {
                    due_checks.push_back(DueCheck{st.cfg, hb_due});
                    st.next_check_at = now + check_iv;
                }
            }
        }

        const auto stop = stop_source_.get_token();
        bool did_work = false;

        // 1. Collect snapshots outside the lock.
        if (!due_checks.empty()) {
            did_work = true;
            for (const auto& item : due_checks) {
                if (stop.stop_requested()) {
                    return;
                }
                auto snap_res = collect_snapshot(item.cfg, /*force_refresh=*/debounce_triggered, stop);
                if (stop.stop_requested()) {
                    return;
                }

                const auto now = clock_->steady_now();
                std::lock_guard<std::mutex> lock(mu_);
                const auto latest_cfg = config_store_->get();

                for (auto& st : targets_) {
                    if (st.cfg.name != item.cfg.name) {
                        continue;
                    }

                    const auto check_iv = effective_check_interval(latest_cfg->report, st.cfg);
                    const auto hb_iv = effective_heartbeat_interval(latest_cfg->report, st.cfg);

                    if (!snap_res.has_value()) {
                        st.last_error = snap_res.error().message;
                        if (item.heartbeat_triggered && hb_iv.count() > 0) {
                            st.next_heartbeat_at = now + std::min(check_iv, hb_iv);
                        }
                        if (logger_) {
                            logger_->warn("reporter_collect_failed",
                                          {{"target", core::sanitize_log_field(st.cfg.name)},
                                           {"url", core::redact_url(st.cfg.url)},
                                           {"error", core::sanitize_log_field(st.last_error)}});
                        }
                        break;
                    }

                    const auto& current = snap_res.value();
                    auto changed = compute_changed_families(current, st.last_reported);

                    if (!st.has_reported) {
                        if (!st.pending.has_value() || !same_ip_values(st.pending->snapshot, current)) {
                            st.pending = PendingReport{"startup", current, std::move(changed)};
                            st.next_retry_at = now;
                        }
                    } else if (!changed.empty()) {
                        if (!st.pending.has_value() || !same_ip_values(st.pending->snapshot, current)) {
                            // Latest-Wins coalescing: discard stale pending snapshot and send latest immediately.
                            st.pending = PendingReport{"change", current, std::move(changed)};
                            st.next_retry_at = now;
                        }
                    } else {
                        // Current IP matches last_reported; drop any obsolete pending change report.
                        if (st.pending.has_value() && st.pending->event == "change") {
                            st.pending.reset();
                        }
                        const bool hb_due = (hb_iv.count() > 0 &&
                                             st.next_heartbeat_at != core::SteadyTimePoint{} &&
                                             now >= st.next_heartbeat_at);
                        if (hb_due && !st.pending.has_value()) {
                            st.pending = PendingReport{"heartbeat", current, {}};
                            st.next_retry_at = now;
                            st.next_heartbeat_at = now + hb_iv;
                        }
                    }
                    break;
                }
            }
        }

        // 2. Deliver due pending reports outside the lock.
        std::vector<DueDelivery> due_deliveries;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stop_requested_ || stop_source_.stop_requested()) {
                break;
            }
            cfg = config_store_->get();
            const auto now = clock_->steady_now();
            for (const auto& st : targets_) {
                if (st.pending.has_value() && now >= st.next_retry_at) {
                    due_deliveries.push_back(DueDelivery{st, *st.pending});
                }
            }
        }

        if (!due_deliveries.empty()) {
            did_work = true;
            for (auto& item : due_deliveries) {
                if (stop.stop_requested()) {
                    return;
                }

                const auto res = deliver_report(*cfg, item.state_copy, item.report, stop);
                if (stop.stop_requested()) {
                    return;
                }

                const auto now = clock_->steady_now();
                std::lock_guard<std::mutex> lock(mu_);
                const auto latest_cfg = config_store_->get();

                for (auto& st : targets_) {
                    if (st.cfg.name != item.state_copy.cfg.name) {
                        continue;
                    }

                    st.seq = std::max(st.seq, item.state_copy.seq);
                    st.last_attempt_at = item.state_copy.last_attempt_at;

                    const auto hb_iv = effective_heartbeat_interval(latest_cfg->report, st.cfg);
                    if (res.ok) {
                        st.has_reported = true;
                        st.last_reported = item.report.snapshot;
                        st.last_event = item.report.event;
                        st.last_success_at = item.state_copy.last_success_at;
                        st.last_error.clear();
                        st.total_successes += 1;
                        st.consecutive_failures = 0;

                        if (st.pending.has_value() &&
                            st.pending->event == item.report.event &&
                            same_ip_values(st.pending->snapshot, item.report.snapshot)) {
                            st.pending.reset();
                        }
                        if (hb_iv.count() > 0) {
                            st.next_heartbeat_at = now + hb_iv;
                        }
                    } else {
                        st.total_failures += 1;
                        st.consecutive_failures += 1;
                        st.last_error = res.error;

                        const bool non_retryable_4xx = (res.http_status >= 400 && res.http_status < 500 &&
                                                        res.http_status != 408 && res.http_status != 429);
                        const bool retries_exhausted = (st.consecutive_failures > st.cfg.max_retries);

                        if (non_retryable_4xx || retries_exhausted) {
                            st.pending.reset();
                            if (logger_) {
                                logger_->warn("report_retry_abandoned",
                                              {{"target", core::sanitize_log_field(st.cfg.name)},
                                               {"url", core::redact_url(st.cfg.url)},
                                               {"reason", non_retryable_4xx ? "non_retryable_4xx" : "max_retries_exceeded"},
                                               {"consecutive_failures", std::to_string(st.consecutive_failures)}});
                            }
                        } else {
                            const auto delay = compute_backoff(st.cfg, st.consecutive_failures);
                            st.next_retry_at = now + delay;
                            if (logger_) {
                                logger_->debug("report_retry_scheduled",
                                               {{"target", core::sanitize_log_field(st.cfg.name)},
                                                {"url", core::redact_url(st.cfg.url)},
                                                {"delay_ms", std::to_string(delay.count())},
                                                {"consecutive_failures", std::to_string(st.consecutive_failures)}});
                            }
                        }
                    }
                    break;
                }
            }
        }

        if (did_work) {
            continue;
        }

        // 3. Wait until next deadline (capped to kSchedulerPollSlice so FakeClock advances wake promptly).
        std::unique_lock<std::mutex> lock(mu_);
        if (stop_requested_ || stop_source_.stop_requested()) {
            break;
        }

        const auto latest_cfg = config_store_->get();
        const auto now = clock_->steady_now();
        core::Milliseconds wait_ms = kSchedulerPollSlice;

        auto consider_deadline = [&](core::SteadyTimePoint tp) {
            if (tp <= now) {
                wait_ms = core::Milliseconds{0};
                return;
            }
            const auto rem = std::chrono::duration_cast<core::Milliseconds>(tp - now);
            if (rem < wait_ms) {
                wait_ms = std::max(core::Milliseconds{1}, rem);
            }
        };

        if (debounce_pending_) {
            consider_deadline(debounce_due_);
        }
        for (const auto& st : targets_) {
            consider_deadline(st.next_check_at);
            const auto hb_iv = effective_heartbeat_interval(latest_cfg->report, st.cfg);
            if (hb_iv.count() > 0 && st.has_reported && st.next_heartbeat_at != core::SteadyTimePoint{}) {
                consider_deadline(st.next_heartbeat_at);
            }
            if (st.pending.has_value()) {
                consider_deadline(st.next_retry_at);
            }
        }

        if (wait_ms.count() > 0) {
            cv_.wait_for(lock, wait_ms);
        }
    }
}

}  // namespace ippeek::reporter
