#include "ippeek/config/config.hpp"

#include "ippeek/core/toml.hpp"
#include "ippeek/net/ip_addr.hpp"
#include "ippeek/version.hpp"

#include <cmath>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ippeek::config {

namespace {

constexpr std::size_t kMaxConfigFileBytes = 4u * 1024u * 1024u;

std::string_view trim_ascii(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::vector<std::string> split_csv(std::string_view raw) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= raw.size()) {
        std::size_t comma = raw.find(',', start);
        if (comma == std::string_view::npos) {
            comma = raw.size();
        }
        const std::string_view part = trim_ascii(raw.substr(start, comma - start));
        if (!part.empty()) {
            out.emplace_back(part);
        }
        if (comma == raw.size()) {
            break;
        }
        start = comma + 1;
    }
    return out;
}

bool parse_bool_string(std::string_view s, bool& out) noexcept {
    const std::string_view t = trim_ascii(s);
    if (t == "1" || t == "t" || t == "T" || t == "true" || t == "TRUE" || t == "True") {
        out = true;
        return true;
    }
    if (t == "0" || t == "f" || t == "F" || t == "false" || t == "FALSE" || t == "False") {
        out = false;
        return true;
    }
    return false;
}

bool is_valid_http_url(std::string_view url) noexcept {
    std::string_view rest;
    if (url.starts_with("http://")) {
        rest = url.substr(7);
    } else if (url.starts_with("https://")) {
        rest = url.substr(8);
    } else {
        return false;
    }
    if (rest.empty()) {
        return false;
    }
    // Host segment (before '/', '?', '#') must be non-empty.
    const std::size_t delim = rest.find_first_of("/?#");
    const std::string_view authority = (delim == std::string_view::npos) ? rest : rest.substr(0, delim);
    if (authority.empty()) {
        return false;
    }
    for (char c : url) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc <= 0x20u || uc == 0x7Fu) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> lookup_env(const std::map<std::string, std::string>* env_override,
                                      const char* key) {
    if (env_override != nullptr) {
        const auto it = env_override->find(key);
        if (it == env_override->end()) {
            return std::nullopt;
        }
        return it->second;
    }
    const char* v = std::getenv(key);
    if (v == nullptr) {
        return std::nullopt;
    }
    return std::string(v);
}

core::Result<std::string> read_file_bounded(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return core::Result<std::string>::fail(core::ErrorCode::IoError,
                                               "failed to open config file: " + path);
    }
    const std::streampos size_pos = ifs.tellg();
    if (size_pos < 0) {
        return core::Result<std::string>::fail(core::ErrorCode::IoError,
                                               "failed to determine config file size: " + path);
    }
    const auto file_size = static_cast<std::size_t>(size_pos);
    if (file_size > kMaxConfigFileBytes) {
        return core::Result<std::string>::fail(core::ErrorCode::InvalidConfig,
                                               "config file exceeds maximum allowed size (4 MiB)");
    }
    ifs.seekg(0, std::ios::beg);
    std::string content(file_size, '\0');
    if (file_size > 0 && !ifs.read(content.data(), static_cast<std::streamsize>(file_size))) {
        return core::Result<std::string>::fail(core::ErrorCode::IoError,
                                               "failed to read config file: " + path);
    }
    return core::Result<std::string>::ok(std::move(content));
}

struct LoadState {
    bool mode_explicit{false};
    bool total_budget_explicit{false};
    bool report_enabled_explicit{false};
};

core::Result<core::Milliseconds> toml_to_duration(const core::TomlValue& v, std::string_view key) {
    if (!v.is_string()) {
        return core::Result<core::Milliseconds>::fail(
            core::ErrorCode::InvalidConfig,
            "expected duration string for '" + std::string(key) + "'");
    }
    auto d = core::parse_duration(v.as_string());
    if (!d) {
        return core::Result<core::Milliseconds>::fail(
            core::ErrorCode::InvalidConfig,
            "invalid duration for '" + std::string(key) + "': " + d.error().message);
    }
    return d;
}

core::Result<std::vector<std::string>> toml_to_string_list(const core::TomlValue& v,
                                                           std::string_view key) {
    if (!v.is_array()) {
        return core::Result<std::vector<std::string>>::fail(
            core::ErrorCode::InvalidConfig,
            "expected string array for '" + std::string(key) + "'");
    }
    std::vector<std::string> out;
    out.reserve(v.as_array().size());
    for (const auto& elem : v.as_array()) {
        if (!elem.is_string()) {
            return core::Result<std::vector<std::string>>::fail(
                core::ErrorCode::InvalidConfig,
                "expected string element in array '" + std::string(key) + "'");
        }
        const std::string_view trimmed = trim_ascii(elem.as_string());
        if (!trimmed.empty()) {
            out.emplace_back(trimmed);
        }
    }
    return core::Result<std::vector<std::string>>::ok(std::move(out));
}

core::Result<std::size_t> toml_to_size_t(const core::TomlValue& v, std::string_view key) {
    if (!v.is_int() || v.as_int() < 0) {
        return core::Result<std::size_t>::fail(
            core::ErrorCode::InvalidConfig,
            "expected non-negative integer for '" + std::string(key) + "'");
    }
    return core::Result<std::size_t>::ok(static_cast<std::size_t>(v.as_int()));
}

core::Result<int> toml_to_int(const core::TomlValue& v, std::string_view key) {
    if (!v.is_int() || v.as_int() < std::numeric_limits<int>::min() ||
        v.as_int() > std::numeric_limits<int>::max()) {
        return core::Result<int>::fail(core::ErrorCode::InvalidConfig,
                                       "expected 32-bit integer for '" + std::string(key) + "'");
    }
    return core::Result<int>::ok(static_cast<int>(v.as_int()));
}

core::Result<void> apply_server_table(const core::TomlTable& tbl, ServerConfig& s) {
    for (const auto& [k, v] : tbl) {
        if (k == "listen") {
            if (!v.is_string()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.listen must be a string");
            }
            s.listen = std::string(trim_ascii(v.as_string()));
        } else if (k == "tokens") {
            auto list = toml_to_string_list(v, "server.tokens");
            if (!list) {
                return core::Result<void>::fail(list.error());
            }
            s.tokens = std::move(list.value());
        } else if (k == "token") {
            if (!v.is_string()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.token must be a string");
            }
            s.tokens = split_csv(v.as_string());
        } else if (k == "stealth_mode" || k == "stealth") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.stealth_mode must be a bool");
            }
            s.stealth_mode = v.as_bool();
        } else if (k == "enable_legacy_route" || k == "legacy_route") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.enable_legacy_route must be a bool");
            }
            s.enable_legacy_route = v.as_bool();
        } else if (k == "allow_query_token") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.allow_query_token must be a bool");
            }
            s.allow_query_token = v.as_bool();
        } else if (k == "public_health") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.public_health must be a bool");
            }
            s.public_health = v.as_bool();
        } else if (k == "trust_proxy") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.trust_proxy must be a bool");
            }
            s.trust_proxy = v.as_bool();
        } else if (k == "trusted_proxies") {
            auto list = toml_to_string_list(v, "server.trusted_proxies");
            if (!list) {
                return core::Result<void>::fail(list.error());
            }
            s.trusted_proxies = std::move(list.value());
        } else if (k == "quiet_drops") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.quiet_drops must be a bool");
            }
            s.quiet_drops = v.as_bool();
        } else if (k == "read_header_timeout") {
            auto d = toml_to_duration(v, "server.read_header_timeout");
            if (!d) return core::Result<void>::fail(d.error());
            s.read_header_timeout = d.value();
        } else if (k == "request_timeout") {
            auto d = toml_to_duration(v, "server.request_timeout");
            if (!d) return core::Result<void>::fail(d.error());
            s.request_timeout = d.value();
        } else if (k == "idle_timeout") {
            auto d = toml_to_duration(v, "server.idle_timeout");
            if (!d) return core::Result<void>::fail(d.error());
            s.idle_timeout = d.value();
        } else if (k == "shutdown_timeout") {
            auto d = toml_to_duration(v, "server.shutdown_timeout");
            if (!d) return core::Result<void>::fail(d.error());
            s.shutdown_timeout = d.value();
        } else if (k == "max_concurrent_conns") {
            auto n = toml_to_size_t(v, "server.max_concurrent_conns");
            if (!n) return core::Result<void>::fail(n.error());
            s.max_concurrent_conns = n.value();
        } else if (k == "max_conns_per_ip") {
            auto n = toml_to_size_t(v, "server.max_conns_per_ip");
            if (!n) return core::Result<void>::fail(n.error());
            s.max_conns_per_ip = n.value();
        } else if (k == "qps_per_ip") {
            if (!v.is_double() && !v.is_int()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.qps_per_ip must be a number");
            }
            s.qps_per_ip = v.as_double();
        } else if (k == "qps_burst") {
            auto n = toml_to_int(v, "server.qps_burst");
            if (!n) return core::Result<void>::fail(n.error());
            s.qps_burst = n.value();
        } else if (k == "drop_on_rate_limit") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.drop_on_rate_limit must be a bool");
            }
            s.drop_on_rate_limit = v.as_bool();
        } else if (k == "refresh_cooldown") {
            auto d = toml_to_duration(v, "server.refresh_cooldown");
            if (!d) return core::Result<void>::fail(d.error());
            s.refresh_cooldown = d.value();
        } else {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "unknown key in [server]: " + k);
        }
    }
    return core::Result<void>::ok();
}

core::Result<void> apply_probe_table(const core::TomlTable& tbl, ProbeConfig& p, LoadState& st) {
    for (const auto& [k, v] : tbl) {
        if (k == "cache_ttl") {
            auto d = toml_to_duration(v, "probe.cache_ttl");
            if (!d) return core::Result<void>::fail(d.error());
            p.cache_ttl = d.value();
        } else if (k == "timeout") {
            auto d = toml_to_duration(v, "probe.timeout");
            if (!d) return core::Result<void>::fail(d.error());
            p.timeout = d.value();
        } else if (k == "total_budget") {
            auto d = toml_to_duration(v, "probe.total_budget");
            if (!d) return core::Result<void>::fail(d.error());
            p.total_budget = d.value();
            st.total_budget_explicit = true;
        } else if (k == "max_cache_entries") {
            auto n = toml_to_size_t(v, "probe.max_cache_entries");
            if (!n) return core::Result<void>::fail(n.error());
            p.max_cache_entries = n.value();
        } else if (k == "v4_probes") {
            auto list = toml_to_string_list(v, "probe.v4_probes");
            if (!list) return core::Result<void>::fail(list.error());
            p.v4_probes = std::move(list.value());
        } else if (k == "v6_probes") {
            auto list = toml_to_string_list(v, "probe.v6_probes");
            if (!list) return core::Result<void>::fail(list.error());
            p.v6_probes = std::move(list.value());
        } else {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "unknown key in [probe]: " + k);
        }
    }
    return core::Result<void>::ok();
}

core::Result<ReportTargetConfig> parse_report_target(const core::TomlTable& tbl) {
    ReportTargetConfig t;
    for (const auto& [k, v] : tbl) {
        if (k == "name") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(core::ErrorCode::InvalidConfig,
                                                              "report.targets.name must be string");
            }
            t.name = std::string(trim_ascii(v.as_string()));
        } else if (k == "url") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(core::ErrorCode::InvalidConfig,
                                                              "report.targets.url must be string");
            }
            t.url = std::string(trim_ascii(v.as_string()));
        } else if (k == "method") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.method must be string");
            }
            t.method = std::string(trim_ascii(v.as_string()));
        } else if (k == "iface") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.iface must be string");
            }
            t.iface = std::string(trim_ascii(v.as_string()));
        } else if (k == "egress_iface") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.egress_iface must be string");
            }
            t.egress_iface = std::string(trim_ascii(v.as_string()));
        } else if (k == "ip_version") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.ip_version must be string");
            }
            t.ip_version = std::string(trim_ascii(v.as_string()));
        } else if (k == "source") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.source must be string");
            }
            t.source = std::string(trim_ascii(v.as_string()));
        } else if (k == "include_interfaces") {
            if (!v.is_bool()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig,
                    "report.targets.include_interfaces must be bool");
            }
            t.include_interfaces = v.as_bool();
        } else if (k == "auth_bearer") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.auth_bearer must be string");
            }
            t.auth_bearer = v.as_string();
        } else if (k == "hmac_secret") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.hmac_secret must be string");
            }
            t.hmac_secret = v.as_string();
        } else if (k == "headers") {
            if (!v.is_table()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.headers must be a table");
            }
            for (const auto& [hk, hv] : v.as_table()) {
                if (!hv.is_string()) {
                    return core::Result<ReportTargetConfig>::fail(
                        core::ErrorCode::InvalidConfig,
                        "report.targets.headers." + hk + " must be string");
                }
                t.headers[hk] = hv.as_string();
            }
        } else if (k == "check_interval") {
            auto d = toml_to_duration(v, "report.targets.check_interval");
            if (!d) return core::Result<ReportTargetConfig>::fail(d.error());
            t.check_interval = d.value();
        } else if (k == "heartbeat_interval") {
            t.heartbeat_explicit = true;
            if (v.is_int() && v.as_int() == -1) {
                t.heartbeat_interval = core::Milliseconds{-1};
            } else if (v.is_string() && trim_ascii(v.as_string()) == "-1") {
                t.heartbeat_interval = core::Milliseconds{-1};
            } else {
                auto d = toml_to_duration(v, "report.targets.heartbeat_interval");
                if (!d) return core::Result<ReportTargetConfig>::fail(d.error());
                t.heartbeat_interval = d.value();
            }
        } else if (k == "timeout") {
            auto d = toml_to_duration(v, "report.targets.timeout");
            if (!d) return core::Result<ReportTargetConfig>::fail(d.error());
            t.timeout = d.value();
        } else if (k == "max_retries") {
            auto n = toml_to_int(v, "report.targets.max_retries");
            if (!n) return core::Result<ReportTargetConfig>::fail(n.error());
            t.max_retries = n.value();
        } else if (k == "retry_base_delay") {
            auto d = toml_to_duration(v, "report.targets.retry_base_delay");
            if (!d) return core::Result<ReportTargetConfig>::fail(d.error());
            t.retry_base_delay = d.value();
        } else if (k == "retry_max_delay") {
            auto d = toml_to_duration(v, "report.targets.retry_max_delay");
            if (!d) return core::Result<ReportTargetConfig>::fail(d.error());
            t.retry_max_delay = d.value();
        } else if (k == "tls_verify") {
            if (!v.is_bool()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.tls_verify must be bool");
            }
            t.tls_verify = v.as_bool();
        } else if (k == "ca_file") {
            if (!v.is_string()) {
                return core::Result<ReportTargetConfig>::fail(
                    core::ErrorCode::InvalidConfig, "report.targets.ca_file must be string");
            }
            t.ca_file = std::string(trim_ascii(v.as_string()));
        } else {
            return core::Result<ReportTargetConfig>::fail(
                core::ErrorCode::InvalidConfig, "unknown key in [[report.targets]]: " + k);
        }
    }
    return core::Result<ReportTargetConfig>::ok(std::move(t));
}

core::Result<void> apply_report_table(const core::TomlTable& tbl, ReportConfig& r, LoadState& st) {
    for (const auto& [k, v] : tbl) {
        if (k == "enabled") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "report.enabled must be bool");
            }
            r.enabled = v.as_bool();
            st.report_enabled_explicit = true;
        } else if (k == "watch_netlink") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "report.watch_netlink must be bool");
            }
            r.watch_netlink = v.as_bool();
        } else if (k == "debounce") {
            auto d = toml_to_duration(v, "report.debounce");
            if (!d) return core::Result<void>::fail(d.error());
            r.debounce = d.value();
        } else if (k == "default_check_interval" || k == "check_interval") {
            auto d = toml_to_duration(v, "report.default_check_interval");
            if (!d) return core::Result<void>::fail(d.error());
            r.default_check_interval = d.value();
        } else if (k == "default_heartbeat_interval" || k == "heartbeat_interval") {
            auto d = toml_to_duration(v, "report.default_heartbeat_interval");
            if (!d) return core::Result<void>::fail(d.error());
            r.default_heartbeat_interval = d.value();
        } else if (k == "report_on_startup") {
            if (!v.is_bool()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "report.report_on_startup must be bool");
            }
            r.report_on_startup = v.as_bool();
        } else if (k == "targets") {
            if (!v.is_array()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "report.targets must be an array of tables");
            }
            r.targets.clear();
            for (const auto& item : v.as_array()) {
                if (!item.is_table()) {
                    return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                    "each entry in report.targets must be a table");
                }
                auto tgt = parse_report_target(item.as_table());
                if (!tgt) {
                    return core::Result<void>::fail(tgt.error());
                }
                r.targets.push_back(std::move(tgt.value()));
            }
        } else {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "unknown key in [report]: " + k);
        }
    }
    if (!st.report_enabled_explicit && !r.targets.empty()) {
        r.enabled = true;
    }
    return core::Result<void>::ok();
}

core::Result<void> apply_toml_to_config(std::string_view toml_text, AppConfig& cfg, LoadState& st) {
    auto parsed = core::parse_toml(toml_text);
    if (!parsed) {
        return core::Result<void>::fail(parsed.error());
    }
    const core::TomlTable& root = parsed.value();
    for (const auto& [k, v] : root) {
        if (k == "mode") {
            if (!v.is_string()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "mode must be a string");
            }
            if (!parse_run_mode(v.as_string(), cfg.mode)) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "invalid mode: " + v.as_string());
            }
            st.mode_explicit = true;
        } else if (k == "node_id") {
            if (!v.is_string()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "node_id must be a string");
            }
            cfg.node_id = std::string(trim_ascii(v.as_string()));
        } else if (k == "log_level") {
            if (!v.is_string() || !core::parse_log_level(v.as_string(), cfg.log_level)) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "invalid log_level");
            }
        } else if (k == "log_format") {
            if (!v.is_string() || !core::parse_log_format(v.as_string(), cfg.log_format)) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "invalid log_format");
            }
        } else if (k == "worker_threads") {
            auto n = toml_to_size_t(v, "worker_threads");
            if (!n) return core::Result<void>::fail(n.error());
            cfg.worker_threads = n.value();
        } else if (k == "log") {
            if (!v.is_table()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "[log] must be a table");
            }
            for (const auto& [lk, lv] : v.as_table()) {
                if (lk == "level") {
                    if (!lv.is_string() || !core::parse_log_level(lv.as_string(), cfg.log_level)) {
                        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                        "invalid log.level");
                    }
                } else if (lk == "format") {
                    if (!lv.is_string() || !core::parse_log_format(lv.as_string(), cfg.log_format)) {
                        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                        "invalid log.format");
                    }
                } else {
                    return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                    "unknown key in [log]: " + lk);
                }
            }
        } else if (k == "server") {
            if (!v.is_table()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "[server] must be a table");
            }
            auto res = apply_server_table(v.as_table(), cfg.server);
            if (!res) return res;
        } else if (k == "probe") {
            if (!v.is_table()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "[probe] must be a table");
            }
            auto res = apply_probe_table(v.as_table(), cfg.probe, st);
            if (!res) return res;
        } else if (k == "report") {
            if (!v.is_table()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "[report] must be a table");
            }
            auto res = apply_report_table(v.as_table(), cfg.report, st);
            if (!res) return res;
        } else {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "unknown top-level config key: " + k);
        }
    }
    return core::Result<void>::ok();
}

void adjust_implicit_total_budget(AppConfig& cfg, const LoadState& st) noexcept {
    if (!st.total_budget_explicit && cfg.probe.timeout > core::Milliseconds{0} &&
        cfg.probe.total_budget < cfg.probe.timeout) {
        const std::int64_t t = cfg.probe.timeout.count();
        if (t <= std::numeric_limits<std::int64_t>::max() / 3) {
            cfg.probe.total_budget = core::Milliseconds{t * 3};
        } else {
            cfg.probe.total_budget = cfg.probe.timeout;
        }
    }
}

struct ReportOverrides {
    std::optional<std::string> url;
    std::optional<core::Milliseconds> interval;
    std::optional<std::string> token;
    std::optional<std::string> hmac_secret;
};

core::Result<void> apply_env_vars(const std::map<std::string, std::string>* env_override,
                                  AppConfig& cfg,
                                  LoadState& st,
                                  ReportOverrides& ro) {
    auto get_non_empty = [&](const char* key) -> std::optional<std::string> {
        auto val = lookup_env(env_override, key);
        if (!val) return std::nullopt;
        const std::string_view trimmed = trim_ascii(*val);
        if (trimmed.empty()) return std::nullopt;
        return std::string(trimmed);
    };

    if (auto v = get_non_empty("IPPEEK_MODE")) {
        if (!parse_run_mode(*v, cfg.mode)) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPPEEK_MODE: " + *v);
        }
        st.mode_explicit = true;
    }
    if (auto v = get_non_empty("IPPEEK_NODE_ID")) {
        cfg.node_id = *v;
    }
    if (auto v = get_non_empty("IPPEEK_LOG_LEVEL")) {
        if (!core::parse_log_level(*v, cfg.log_level)) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPPEEK_LOG_LEVEL: " + *v);
        }
    }
    if (auto v = get_non_empty("IPPEEK_LOG_FORMAT")) {
        if (!core::parse_log_format(*v, cfg.log_format)) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPPEEK_LOG_FORMAT: " + *v);
        }
    }
    if (auto v = get_non_empty("IPPEEK_LISTEN")) {
        cfg.server.listen = *v;
    }
    if (auto v = get_non_empty("IPPEEK_TOKEN")) {
        cfg.server.tokens = split_csv(*v);
    }
    if (auto v = get_non_empty("IPPEEK_CACHE_TTL")) {
        auto d = core::parse_duration(*v);
        if (!d) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPPEEK_CACHE_TTL: " + d.error().message);
        }
        cfg.probe.cache_ttl = d.value();
    }
    if (auto v = get_non_empty("IPPEEK_PROBE_TIMEOUT")) {
        auto d = core::parse_duration(*v);
        if (!d) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPPEEK_PROBE_TIMEOUT: " + d.error().message);
        }
        cfg.probe.timeout = d.value();
    }
    if (auto v = get_non_empty("IPPEEK_V4_PROBES")) {
        cfg.probe.v4_probes = split_csv(*v);
    }
    if (auto v = get_non_empty("IPPEEK_V6_PROBES")) {
        cfg.probe.v6_probes = split_csv(*v);
    }

    auto apply_bool_env = [&](const char* key, bool& target) -> core::Result<void> {
        if (auto v = get_non_empty(key)) {
            bool b = false;
            if (!parse_bool_string(*v, b)) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                std::string("invalid ") + key + ": " + *v);
            }
            target = b;
        }
        return core::Result<void>::ok();
    };

    if (auto r = apply_bool_env("IPPEEK_TRUST_PROXY", cfg.server.trust_proxy); !r) return r;
    if (auto v = get_non_empty("IPPEEK_TRUSTED_PROXIES")) {
        cfg.server.trusted_proxies = split_csv(*v);
    }
    if (auto r = apply_bool_env("IPPEEK_QUIET_DROPS", cfg.server.quiet_drops); !r) return r;
    if (auto r = apply_bool_env("IPPEEK_STEALTH", cfg.server.stealth_mode); !r) return r;
    if (auto r = apply_bool_env("IPPEEK_LEGACY_ROUTE", cfg.server.enable_legacy_route); !r) return r;
    if (auto r = apply_bool_env("IPPEEK_ALLOW_QUERY_TOKEN", cfg.server.allow_query_token); !r) {
        return r;
    }
    if (auto r = apply_bool_env("IPPEEK_PUBLIC_HEALTH", cfg.server.public_health); !r) return r;

    if (auto v = get_non_empty("IPPEEK_REPORT_URL")) {
        ro.url = *v;
    }
    if (auto v = get_non_empty("IPPEEK_REPORT_INTERVAL")) {
        auto d = core::parse_duration(*v);
        if (!d) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPPEEK_REPORT_INTERVAL: " + d.error().message);
        }
        ro.interval = d.value();
    }
    if (auto v = get_non_empty("IPPEEK_REPORT_TOKEN")) {
        ro.token = *v;
    }
    if (auto v = get_non_empty("IPPEEK_REPORT_HMAC_SECRET")) {
        ro.hmac_secret = *v;
    }

    return core::Result<void>::ok();
}

struct ParsedFlag {
    std::string_view name;
    std::string_view val;
    bool has_eq{false};
};

core::Result<ParsedFlag> parse_flag_syntax(std::string_view arg) {
    if (arg.empty() || arg[0] != '-') {
        return core::Result<ParsedFlag>::fail(core::ErrorCode::InvalidArgument,
                                              "unexpected positional argument: " + std::string(arg));
    }
    std::string_view trimmed = arg.substr(1);
    if (!trimmed.empty() && trimmed[0] == '-') {
        trimmed.remove_prefix(1);
    }
    if (trimmed.empty() || trimmed[0] == '-') {
        return core::Result<ParsedFlag>::fail(core::ErrorCode::InvalidArgument,
                                              "invalid flag: " + std::string(arg));
    }
    const std::size_t eq = trimmed.find('=');
    if (eq == std::string_view::npos) {
        return core::Result<ParsedFlag>::ok(ParsedFlag{trimmed, {}, false});
    }
    const std::string_view name = trimmed.substr(0, eq);
    if (name.empty()) {
        return core::Result<ParsedFlag>::fail(core::ErrorCode::InvalidArgument,
                                              "invalid flag: " + std::string(arg));
    }
    return core::Result<ParsedFlag>::ok(ParsedFlag{name, trimmed.substr(eq + 1), true});
}

bool flag_takes_value(std::string_view name) noexcept {
    return name == "config" || name == "c" || name == "mode" || name == "node-id" ||
           name == "log-level" || name == "log-format" || name == "listen" || name == "token" ||
           name == "trusted-proxies" || name == "cache-ttl" || name == "probe-timeout" ||
           name == "v4-probes" || name == "v6-probes" || name == "report-url" ||
           name == "report-interval" || name == "report-token" || name == "report-hmac-secret";
}

}  // namespace

std::string_view run_mode_name(RunMode m) noexcept {
    switch (m) {
        case RunMode::Server:
            return "server";
        case RunMode::Agent:
            return "agent";
        case RunMode::Hybrid:
            return "hybrid";
    }
    return "server";
}

bool parse_run_mode(std::string_view s, RunMode& out) noexcept {
    const std::string lower = to_lower_ascii(trim_ascii(s));
    if (lower == "server") {
        out = RunMode::Server;
        return true;
    }
    if (lower == "agent") {
        out = RunMode::Agent;
        return true;
    }
    if (lower == "hybrid") {
        out = RunMode::Hybrid;
        return true;
    }
    return false;
}

std::string usage_text() {
    std::ostringstream oss;
    oss << "ippeek " << kVersion << " - lightweight IP discovery & reporting service\n"
        << "\n"
        << "Usage:\n"
        << "  ippeek [options]\n"
        << "\n"
        << "Options:\n"
        << "  -h, -help, --help                 Show this help message and exit\n"
        << "  -version[=true|false]             Print version information and exit\n"
        << "  -config, -c <path>                Path to TOML configuration file (IPPEEK_CONFIG)\n"
        << "  -mode <server|agent|hybrid>       Run mode (IPPEEK_MODE, default: server)\n"
        << "  -node-id <id>                     Node identifier (IPPEEK_NODE_ID)\n"
        << "  -log-level <debug|info|warn|error> Log level (IPPEEK_LOG_LEVEL, default: info)\n"
        << "  -log-format <text|json>           Log format (IPPEEK_LOG_FORMAT, default: text)\n"
        << "\n"
        << "Server options:\n"
        << "  -listen <addr>                    Listen address (IPPEEK_LISTEN, default: :8080)\n"
        << "  -token <t1[,t2...]>               Auth token(s), comma-separated (IPPEEK_TOKEN)\n"
        << "  -stealth[=true|false]             Stealth 444 drop mode (IPPEEK_STEALTH, default: true)\n"
        << "  -legacy-route[=true|false]        Enable legacy / route (IPPEEK_LEGACY_ROUTE, default: true)\n"
        << "  -allow-query-token[=true|false]   Allow ?token= query auth (IPPEEK_ALLOW_QUERY_TOKEN, default: true)\n"
        << "  -public-health[=true|false]       Allow unauthenticated /healthz (IPPEEK_PUBLIC_HEALTH, default: false)\n"
        << "  -trust-proxy[=true|false]         Trust CF-Connecting-IP / XFF / X-Real-IP / Forwarded from trusted_proxies (IPPEEK_TRUST_PROXY, default: true)\n"
        << "  -trusted-proxies <cidr1,...>      Trusted proxy CIDRs/IPs (IPPEEK_TRUSTED_PROXIES, default: 127.0.0.0/8,::1/128)\n"
        << "  -quiet-drops[=true|false]         Suppress 444 drop logs (IPPEEK_QUIET_DROPS, default: false)\n"
        << "\n"
        << "Probe options:\n"
        << "  -cache-ttl <dur>                  External IP cache TTL (IPPEEK_CACHE_TTL, default: 60s)\n"
        << "  -probe-timeout <dur>              Per-probe HTTP timeout (IPPEEK_PROBE_TIMEOUT, default: 3s)\n"
        << "  -v4-probes <url1,url2...>         IPv4 external probe URLs (IPPEEK_V4_PROBES)\n"
        << "  -v6-probes <url1,url2...>         IPv6 external probe URLs (IPPEEK_V6_PROBES)\n"
        << "\n"
        << "Report / Agent options:\n"
        << "  -report-url <url>                 Webhook report target URL (IPPEEK_REPORT_URL)\n"
        << "  -report-interval <dur>            Report check interval (IPPEEK_REPORT_INTERVAL, default: 60s)\n"
        << "  -report-token <token>             Report Bearer auth token (IPPEEK_REPORT_TOKEN)\n"
        << "  -report-hmac-secret <secret>      Report HMAC-SHA256 signing secret (IPPEEK_REPORT_HMAC_SECRET)\n";
    return oss.str();
}

core::Result<void> validate_config(const AppConfig& cfg) {
    if (cfg.worker_threads == 0) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "worker_threads must be >= 1");
    }

    if (cfg.mode == RunMode::Server || cfg.mode == RunMode::Hybrid) {
        if (cfg.server.listen.empty()) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.listen must not be empty");
        }
        if (cfg.server.tokens.empty()) {
            return core::Result<void>::fail(
                core::ErrorCode::InvalidConfig,
                "token is required in server/hybrid mode: set -token, IPPEEK_TOKEN, or server.tokens");
        }
        for (const auto& tok : cfg.server.tokens) {
            if (tok.empty()) {
                return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                                "server.tokens must not contain empty tokens");
            }
        }
        for (const auto& entry : cfg.server.trusted_proxies) {
            const std::string_view trimmed = trim_ascii(entry);
            if (trimmed.empty() ||
                (!net::CidrPrefix::parse(trimmed).has_value() && !net::IpAddr::parse(trimmed).has_value())) {
                return core::Result<void>::fail(
                    core::ErrorCode::InvalidConfig,
                    "invalid server.trusted_proxies entry: " + entry);
            }
        }
        if (cfg.server.read_header_timeout <= core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.read_header_timeout must be > 0");
        }
        if (cfg.server.request_timeout <= core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.request_timeout must be > 0");
        }
        if (cfg.server.idle_timeout <= core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.idle_timeout must be > 0");
        }
        if (cfg.server.shutdown_timeout <= core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.shutdown_timeout must be > 0");
        }
        if (cfg.server.max_concurrent_conns == 0) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.max_concurrent_conns must be > 0");
        }
        if (cfg.server.max_conns_per_ip == 0) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.max_conns_per_ip must be > 0");
        }
        if (!std::isfinite(cfg.server.qps_per_ip) || cfg.server.qps_per_ip < 0.0) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.qps_per_ip must be finite and >= 0");
        }
        if (cfg.server.qps_burst < 0) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.qps_burst must be >= 0");
        }
        if (cfg.server.refresh_cooldown < core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "server.refresh_cooldown must be >= 0");
        }
    }

    if (cfg.probe.cache_ttl < core::Milliseconds{0}) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "probe.cache_ttl must be >= 0");
    }
    if (cfg.probe.timeout <= core::Milliseconds{0}) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "probe.timeout must be > 0");
    }
    if (cfg.probe.total_budget < cfg.probe.timeout) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "probe.total_budget must be >= probe.timeout");
    }
    if (cfg.probe.max_cache_entries == 0) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "probe.max_cache_entries must be > 0");
    }
    for (const auto& u : cfg.probe.v4_probes) {
        if (!is_valid_http_url(u)) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPv4 probe URL: " + u);
        }
    }
    for (const auto& u : cfg.probe.v6_probes) {
        if (!is_valid_http_url(u)) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            "invalid IPv6 probe URL: " + u);
        }
    }

    if (cfg.report.debounce < core::Milliseconds{0}) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "report.debounce must be >= 0");
    }
    if (cfg.report.default_check_interval < core::Milliseconds{0}) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "report.default_check_interval must be >= 0");
    }
    if (cfg.report.default_heartbeat_interval < core::Milliseconds{0}) {
        return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                        "report.default_heartbeat_interval must be >= 0");
    }

    if (cfg.mode == RunMode::Agent || cfg.mode == RunMode::Hybrid) {
        if (cfg.report.targets.empty()) {
            return core::Result<void>::fail(
                core::ErrorCode::InvalidConfig,
                "at least one report target is required in agent/hybrid mode");
        }
    }

    for (std::size_t i = 0; i < cfg.report.targets.size(); ++i) {
        const auto& t = cfg.report.targets[i];
        const std::string prefix = "report.targets[" + std::to_string(i) + "]";
        if (!is_valid_http_url(t.url)) {
            return core::Result<void>::fail(
                core::ErrorCode::InvalidConfig,
                prefix + ".url must start with http:// or https:// and include a host");
        }
        if (t.method != "POST" && t.method != "PUT") {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".method must be POST or PUT");
        }
        if (t.ip_version != "all" && t.ip_version != "4" && t.ip_version != "6") {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".ip_version must be all, 4, or 6");
        }
        if (t.source != "auto" && t.source != "local" && t.source != "external") {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".source must be auto, local, or external");
        }
        if (t.check_interval < core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".check_interval must be >= 0");
        }
        if (t.heartbeat_interval < core::Milliseconds{-1}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".heartbeat_interval must be >= -1");
        }
        if (t.timeout <= core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".timeout must be > 0");
        }
        if (t.max_retries < 0) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".max_retries must be >= 0");
        }
        if (t.retry_base_delay <= core::Milliseconds{0}) {
            return core::Result<void>::fail(core::ErrorCode::InvalidConfig,
                                            prefix + ".retry_base_delay must be > 0");
        }
        if (t.retry_max_delay < t.retry_base_delay) {
            return core::Result<void>::fail(
                core::ErrorCode::InvalidConfig,
                prefix + ".retry_max_delay must be >= retry_base_delay");
        }
    }

    return core::Result<void>::ok();
}

core::Result<AppConfig> load_config_from_toml(std::string_view toml_text) {
    AppConfig cfg;
    LoadState st;
    if (auto res = apply_toml_to_config(toml_text, cfg, st); !res) {
        return core::Result<AppConfig>::fail(res.error());
    }
    adjust_implicit_total_budget(cfg, st);
    if (auto v = validate_config(cfg); !v) {
        return core::Result<AppConfig>::fail(v.error());
    }
    return core::Result<AppConfig>::ok(std::move(cfg));
}

core::Result<AppConfig> load_config(const std::vector<std::string>& args,
                                    const std::map<std::string, std::string>* env_override) {
    // Step 0: Pre-scan CLI for -h/-help/--help and -config/-c (CLI overrides IPPEEK_CONFIG).
    std::string config_path;
    if (auto env_cfg = lookup_env(env_override, "IPPEEK_CONFIG")) {
        config_path = std::string(trim_ascii(*env_cfg));
    }

    for (std::size_t i = 0; i < args.size(); ++i) {
        auto parsed = parse_flag_syntax(args[i]);
        if (!parsed) {
            return core::Result<AppConfig>::fail(parsed.error());
        }
        const ParsedFlag f = parsed.value();
        if (f.name == "h" || f.name == "help") {
            return core::Result<AppConfig>::fail(core::ErrorCode::HelpRequested, usage_text());
        }
        if (f.name == "config" || f.name == "c") {
            if (f.has_eq) {
                config_path = std::string(trim_ascii(f.val));
            } else {
                if (i + 1 >= args.size()) {
                    return core::Result<AppConfig>::fail(
                        core::ErrorCode::InvalidArgument,
                        "missing value for flag -" + std::string(f.name));
                }
                ++i;
                config_path = std::string(trim_ascii(args[i]));
            }
            continue;
        }
        if (!f.has_eq && flag_takes_value(f.name)) {
            if (i + 1 < args.size()) {
                ++i;
            }
        }
    }

    // Step 1: Defaults + optional TOML file.
    AppConfig cfg;
    LoadState st;
    if (!config_path.empty()) {
        auto text = read_file_bounded(config_path);
        if (!text) {
            return core::Result<AppConfig>::fail(text.error());
        }
        if (auto res = apply_toml_to_config(text.value(), cfg, st); !res) {
            return core::Result<AppConfig>::fail(res.error());
        }
        cfg.config_file = config_path;
    }

    // Step 2: Environment variables.
    ReportOverrides ro;
    if (auto res = apply_env_vars(env_override, cfg, st, ro); !res) {
        return core::Result<AppConfig>::fail(res.error());
    }

    // Step 3: CLI arguments.
    for (std::size_t i = 0; i < args.size(); ++i) {
        auto parsed = parse_flag_syntax(args[i]);
        if (!parsed) {
            return core::Result<AppConfig>::fail(parsed.error());
        }
        const ParsedFlag f = parsed.value();

        auto next_val = [&]() -> core::Result<std::string_view> {
            if (f.has_eq) {
                return core::Result<std::string_view>::ok(f.val);
            }
            if (i + 1 >= args.size()) {
                return core::Result<std::string_view>::fail(
                    core::ErrorCode::InvalidArgument,
                    "missing value for flag -" + std::string(f.name));
            }
            ++i;
            return core::Result<std::string_view>::ok(args[i]);
        };

        auto parse_bool_opt = [&](bool& target) -> core::Result<void> {
            if (!f.has_eq) {
                target = true;
                return core::Result<void>::ok();
            }
            bool b = false;
            if (!parse_bool_string(f.val, b)) {
                return core::Result<void>::fail(core::ErrorCode::InvalidArgument,
                                                "invalid -" + std::string(f.name) + ": " +
                                                    std::string(f.val));
            }
            target = b;
            return core::Result<void>::ok();
        };

        if (f.name == "h" || f.name == "help") {
            return core::Result<AppConfig>::fail(core::ErrorCode::HelpRequested, usage_text());
        } else if (f.name == "version") {
            if (auto r = parse_bool_opt(cfg.show_version); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "config" || f.name == "c") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.config_file = std::string(trim_ascii(v.value()));
        } else if (f.name == "mode") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            if (!parse_run_mode(v.value(), cfg.mode)) {
                return core::Result<AppConfig>::fail(core::ErrorCode::InvalidArgument,
                                                     "invalid -mode: " + std::string(v.value()));
            }
            st.mode_explicit = true;
        } else if (f.name == "node-id") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.node_id = std::string(trim_ascii(v.value()));
        } else if (f.name == "log-level") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            if (!core::parse_log_level(v.value(), cfg.log_level)) {
                return core::Result<AppConfig>::fail(
                    core::ErrorCode::InvalidArgument,
                    "invalid -log-level: " + std::string(v.value()));
            }
        } else if (f.name == "log-format") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            if (!core::parse_log_format(v.value(), cfg.log_format)) {
                return core::Result<AppConfig>::fail(
                    core::ErrorCode::InvalidArgument,
                    "invalid -log-format: " + std::string(v.value()));
            }
        } else if (f.name == "listen") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.server.listen = std::string(trim_ascii(v.value()));
        } else if (f.name == "token") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.server.tokens = split_csv(v.value());
        } else if (f.name == "cache-ttl") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            auto d = core::parse_duration(v.value());
            if (!d) {
                return core::Result<AppConfig>::fail(
                    core::ErrorCode::InvalidArgument,
                    "invalid -cache-ttl: " + d.error().message);
            }
            cfg.probe.cache_ttl = d.value();
        } else if (f.name == "probe-timeout") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            auto d = core::parse_duration(v.value());
            if (!d) {
                return core::Result<AppConfig>::fail(
                    core::ErrorCode::InvalidArgument,
                    "invalid -probe-timeout: " + d.error().message);
            }
            cfg.probe.timeout = d.value();
        } else if (f.name == "v4-probes") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.probe.v4_probes = split_csv(v.value());
        } else if (f.name == "v6-probes") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.probe.v6_probes = split_csv(v.value());
        } else if (f.name == "trust-proxy") {
            if (auto r = parse_bool_opt(cfg.server.trust_proxy); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "trusted-proxies") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            cfg.server.trusted_proxies = split_csv(v.value());
        } else if (f.name == "quiet-drops") {
            if (auto r = parse_bool_opt(cfg.server.quiet_drops); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "stealth") {
            if (auto r = parse_bool_opt(cfg.server.stealth_mode); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "legacy-route") {
            if (auto r = parse_bool_opt(cfg.server.enable_legacy_route); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "allow-query-token") {
            if (auto r = parse_bool_opt(cfg.server.allow_query_token); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "public-health") {
            if (auto r = parse_bool_opt(cfg.server.public_health); !r) {
                return core::Result<AppConfig>::fail(r.error());
            }
        } else if (f.name == "report-url") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            ro.url = std::string(trim_ascii(v.value()));
        } else if (f.name == "report-interval") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            auto d = core::parse_duration(v.value());
            if (!d) {
                return core::Result<AppConfig>::fail(
                    core::ErrorCode::InvalidArgument,
                    "invalid -report-interval: " + d.error().message);
            }
            ro.interval = d.value();
        } else if (f.name == "report-token") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            ro.token = std::string(v.value());
        } else if (f.name == "report-hmac-secret") {
            auto v = next_val();
            if (!v) return core::Result<AppConfig>::fail(v.error());
            ro.hmac_secret = std::string(v.value());
        } else {
            return core::Result<AppConfig>::fail(core::ErrorCode::InvalidArgument,
                                                 "unknown flag: -" + std::string(f.name));
        }
    }

    // Step 4: Merge CLI/Env report shortcut overrides.
    if (ro.interval.has_value()) {
        cfg.report.default_check_interval = *ro.interval;
    }
    if (ro.url.has_value() && !ro.url->empty()) {
        if (cfg.report.targets.empty()) {
            ReportTargetConfig target;
            target.name = "cli";
            target.url = *ro.url;
            if (ro.token.has_value()) {
                target.auth_bearer = *ro.token;
            }
            if (ro.hmac_secret.has_value()) {
                target.hmac_secret = *ro.hmac_secret;
            }
            if (ro.interval.has_value()) {
                target.check_interval = *ro.interval;
            }
            cfg.report.targets.push_back(std::move(target));
        } else {
            auto& target = cfg.report.targets.front();
            target.url = *ro.url;
            if (ro.token.has_value()) {
                target.auth_bearer = *ro.token;
            }
            if (ro.hmac_secret.has_value()) {
                target.hmac_secret = *ro.hmac_secret;
            }
            if (ro.interval.has_value()) {
                target.check_interval = *ro.interval;
            }
        }
        cfg.report.enabled = true;
        if (!st.mode_explicit) {
            cfg.mode = cfg.server.tokens.empty() ? RunMode::Agent : RunMode::Hybrid;
        }
    } else if (!cfg.report.targets.empty()) {
        auto& target = cfg.report.targets.front();
        if (ro.token.has_value()) {
            target.auth_bearer = *ro.token;
        }
        if (ro.hmac_secret.has_value()) {
            target.hmac_secret = *ro.hmac_secret;
        }
        if (ro.interval.has_value()) {
            target.check_interval = *ro.interval;
        }
    }

    // Step 5: -version bypasses business validation.
    if (cfg.show_version) {
        return core::Result<AppConfig>::ok(std::move(cfg));
    }

    // Step 6: Adjust implicit probe.total_budget if probe.timeout was raised via Env/CLI.
    adjust_implicit_total_budget(cfg, st);

    // Step 7: Validate final merged configuration.
    if (auto v = validate_config(cfg); !v) {
        return core::Result<AppConfig>::fail(v.error());
    }

    return core::Result<AppConfig>::ok(std::move(cfg));
}

ConfigStore::ConfigStore(AppConfig initial)
    : current_(std::make_shared<const AppConfig>(std::move(initial))) {}

std::shared_ptr<const AppConfig> ConfigStore::get() const {
    std::scoped_lock lock(mu_);
    return current_;
}

void ConfigStore::update(AppConfig next) {
    auto snapshot = std::make_shared<const AppConfig>(std::move(next));
    std::scoped_lock lock(mu_);
    current_ = std::move(snapshot);
}

}  // namespace ippeek::config
