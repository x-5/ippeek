#include "ippeek/http/router.hpp"

#include "ippeek/core/crypto.hpp"
#include "ippeek/core/json.hpp"
#include "ippeek/reporter/reporter.hpp"
#include "ippeek/version.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace ippeek::http {

namespace {

enum class RouteId : std::uint8_t {
    NotFound = 0,
    LegacyIp,
    V1Health,
    V1Ip,
    V1IpV4,
    V1IpV6,
    V1Interfaces,
    V1Status,
    V1ReportTrigger,
};

[[nodiscard]] std::string detect_hostname() {
    std::array<char, 256> buf{};
    if (::gethostname(buf.data(), buf.size() - 1) == 0) {
        buf.back() = '\0';
        return std::string(buf.data());
    }
    return {};
}

[[nodiscard]] bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        const unsigned char la = (ca >= 'A' && ca <= 'Z') ? static_cast<unsigned char>(ca + ('a' - 'A')) : ca;
        const unsigned char lb = (cb >= 'A' && cb <= 'Z') ? static_cast<unsigned char>(cb + ('a' - 'A')) : cb;
        if (la != lb) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::string_view trim_ows(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

[[nodiscard]] bool is_valid_token_like_name(std::string_view s, std::size_t max_len = 64) noexcept {
    if (s.size() > max_len) {
        return false;
    }
    for (const char ch : s) {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc < 0x21U || uc > 0x7eU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool parse_bool_param(std::string_view val, bool& out) noexcept {
    if (val.empty() || val == "0" || val == "false") {
        out = false;
        return true;
    }
    if (val == "1" || val == "true") {
        out = true;
        return true;
    }
    return false;
}

[[nodiscard]] std::string_view query_value(const std::map<std::string, std::string>& query,
                                           std::string_view key) noexcept {
    for (const auto& [k, v] : query) {
        if (k == key) {
            return v;
        }
    }
    return {};
}

[[nodiscard]] bool check_allowed_query_keys(const std::map<std::string, std::string>& query,
                                            std::initializer_list<std::string_view> allowed,
                                            bool allow_query_token) noexcept {
    for (const auto& [k, _] : query) {
        if (allow_query_token && k == "token") {
            continue;
        }
        bool ok = false;
        for (const std::string_view a : allowed) {
            if (k == a) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            return false;
        }
    }
    return true;
}

// Constant-time full-scan match against all configured tokens (never short-circuits).
[[nodiscard]] bool match_any_token_ct(std::string_view candidate,
                                      const std::vector<std::string>& tokens) noexcept {
    if (candidate.empty() || tokens.empty()) {
        return false;
    }
    unsigned int matched = 0U;
    for (const auto& tok : tokens) {
        if (tok.empty()) {
            continue;
        }
        matched |= core::constant_time_equals(candidate, tok) ? 1U : 0U;
    }
    return matched != 0U;
}

[[nodiscard]] core::JsonValue build_legacy_ip_result_json(const resolver::IpResult& r) {
    core::JsonValue obj = core::JsonValue::object();
    if (!r.ip.empty()) {
        obj.set("ip", core::JsonValue(r.ip));
    }
    if (!r.source.empty()) {
        obj.set("source", core::JsonValue(r.source));
    }
    if (!r.iface.empty()) {
        obj.set("iface", core::JsonValue(r.iface));
    }
    if (!r.probe.empty()) {
        obj.set("probe", core::JsonValue(r.probe));
    }
    if (r.cached) {
        obj.set("cached", core::JsonValue(true));
    }
    if (!r.error.empty()) {
        obj.set("error", core::JsonValue(r.error));
    }
    return obj;
}

[[nodiscard]] core::JsonValue build_v1_ip_result_json(const resolver::IpResult& r) {
    core::JsonValue obj = core::JsonValue::object();
    if (!r.ip.empty()) {
        obj.set("ip", core::JsonValue(r.ip));
    }
    if (!r.source.empty()) {
        obj.set("source", core::JsonValue(r.source));
    }
    if (!r.iface.empty()) {
        obj.set("iface", core::JsonValue(r.iface));
    }
    if (!r.probe.empty()) {
        obj.set("probe", core::JsonValue(r.probe));
    }
    obj.set("cached", core::JsonValue(r.cached));
    if (!r.error.empty()) {
        obj.set("error", core::JsonValue(r.error));
    }
    return obj;
}

[[nodiscard]] core::JsonValue build_string_array_json(const std::vector<std::string>& items) {
    core::JsonValue arr = core::JsonValue::array();
    for (const auto& s : items) {
        arr.push_back(core::JsonValue(s));
    }
    return arr;
}

[[nodiscard]] core::JsonValue build_legacy_interface_json(const resolver::InterfaceSummary& info) {
    core::JsonValue obj = core::JsonValue::object();
    obj.set("name", core::JsonValue(info.name));
    obj.set("up", core::JsonValue(info.up));
    if (!info.mac.empty()) {
        obj.set("mac", core::JsonValue(info.mac));
    }
    if (!info.ipv4.empty()) {
        obj.set("ipv4", build_string_array_json(info.ipv4));
    }
    if (!info.ipv6.empty()) {
        obj.set("ipv6", build_string_array_json(info.ipv6));
    }
    return obj;
}

[[nodiscard]] core::JsonValue build_v1_interface_json(const resolver::InterfaceSummary& info,
                                                      bool include_addrs) {
    core::JsonValue obj = core::JsonValue::object();
    obj.set("index", core::JsonValue(static_cast<std::uint64_t>(info.index)));
    obj.set("name", core::JsonValue(info.name));
    obj.set("up", core::JsonValue(info.up));
    obj.set("loopback", core::JsonValue(info.loopback));
    obj.set("virtual", core::JsonValue(info.is_virtual));
    obj.set("default_route_v4", core::JsonValue(info.default_route_v4));
    obj.set("default_route_v6", core::JsonValue(info.default_route_v6));
    obj.set("mac", core::JsonValue(info.mac));
    obj.set("ipv4", build_string_array_json(info.ipv4));
    obj.set("ipv6", build_string_array_json(info.ipv6));

    if (include_addrs) {
        core::JsonValue addrs_arr = core::JsonValue::array();
        for (const auto& ia : info.addrs) {
            core::JsonValue aobj = core::JsonValue::object();
            aobj.set("addr", core::JsonValue(ia.addr.to_string()));
            aobj.set("prefix_len", core::JsonValue(static_cast<std::uint64_t>(ia.prefix_len)));
            aobj.set("scope", core::JsonValue(net::ip_scope_name(ia.addr.classify())));
            aobj.set("flags", core::JsonValue(static_cast<std::uint64_t>(ia.flags)));
            addrs_arr.push_back(std::move(aobj));
        }
        obj.set("addrs", std::move(addrs_arr));
    }
    return obj;
}

[[nodiscard]] HttpResponse build_text_ip_response(std::string_view ver,
                                                  const resolver::ResolveOutput& res) {
    if (ver == "4") {
        if (!res.ipv4.has_value() || !res.ipv4->has_ip()) {
            const std::string msg =
                (res.ipv4.has_value() && !res.ipv4->error.empty()) ? res.ipv4->error : "no ipv4 address available";
            return HttpResponse::text(503, msg);
        }
        return HttpResponse::text(200, res.ipv4->ip);
    }

    if (ver == "6") {
        if (!res.ipv6.has_value() || !res.ipv6->has_ip()) {
            const std::string msg =
                (res.ipv6.has_value() && !res.ipv6->error.empty()) ? res.ipv6->error : "no ipv6 address available";
            return HttpResponse::text(503, msg);
        }
        return HttpResponse::text(200, res.ipv6->ip);
    }

    std::string body;
    if (res.ipv4.has_value() && res.ipv4->has_ip()) {
        body.append("ipv4: ");
        body.append(res.ipv4->ip);
    }
    if (res.ipv6.has_value() && res.ipv6->has_ip()) {
        if (!body.empty()) {
            body.push_back('\n');
        }
        body.append("ipv6: ");
        body.append(res.ipv6->ip);
    }
    if (body.empty()) {
        return HttpResponse::text(503, "no ip address available");
    }
    return HttpResponse::text(200, std::move(body));
}

[[nodiscard]] bool parse_resolve_query_params(const std::map<std::string, std::string>& query,
                                              std::string_view forced_version,
                                              bool default_text_for_single_family,
                                              std::string_view accept_header,
                                              bool allow_accept_negotiation,
                                              resolver::ResolveOptions& opts,
                                              std::string& format) {
    std::string ver;
    if (!forced_version.empty()) {
        ver.assign(forced_version);
    } else {
        const std::string_view v = query_value(query, "v");
        if (v.empty() || v == "all") {
            ver = "all";
        } else if (v == "4" || v == "6") {
            ver.assign(v);
        } else {
            return false;
        }
    }

    const std::string_view fmt = query_value(query, "format");
    if (fmt.empty()) {
        if (allow_accept_negotiation && accept_prefers_text(accept_header)) {
            format = "text";
        } else if (allow_accept_negotiation && accept_prefers_json(accept_header)) {
            format = "json";
        } else if (default_text_for_single_family && (ver == "4" || ver == "6")) {
            format = "text";
        } else {
            format = "json";
        }
    } else if (fmt == "text" || fmt == "json") {
        format.assign(fmt);
    } else {
        return false;
    }

    resolver::SourceMode src = resolver::SourceMode::Auto;
    const std::string_view s = query_value(query, "source");
    if (s.empty() || s == "auto") {
        src = resolver::SourceMode::Auto;
    } else if (s == "local") {
        src = resolver::SourceMode::Local;
    } else if (s == "external") {
        src = resolver::SourceMode::External;
    } else {
        return false;
    }

    bool refresh = false;
    if (!parse_bool_param(query_value(query, "refresh"), refresh)) {
        return false;
    }

    const std::string_view iface = query_value(query, "iface");
    if (!is_valid_token_like_name(iface, 64)) {
        return false;
    }

    opts.version = std::move(ver);
    opts.iface.assign(iface);
    opts.source = src;
    opts.refresh = refresh;
    return true;
}

}  // namespace

Router::Router(std::shared_ptr<config::ConfigStore> config_store,
               std::shared_ptr<resolver::Resolver> resolver,
               std::shared_ptr<probe::IExternalProber> prober,
               std::shared_ptr<core::Logger> logger,
               std::shared_ptr<core::IClock> clock,
               std::shared_ptr<reporter::IReporterControl> reporter_ctrl)
    : config_store_(std::move(config_store)),
      resolver_(std::move(resolver)),
      prober_(std::move(prober)),
      logger_(std::move(logger)),
      clock_(clock ? std::move(clock) : core::default_clock()),
      reporter_ctrl_(std::move(reporter_ctrl)),
      started_at_(clock_->steady_now()),
      hostname_(detect_hostname()),
      proxy_matcher_(std::make_shared<TrustedProxyMatcher>(false, std::vector<std::string>{})),
      qps_limiter_(0.0, 0, clock_),
      refresh_cooldown_(core::Milliseconds{0}, clock_) {
    on_config_reloaded();
}

void Router::on_config_reloaded() {
    if (!config_store_) {
        return;
    }
    const auto cfg = config_store_->get();
    if (!cfg) {
        return;
    }
    auto new_matcher =
        std::make_shared<TrustedProxyMatcher>(cfg->server.trust_proxy, cfg->server.trusted_proxies);
    {
        std::lock_guard<std::mutex> lock(reload_mu_);
        proxy_matcher_ = std::move(new_matcher);
    }
    qps_limiter_.reconfigure(cfg->server.qps_per_ip, cfg->server.qps_burst);
    refresh_cooldown_.reconfigure(cfg->server.refresh_cooldown);
}

std::string Router::resolve_client_ip(const HttpRequest& req) const {
    std::shared_ptr<TrustedProxyMatcher> matcher;
    {
        std::lock_guard<std::mutex> lock(reload_mu_);
        matcher = proxy_matcher_;
    }
    if (!matcher) {
        return req.peer_ip;
    }
    return matcher->extract_client_ip(req.peer_ip, ProxyHeaders{
                                                       .cf_connecting_ip = req.header("cf-connecting-ip"),
                                                       .true_client_ip = req.header("true-client-ip"),
                                                       .x_forwarded_for = req.header("x-forwarded-for"),
                                                       .x_real_ip = req.header("x-real-ip"),
                                                       .forwarded = req.header("forwarded"),
                                                   });
}

bool Router::authenticate(const HttpRequest& req,
                          const std::map<std::string, std::string>& query,
                          const config::ServerConfig& scfg) const {
    if (scfg.tokens.empty()) {
        return false;
    }

    // Channel 1: Authorization: Bearer <tok>
    const std::string_view auth = req.header("authorization");
    if (!auth.empty()) {
        constexpr std::string_view kBearer = "bearer ";
        if (auth.size() <= kBearer.size() || !ascii_iequals(auth.substr(0, kBearer.size()), kBearer)) {
            return false;
        }
        const std::string_view candidate = trim_ows(auth.substr(kBearer.size()));
        return match_any_token_ct(candidate, scfg.tokens);
    }

    // Channel 2: X-API-Key: <tok>
    const std::string_view api_key = req.header("x-api-key");
    if (!api_key.empty()) {
        return match_any_token_ct(trim_ows(api_key), scfg.tokens);
    }

    // Channel 3: Query ?token=<tok> (only when allow_query_token == true)
    if (scfg.allow_query_token) {
        const std::string_view qtok = query_value(query, "token");
        if (!qtok.empty()) {
            return match_any_token_ct(qtok, scfg.tokens);
        }
    }

    return false;
}

HttpResponse Router::reject_non_conforming(const config::ServerConfig& scfg,
                                           int std_status,
                                           std::string_view code,
                                           std::string_view message,
                                           std::string drop_reason) const {
    if (scfg.stealth_mode) {
        return HttpResponse::drop(std::move(drop_reason));
    }
    return HttpResponse::json_error(std_status, code, message);
}

HttpResponse Router::handle(HttpRequest& req, std::stop_token stop) {
    const auto cfg = config_store_->get();
    const auto& scfg = cfg->server;

    req.client_ip = resolve_client_ip(req);

    auto finish = [this, &req](HttpResponse resp) -> HttpResponse {
        if (!resp.drop_444 && logger_) {
            logger_->info("access", {
                                        {"status", std::to_string(resp.status_code)},
                                        {"remote", req.client_ip},
                                        {"method", req.method},
                                        {"path", req.path},
                                        {"query", core::redact_query(req.raw_query)},
                                    });
        }
        return resp;
    };

    // 1. Strict exact-match routing (never decode/normalize path to avoid bypasses).
    RouteId route = RouteId::NotFound;
    if (req.path == "/ip" && scfg.enable_legacy_route) {
        route = RouteId::LegacyIp;
    } else if (req.path == "/api/v1/health") {
        route = RouteId::V1Health;
    } else if (req.path == "/api/v1/ip") {
        route = RouteId::V1Ip;
    } else if (req.path == "/api/v1/ip/v4") {
        route = RouteId::V1IpV4;
    } else if (req.path == "/api/v1/ip/v6") {
        route = RouteId::V1IpV6;
    } else if (req.path == "/api/v1/interfaces") {
        route = RouteId::V1Interfaces;
    } else if (req.path == "/api/v1/status") {
        route = RouteId::V1Status;
    } else if (req.path == "/api/v1/report/trigger") {
        route = RouteId::V1ReportTrigger;
    }

    if (route == RouteId::NotFound) {
        return finish(reject_non_conforming(scfg, 404, "not_found", "route not found", "invalid_path"));
    }

    // 2. Method validation.
    if (route == RouteId::V1ReportTrigger) {
        if (req.method != "POST") {
            auto resp = reject_non_conforming(scfg, 405, "method_not_allowed", "method not allowed", "invalid_method");
            if (!resp.drop_444) {
                resp.headers.emplace_back("Allow", "POST");
            }
            return finish(std::move(resp));
        }
    } else {
        if (req.method != "GET" && req.method != "HEAD") {
            auto resp = reject_non_conforming(scfg, 405, "method_not_allowed", "method not allowed", "invalid_method");
            if (!resp.drop_444) {
                resp.headers.emplace_back("Allow", "GET, HEAD");
            }
            return finish(std::move(resp));
        }
    }

    // 3. Strict query string parsing.
    auto parsed_query = parse_strict_query(req.raw_query);
    if (!parsed_query.has_value()) {
        return finish(reject_non_conforming(
            scfg, 400, "invalid_query", parsed_query.error().message, "invalid_query"));
    }
    const auto& query = parsed_query.value();

    // 4. Authentication (exempt /api/v1/health only when public_health == true).
    const bool auth_required = !(route == RouteId::V1Health && scfg.public_health);
    if (auth_required && !authenticate(req, query, scfg)) {
        return finish(reject_non_conforming(
            scfg, 401, "unauthorized", "missing or invalid credentials", "unauthorized"));
    }

    // 5. Per-IP QPS rate limiting.
    core::Milliseconds retry_after{0};
    if (!qps_limiter_.allow(req.client_ip, &retry_after)) {
        if (scfg.stealth_mode && scfg.drop_on_rate_limit) {
            return HttpResponse::drop("rate_limited");
        }
        auto resp = HttpResponse::json_error(429, "rate_limited", "rate limit exceeded");
        const std::int64_t retry_sec = std::max<std::int64_t>(1, (retry_after.count() + 999) / 1000);
        resp.headers.emplace_back("Retry-After", std::to_string(retry_sec));
        return finish(std::move(resp));
    }

    // 6. Dispatch to route handlers (each validates its own query key & value allowlist).
    switch (route) {
        case RouteId::LegacyIp:
            return finish(handle_legacy_ip(req, query, *cfg, stop));
        case RouteId::V1Health:
            if (!check_allowed_query_keys(query, {}, scfg.allow_query_token)) {
                return finish(reject_non_conforming(
                    scfg, 400, "invalid_query", "unknown query parameter", "unknown_query_key"));
            }
            return finish(handle_v1_health(*cfg));
        case RouteId::V1Ip:
            return finish(handle_v1_ip(req, query, "", *cfg, stop));
        case RouteId::V1IpV4:
            return finish(handle_v1_ip(req, query, "4", *cfg, stop));
        case RouteId::V1IpV6:
            return finish(handle_v1_ip(req, query, "6", *cfg, stop));
        case RouteId::V1Interfaces:
            return finish(handle_v1_interfaces(req, query, *cfg));
        case RouteId::V1Status:
            if (!check_allowed_query_keys(query, {}, scfg.allow_query_token)) {
                return finish(reject_non_conforming(
                    scfg, 400, "invalid_query", "unknown query parameter", "unknown_query_key"));
            }
            return finish(handle_v1_status(*cfg));
        case RouteId::V1ReportTrigger:
            return finish(handle_v1_report_trigger(query, *cfg));
        case RouteId::NotFound:
            break;
    }

    return finish(reject_non_conforming(scfg, 404, "not_found", "route not found", "invalid_path"));
}

HttpResponse Router::handle_legacy_ip(const HttpRequest& req,
                                      const std::map<std::string, std::string>& query,
                                      const config::AppConfig& cfg,
                                      std::stop_token stop) {
    const auto& scfg = cfg.server;
    if (!check_allowed_query_keys(query, {"v", "format", "iface", "source", "refresh"}, scfg.allow_query_token)) {
        return reject_non_conforming(scfg, 400, "invalid_query", "unknown query parameter", "unknown_query_key");
    }

    resolver::ResolveOptions opts;
    std::string format;
    if (!parse_resolve_query_params(query, "", /*default_text_for_single_family=*/true,
                                    /*accept_header=*/"", /*allow_accept_negotiation=*/false, opts, format)) {
        return reject_non_conforming(
            scfg, 400, "invalid_param", "invalid query parameter value", "invalid_param_value");
    }

    bool refresh_throttled = false;
    if (opts.refresh) {
        const std::string cooldown_key = opts.version + ":" + opts.iface;
        if (!refresh_cooldown_.try_consume(cooldown_key)) {
            opts.refresh = false;
            refresh_throttled = true;
        }
    }

    auto res = resolver_->resolve(opts, stop);
    if (!res.has_value()) {
        const int status = res.error().is(core::ErrorCode::InterfaceNotFound) ? 404 : 500;
        if (format == "json") {
            core::JsonValue err_obj = core::JsonValue::object();
            err_obj.set("error", core::JsonValue(res.error().message));
            auto resp = HttpResponse::json(status, err_obj.dump());
            if (refresh_throttled) {
                resp.headers.emplace_back("X-IPPeek-Refresh-Throttled", "1");
            }
            return resp;
        }
        auto resp = HttpResponse::text(status, res.error().message);
        if (refresh_throttled) {
            resp.headers.emplace_back("X-IPPeek-Refresh-Throttled", "1");
        }
        return resp;
    }

    const auto& out = res.value();
    HttpResponse resp;
    if (format == "json") {
        core::JsonValue ov = core::JsonValue::object();
        if (!kVersion.empty()) {
            ov.set("version", core::JsonValue(kVersion));
        }
        if (out.ipv4.has_value()) {
            ov.set("ipv4", build_legacy_ip_result_json(*out.ipv4));
        }
        if (out.ipv6.has_value()) {
            ov.set("ipv6", build_legacy_ip_result_json(*out.ipv6));
        }
        if (!out.interfaces.empty()) {
            core::JsonValue ifaces = core::JsonValue::array();
            for (const auto& info : out.interfaces) {
                ifaces.push_back(build_legacy_interface_json(info));
            }
            ov.set("interfaces", std::move(ifaces));
        }
        if (!req.client_ip.empty()) {
            ov.set("client_ip", core::JsonValue(req.client_ip));
        }
        if (!hostname_.empty()) {
            ov.set("hostname", core::JsonValue(hostname_));
        }
        ov.set("timestamp", core::JsonValue(core::format_rfc3339_utc(clock_->system_now())));
        resp = HttpResponse::json(200, ov.dump());
    } else {
        resp = build_text_ip_response(opts.version, out);
    }

    if (refresh_throttled) {
        resp.headers.emplace_back("X-IPPeek-Refresh-Throttled", "1");
    }
    return resp;
}

HttpResponse Router::handle_v1_ip(const HttpRequest& req,
                                  const std::map<std::string, std::string>& query,
                                  std::string_view forced_version,
                                  const config::AppConfig& cfg,
                                  std::stop_token stop) {
    const auto& scfg = cfg.server;
    const bool keys_ok = forced_version.empty()
                             ? check_allowed_query_keys(
                                   query, {"v", "format", "iface", "source", "refresh"}, scfg.allow_query_token)
                             : check_allowed_query_keys(
                                   query, {"format", "iface", "source", "refresh"}, scfg.allow_query_token);
    if (!keys_ok) {
        return reject_non_conforming(scfg, 400, "invalid_query", "unknown query parameter", "unknown_query_key");
    }

    resolver::ResolveOptions opts;
    std::string format;
    if (!parse_resolve_query_params(query, forced_version, /*default_text_for_single_family=*/!forced_version.empty(),
                                    req.header("accept"), /*allow_accept_negotiation=*/true, opts, format)) {
        return reject_non_conforming(
            scfg, 400, "invalid_param", "invalid query parameter value", "invalid_param_value");
    }

    bool refresh_throttled = false;
    if (opts.refresh) {
        const std::string cooldown_key = opts.version + ":" + opts.iface;
        if (!refresh_cooldown_.try_consume(cooldown_key)) {
            opts.refresh = false;
            refresh_throttled = true;
        }
    }

    auto res = resolver_->resolve(opts, stop);
    if (!res.has_value()) {
        const int status = res.error().is(core::ErrorCode::InterfaceNotFound) ? 404 : 500;
        HttpResponse resp =
            (format == "text")
                ? HttpResponse::text(status, res.error().message)
                : HttpResponse::json_error(status, core::error_code_name(res.error().code), res.error().message);
        if (refresh_throttled) {
            resp.headers.emplace_back("X-IPPeek-Refresh-Throttled", "1");
        }
        return resp;
    }

    const auto& out = res.value();
    HttpResponse resp;
    if (format == "text") {
        resp = build_text_ip_response(opts.version, out);
    } else {
        const std::string& effective_node_id = cfg.node_id.empty() ? hostname_ : cfg.node_id;
        core::JsonValue payload = core::JsonValue::object();
        payload.set("api_version", core::JsonValue(kApiVersion));
        payload.set("version", core::JsonValue(kVersion));
        payload.set("node_id", core::JsonValue(effective_node_id));
        payload.set("hostname", core::JsonValue(hostname_));
        payload.set("client_ip", core::JsonValue(req.client_ip));
        payload.set("timestamp", core::JsonValue(core::format_rfc3339_utc(clock_->system_now())));

        if (out.ipv4.has_value()) {
            payload.set("ipv4", build_v1_ip_result_json(*out.ipv4));
        }
        if (out.ipv6.has_value()) {
            payload.set("ipv6", build_v1_ip_result_json(*out.ipv6));
        }
        if (!out.interfaces.empty()) {
            core::JsonValue ifaces = core::JsonValue::array();
            for (const auto& info : out.interfaces) {
                ifaces.push_back(build_v1_interface_json(info, /*include_addrs=*/false));
            }
            payload.set("interfaces", std::move(ifaces));
        }
        resp = HttpResponse::json(200, payload.dump());
    }

    if (refresh_throttled) {
        resp.headers.emplace_back("X-IPPeek-Refresh-Throttled", "1");
    }
    return resp;
}

HttpResponse Router::handle_v1_interfaces(const HttpRequest& /*req*/,
                                          const std::map<std::string, std::string>& query,
                                          const config::AppConfig& cfg) {
    const auto& scfg = cfg.server;
    if (!check_allowed_query_keys(query, {"include_loopback"}, scfg.allow_query_token)) {
        return reject_non_conforming(scfg, 400, "invalid_query", "unknown query parameter", "unknown_query_key");
    }

    bool include_loopback = false;
    if (!parse_bool_param(query_value(query, "include_loopback"), include_loopback)) {
        return reject_non_conforming(
            scfg, 400, "invalid_param", "invalid include_loopback parameter", "invalid_param_value");
    }

    auto res = resolver_->list_interfaces(include_loopback);
    if (!res.has_value()) {
        return HttpResponse::json_error(500, core::error_code_name(res.error().code), res.error().message);
    }

    const std::string& effective_node_id = cfg.node_id.empty() ? hostname_ : cfg.node_id;
    core::JsonValue payload = core::JsonValue::object();
    payload.set("api_version", core::JsonValue(kApiVersion));
    payload.set("version", core::JsonValue(kVersion));
    payload.set("node_id", core::JsonValue(effective_node_id));
    payload.set("hostname", core::JsonValue(hostname_));
    payload.set("timestamp", core::JsonValue(core::format_rfc3339_utc(clock_->system_now())));

    core::JsonValue ifaces = core::JsonValue::array();
    for (const auto& info : res.value()) {
        ifaces.push_back(build_v1_interface_json(info, /*include_addrs=*/true));
    }
    payload.set("interfaces", std::move(ifaces));
    return HttpResponse::json(200, payload.dump());
}

HttpResponse Router::handle_v1_health(const config::AppConfig& /*cfg*/) {
    const auto uptime = std::max<std::int64_t>(
        0, std::chrono::duration_cast<std::chrono::seconds>(clock_->steady_now() - started_at_).count());

    core::JsonValue payload = core::JsonValue::object();
    payload.set("status", core::JsonValue("ok"));
    payload.set("version", core::JsonValue(kVersion));
    payload.set("api_version", core::JsonValue(kApiVersion));
    payload.set("uptime_sec", core::JsonValue(static_cast<std::uint64_t>(uptime)));
    return HttpResponse::json(200, payload.dump());
}

HttpResponse Router::handle_v1_status(const config::AppConfig& cfg) {
    const auto uptime = std::max<std::int64_t>(
        0, std::chrono::duration_cast<std::chrono::seconds>(clock_->steady_now() - started_at_).count());
    const std::string& effective_node_id = cfg.node_id.empty() ? hostname_ : cfg.node_id;

    core::JsonValue payload = core::JsonValue::object();
    payload.set("api_version", core::JsonValue(kApiVersion));
    payload.set("mode", core::JsonValue(config::run_mode_name(cfg.mode)));
    payload.set("node_id", core::JsonValue(effective_node_id));
    payload.set("hostname", core::JsonValue(hostname_));
    payload.set("version", core::JsonValue(kVersion));
    payload.set("uptime_sec", core::JsonValue(static_cast<std::uint64_t>(uptime)));
    payload.set("tls_enabled", core::JsonValue(kTlsEnabled));
    payload.set("timestamp", core::JsonValue(core::format_rfc3339_utc(clock_->system_now())));

    core::JsonValue prober_obj = core::JsonValue::object();
    core::JsonValue sources_arr = core::JsonValue::array();
    if (prober_) {
        const probe::ProberMetrics m = prober_->metrics();
        prober_obj.set("cache_hits", core::JsonValue(m.cache_hits));
        prober_obj.set("cache_misses", core::JsonValue(m.cache_misses));
        prober_obj.set("coalesced_requests", core::JsonValue(m.coalesced_requests));
        prober_obj.set("cache_entries", core::JsonValue(static_cast<std::uint64_t>(m.cache_entries)));
        for (const auto& s : m.sources) {
            core::JsonValue sobj = core::JsonValue::object();
            sobj.set("url", core::JsonValue(s.url));
            sobj.set("family", core::JsonValue(net::ip_family_name(s.family)));
            sobj.set("successes", core::JsonValue(s.successes));
            sobj.set("failures", core::JsonValue(s.failures));
            sobj.set("consecutive_failures", core::JsonValue(static_cast<std::uint64_t>(s.consecutive_failures)));
            sobj.set("cooling_down", core::JsonValue(s.cooling_down));
            sobj.set("last_error", core::JsonValue(s.last_error));
            sources_arr.push_back(std::move(sobj));
        }
    } else {
        prober_obj.set("cache_hits", core::JsonValue(static_cast<std::uint64_t>(0)));
        prober_obj.set("cache_misses", core::JsonValue(static_cast<std::uint64_t>(0)));
        prober_obj.set("coalesced_requests", core::JsonValue(static_cast<std::uint64_t>(0)));
        prober_obj.set("cache_entries", core::JsonValue(static_cast<std::uint64_t>(0)));
    }
    prober_obj.set("sources", std::move(sources_arr));
    payload.set("prober", std::move(prober_obj));

    core::JsonValue reporter_obj = core::JsonValue::object();
    const bool reporter_active = (reporter_ctrl_ != nullptr && cfg.mode != config::RunMode::Server);
    reporter_obj.set("enabled", core::JsonValue(reporter_active));
    core::JsonValue targets_arr = core::JsonValue::array();
    if (reporter_ctrl_) {
        for (const auto& st : reporter_ctrl_->status_snapshot()) {
            core::JsonValue tobj = core::JsonValue::object();
            tobj.set("name", core::JsonValue(st.name));
            tobj.set("url", core::JsonValue(st.redacted_url));
            tobj.set("seq", core::JsonValue(st.seq));
            tobj.set("last_event", core::JsonValue(st.last_event));
            tobj.set("last_ipv4", core::JsonValue(st.last_ipv4));
            tobj.set("last_ipv6", core::JsonValue(st.last_ipv6));
            tobj.set("last_success_at", core::JsonValue(st.last_success_at));
            tobj.set("last_attempt_at", core::JsonValue(st.last_attempt_at));
            tobj.set("last_error", core::JsonValue(st.last_error));
            tobj.set("total_successes", core::JsonValue(st.total_successes));
            tobj.set("total_failures", core::JsonValue(st.total_failures));
            tobj.set("consecutive_failures", core::JsonValue(st.consecutive_failures));
            tobj.set("retry_pending", core::JsonValue(st.retry_pending));
            targets_arr.push_back(std::move(tobj));
        }
    }
    reporter_obj.set("targets", std::move(targets_arr));
    payload.set("reporter", std::move(reporter_obj));

    return HttpResponse::json(200, payload.dump());
}

HttpResponse Router::handle_v1_report_trigger(const std::map<std::string, std::string>& query,
                                             const config::AppConfig& cfg) {
    const auto& scfg = cfg.server;
    if (!check_allowed_query_keys(query, {"target"}, scfg.allow_query_token)) {
        return reject_non_conforming(scfg, 400, "invalid_query", "unknown query parameter", "unknown_query_key");
    }

    const std::string_view target = query_value(query, "target");
    if (!is_valid_token_like_name(target, 64)) {
        return reject_non_conforming(
            scfg, 400, "invalid_param", "invalid target parameter", "invalid_param_value");
    }

    if (!reporter_ctrl_ || cfg.mode == config::RunMode::Server) {
        return HttpResponse::json_error(
            409, "reporter_disabled", "active reporter is not enabled in current mode");
    }

    const auto results = reporter_ctrl_->trigger_now(target);
    if (!target.empty() && results.empty()) {
        return HttpResponse::json_error(404, "target_not_found", "report target not found");
    }

    core::JsonValue payload = core::JsonValue::object();
    payload.set("api_version", core::JsonValue(kApiVersion));
    payload.set("triggered", core::JsonValue(true));
    core::JsonValue arr = core::JsonValue::array();
    for (const auto& r : results) {
        core::JsonValue robj = core::JsonValue::object();
        robj.set("name", core::JsonValue(r.name));
        robj.set("ok", core::JsonValue(r.ok));
        robj.set("http_status", core::JsonValue(r.http_status));
        robj.set("seq", core::JsonValue(r.seq));
        robj.set("error", core::JsonValue(r.error));
        arr.push_back(std::move(robj));
    }
    payload.set("results", std::move(arr));
    return HttpResponse::json(200, payload.dump());
}

}  // namespace ippeek::http
