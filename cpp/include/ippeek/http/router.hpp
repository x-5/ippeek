#pragma once

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/http/rate_limiter.hpp"
#include "ippeek/http/types.hpp"
#include "ippeek/probe/prober.hpp"
#include "ippeek/resolver/resolver.hpp"

#include <functional>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::reporter {
class IReporterControl;
}

namespace ippeek::http {

class Router {
public:
    Router(std::shared_ptr<config::ConfigStore> config_store,
           std::shared_ptr<resolver::Resolver> resolver,
           std::shared_ptr<probe::IExternalProber> prober,
           std::shared_ptr<core::Logger> logger,
           std::shared_ptr<core::IClock> clock = core::default_clock(),
           std::shared_ptr<reporter::IReporterControl> reporter_ctrl = nullptr);

    // Rebuilds cached Proxy/RateLimiter parameters after SIGHUP config reload.
    void on_config_reloaded();

    // Resolves effective client IP for logging and rate limiting.
    [[nodiscard]] std::string resolve_client_ip(const HttpRequest& req) const;

    // Handles a fully parsed HTTP request and returns an HttpResponse (or 444 drop marker).
    [[nodiscard]] HttpResponse handle(HttpRequest& req, std::stop_token stop = {});

private:
    [[nodiscard]] bool authenticate(const HttpRequest& req,
                                    const std::map<std::string, std::string>& query,
                                    const config::ServerConfig& scfg) const;

    [[nodiscard]] HttpResponse reject_non_conforming(const config::ServerConfig& scfg,
                                                     int std_status,
                                                     std::string_view code,
                                                     std::string_view message,
                                                     std::string drop_reason) const;

    [[nodiscard]] HttpResponse handle_legacy_ip(const HttpRequest& req,
                                                const std::map<std::string, std::string>& query,
                                                const config::AppConfig& cfg,
                                                std::stop_token stop);

    [[nodiscard]] HttpResponse handle_v1_ip(const HttpRequest& req,
                                            const std::map<std::string, std::string>& query,
                                            std::string_view forced_version,
                                            const config::AppConfig& cfg,
                                            std::stop_token stop);

    [[nodiscard]] HttpResponse handle_v1_interfaces(const HttpRequest& req,
                                                    const std::map<std::string, std::string>& query,
                                                    const config::AppConfig& cfg);

    [[nodiscard]] HttpResponse handle_v1_status(const config::AppConfig& cfg);
    [[nodiscard]] HttpResponse handle_v1_health(const config::AppConfig& cfg);
    [[nodiscard]] HttpResponse handle_v1_report_trigger(const std::map<std::string, std::string>& query,
                                                        const config::AppConfig& cfg);

    std::shared_ptr<config::ConfigStore> config_store_;
    std::shared_ptr<resolver::Resolver> resolver_;
    std::shared_ptr<probe::IExternalProber> prober_;
    std::shared_ptr<core::Logger> logger_;
    std::shared_ptr<core::IClock> clock_;
    std::shared_ptr<reporter::IReporterControl> reporter_ctrl_;

    core::SteadyTimePoint started_at_;
    std::string hostname_;

    mutable std::mutex reload_mu_;
    std::shared_ptr<TrustedProxyMatcher> proxy_matcher_;
    QpsRateLimiter qps_limiter_;
    RefreshCooldown refresh_cooldown_;
};

}  // namespace ippeek::http
