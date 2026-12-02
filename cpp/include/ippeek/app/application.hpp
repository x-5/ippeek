#pragma once

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/http/router.hpp"
#include "ippeek/http/server.hpp"
#include "ippeek/net/netlink_linux.hpp"
#include "ippeek/probe/prober.hpp"
#include "ippeek/reporter/reporter.hpp"
#include "ippeek/resolver/resolver.hpp"

#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace ippeek::app {

// Top-level orchestrator for server / agent / hybrid modes with signalfd lifecycle
// management (SIGINT/SIGTERM bounded graceful shutdown + SIGHUP hot config reload).
class Application {
public:
    Application(config::AppConfig initial_config, std::vector<std::string> raw_args);
    ~Application();

    Application(const Application&) = delete;
    Application& operator=(const Application&) = delete;

    // Runs until SIGINT/SIGTERM or stop() is called. Returns process exit code (0 on clean shutdown).
    [[nodiscard]] int run();

    // Reloads configuration from disk + original CLI overrides (invoked on SIGHUP).
    [[nodiscard]] core::Result<void> reload_config();

    void request_stop() noexcept;

private:
    std::vector<std::string> raw_args_;
    std::shared_ptr<core::IClock> clock_;
    std::shared_ptr<config::ConfigStore> config_store_;
    std::shared_ptr<core::Logger> logger_;
    std::shared_ptr<core::ThreadPool> pool_;
    std::shared_ptr<core::ThreadPool> resolver_pool_;
    std::shared_ptr<core::ThreadPool> probe_pool_;
    std::shared_ptr<net::LinuxNetlinkInterfaceProvider> iface_provider_;
    std::shared_ptr<net::ISocketBinder> socket_binder_;
    std::shared_ptr<net::IDnsResolver> dns_resolver_;
    std::shared_ptr<net::IHttpClient> http_client_;
    std::shared_ptr<probe::Prober> prober_;
    std::shared_ptr<resolver::Resolver> resolver_;
    std::shared_ptr<net::NetlinkWatcher> netlink_watcher_;
    std::shared_ptr<reporter::Reporter> reporter_;
    std::shared_ptr<http::Router> router_;
    std::shared_ptr<http::EpollServer> server_;

    std::atomic<bool> stop_requested_{false};
    int stop_event_fd_{-1};
};

}  // namespace ippeek::app
