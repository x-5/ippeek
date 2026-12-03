#include "ippeek/app/application.hpp"

#include "ippeek/net/dns_resolver.hpp"
#include "ippeek/net/http_client.hpp"
#include "ippeek/net/socket_binder.hpp"
#include "ippeek/version.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <unistd.h>
#include <utility>

namespace ippeek::app {

namespace {

void block_managed_signals() noexcept {
    sigset_t mask;
    ::sigemptyset(&mask);
    ::sigaddset(&mask, SIGINT);
    ::sigaddset(&mask, SIGTERM);
    ::sigaddset(&mask, SIGHUP);
    ::sigaddset(&mask, SIGPIPE);
    ::pthread_sigmask(SIG_BLOCK, &mask, nullptr);
}

std::string errno_text(int err) {
    return std::string(std::strerror(err));
}

}  // namespace

Application::Application(config::AppConfig initial_config, std::vector<std::string> raw_args)
    : raw_args_(std::move(raw_args)) {
    // Block SIGINT/SIGTERM/SIGHUP/SIGPIPE before creating any worker threads
    // so every thread inherits the blocked mask and signalfd reliably receives signals.
    block_managed_signals();

    stop_event_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

    const std::size_t worker_threads = std::max<std::size_t>(1, initial_config.worker_threads);
    const core::LogLevel init_level = initial_config.log_level;
    const core::LogFormat init_format = initial_config.log_format;
    const bool init_quiet_drops = initial_config.server.quiet_drops;
    const config::ProbeConfig init_probe_cfg = initial_config.probe;

    clock_ = std::make_shared<core::SystemClock>();
    config_store_ = std::make_shared<config::ConfigStore>(std::move(initial_config));
    logger_ = std::make_shared<core::Logger>(init_level, init_format, clock_);
    logger_->set_quiet_drops(init_quiet_drops);

    pool_ = std::make_shared<core::ThreadPool>(worker_threads);
    resolver_pool_ = std::make_shared<core::ThreadPool>(std::max<std::size_t>(2, worker_threads));
    probe_pool_ = std::make_shared<core::ThreadPool>(std::max<std::size_t>(4, worker_threads));
    iface_provider_ = std::make_shared<net::LinuxNetlinkInterfaceProvider>();
    socket_binder_ = std::make_shared<net::PosixSocketBinder>();
    dns_resolver_ = std::make_shared<net::UdpDnsResolver>(socket_binder_);
    http_client_ = std::make_shared<net::HttpClient>(socket_binder_, dns_resolver_, clock_);
    prober_ = std::make_shared<probe::Prober>(init_probe_cfg, http_client_, probe_pool_, clock_);
    resolver_ = std::make_shared<resolver::Resolver>(iface_provider_, prober_, resolver_pool_);
    netlink_watcher_ = std::make_shared<net::NetlinkWatcher>();
    reporter_ = std::make_shared<reporter::Reporter>(config_store_, resolver_, http_client_, logger_, clock_);
    router_ = std::make_shared<http::Router>(config_store_, resolver_, prober_, logger_, clock_, reporter_);
    server_ = std::make_shared<http::EpollServer>(config_store_, router_, pool_, logger_, clock_);
}

Application::~Application() {
    if (netlink_watcher_) {
        netlink_watcher_->stop();
    }
    if (server_) {
        server_->stop();
    }
    if (reporter_) {
        reporter_->stop();
    }
    if (pool_) {
        pool_->shutdown();
    }
    if (resolver_pool_) {
        resolver_pool_->shutdown();
    }
    if (probe_pool_) {
        probe_pool_->shutdown();
    }
    if (stop_event_fd_ >= 0) {
        ::close(stop_event_fd_);
        stop_event_fd_ = -1;
    }
}

void Application::request_stop() noexcept {
    stop_requested_.store(true, std::memory_order_release);
    if (stop_event_fd_ >= 0) {
        const std::uint64_t one = 1;
        ssize_t n = 0;
        do {
            n = ::write(stop_event_fd_, &one, sizeof(one));
        } while (n < 0 && errno == EINTR);
        (void)n;
    }
}

core::Result<void> Application::reload_config() {
    auto loaded = config::load_config(raw_args_);
    if (!loaded.has_value()) {
        if (logger_) {
            logger_->error("config_reload_failed",
                           {{"code", std::string(core::error_code_name(loaded.error().code))},
                            {"error", core::sanitize_log_field(loaded.error().message)}});
        }
        return core::Result<void>::fail(loaded.error());
    }

    const auto old_cfg = config_store_->get();
    auto next_cfg = std::move(loaded.value());

    if (next_cfg.mode != old_cfg->mode) {
        if (logger_) {
            logger_->warn("config_reload_restart_required",
                          {{"field", "mode"},
                           {"active", std::string(config::run_mode_name(old_cfg->mode))},
                           {"requested", std::string(config::run_mode_name(next_cfg.mode))}});
        }
        next_cfg.mode = old_cfg->mode;
    }
    if (next_cfg.server.listen != old_cfg->server.listen) {
        if (logger_) {
            logger_->warn("config_reload_restart_required",
                          {{"field", "server.listen"},
                           {"active", core::sanitize_log_field(old_cfg->server.listen)},
                           {"requested", core::sanitize_log_field(next_cfg.server.listen)}});
        }
    }

    config_store_->update(next_cfg);

    if (logger_) {
        logger_->set_level(next_cfg.log_level);
        logger_->set_format(next_cfg.log_format);
        logger_->set_quiet_drops(next_cfg.server.quiet_drops);
    }
    if (prober_) {
        prober_->update_config(next_cfg.probe);
    }
    if (router_) {
        router_->on_config_reloaded();
    }
    if (server_) {
        server_->on_config_reloaded();
    }
    if (reporter_) {
        reporter_->on_config_reloaded();
    }

    if (logger_) {
        logger_->info("config_reloaded",
                      {{"mode", std::string(config::run_mode_name(next_cfg.mode))},
                       {"report_targets", std::to_string(next_cfg.report.targets.size())},
                       {"tokens_count", std::to_string(next_cfg.server.tokens.size())}});
    }

    return core::Result<void>::ok();
}

int Application::run() {
    block_managed_signals();

    if (stop_event_fd_ < 0) {
        stop_event_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (stop_event_fd_ < 0) {
            logger_->error("eventfd_create_failed", {{"error", errno_text(errno)}});
            return 1;
        }
    }

    sigset_t sfd_mask;
    ::sigemptyset(&sfd_mask);
    ::sigaddset(&sfd_mask, SIGINT);
    ::sigaddset(&sfd_mask, SIGTERM);
    ::sigaddset(&sfd_mask, SIGHUP);

    net::ScopedFd signal_fd(::signalfd(-1, &sfd_mask, SFD_NONBLOCK | SFD_CLOEXEC));
    if (!signal_fd.valid()) {
        logger_->error("signalfd_create_failed", {{"error", errno_text(errno)}});
        return 1;
    }

    auto shutdown_all = [this]() {
        if (netlink_watcher_) {
            netlink_watcher_->stop();
        }
        if (server_) {
            server_->stop();
        }
        if (reporter_) {
            reporter_->stop();
        }
        if (pool_) {
            pool_->shutdown();
        }
        if (resolver_pool_) {
            resolver_pool_->shutdown();
        }
        if (probe_pool_) {
            probe_pool_->shutdown();
        }
    };

    const auto cfg = config_store_->get();
    const bool enable_server = (cfg->mode == config::RunMode::Server || cfg->mode == config::RunMode::Hybrid);
    const bool enable_reporter = (cfg->mode == config::RunMode::Agent || cfg->mode == config::RunMode::Hybrid);

    if (cfg->report.watch_netlink) {
        auto nl_res = netlink_watcher_->start([this, enable_reporter](const net::NetlinkEvent& ev) {
            if (prober_) {
                prober_->invalidate(ev.iface_name);
            }
            if (enable_reporter && reporter_) {
                reporter_->notify_network_change(ev.iface_name);
            }
        });
        if (!nl_res.has_value()) {
            logger_->warn("netlink_watcher_degraded",
                          {{"error", core::sanitize_log_field(nl_res.error().message)},
                           {"fallback", "periodic_polling"}});
        }
    }

    if (enable_reporter) {
        auto rep_res = reporter_->start();
        if (!rep_res.has_value()) {
            logger_->error("reporter_start_failed",
                           {{"error", core::sanitize_log_field(rep_res.error().message)}});
            shutdown_all();
            return 1;
        }
    }

    if (enable_server) {
        auto srv_res = server_->start();
        if (!srv_res.has_value()) {
            logger_->error("server_start_failed",
                           {{"listen", core::sanitize_log_field(cfg->server.listen)},
                            {"error", core::sanitize_log_field(srv_res.error().message)}});
            shutdown_all();
            return 1;
        }
    }

    std::vector<core::LogField> summary{
        {"mode", std::string(config::run_mode_name(cfg->mode))},
        {"version", std::string(ippeek::kVersion)},
        {"tls_enabled", ippeek::kTlsEnabled ? "true" : "false"},
        {"listen", enable_server ? server_->bound_address() : std::string("disabled")},
        {"report_targets", std::to_string(enable_reporter ? cfg->report.targets.size() : std::size_t{0})},
    };
    logger_->info("ippeek_started", summary);

    std::array<struct pollfd, 2> pfds{};
    pfds[0].fd = signal_fd.get();
    pfds[0].events = POLLIN;
    pfds[1].fd = stop_event_fd_;
    pfds[1].events = POLLIN;

    while (!stop_requested_.load(std::memory_order_acquire)) {
        pfds[0].revents = 0;
        pfds[1].revents = 0;

        const int rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            logger_->error("main_loop_poll_failed", {{"error", errno_text(errno)}});
            break;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            std::uint64_t val = 0;
            while (::read(stop_event_fd_, &val, sizeof(val)) > 0) {
            }
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            bool should_exit = false;
            while (true) {
                struct signalfd_siginfo info{};
                const ssize_t n = ::read(signal_fd.get(), &info, sizeof(info));
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    logger_->error("signalfd_read_failed", {{"error", errno_text(errno)}});
                    should_exit = true;
                    break;
                }
                if (static_cast<std::size_t>(n) != sizeof(info)) {
                    break;
                }

                if (info.ssi_signo == SIGHUP) {
                    logger_->info("signal_received", {{"signal", "SIGHUP"}});
                    (void)reload_config();
                } else if (info.ssi_signo == SIGINT || info.ssi_signo == SIGTERM) {
                    logger_->info("signal_received",
                                  {{"signal", info.ssi_signo == SIGINT ? "SIGINT" : "SIGTERM"}});
                    should_exit = true;
                }
            }
            if (should_exit) {
                break;
            }
        }
    }

    logger_->info("ippeek_stopping");
    shutdown_all();
    logger_->info("ippeek_stopped");
    return 0;
}

}  // namespace ippeek::app
