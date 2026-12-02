#pragma once

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/core/log.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/http/parser.hpp"
#include "ippeek/http/rate_limiter.hpp"
#include "ippeek/http/router.hpp"

#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace ippeek::http {

// Non-blocking Linux epoll HTTP/1.1 Reactor server:
// - Strict Slowloris read-header timeout
// - Global & per-IP connection limit at accept() with instant 0-byte drop
// - Keep-Alive idle connection management
// - Offloads business handling to bounded ThreadPool and wakes epoll via eventfd
// - Bounded graceful shutdown (closes idle connections immediately, waits up to shutdown_timeout for in-flight)
class EpollServer {
public:
    EpollServer(std::shared_ptr<config::ConfigStore> config_store,
                std::shared_ptr<Router> router,
                std::shared_ptr<core::ThreadPool> pool,
                std::shared_ptr<core::Logger> logger,
                std::shared_ptr<core::IClock> clock = core::default_clock());

    ~EpollServer();

    EpollServer(const EpollServer&) = delete;
    EpollServer& operator=(const EpollServer&) = delete;

    // Binds and listens on configured address (supports ":8080", "127.0.0.1:0", "[::1]:0", "0.0.0.0:8080").
    [[nodiscard]] core::Result<void> start();

    // Initiates bounded graceful shutdown and joins the epoll loop thread. Idempotent.
    void stop();

    // Updates runtime connection limits after SIGHUP reload.
    void on_config_reloaded();

    [[nodiscard]] bool running() const noexcept { return running_.load(std::memory_order_acquire); }
    [[nodiscard]] std::uint16_t bound_port() const noexcept { return bound_port_.load(std::memory_order_acquire); }
    [[nodiscard]] std::string bound_address() const;

private:
    struct Connection {
        enum class Phase : std::uint8_t {
            ReadingHeaders = 0,
            Processing,
            Writing,
        };

        int fd{-1};
        std::uint64_t id{0};
        std::string peer_ip;
        ConnectionLimiter::Guard conn_guard;
        Phase phase{Phase::ReadingHeaders};
        HttpRequestParser parser;
        std::string read_overflow;  // leftover pipelined bytes
        std::string write_buf;
        std::size_t write_offset{0};
        bool keep_alive_after_write{false};
        std::size_t requests_served{0};
        core::SteadyTimePoint deadline{};
    };

    struct CompletedWork {
        std::uint64_t conn_id{0};
        int fd{-1};
        bool head_only{false};
        bool req_keep_alive{false};
        std::string peer_ip;
        std::string method;
        std::string path;
        std::string raw_query;
        HttpResponse response;
    };

    void event_loop();
    void handle_accept(int epfd);
    void handle_readable(int epfd, Connection& conn);
    void handle_writable(int epfd, Connection& conn);
    void drain_completed(int epfd);
    void sweep_timeouts(int epfd);
    void close_connection(int epfd, std::uint64_t conn_id, bool log_drop = false, std::string_view reason = "");
    void wake_loop() noexcept;
    void mod_epoll(int epfd, int fd, std::uint32_t events);

    std::shared_ptr<config::ConfigStore> config_store_;
    std::shared_ptr<Router> router_;
    std::shared_ptr<core::ThreadPool> pool_;
    std::shared_ptr<core::Logger> logger_;
    std::shared_ptr<core::IClock> clock_;

    ConnectionLimiter conn_limiter_;
    int listen_fd_{-1};
    int wake_fd_{-1};
    std::atomic<bool> running_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<std::uint16_t> bound_port_{0};
    std::string bound_addr_;
    std::thread loop_thread_;

    std::uint64_t next_conn_id_{1};
    std::map<std::uint64_t, std::unique_ptr<Connection>> conns_by_id_;
    std::map<int, std::uint64_t> fd_to_id_;

    std::mutex completed_mu_;
    std::deque<CompletedWork> completed_queue_;
    std::atomic<std::size_t> inflight_workers_{0};
};

}  // namespace ippeek::http
