#pragma once

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/net/ip_addr.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::http {

// Reverse-proxy / CDN client IP headers in precedence order (normalized lowercase keys).
struct ProxyHeaders {
    std::string_view cf_connecting_ip{};
    std::string_view true_client_ip{};
    std::string_view x_forwarded_for{};
    std::string_view x_real_ip{};
    std::string_view forwarded{};
};

// Matches peer IP against configured trusted proxy CIDR ranges and extracts client IP
// from Cloudflare / reverse-proxy headers safely.
class TrustedProxyMatcher {
public:
    TrustedProxyMatcher(bool enabled, const std::vector<std::string>& cidr_list);

    [[nodiscard]] bool is_trusted_peer(std::string_view peer_ip) const noexcept;
    [[nodiscard]] std::string extract_client_ip(std::string_view peer_ip,
                                                const ProxyHeaders& headers) const;
    [[nodiscard]] std::string extract_client_ip(std::string_view peer_ip,
                                                std::string_view x_forwarded_for,
                                                std::string_view x_real_ip) const;

private:
    bool enabled_{false};
    std::vector<net::CidrPrefix> cidrs_;
};

// Tracks global and per-IP active TCP connections with RAII release guards.
class ConnectionLimiter {
public:
    enum class RejectReason : std::uint8_t {
        None = 0,
        PerIpLimit,
        GlobalLimit,
    };

    class Guard {
    public:
        Guard() noexcept = default;
        Guard(ConnectionLimiter* owner, std::string ip) noexcept : owner_(owner), ip_(std::move(ip)) {}
        ~Guard() { release(); }

        Guard(const Guard&) = delete;
        Guard& operator=(const Guard&) = delete;

        Guard(Guard&& other) noexcept : owner_(other.owner_), ip_(std::move(other.ip_)) {
            other.owner_ = nullptr;
        }
        Guard& operator=(Guard&& other) noexcept {
            if (this != &other) {
                release();
                owner_ = other.owner_;
                ip_ = std::move(other.ip_);
                other.owner_ = nullptr;
            }
            return *this;
        }

        [[nodiscard]] bool acquired() const noexcept { return owner_ != nullptr; }
        void release() noexcept;

    private:
        ConnectionLimiter* owner_{nullptr};
        std::string ip_;
    };

    ConnectionLimiter(std::size_t max_global, std::size_t max_per_ip);

    void reconfigure(std::size_t max_global, std::size_t max_per_ip);
    [[nodiscard]] Guard try_acquire(std::string_view ip, RejectReason& reason);

    [[nodiscard]] std::size_t active_global() const;
    [[nodiscard]] std::size_t active_for_ip(std::string_view ip) const;

private:
    friend class Guard;
    void release_slot(const std::string& ip) noexcept;

    mutable std::mutex mu_;
    std::size_t max_global_;
    std::size_t max_per_ip_;
    std::size_t current_global_{0};
    std::map<std::string, std::size_t, std::less<>> per_ip_;
};

// Application-layer per-IP token bucket QPS limiter with bounded map cardinality.
class QpsRateLimiter {
public:
    QpsRateLimiter(double qps,
                   int burst,
                   std::shared_ptr<core::IClock> clock = core::default_clock(),
                   std::size_t max_tracked_ips = 4096);

    void reconfigure(double qps, int burst);

    // Returns true if allowed; when false, retry_after_ms indicates minimum wait time.
    [[nodiscard]] bool allow(std::string_view client_ip, core::Milliseconds* retry_after_ms = nullptr);

private:
    struct Bucket {
        double tokens{0.0};
        core::SteadyTimePoint last_refill;
        core::SteadyTimePoint last_seen;
    };

    void evict_stale_locked(core::SteadyTimePoint now);

    mutable std::mutex mu_;
    double qps_;
    int burst_;
    std::shared_ptr<core::IClock> clock_;
    std::size_t max_tracked_ips_;
    std::map<std::string, Bucket, std::less<>> buckets_;
};

// Prevents refresh=1 cache-busting abuse on external probes.
class RefreshCooldown {
public:
    explicit RefreshCooldown(core::Milliseconds cooldown,
                             std::shared_ptr<core::IClock> clock = core::default_clock(),
                             std::size_t max_keys = 1024);

    void reconfigure(core::Milliseconds cooldown);

    // Returns true if a refresh is permitted now (and stamps the key);
    // returns false if still within cooldown window.
    [[nodiscard]] bool try_consume(std::string_view key, core::Milliseconds* retry_after_ms = nullptr);

private:
    mutable std::mutex mu_;
    core::Milliseconds cooldown_;
    std::shared_ptr<core::IClock> clock_;
    std::size_t max_keys_;
    std::map<std::string, core::SteadyTimePoint, std::less<>> last_refresh_;
};

}  // namespace ippeek::http
