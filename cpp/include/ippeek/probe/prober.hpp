#pragma once

#include "ippeek/config/config.hpp"
#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/core/thread_pool.hpp"
#include "ippeek/net/http_client.hpp"
#include "ippeek/net/ip_addr.hpp"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::probe {

struct ProbeResult {
    std::string ip;
    std::string probe_url;
    bool cached{false};
};

struct ProbeSourceStatus {
    std::string url;
    net::IpFamily family{net::IpFamily::V4};
    std::uint64_t successes{0};
    std::uint64_t failures{0};
    std::uint32_t consecutive_failures{0};
    bool cooling_down{false};
    std::string last_error;
};

struct ProberMetrics {
    std::uint64_t cache_hits{0};
    std::uint64_t cache_misses{0};
    std::uint64_t coalesced_requests{0};
    std::size_t cache_entries{0};
    std::vector<ProbeSourceStatus> sources;
};

class IExternalProber {
public:
    virtual ~IExternalProber() = default;

    [[nodiscard]] virtual core::Result<ProbeResult> probe(net::IpFamily family,
                                                          std::string_view iface_name,
                                                          std::optional<net::IpAddr> local_ip,
                                                          bool refresh,
                                                          std::stop_token stop = {}) = 0;

    virtual void invalidate(std::string_view iface_name = "") = 0;
    [[nodiscard]] virtual ProberMetrics metrics() const = 0;
};

// Strictly parses a plain-text probe response body and validates target IP family.
[[nodiscard]] core::Result<net::IpAddr> parse_probe_ip(std::string_view raw_body, net::IpFamily family);

class Prober final : public IExternalProber, public std::enable_shared_from_this<Prober> {
public:
    Prober(config::ProbeConfig cfg,
           std::shared_ptr<net::IHttpClient> http_client,
           std::shared_ptr<core::ThreadPool> pool,
           std::shared_ptr<core::IClock> clock = core::default_clock());

    [[nodiscard]] core::Result<ProbeResult> probe(net::IpFamily family,
                                                  std::string_view iface_name,
                                                  std::optional<net::IpAddr> local_ip,
                                                  bool refresh,
                                                  std::stop_token stop = {}) override;

    void invalidate(std::string_view iface_name = "") override;
    void update_config(config::ProbeConfig cfg);
    [[nodiscard]] ProberMetrics metrics() const override;

private:
    struct CacheKey {
        net::IpFamily family{net::IpFamily::V4};
        std::string iface;
        std::string local_ip;

        auto operator<=>(const CacheKey&) const = default;
    };

    struct CacheEntry {
        CacheKey key;
        ProbeResult res;
        core::SteadyTimePoint expires_at;
    };

    struct InflightCall {
        std::mutex mu;
        std::condition_variable cv;
        bool done{false};
        core::Result<ProbeResult> result{core::Error{core::ErrorCode::InternalError, "pending"}};
    };

    struct SourceHealth {
        std::uint64_t successes{0};
        std::uint64_t failures{0};
        std::uint32_t consecutive_failures{0};
        core::SteadyTimePoint cooldown_until{};
        std::string last_error;
    };

    core::Result<ProbeResult> execute_probe_all(net::IpFamily family,
                                                std::vector<std::string> urls,
                                                std::string iface_name,
                                                std::optional<net::IpAddr> local_ip,
                                                core::Milliseconds per_timeout,
                                                core::Milliseconds total_budget,
                                                std::stop_token stop);

    void sweep_expired_locked(core::SteadyTimePoint now);
    void put_cache_locked(const CacheKey& key, const ProbeResult& res, core::SteadyTimePoint now,
                          core::Milliseconds ttl, std::size_t max_entries);

    mutable std::mutex mu_;
    config::ProbeConfig cfg_;
    std::shared_ptr<net::IHttpClient> http_client_;
    std::shared_ptr<core::ThreadPool> pool_;
    std::shared_ptr<core::IClock> clock_;

    // LRU list (front = most recently used) + key index
    std::list<CacheEntry> cache_lru_;
    std::map<CacheKey, std::list<CacheEntry>::iterator> cache_index_;
    std::map<CacheKey, std::shared_ptr<InflightCall>> inflight_;
    std::map<std::pair<net::IpFamily, std::string>, SourceHealth> source_health_;

    std::uint64_t cache_hits_{0};
    std::uint64_t cache_misses_{0};
    std::uint64_t coalesced_requests_{0};
};

}  // namespace ippeek::probe
