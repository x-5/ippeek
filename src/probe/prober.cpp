#include "ippeek/probe/prober.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <utility>

namespace ippeek::probe {

namespace {

std::string_view trim_ascii_whitespace(std::string_view sv) noexcept {
    auto is_ws = [](char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
    };
    while (!sv.empty() && is_ws(sv.front())) {
        sv.remove_prefix(1U);
    }
    while (!sv.empty() && is_ws(sv.back())) {
        sv.remove_suffix(1U);
    }
    return sv;
}

core::Milliseconds compute_cooldown(std::uint32_t consecutive_failures) noexcept {
    if (consecutive_failures == 0U) {
        return core::Milliseconds{0};
    }
    const std::uint32_t shift = std::min<std::uint32_t>(consecutive_failures - 1U, 4U);
    const std::int64_t ms = 5000LL * (1LL << shift);
    return core::Milliseconds{std::min<std::int64_t>(ms, 60000LL)};
}

}  // namespace

core::Result<net::IpAddr> parse_probe_ip(std::string_view raw_body, net::IpFamily family) {
    if (family != net::IpFamily::V4 && family != net::IpFamily::V6) {
        return core::Result<net::IpAddr>::fail(core::ErrorCode::InvalidArgument,
                                               "probe target family must be IPv4 or IPv6");
    }

    const std::string_view trimmed = trim_ascii_whitespace(raw_body);
    if (trimmed.empty()) {
        return core::Result<net::IpAddr>::fail(core::ErrorCode::ProbeFailed, "empty probe response body");
    }

    const auto parsed = net::IpAddr::parse(trimmed);
    if (!parsed.has_value() || !parsed->is_valid()) {
        return core::Result<net::IpAddr>::fail(core::ErrorCode::ProbeFailed,
                                               "invalid IP in probe response");
    }

    if (parsed->is_unspecified() || parsed->is_multicast() || parsed->is_v4_mapped_v6()) {
        return core::Result<net::IpAddr>::fail(core::ErrorCode::ProbeFailed,
                                               "unusable IP address in probe response");
    }

    if (parsed->family() != family) {
        return core::Result<net::IpAddr>::fail(
            core::ErrorCode::ProbeFailed,
            std::string("probe returned wrong IP family (expected ") +
                std::string(net::ip_family_name(family)) + ")");
    }

    return core::Result<net::IpAddr>::ok(*parsed);
}

Prober::Prober(config::ProbeConfig cfg,
               std::shared_ptr<net::IHttpClient> http_client,
               std::shared_ptr<core::ThreadPool> pool,
               std::shared_ptr<core::IClock> clock)
    : cfg_(std::move(cfg)),
      http_client_(std::move(http_client)),
      pool_(std::move(pool)),
      clock_(clock ? std::move(clock) : core::default_clock()) {}

void Prober::sweep_expired_locked(core::SteadyTimePoint now) {
    for (auto it = cache_lru_.begin(); it != cache_lru_.end();) {
        if (now >= it->expires_at) {
            cache_index_.erase(it->key);
            it = cache_lru_.erase(it);
        } else {
            ++it;
        }
    }
}

void Prober::put_cache_locked(const CacheKey& key,
                              const ProbeResult& res,
                              core::SteadyTimePoint now,
                              core::Milliseconds ttl,
                              std::size_t max_entries) {
    if (ttl <= core::Milliseconds{0} || max_entries == 0U) {
        return;
    }

    sweep_expired_locked(now);

    ProbeResult to_store = res;
    to_store.cached = false;

    if (auto it = cache_index_.find(key); it != cache_index_.end()) {
        it->second->res = std::move(to_store);
        it->second->expires_at = now + ttl;
        cache_lru_.splice(cache_lru_.begin(), cache_lru_, it->second);
        return;
    }

    while (cache_lru_.size() >= max_entries) {
        const auto& victim = cache_lru_.back();
        cache_index_.erase(victim.key);
        cache_lru_.pop_back();
    }

    cache_lru_.push_front(CacheEntry{key, std::move(to_store), now + ttl});
    cache_index_[key] = cache_lru_.begin();
}

void Prober::invalidate(std::string_view iface_name) {
    std::lock_guard<std::mutex> lk(mu_);
    if (iface_name.empty()) {
        cache_lru_.clear();
        cache_index_.clear();
        return;
    }
    for (auto it = cache_lru_.begin(); it != cache_lru_.end();) {
        if (it->key.iface == iface_name) {
            cache_index_.erase(it->key);
            it = cache_lru_.erase(it);
        } else {
            ++it;
        }
    }
}

void Prober::update_config(config::ProbeConfig cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = std::move(cfg);
    if (cfg_.max_cache_entries == 0U) {
        cache_lru_.clear();
        cache_index_.clear();
    } else {
        while (cache_lru_.size() > cfg_.max_cache_entries) {
            cache_index_.erase(cache_lru_.back().key);
            cache_lru_.pop_back();
        }
    }
}

ProberMetrics Prober::metrics() const {
    std::lock_guard<std::mutex> lk(mu_);
    const auto now = clock_->steady_now();

    ProberMetrics out;
    out.cache_hits = cache_hits_;
    out.cache_misses = cache_misses_;
    out.coalesced_requests = coalesced_requests_;
    out.cache_entries = cache_lru_.size();

    auto append_family = [&](net::IpFamily fam, const std::vector<std::string>& urls) {
        for (const auto& u : urls) {
            ProbeSourceStatus st;
            st.url = u;
            st.family = fam;
            if (auto it = source_health_.find({fam, u}); it != source_health_.end()) {
                st.successes = it->second.successes;
                st.failures = it->second.failures;
                st.consecutive_failures = it->second.consecutive_failures;
                st.cooling_down = (now < it->second.cooldown_until);
                st.last_error = it->second.last_error;
            }
            out.sources.push_back(std::move(st));
        }
    };

    append_family(net::IpFamily::V4, cfg_.v4_probes);
    append_family(net::IpFamily::V6, cfg_.v6_probes);
    return out;
}

core::Result<ProbeResult> Prober::probe(net::IpFamily family,
                                        std::string_view iface_name,
                                        std::optional<net::IpAddr> local_ip,
                                        bool refresh,
                                        std::stop_token stop) {
    if (family != net::IpFamily::V4 && family != net::IpFamily::V6) {
        return core::Result<ProbeResult>::fail(core::ErrorCode::InvalidArgument,
                                               "probe requires IPv4 or IPv6 family");
    }

    auto wait_for_call = [](const std::shared_ptr<InflightCall>& call,
                            std::stop_token wait_stop) -> core::Result<ProbeResult> {
        std::stop_callback cb(wait_stop, [&call]() {
            {
                std::lock_guard<std::mutex> clk(call->mu);
            }
            call->cv.notify_all();
        });
        std::unique_lock<std::mutex> clk(call->mu);
        call->cv.wait(clk, [&]() { return call->done || wait_stop.stop_requested(); });
        if (call->done) {
            return call->result;
        }
        return core::Result<ProbeResult>::fail(core::ErrorCode::Cancelled, "probe wait cancelled");
    };

    const CacheKey key{
        family,
        std::string(iface_name),
        (local_ip.has_value() && local_ip->is_valid()) ? local_ip->to_string() : std::string{},
    };

    std::vector<std::string> urls;
    core::Milliseconds cache_ttl{0};
    core::Milliseconds per_timeout{3000};
    core::Milliseconds total_budget{9000};
    std::size_t max_entries{256U};
    std::shared_ptr<InflightCall> existing_call;
    std::shared_ptr<InflightCall> new_call;

    {
        std::lock_guard<std::mutex> lk(mu_);
        urls = (family == net::IpFamily::V6) ? cfg_.v6_probes : cfg_.v4_probes;
        if (urls.empty()) {
            return core::Result<ProbeResult>::fail(
                core::ErrorCode::ProbeFailed,
                std::string("no ") + std::string(net::ip_family_name(family)) +
                    " probe endpoints configured");
        }
        cache_ttl = cfg_.cache_ttl;
        per_timeout = cfg_.timeout;
        total_budget = cfg_.total_budget;
        max_entries = cfg_.max_cache_entries;

        const auto now = clock_->steady_now();
        if (!refresh && cache_ttl > core::Milliseconds{0}) {
            if (auto cit = cache_index_.find(key); cit != cache_index_.end()) {
                if (now < cit->second->expires_at) {
                    cache_lru_.splice(cache_lru_.begin(), cache_lru_, cit->second);
                    ++cache_hits_;
                    ProbeResult res = cit->second->res;
                    res.cached = true;
                    return core::Result<ProbeResult>::ok(std::move(res));
                }
                cache_lru_.erase(cit->second);
                cache_index_.erase(cit);
            }
        }

        // Singleflight coalescing for both normal cold-starts and concurrent refresh=true calls.
        if (auto iit = inflight_.find(key); iit != inflight_.end()) {
            existing_call = iit->second;
            ++coalesced_requests_;
        } else {
            if (stop.stop_requested()) {
                return core::Result<ProbeResult>::fail(core::ErrorCode::Cancelled, "probe cancelled");
            }
            ++cache_misses_;
            new_call = std::make_shared<InflightCall>();
            inflight_.emplace(key, new_call);
        }
    }

    if (existing_call) {
        return wait_for_call(existing_call, stop);
    }

    auto finish_call = [&](const std::shared_ptr<InflightCall>& call, core::Result<ProbeResult> res) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (res.has_value()) {
                put_cache_locked(key, res.value(), clock_->steady_now(), cache_ttl, max_entries);
            }
            if (auto it = inflight_.find(key); it != inflight_.end() && it->second == call) {
                inflight_.erase(it);
            }
        }
        {
            std::lock_guard<std::mutex> clk(call->mu);
            call->result = std::move(res);
            call->done = true;
        }
        call->cv.notify_all();
    };

    const std::weak_ptr<Prober> weak_self = weak_from_this();
    if (pool_ != nullptr && !weak_self.expired()) {
        // Ensure waiters can never hang even if ThreadPool drops queued tasks on shutdown.
        struct CompletionGuard {
            std::weak_ptr<Prober> weak_prober;
            std::shared_ptr<InflightCall> call;
            CacheKey key;
            std::atomic<bool> completed{false};
            std::atomic<bool> disarmed{false};

            CompletionGuard(std::weak_ptr<Prober> wp, std::shared_ptr<InflightCall> c, CacheKey k)
                : weak_prober(std::move(wp)), call(std::move(c)), key(std::move(k)) {}

            CompletionGuard(const CompletionGuard&) = delete;
            CompletionGuard& operator=(const CompletionGuard&) = delete;
            CompletionGuard(CompletionGuard&&) = delete;
            CompletionGuard& operator=(CompletionGuard&&) = delete;

            ~CompletionGuard() {
                if (completed.load(std::memory_order_acquire) ||
                    disarmed.load(std::memory_order_acquire) || !call) {
                    return;
                }
                if (auto self = weak_prober.lock()) {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    if (auto it = self->inflight_.find(key); it != self->inflight_.end() && it->second == call) {
                        self->inflight_.erase(it);
                    }
                }
                {
                    std::lock_guard<std::mutex> clk(call->mu);
                    if (!call->done) {
                        call->result = core::Result<ProbeResult>::fail(
                            core::ErrorCode::Cancelled, "probe task aborted during shutdown");
                        call->done = true;
                    }
                }
                call->cv.notify_all();
            }
        };

        auto guard = std::make_shared<CompletionGuard>(weak_self, new_call, key);
        std::string iface_copy(iface_name);

        const bool posted = pool_->try_post(
            [guard, family, urls = std::move(urls), iface_copy = std::move(iface_copy), local_ip,
             per_timeout, total_budget, cache_ttl, max_entries](std::stop_token pool_stop) mutable {
                auto self = guard->weak_prober.lock();
                if (!self) {
                    return;
                }
                auto res = self->execute_probe_all(
                    family, std::move(urls), std::move(iface_copy), local_ip,
                    per_timeout, total_budget, pool_stop);
                {
                    std::lock_guard<std::mutex> lk(self->mu_);
                    if (res.has_value()) {
                        self->put_cache_locked(guard->key, res.value(), self->clock_->steady_now(),
                                               cache_ttl, max_entries);
                    }
                    if (auto it = self->inflight_.find(guard->key);
                        it != self->inflight_.end() && it->second == guard->call) {
                        self->inflight_.erase(it);
                    }
                }
                {
                    std::lock_guard<std::mutex> clk(guard->call->mu);
                    guard->call->result = std::move(res);
                    guard->call->done = true;
                }
                guard->completed.store(true, std::memory_order_release);
                guard->call->cv.notify_all();
            });

        if (posted) {
            // Release caller's ownership so ~CompletionGuard fires if the pool drops the queued task.
            guard.reset();
            return wait_for_call(new_call, stop);
        }

        // Prevent guard destructor from marking call cancelled when falling back synchronously.
        guard->disarmed.store(true, std::memory_order_release);
        guard.reset();
        if (pool_->stop_token().stop_requested()) {
            auto cancelled = core::Result<ProbeResult>::fail(core::ErrorCode::Cancelled,
                                                             "prober thread pool shutting down");
            finish_call(new_call, cancelled);
            return cancelled;
        }
    }

    // Synchronous execution fallback when no ThreadPool is provided (or queue is full).
    auto res = execute_probe_all(family, std::move(urls), std::string(iface_name), local_ip,
                                 per_timeout, total_budget, stop);
    finish_call(new_call, res);
    return res;
}

core::Result<ProbeResult> Prober::execute_probe_all(net::IpFamily family,
                                                    std::vector<std::string> urls,
                                                    std::string iface_name,
                                                    std::optional<net::IpAddr> local_ip,
                                                    core::Milliseconds per_timeout,
                                                    core::Milliseconds total_budget,
                                                    std::stop_token stop) {
    if (!http_client_) {
        return core::Result<ProbeResult>::fail(core::ErrorCode::InternalError,
                                               "prober missing HTTP client");
    }

    // Order probe URLs: healthy (not cooling down) first, cooling-down sources last as fallback.
    std::vector<std::string> ordered_urls;
    ordered_urls.reserve(urls.size());
    {
        std::lock_guard<std::mutex> lk(mu_);
        const auto now = clock_->steady_now();
        std::vector<std::string> healthy;
        std::vector<std::pair<core::SteadyTimePoint, std::string>> cooling;
        healthy.reserve(urls.size());

        for (const auto& u : urls) {
            const auto it = source_health_.find({family, u});
            if (it != source_health_.end() && now < it->second.cooldown_until) {
                cooling.emplace_back(it->second.cooldown_until, u);
            } else {
                healthy.push_back(u);
            }
        }
        std::stable_sort(cooling.begin(), cooling.end(),
                         [](const auto& a, const auto& b) { return a.first < b.first; });

        for (auto& u : healthy) {
            ordered_urls.push_back(std::move(u));
        }
        for (auto& [tp, u] : cooling) {
            (void)tp;
            ordered_urls.push_back(std::move(u));
        }
    }

    const core::Milliseconds effective_per =
        (per_timeout > core::Milliseconds{0}) ? per_timeout : core::Milliseconds{3000};
    const core::Milliseconds effective_budget =
        (total_budget > core::Milliseconds{0}) ? total_budget : effective_per;
    const auto budget_deadline = clock_->steady_now() + effective_budget;

    core::Error last_err{core::ErrorCode::ProbeFailed,
                         std::string("all ") + std::string(net::ip_family_name(family)) + " probes failed"};

    for (const auto& url : ordered_urls) {
        if (stop.stop_requested()) {
            return core::Result<ProbeResult>::fail(core::ErrorCode::Cancelled, "probe cancelled");
        }

        const auto now = clock_->steady_now();
        if (now >= budget_deadline) {
            return core::Result<ProbeResult>::fail(core::ErrorCode::Timeout,
                                                   "probe total timeout budget exceeded");
        }

        const auto remaining =
            std::chrono::duration_cast<core::Milliseconds>(budget_deadline - now);
        const auto req_timeout = std::min(effective_per, std::max(remaining, core::Milliseconds{1}));

        net::HttpClientRequest req;
        req.method = "GET";
        req.url = url;
        req.headers.emplace("Accept", "text/plain");
        req.force_family = family;
        req.bind.iface_name = iface_name;
        req.bind.local_ip = local_ip;
        req.timeout = req_timeout;
        req.max_response_bytes = 256U;
        req.reject_redirects = true;
        req.tls_verify = true;

        auto resp = http_client_->send(req, stop);
        if (!resp.has_value()) {
            // Local strict interface binding denial or explicit cancellation should not penalize sources.
            if (resp.error().is(core::ErrorCode::NoRoutableAddress) ||
                resp.error().is(core::ErrorCode::Cancelled)) {
                return core::Result<ProbeResult>::fail(resp.error());
            }

            {
                std::lock_guard<std::mutex> lk(mu_);
                auto& h = source_health_[{family, url}];
                ++h.failures;
                ++h.consecutive_failures;
                h.last_error = resp.error().message;
                h.cooldown_until = clock_->steady_now() + compute_cooldown(h.consecutive_failures);
            }
            last_err = core::Error{resp.error().code, url + ": " + resp.error().message};
            continue;
        }

        if (resp.value().status_code != 200) {
            const std::string err_msg =
                "unexpected HTTP status " + std::to_string(resp.value().status_code);
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto& h = source_health_[{family, url}];
                ++h.failures;
                ++h.consecutive_failures;
                h.last_error = err_msg;
                h.cooldown_until = clock_->steady_now() + compute_cooldown(h.consecutive_failures);
            }
            last_err = core::Error{core::ErrorCode::ProbeFailed, url + ": " + err_msg};
            continue;
        }

        auto ip_res = parse_probe_ip(resp.value().body, family);
        if (!ip_res.has_value()) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto& h = source_health_[{family, url}];
                ++h.failures;
                ++h.consecutive_failures;
                h.last_error = ip_res.error().message;
                h.cooldown_until = clock_->steady_now() + compute_cooldown(h.consecutive_failures);
            }
            last_err = core::Error{ip_res.error().code, url + ": " + ip_res.error().message};
            continue;
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            auto& h = source_health_[{family, url}];
            ++h.successes;
            h.consecutive_failures = 0U;
            h.cooldown_until = core::SteadyTimePoint{};
            h.last_error.clear();
        }

        return core::Result<ProbeResult>::ok(ProbeResult{ip_res.value().to_string(), url, false});
    }

    return core::Result<ProbeResult>::fail(std::move(last_err));
}

}  // namespace ippeek::probe
