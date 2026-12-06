#include "ippeek/http/rate_limiter.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <optional>
#include <string>
#include <string_view>

namespace ippeek::http {

namespace {

[[nodiscard]] std::string_view trim_spaces(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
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

[[nodiscard]] net::IpAddr unwrap_v4_mapped(const net::IpAddr& addr) noexcept {
    if (addr.is_v4_mapped_v6()) {
        const auto& b = addr.raw_bytes();
        return net::IpAddr::from_v4_bytes({b[12], b[13], b[14], b[15]});
    }
    return addr.without_scope();
}

[[nodiscard]] bool parse_port_1_65535(std::string_view s) noexcept {
    if (s.empty() || s.size() > 5U) {
        return false;
    }
    for (const char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    std::uint32_t port = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), port);
    return ec == std::errc{} && ptr == s.data() + s.size() && port >= 1U && port <= 65535U;
}

// Parses a single forwarded IP token (bare IP, quoted string, [ipv6]:port, or ipv4:port)
// and unwraps IPv4-mapped IPv6 addresses to canonical form.
[[nodiscard]] std::optional<net::IpAddr> parse_forwarded_ip_token(std::string_view raw) noexcept {
    std::string_view s = trim_spaces(raw);
    if (s.size() >= 2U && s.front() == '"' && s.back() == '"') {
        s.remove_prefix(1);
        s.remove_suffix(1);
        s = trim_spaces(s);
    }
    if (s.empty() || s.find(',') != std::string_view::npos || s.find(';') != std::string_view::npos) {
        return std::nullopt;
    }

    if (const auto ip = net::IpAddr::parse(s); ip.has_value()) {
        return unwrap_v4_mapped(*ip);
    }

    if (s.front() == '[') {
        const std::size_t rb = s.find(']');
        if (rb == std::string_view::npos || rb <= 1U) {
            return std::nullopt;
        }
        if (rb + 1U < s.size()) {
            if (s[rb + 1U] != ':' || !parse_port_1_65535(s.substr(rb + 2U))) {
                return std::nullopt;
            }
        }
        const auto ip = net::IpAddr::parse(s.substr(1U, rb - 1U));
        if (!ip.has_value() || !ip->is_v6()) {
            return std::nullopt;
        }
        return unwrap_v4_mapped(*ip);
    }

    const std::size_t colon = s.find(':');
    if (colon != std::string_view::npos && s.find(':', colon + 1U) == std::string_view::npos) {
        if (!parse_port_1_65535(s.substr(colon + 1U))) {
            return std::nullopt;
        }
        const auto ip = net::IpAddr::parse(s.substr(0U, colon));
        if (!ip.has_value() || !ip->is_v4()) {
            return std::nullopt;
        }
        return *ip;
    }

    return std::nullopt;
}

// Splits `text` by `sep` outside `"..."` quoted strings.
[[nodiscard]] std::vector<std::string_view> split_unquoted(std::string_view text, char sep) {
    std::vector<std::string_view> out;
    bool in_quotes = false;
    bool escaped = false;
    std::size_t start = 0;

    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (in_quotes) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_quotes = false;
            }
            continue;
        }
        if (c == '"') {
            in_quotes = true;
            continue;
        }
        if (c == sep) {
            const std::string_view item = trim_spaces(text.substr(start, i - start));
            if (!item.empty()) {
                out.push_back(item);
            }
            start = i + 1U;
        }
    }

    const std::string_view tail = trim_spaces(text.substr(start));
    if (!tail.empty()) {
        out.push_back(tail);
    }
    return out;
}

// Walks X-Forwarded-For right-to-left: skips valid trusted proxies and returns the
// rightmost untrusted client IP so attacker-prepended XFF entries cannot spoof client_ip.
[[nodiscard]] std::optional<std::string> extract_xff_client_ip(std::string_view xff,
                                                                 const TrustedProxyMatcher& matcher) {
    std::vector<std::string_view> hops;
    std::size_t pos = 0;
    while (pos <= xff.size()) {
        const std::size_t comma = xff.find(',', pos);
        const std::string_view part = trim_spaces(
            comma == std::string_view::npos ? xff.substr(pos) : xff.substr(pos, comma - pos));
        if (!part.empty()) {
            hops.push_back(part);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1U;
    }
    if (hops.empty()) {
        return std::nullopt;
    }

    std::optional<std::string> leftmost_trusted;
    for (std::size_t idx = hops.size(); idx-- > 0;) {
        const auto parsed = parse_forwarded_ip_token(hops[idx]);
        if (!parsed.has_value()) {
            return std::nullopt;
        }
        std::string ip_str = parsed->to_string();
        if (!matcher.is_trusted_peer(ip_str)) {
            return ip_str;
        }
        leftmost_trusted = std::move(ip_str);
    }
    return leftmost_trusted;
}

// Parses RFC 7239 Forwarded header right-to-left (extracting `for=` parameter).
[[nodiscard]] std::optional<std::string> extract_forwarded_rfc7239_ip(std::string_view fwd,
                                                                       const TrustedProxyMatcher& matcher) {
    const auto elements = split_unquoted(fwd, ',');
    if (elements.empty()) {
        return std::nullopt;
    }

    std::optional<std::string> leftmost_trusted;
    for (std::size_t idx = elements.size(); idx-- > 0;) {
        const auto params = split_unquoted(elements[idx], ';');
        std::optional<net::IpAddr> found_for;
        bool has_for_param = false;
        for (const std::string_view param : params) {
            const std::size_t eq = param.find('=');
            if (eq == std::string_view::npos) {
                continue;
            }
            const std::string_view k = trim_spaces(param.substr(0U, eq));
            if (ascii_iequals(k, "for")) {
                has_for_param = true;
                found_for = parse_forwarded_ip_token(param.substr(eq + 1U));
                break;
            }
        }
        if (!has_for_param || !found_for.has_value()) {
            return std::nullopt;
        }
        std::string ip_str = found_for->to_string();
        if (!matcher.is_trusted_peer(ip_str)) {
            return ip_str;
        }
        leftmost_trusted = std::move(ip_str);
    }
    return leftmost_trusted;
}

}  // namespace

// --- TrustedProxyMatcher ---

TrustedProxyMatcher::TrustedProxyMatcher(bool enabled, const std::vector<std::string>& cidr_list)
    : enabled_(enabled) {
    cidrs_.reserve(cidr_list.size());
    for (const auto& entry : cidr_list) {
        const std::string_view trimmed = trim_spaces(entry);
        if (trimmed.empty()) {
            continue;
        }
        if (auto cidr = net::CidrPrefix::parse(trimmed); cidr.has_value()) {
            cidrs_.push_back(*cidr);
            continue;
        }
        if (auto ip = net::IpAddr::parse(trimmed); ip.has_value()) {
            const std::uint8_t plen = ip->is_v4() ? static_cast<std::uint8_t>(32) : static_cast<std::uint8_t>(128);
            cidrs_.emplace_back(ip->without_scope(), plen);
        }
    }
}

bool TrustedProxyMatcher::is_trusted_peer(std::string_view peer_ip) const noexcept {
    if (!enabled_ || cidrs_.empty() || peer_ip.empty()) {
        return false;
    }
    const auto parsed = net::IpAddr::parse(peer_ip);
    if (!parsed.has_value()) {
        return false;
    }
    const net::IpAddr unwrapped = unwrap_v4_mapped(*parsed);
    for (const auto& cidr : cidrs_) {
        if (cidr.contains(unwrapped) || cidr.contains(*parsed)) {
            return true;
        }
    }
    return false;
}

std::string TrustedProxyMatcher::extract_client_ip(std::string_view peer_ip,
                                                   const ProxyHeaders& headers) const {
    std::string fallback;
    if (const auto parsed_peer = net::IpAddr::parse(peer_ip); parsed_peer.has_value()) {
        fallback = unwrap_v4_mapped(*parsed_peer).to_string();
    } else {
        fallback.assign(peer_ip);
    }

    if (!is_trusted_peer(peer_ip)) {
        return fallback;
    }

    if (!headers.cf_connecting_ip.empty()) {
        if (const auto parsed = parse_forwarded_ip_token(headers.cf_connecting_ip); parsed.has_value()) {
            return parsed->to_string();
        }
    }
    if (!headers.true_client_ip.empty()) {
        if (const auto parsed = parse_forwarded_ip_token(headers.true_client_ip); parsed.has_value()) {
            return parsed->to_string();
        }
    }
    if (!headers.x_forwarded_for.empty()) {
        if (auto xff_ip = extract_xff_client_ip(headers.x_forwarded_for, *this); xff_ip.has_value()) {
            return *xff_ip;
        }
    }
    if (!headers.x_real_ip.empty()) {
        if (const auto parsed = parse_forwarded_ip_token(headers.x_real_ip); parsed.has_value()) {
            return parsed->to_string();
        }
    }
    if (!headers.forwarded.empty()) {
        if (auto fwd_ip = extract_forwarded_rfc7239_ip(headers.forwarded, *this); fwd_ip.has_value()) {
            return *fwd_ip;
        }
    }

    return fallback;
}

std::string TrustedProxyMatcher::extract_client_ip(std::string_view peer_ip,
                                                   std::string_view x_forwarded_for,
                                                   std::string_view x_real_ip) const {
    return extract_client_ip(peer_ip, ProxyHeaders{
                                          .cf_connecting_ip = {},
                                          .true_client_ip = {},
                                          .x_forwarded_for = x_forwarded_for,
                                          .x_real_ip = x_real_ip,
                                          .forwarded = {},
                                      });
}

// --- ConnectionLimiter ---

void ConnectionLimiter::Guard::release() noexcept {
    if (owner_ != nullptr) {
        ConnectionLimiter* owner = owner_;
        owner_ = nullptr;
        owner->release_slot(ip_);
        ip_.clear();
    }
}

ConnectionLimiter::ConnectionLimiter(std::size_t max_global, std::size_t max_per_ip)
    : max_global_(max_global), max_per_ip_(max_per_ip) {}

void ConnectionLimiter::reconfigure(std::size_t max_global, std::size_t max_per_ip) {
    std::lock_guard<std::mutex> lock(mu_);
    max_global_ = max_global;
    max_per_ip_ = max_per_ip;
}

ConnectionLimiter::Guard ConnectionLimiter::try_acquire(std::string_view ip, RejectReason& reason) {
    std::lock_guard<std::mutex> lock(mu_);
    reason = RejectReason::None;

    const auto it = per_ip_.find(ip);
    if (max_per_ip_ > 0 && it != per_ip_.end() && it->second >= max_per_ip_) {
        reason = RejectReason::PerIpLimit;
        return Guard{};
    }

    if (max_global_ > 0 && current_global_ >= max_global_) {
        reason = RejectReason::GlobalLimit;
        return Guard{};
    }

    ++current_global_;
    if (it != per_ip_.end()) {
        ++(it->second);
    } else {
        per_ip_.emplace(std::string(ip), static_cast<std::size_t>(1));
    }
    return Guard(this, std::string(ip));
}

std::size_t ConnectionLimiter::active_global() const {
    std::lock_guard<std::mutex> lock(mu_);
    return current_global_;
}

std::size_t ConnectionLimiter::active_for_ip(std::string_view ip) const {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = per_ip_.find(ip);
    return (it != per_ip_.end()) ? it->second : 0;
}

void ConnectionLimiter::release_slot(const std::string& ip) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    if (current_global_ > 0) {
        --current_global_;
    }
    const auto it = per_ip_.find(ip);
    if (it != per_ip_.end()) {
        if (it->second <= 1) {
            per_ip_.erase(it);
        } else {
            --(it->second);
        }
    }
}

// --- QpsRateLimiter ---

QpsRateLimiter::QpsRateLimiter(double qps,
                               int burst,
                               std::shared_ptr<core::IClock> clock,
                               std::size_t max_tracked_ips)
    : qps_(qps),
      burst_(burst),
      clock_(clock ? std::move(clock) : core::default_clock()),
      max_tracked_ips_(max_tracked_ips > 0 ? max_tracked_ips : 1) {}

void QpsRateLimiter::reconfigure(double qps, int burst) {
    std::lock_guard<std::mutex> lock(mu_);
    qps_ = qps;
    burst_ = burst;
    if (burst_ > 0) {
        const double max_tokens = static_cast<double>(burst_);
        for (auto& [_, bucket] : buckets_) {
            if (bucket.tokens > max_tokens) {
                bucket.tokens = max_tokens;
            }
        }
    }
}

bool QpsRateLimiter::allow(std::string_view client_ip, core::Milliseconds* retry_after_ms) {
    if (retry_after_ms != nullptr) {
        *retry_after_ms = core::Milliseconds{0};
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (qps_ <= 0.0 || burst_ <= 0) {
        return true;
    }

    const core::SteadyTimePoint now = clock_->steady_now();
    const double max_tokens = static_cast<double>(burst_);

    auto it = buckets_.find(client_ip);
    if (it == buckets_.end()) {
        if (buckets_.size() >= max_tracked_ips_) {
            evict_stale_locked(now);
        }
        auto [inserted_it, _] = buckets_.emplace(
            std::string(client_ip), Bucket{max_tokens, now, now});
        it = inserted_it;
    }

    Bucket& bucket = it->second;
    const double elapsed_sec = std::chrono::duration<double>(now - bucket.last_refill).count();
    if (elapsed_sec > 0.0) {
        bucket.tokens = std::min(max_tokens, bucket.tokens + elapsed_sec * qps_);
        bucket.last_refill = now;
    }
    bucket.last_seen = now;

    if (bucket.tokens >= 1.0) {
        bucket.tokens -= 1.0;
        return true;
    }

    if (retry_after_ms != nullptr) {
        const double needed = 1.0 - bucket.tokens;
        const double wait_ms = (needed / qps_) * 1000.0;
        const auto ms = std::max<std::int64_t>(1, static_cast<std::int64_t>(std::ceil(wait_ms)));
        *retry_after_ms = core::Milliseconds{ms};
    }
    return false;
}

void QpsRateLimiter::evict_stale_locked(core::SteadyTimePoint now) {
    if (buckets_.empty()) {
        return;
    }

    // First evict buckets that have fully refilled and been idle for at least one full refill period.
    const double full_refill_sec = (qps_ > 0.0) ? (static_cast<double>(burst_) / qps_) : 0.0;
    const double stale_threshold_sec = std::max(full_refill_sec, 60.0);

    for (auto it = buckets_.begin(); it != buckets_.end();) {
        const double idle_sec = std::chrono::duration<double>(now - it->second.last_seen).count();
        if (idle_sec >= stale_threshold_sec) {
            it = buckets_.erase(it);
        } else {
            ++it;
        }
    }

    // If still at capacity, evict the least-recently-seen bucket to guarantee bounded memory.
    while (buckets_.size() >= max_tracked_ips_ && !buckets_.empty()) {
        auto oldest = buckets_.begin();
        for (auto it = std::next(buckets_.begin()); it != buckets_.end(); ++it) {
            if (it->second.last_seen < oldest->second.last_seen) {
                oldest = it;
            }
        }
        buckets_.erase(oldest);
    }
}

// --- RefreshCooldown ---

RefreshCooldown::RefreshCooldown(core::Milliseconds cooldown,
                                 std::shared_ptr<core::IClock> clock,
                                 std::size_t max_keys)
    : cooldown_(cooldown),
      clock_(clock ? std::move(clock) : core::default_clock()),
      max_keys_(max_keys > 0 ? max_keys : 1) {}

void RefreshCooldown::reconfigure(core::Milliseconds cooldown) {
    std::lock_guard<std::mutex> lock(mu_);
    cooldown_ = cooldown;
}

bool RefreshCooldown::try_consume(std::string_view key, core::Milliseconds* retry_after_ms) {
    if (retry_after_ms != nullptr) {
        *retry_after_ms = core::Milliseconds{0};
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (cooldown_.count() <= 0) {
        return true;
    }

    const core::SteadyTimePoint now = clock_->steady_now();
    const auto it = last_refresh_.find(key);
    if (it != last_refresh_.end()) {
        const auto elapsed = std::chrono::duration_cast<core::Milliseconds>(now - it->second);
        if (elapsed < cooldown_) {
            if (retry_after_ms != nullptr) {
                const auto remaining = cooldown_ - elapsed;
                *retry_after_ms = (remaining.count() > 0) ? remaining : core::Milliseconds{1};
            }
            return false;
        }
        it->second = now;
        return true;
    }

    if (last_refresh_.size() >= max_keys_) {
        for (auto cur = last_refresh_.begin(); cur != last_refresh_.end();) {
            const auto elapsed = std::chrono::duration_cast<core::Milliseconds>(now - cur->second);
            if (elapsed >= cooldown_) {
                cur = last_refresh_.erase(cur);
            } else {
                ++cur;
            }
        }
        while (last_refresh_.size() >= max_keys_ && !last_refresh_.empty()) {
            auto oldest = last_refresh_.begin();
            for (auto cur = std::next(last_refresh_.begin()); cur != last_refresh_.end(); ++cur) {
                if (cur->second < oldest->second) {
                    oldest = cur;
                }
            }
            last_refresh_.erase(oldest);
        }
    }

    last_refresh_.emplace(std::string(key), now);
    return true;
}

}  // namespace ippeek::http
