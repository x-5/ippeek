#include "ippeek/core/log.hpp"

#include "ippeek/core/json.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <string_view>

namespace ippeek::core {

namespace {

constexpr int kDefaultDropLogBurst = 30;
constexpr Milliseconds kDefaultDropLogInterval{200};

std::string_view trim_ascii(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

char ascii_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(ascii_lower(c));
    }
    return out;
}

bool unhex_char(char c, std::uint8_t& out) noexcept {
    if (c >= '0' && c <= '9') {
        out = static_cast<std::uint8_t>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        out = static_cast<std::uint8_t>(c - 'a' + 10);
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        out = static_cast<std::uint8_t>(c - 'A' + 10);
        return true;
    }
    return false;
}

bool is_sensitive_query_key(std::string_view lower_key) noexcept {
    static constexpr std::array<std::string_view, 8> kSensitiveKeys = {
        "token",
        "key",
        "secret",
        "password",
        "api_key",
        "apikey",
        "auth",
        "access_token",
    };
    for (std::string_view k : kSensitiveKeys) {
        if (lower_key == k) {
            return true;
        }
    }
    return false;
}

}  // namespace

std::string_view log_level_name(LogLevel lvl) noexcept {
    switch (lvl) {
        case LogLevel::Debug:
            return "debug";
        case LogLevel::Info:
            return "info";
        case LogLevel::Warn:
            return "warn";
        case LogLevel::Error:
            return "error";
    }
    return "info";
}

bool parse_log_level(std::string_view s, LogLevel& out) noexcept {
    const std::string lower = to_lower_ascii(trim_ascii(s));
    if (lower == "debug") {
        out = LogLevel::Debug;
        return true;
    }
    if (lower == "info") {
        out = LogLevel::Info;
        return true;
    }
    if (lower == "warn" || lower == "warning") {
        out = LogLevel::Warn;
        return true;
    }
    if (lower == "error") {
        out = LogLevel::Error;
        return true;
    }
    return false;
}

bool parse_log_format(std::string_view s, LogFormat& out) noexcept {
    const std::string lower = to_lower_ascii(trim_ascii(s));
    if (lower == "text") {
        out = LogFormat::Text;
        return true;
    }
    if (lower == "json") {
        out = LogFormat::Json;
        return true;
    }
    return false;
}

std::string sanitize_log_field(std::string_view input, std::size_t max_len) {
    const std::size_t n = std::min(input.size(), max_len);
    std::string out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const auto uc = static_cast<unsigned char>(input[i]);
        if (uc < 0x20u || uc == 0x7Fu) {
            out.push_back('?');
        } else {
            out.push_back(input[i]);
        }
    }
    return out;
}

std::string percent_decode_best_effort(std::string_view s) {
    if (s.find('%') == std::string_view::npos && s.find('+') == std::string_view::npos) {
        return std::string(s);
    }
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '+') {
            out.push_back(' ');
        } else if (c == '%') {
            std::uint8_t hi = 0;
            std::uint8_t lo = 0;
            if (i + 2 < s.size() && unhex_char(s[i + 1], hi) && unhex_char(s[i + 2], lo)) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
            } else {
                out.push_back('%');
            }
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string redact_query(std::string_view raw_query) {
    if (raw_query.empty()) {
        return {};
    }
    std::string out;
    out.reserve(raw_query.size());
    std::size_t start = 0;
    while (start <= raw_query.size()) {
        std::size_t end = start;
        while (end < raw_query.size() && raw_query[end] != '&' && raw_query[end] != ';') {
            ++end;
        }
        const std::string_view part = raw_query.substr(start, end - start);
        const std::size_t eq = part.find('=');
        if (eq != std::string_view::npos) {
            const std::string decoded_key = percent_decode_best_effort(part.substr(0, eq));
            const std::string lower_key = to_lower_ascii(decoded_key);
            if (is_sensitive_query_key(lower_key)) {
                out.append(lower_key);
                out.append("=***");
            } else {
                out.append(part);
            }
        } else {
            out.append(part);
        }

        if (end < raw_query.size()) {
            out.push_back(raw_query[end]);
            start = end + 1;
        } else {
            break;
        }
    }
    return out;
}

std::string redact_url(std::string_view raw_url) {
    if (raw_url.empty()) {
        return {};
    }
    std::string_view before_frag = raw_url;
    std::string_view fragment;
    if (const std::size_t hash_pos = raw_url.find('#'); hash_pos != std::string_view::npos) {
        before_frag = raw_url.substr(0, hash_pos);
        fragment = raw_url.substr(hash_pos);
    }

    std::string_view base = before_frag;
    std::string_view query;
    bool has_query = false;
    if (const std::size_t q_pos = before_frag.find('?'); q_pos != std::string_view::npos) {
        base = before_frag.substr(0, q_pos);
        query = before_frag.substr(q_pos + 1);
        has_query = true;
    }

    std::string out;
    out.reserve(raw_url.size());

    const std::size_t scheme_sep = base.find("://");
    if (scheme_sep != std::string_view::npos) {
        const std::size_t auth_start = scheme_sep + 3;
        std::size_t auth_end = base.find('/', auth_start);
        if (auth_end == std::string_view::npos) {
            auth_end = base.size();
        }
        const std::string_view authority = base.substr(auth_start, auth_end - auth_start);
        const std::size_t at_pos = authority.rfind('@');
        if (at_pos != std::string_view::npos) {
            out.append(base.substr(0, auth_start));
            out.append("***@");
            out.append(authority.substr(at_pos + 1));
            out.append(base.substr(auth_end));
        } else {
            out.append(base);
        }
    } else {
        out.append(base);
    }

    if (has_query) {
        out.push_back('?');
        out.append(redact_query(query));
    }
    if (!fragment.empty()) {
        out.append(fragment);
    }
    return out;
}

DropLogLimiter::DropLogLimiter(int burst, Milliseconds refill_interval, std::shared_ptr<IClock> clock)
    : clock_(clock ? std::move(clock) : default_clock()),
      burst_(burst > 0 ? burst : kDefaultDropLogBurst),
      refill_interval_(refill_interval > Milliseconds{0} ? refill_interval : kDefaultDropLogInterval),
      tokens_(static_cast<double>(burst_)),
      last_refill_(clock_->steady_now()),
      suppressed_(0) {}

DropLogLimiter::Decision DropLogLimiter::allow() {
    std::scoped_lock lock(mu_);
    const SteadyTimePoint now = clock_->steady_now();
    if (now > last_refill_) {
        const auto elapsed_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_refill_).count();
        const auto interval_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(refill_interval_).count();
        if (elapsed_ns > 0 && interval_ns > 0) {
            const double added = static_cast<double>(elapsed_ns) / static_cast<double>(interval_ns);
            tokens_ = std::min(static_cast<double>(burst_), tokens_ + added);
            last_refill_ = now;
        }
    }

    if (tokens_ >= 1.0 - 1e-12) {
        tokens_ -= 1.0;
        if (tokens_ < 0.0) {
            tokens_ = 0.0;
        }
        const std::uint64_t prev_suppressed = suppressed_;
        suppressed_ = 0;
        return Decision{true, prev_suppressed};
    }

    ++suppressed_;
    return Decision{false, 0};
}

Logger::Logger(LogLevel level, LogFormat format, std::shared_ptr<IClock> clock, LogSink sink)
    : level_(level),
      format_(format),
      quiet_drops_(false),
      clock_(clock ? std::move(clock) : default_clock()),
      sink_(std::move(sink)),
      drop_limiter_(kDefaultDropLogBurst, kDefaultDropLogInterval, clock_) {}

void Logger::set_level(LogLevel level) {
    std::scoped_lock lock(mu_);
    level_ = level;
}

void Logger::set_format(LogFormat format) {
    std::scoped_lock lock(mu_);
    format_ = format;
}

void Logger::set_quiet_drops(bool quiet) {
    std::scoped_lock lock(mu_);
    quiet_drops_ = quiet;
}

void Logger::set_sink(LogSink sink) {
    std::scoped_lock lock(mu_);
    sink_ = std::move(sink);
}

LogLevel Logger::level() const {
    std::scoped_lock lock(mu_);
    return level_;
}

LogFormat Logger::format() const {
    std::scoped_lock lock(mu_);
    return format_;
}

bool Logger::quiet_drops() const {
    std::scoped_lock lock(mu_);
    return quiet_drops_;
}

void Logger::log(LogLevel lvl, std::string_view event, const std::vector<LogField>& fields) {
    LogFormat fmt{};
    std::shared_ptr<IClock> clk;
    {
        std::scoped_lock lock(mu_);
        if (static_cast<std::uint8_t>(lvl) < static_cast<std::uint8_t>(level_)) {
            return;
        }
        fmt = format_;
        clk = clock_;
    }

    const std::string ts = format_rfc3339_utc(clk->system_now());
    const std::string_view lvl_name = log_level_name(lvl);
    const std::string safe_event = sanitize_log_field(event);

    std::string line;
    if (fmt == LogFormat::Json) {
        JsonValue obj = JsonValue::object();
        obj.set("ts", ts);
        obj.set("level", lvl_name);
        obj.set("event", safe_event);
        for (const auto& [k, v] : fields) {
            obj.set(sanitize_log_field(k), sanitize_log_field(v));
        }
        line = obj.dump();
    } else {
        line.reserve(64 + safe_event.size() + fields.size() * 24);
        line.append("[ippeek] ts=");
        line.append(ts);
        line.append(" level=");
        line.append(lvl_name);
        line.append(" event=");
        line.append(safe_event);
        for (const auto& [k, v] : fields) {
            line.push_back(' ');
            line.append(sanitize_log_field(k));
            line.push_back('=');
            line.append(sanitize_log_field(v));
        }
    }

    std::scoped_lock lock(mu_);
    if (sink_) {
        sink_(line);
    } else {
        std::fwrite(line.data(), 1, line.size(), stderr);
        std::fputc('\n', stderr);
        std::fflush(stderr);
    }
}

void Logger::debug(std::string_view event, const std::vector<LogField>& fields) {
    log(LogLevel::Debug, event, fields);
}

void Logger::info(std::string_view event, const std::vector<LogField>& fields) {
    log(LogLevel::Info, event, fields);
}

void Logger::warn(std::string_view event, const std::vector<LogField>& fields) {
    log(LogLevel::Warn, event, fields);
}

void Logger::error(std::string_view event, const std::vector<LogField>& fields) {
    log(LogLevel::Error, event, fields);
}

void Logger::log_drop(std::string_view reason,
                      std::string_view remote,
                      std::string_view method,
                      std::string_view path,
                      std::string_view raw_query) {
    if (quiet_drops()) {
        return;
    }
    const auto decision = drop_limiter_.allow();
    if (!decision.allow) {
        return;
    }

    std::vector<LogField> fields;
    fields.reserve(decision.suppressed > 0 ? 6u : 5u);
    fields.emplace_back("reason", sanitize_log_field(reason));
    fields.emplace_back("remote", sanitize_log_field(remote));
    fields.emplace_back("method", sanitize_log_field(method));
    fields.emplace_back("path", sanitize_log_field(path));
    fields.emplace_back("query", sanitize_log_field(redact_query(raw_query)));
    if (decision.suppressed > 0) {
        fields.emplace_back("suppressed", std::to_string(decision.suppressed));
    }
    warn("drop_444", fields);
}

}  // namespace ippeek::core
