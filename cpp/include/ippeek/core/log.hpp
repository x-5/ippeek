#pragma once

#include "ippeek/core/clock.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ippeek::core {

enum class LogLevel : std::uint8_t {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
};

enum class LogFormat : std::uint8_t {
    Text = 0,
    Json = 1,
};

[[nodiscard]] std::string_view log_level_name(LogLevel lvl) noexcept;
[[nodiscard]] bool parse_log_level(std::string_view s, LogLevel& out) noexcept;
[[nodiscard]] bool parse_log_format(std::string_view s, LogFormat& out) noexcept;

// Sanitizes a log field: truncates to max_len (default 256) and replaces ASCII control chars (<0x20, 0x7f) with '?'.
[[nodiscard]] std::string sanitize_log_field(std::string_view input, std::size_t max_len = 256);

// Redacts any query parameter whose percent-decoded key matches sensitive names (token/key/secret/password/api_key/apikey).
[[nodiscard]] std::string redact_query(std::string_view raw_query);

// Redacts query credentials and embedded userinfo in URLs.
[[nodiscard]] std::string redact_url(std::string_view raw_url);

// Best-effort percent decoding used by redaction logic (never fails on malformed escapes).
[[nodiscard]] std::string percent_decode_best_effort(std::string_view s);

// Token-bucket limiter for drop logs (prevents log storms during port scanning).
class DropLogLimiter {
public:
    struct Decision {
        bool allow{false};
        std::uint64_t suppressed{0};
    };

    DropLogLimiter(int burst, Milliseconds refill_interval, std::shared_ptr<IClock> clock = default_clock());

    [[nodiscard]] Decision allow();

private:
    std::mutex mu_;
    std::shared_ptr<IClock> clock_;
    int burst_;
    Milliseconds refill_interval_;
    double tokens_;
    SteadyTimePoint last_refill_;
    std::uint64_t suppressed_{0};
};

using LogField = std::pair<std::string, std::string>;
using LogSink = std::function<void(std::string_view line)>;

class Logger {
public:
    explicit Logger(LogLevel level = LogLevel::Info,
                    LogFormat format = LogFormat::Text,
                    std::shared_ptr<IClock> clock = default_clock(),
                    LogSink sink = nullptr);

    void set_level(LogLevel level);
    void set_format(LogFormat format);
    void set_quiet_drops(bool quiet);
    void set_sink(LogSink sink);

    [[nodiscard]] LogLevel level() const;
    [[nodiscard]] LogFormat format() const;
    [[nodiscard]] bool quiet_drops() const;

    void log(LogLevel lvl, std::string_view event, const std::vector<LogField>& fields = {});
    void debug(std::string_view event, const std::vector<LogField>& fields = {});
    void info(std::string_view event, const std::vector<LogField>& fields = {});
    void warn(std::string_view event, const std::vector<LogField>& fields = {});
    void error(std::string_view event, const std::vector<LogField>& fields = {});

    // Logs a 444 drop event subject to quiet_drops and DropLogLimiter rate limiting.
    void log_drop(std::string_view reason,
                  std::string_view remote,
                  std::string_view method,
                  std::string_view path,
                  std::string_view raw_query);

private:
    mutable std::mutex mu_;
    LogLevel level_;
    LogFormat format_;
    bool quiet_drops_{false};
    std::shared_ptr<IClock> clock_;
    LogSink sink_;
    DropLogLimiter drop_limiter_;
};

}  // namespace ippeek::core
