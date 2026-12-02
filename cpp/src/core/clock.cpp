#include "ippeek/core/clock.hpp"

#include <cstdio>
#include <ctime>

namespace ippeek::core {

SteadyTimePoint SystemClock::steady_now() const {
    return std::chrono::steady_clock::now();
}

SystemTimePoint SystemClock::system_now() const {
    return std::chrono::system_clock::now();
}

FakeClock::FakeClock()
    : steady_tp_(std::chrono::steady_clock::now()),
      system_tp_(std::chrono::system_clock::now()) {}

FakeClock::FakeClock(SteadyTimePoint steady_tp, SystemTimePoint system_tp)
    : steady_tp_(steady_tp), system_tp_(system_tp) {}

SteadyTimePoint FakeClock::steady_now() const {
    std::scoped_lock lock(mu_);
    return steady_tp_;
}

SystemTimePoint FakeClock::system_now() const {
    std::scoped_lock lock(mu_);
    return system_tp_;
}

void FakeClock::advance(Milliseconds delta) {
    std::scoped_lock lock(mu_);
    steady_tp_ += delta;
    system_tp_ += delta;
}

void FakeClock::set(SteadyTimePoint steady_tp, SystemTimePoint system_tp) {
    std::scoped_lock lock(mu_);
    steady_tp_ = steady_tp;
    system_tp_ = system_tp;
}

std::shared_ptr<IClock> default_clock() {
    static const std::shared_ptr<IClock> instance = std::make_shared<SystemClock>();
    return instance;
}

std::int64_t to_unix_seconds(SystemTimePoint tp) {
    return static_cast<std::int64_t>(
        std::chrono::floor<std::chrono::seconds>(tp.time_since_epoch()).count());
}

std::string format_rfc3339_utc(SystemTimePoint tp) {
    const std::time_t secs = static_cast<std::time_t>(to_unix_seconds(tp));
    std::tm tm_utc{};
    if (::gmtime_r(&secs, &tm_utc) == nullptr) {
        return "1970-01-01T00:00:00Z";
    }
    char buf[32]{};
    const int n = std::snprintf(buf,
                                sizeof(buf),
                                "%04d-%02d-%02dT%02d:%02d:%02dZ",
                                tm_utc.tm_year + 1900,
                                tm_utc.tm_mon + 1,
                                tm_utc.tm_mday,
                                tm_utc.tm_hour,
                                tm_utc.tm_min,
                                tm_utc.tm_sec);
    if (n <= 0) {
        return "1970-01-01T00:00:00Z";
    }
    const auto len = static_cast<std::size_t>(n);
    return std::string(buf, len < sizeof(buf) ? len : sizeof(buf) - 1);
}

}  // namespace ippeek::core
