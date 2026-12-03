#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

namespace ippeek::core {

using SteadyTimePoint = std::chrono::steady_clock::time_point;
using SystemTimePoint = std::chrono::system_clock::time_point;
using Milliseconds = std::chrono::milliseconds;

class IClock {
public:
    virtual ~IClock() = default;
    [[nodiscard]] virtual SteadyTimePoint steady_now() const = 0;
    [[nodiscard]] virtual SystemTimePoint system_now() const = 0;
};

class SystemClock final : public IClock {
public:
    [[nodiscard]] SteadyTimePoint steady_now() const override;
    [[nodiscard]] SystemTimePoint system_now() const override;
};

class FakeClock final : public IClock {
public:
    FakeClock();
    FakeClock(SteadyTimePoint steady_tp, SystemTimePoint system_tp);

    [[nodiscard]] SteadyTimePoint steady_now() const override;
    [[nodiscard]] SystemTimePoint system_now() const override;

    void advance(Milliseconds delta);
    void set(SteadyTimePoint steady_tp, SystemTimePoint system_tp);

private:
    mutable std::mutex mu_;
    SteadyTimePoint steady_tp_;
    SystemTimePoint system_tp_;
};

[[nodiscard]] std::shared_ptr<IClock> default_clock();
[[nodiscard]] std::string format_rfc3339_utc(SystemTimePoint tp);
[[nodiscard]] std::int64_t to_unix_seconds(SystemTimePoint tp);

}  // namespace ippeek::core
