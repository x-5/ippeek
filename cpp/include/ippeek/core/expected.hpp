#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace ippeek::core {

enum class ErrorCode : std::uint16_t {
    Ok = 0,
    HelpRequested,
    InvalidArgument,
    InvalidConfig,
    ParseError,
    InterfaceNotFound,
    NoRoutableAddress,
    NoAddressAvailable,
    DnsError,
    SocketError,
    Timeout,
    Cancelled,
    TlsError,
    HttpError,
    RedirectBlocked,
    ProbeFailed,
    ReportFailed,
    RateLimited,
    Unauthorized,
    NotFound,
    Conflict,
    IoError,
    InternalError,
};

inline constexpr std::string_view error_code_name(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok: return "ok";
        case ErrorCode::HelpRequested: return "help_requested";
        case ErrorCode::InvalidArgument: return "invalid_argument";
        case ErrorCode::InvalidConfig: return "invalid_config";
        case ErrorCode::ParseError: return "parse_error";
        case ErrorCode::InterfaceNotFound: return "interface_not_found";
        case ErrorCode::NoRoutableAddress: return "no_routable_address";
        case ErrorCode::NoAddressAvailable: return "no_address_available";
        case ErrorCode::DnsError: return "dns_error";
        case ErrorCode::SocketError: return "socket_error";
        case ErrorCode::Timeout: return "timeout";
        case ErrorCode::Cancelled: return "cancelled";
        case ErrorCode::TlsError: return "tls_error";
        case ErrorCode::HttpError: return "http_error";
        case ErrorCode::RedirectBlocked: return "redirect_blocked";
        case ErrorCode::ProbeFailed: return "probe_failed";
        case ErrorCode::ReportFailed: return "report_failed";
        case ErrorCode::RateLimited: return "rate_limited";
        case ErrorCode::Unauthorized: return "unauthorized";
        case ErrorCode::NotFound: return "not_found";
        case ErrorCode::Conflict: return "conflict";
        case ErrorCode::IoError: return "io_error";
        case ErrorCode::InternalError: return "internal_error";
    }
    return "unknown";
}

struct Error {
    ErrorCode code{ErrorCode::InternalError};
    std::string message;

    Error() = default;
    Error(ErrorCode c, std::string msg) : code(c), message(std::move(msg)) {}

    [[nodiscard]] bool is(ErrorCode c) const noexcept { return code == c; }
    [[nodiscard]] explicit operator bool() const noexcept { return code != ErrorCode::Ok; }
};

template <typename T>
class Result {
public:
    Result(T val) : storage_(std::move(val)) {}
    Result(Error err) : storage_(std::move(err)) {}

    static Result ok(T val) { return Result(std::move(val)); }
    static Result fail(ErrorCode code, std::string msg) {
        return Result(Error{code, std::move(msg)});
    }
    static Result fail(Error err) { return Result(std::move(err)); }

    [[nodiscard]] bool has_value() const noexcept { return std::holds_alternative<T>(storage_); }
    [[nodiscard]] explicit operator bool() const noexcept { return has_value(); }

    [[nodiscard]] T& value() & { return std::get<T>(storage_); }
    [[nodiscard]] const T& value() const& { return std::get<T>(storage_); }
    [[nodiscard]] T&& value() && { return std::get<T>(std::move(storage_)); }

    [[nodiscard]] const Error& error() const& { return std::get<Error>(storage_); }
    [[nodiscard]] Error& error() & { return std::get<Error>(storage_); }

private:
    std::variant<T, Error> storage_;
};

template <>
class Result<void> {
public:
    Result() : err_(ErrorCode::Ok, {}) {}
    Result(Error err) : err_(std::move(err)) {}

    static Result ok() { return Result(); }
    static Result fail(ErrorCode code, std::string msg) {
        return Result(Error{code, std::move(msg)});
    }
    static Result fail(Error err) { return Result(std::move(err)); }

    [[nodiscard]] bool has_value() const noexcept { return err_.code == ErrorCode::Ok; }
    [[nodiscard]] explicit operator bool() const noexcept { return has_value(); }
    [[nodiscard]] const Error& error() const& { return err_; }

private:
    Error err_;
};

}  // namespace ippeek::core
