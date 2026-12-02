#pragma once

#include "ippeek/http/types.hpp"

#include <cstddef>
#include <string>
#include <string_view>

namespace ippeek::http {

// Incremental bounded HTTP/1.1 request header parser.
// Enforces hard limits against Slowloris, header flooding, bare CR smuggling,
// duplicate/invalid/non-zero Content-Length, and any Transfer-Encoding header.
class HttpRequestParser {
public:
    static constexpr std::size_t kMaxHeaderBytes = 4096;
    static constexpr std::size_t kMaxLineBytes = 1024;
    static constexpr std::size_t kMaxHeaderLines = 64;

    enum class Status : std::uint8_t {
        Incomplete = 0,
        Complete,
        Error,
    };

    HttpRequestParser() = default;

    void reset();

    // Feeds newly arrived bytes. Returns Complete once the empty line terminating headers is parsed,
    // Error immediately on any framing/security violation (triggering 444 or 400).
    // When Complete, `consumed` indicates how many bytes from `data` belong to this request
    // (remaining bytes belong to pipelined requests if any).
    Status feed(std::string_view data, std::size_t& consumed);

    [[nodiscard]] const HttpRequest& request() const noexcept { return req_; }
    [[nodiscard]] HttpRequest take_request() noexcept { return std::move(req_); }
    [[nodiscard]] const std::string& error_reason() const noexcept { return error_reason_; }

private:
    Status fail(std::string reason);
    bool parse_request_line(std::string_view line);
    bool parse_header_line(std::string_view line);
    bool finalize_headers();

    enum class State : std::uint8_t {
        RequestLine = 0,
        Headers,
        Done,
        Failed,
    };

    State state_{State::RequestLine};
    std::string line_buf_;
    std::size_t total_bytes_{0};
    std::size_t header_lines_{0};
    bool seen_content_length_{false};
    bool seen_host_{false};
    HttpRequest req_;
    std::string error_reason_;
};

}  // namespace ippeek::http
