#include "ippeek/net/http_client.hpp"
#include "ippeek/version.hpp"

#include <poll.h>
#include <sys/socket.h>

#if IPPEEK_TLS_ENABLED
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <utility>

namespace ippeek::net {

namespace {

constexpr std::size_t kMaxUrlLength = 8192U;
constexpr std::size_t kMaxStatusLineBytes = 512U;
constexpr std::size_t kMaxHeaderLineBytes = 2048U;
constexpr std::size_t kMaxHeaderCount = 64U;
constexpr std::size_t kMaxChunkLineBytes = 128U;

constexpr char to_lower_ascii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

std::string to_lower_copy(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(to_lower_ascii(c));
    }
    return out;
}

bool equals_ci(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return false;
        }
    }
    return true;
}

bool contains_ci(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty()) {
        return true;
    }
    if (haystack.size() < needle.size()) {
        return false;
    }
    for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        if (equals_ci(haystack.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

std::string_view trim_ows(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
        sv.remove_prefix(1U);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
        sv.remove_suffix(1U);
    }
    return sv;
}

bool has_ctl_chars(std::string_view sv) noexcept {
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20U || uc == 0x7FU) {
            return true;
        }
    }
    return false;
}

bool is_valid_http_token(std::string_view sv) noexcept {
    if (sv.empty()) {
        return false;
    }
    for (char c : sv) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc <= 0x20U || uc >= 0x7FU) {
            return false;
        }
        switch (c) {
            case '(':
            case ')':
            case '<':
            case '>':
            case '@':
            case ',':
            case ';':
            case ':':
            case '\\':
            case '"':
            case '/':
            case '[':
            case ']':
            case '?':
            case '=':
            case '{':
            case '}':
                return false;
            default:
                break;
        }
    }
    return true;
}

bool parse_port(std::string_view s, std::uint16_t& out) noexcept {
    if (s.empty() || s.size() > 5U) {
        return false;
    }
    std::uint32_t val = 0U;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        val = val * 10U + static_cast<std::uint32_t>(c - '0');
    }
    if (val == 0U || val > 65535U) {
        return false;
    }
    out = static_cast<std::uint16_t>(val);
    return true;
}

bool parse_u64_dec(std::string_view s, std::uint64_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    std::uint64_t val = 0U;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        const auto digit = static_cast<std::uint64_t>(c - '0');
        if (val > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
    }
    out = val;
    return true;
}

bool parse_u64_hex(std::string_view s, std::uint64_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    std::uint64_t val = 0U;
    for (char c : s) {
        std::uint64_t digit = 0U;
        if (c >= '0' && c <= '9') {
            digit = static_cast<std::uint64_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<std::uint64_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<std::uint64_t>(c - 'A' + 10);
        } else {
            return false;
        }
        if (val > (std::numeric_limits<std::uint64_t>::max() - digit) / 16U) {
            return false;
        }
        val = val * 16U + digit;
    }
    out = val;
    return true;
}

#if IPPEEK_TLS_ENABLED
std::string last_openssl_error() {
    const unsigned long err = ::ERR_get_error();
    if (err == 0UL) {
        return "TLS error";
    }
    char buf[256]{};
    ::ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(buf);
}

using SslCtxPtr = std::unique_ptr<SSL_CTX, decltype(&::SSL_CTX_free)>;
using SslPtr = std::unique_ptr<SSL, decltype(&::SSL_free)>;
#endif

class StreamTransport {
public:
    StreamTransport(ScopedFd sock, core::SteadyTimePoint deadline, std::stop_token stop)
        : sock_(std::move(sock)), deadline_(deadline), stop_(std::move(stop)) {}

#if IPPEEK_TLS_ENABLED
    core::Result<void> upgrade_tls(const std::string& host, bool tls_verify, const std::string& ca_file) {
        SslCtxPtr ctx(::SSL_CTX_new(::TLS_client_method()), &::SSL_CTX_free);
        if (!ctx) {
            return core::Result<void>::fail(core::ErrorCode::TlsError,
                                            "SSL_CTX_new failed: " + last_openssl_error());
        }

        if (::SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) != 1) {
            return core::Result<void>::fail(core::ErrorCode::TlsError,
                                            "SSL_CTX_set_min_proto_version failed: " + last_openssl_error());
        }

        if (tls_verify) {
            if (!ca_file.empty()) {
                if (::SSL_CTX_load_verify_locations(ctx.get(), ca_file.c_str(), nullptr) != 1) {
                    return core::Result<void>::fail(
                        core::ErrorCode::TlsError,
                        "SSL_CTX_load_verify_locations failed: " + last_openssl_error());
                }
            } else {
                if (::SSL_CTX_set_default_verify_paths(ctx.get()) != 1) {
                    return core::Result<void>::fail(
                        core::ErrorCode::TlsError,
                        "SSL_CTX_set_default_verify_paths failed: " + last_openssl_error());
                }
            }
            ::SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
        } else {
            ::SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
        }

        SslPtr ssl(::SSL_new(ctx.get()), &::SSL_free);
        if (!ssl) {
            return core::Result<void>::fail(core::ErrorCode::TlsError,
                                            "SSL_new failed: " + last_openssl_error());
        }

        if (::SSL_set_fd(ssl.get(), sock_.get()) != 1) {
            return core::Result<void>::fail(core::ErrorCode::TlsError,
                                            "SSL_set_fd failed: " + last_openssl_error());
        }

        const bool is_ip = IpAddr::parse(host).has_value();
        if (!is_ip) {
            if (::SSL_set_tlsext_host_name(ssl.get(), host.c_str()) != 1) {
                return core::Result<void>::fail(core::ErrorCode::TlsError,
                                                "SSL_set_tlsext_host_name failed: " + last_openssl_error());
            }
        }

        if (tls_verify) {
            X509_VERIFY_PARAM* param = ::SSL_get0_param(ssl.get());
            if (param == nullptr) {
                return core::Result<void>::fail(core::ErrorCode::TlsError, "SSL_get0_param failed");
            }
            const int ok = is_ip
                               ? ::X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str())
                               : ::X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size());
            if (ok != 1) {
                return core::Result<void>::fail(core::ErrorCode::TlsError,
                                                "TLS hostname/IP verification setup failed: " + last_openssl_error());
            }
        }

        for (;;) {
            if (stop_.stop_requested()) {
                return core::Result<void>::fail(core::ErrorCode::Cancelled, "TLS handshake cancelled");
            }
            const int rc = ::SSL_connect(ssl.get());
            if (rc == 1) {
                break;
            }
            const int ssl_err = ::SSL_get_error(ssl.get(), rc);
            if (ssl_err == SSL_ERROR_WANT_READ) {
                auto pres = poll_fd_until(sock_.get(), POLLIN, deadline_, stop_);
                if (!pres) {
                    return pres;
                }
                continue;
            }
            if (ssl_err == SSL_ERROR_WANT_WRITE) {
                auto pres = poll_fd_until(sock_.get(), POLLOUT, deadline_, stop_);
                if (!pres) {
                    return pres;
                }
                continue;
            }
            return core::Result<void>::fail(core::ErrorCode::TlsError,
                                            "TLS handshake failed: " + last_openssl_error());
        }

        ssl_ctx_ = std::move(ctx);
        ssl_ = std::move(ssl);
        return core::Result<void>::ok();
    }

    ~StreamTransport() {
        if (ssl_) {
            (void)::SSL_shutdown(ssl_.get());
        }
    }
#endif

    core::Result<void> write_all(const char* data, std::size_t len) {
        std::size_t written = 0U;
        while (written < len) {
            if (stop_.stop_requested()) {
                return core::Result<void>::fail(core::ErrorCode::Cancelled, "write cancelled");
            }
            if (std::chrono::steady_clock::now() >= deadline_) {
                return core::Result<void>::fail(core::ErrorCode::Timeout, "write timed out");
            }

#if IPPEEK_TLS_ENABLED
            if (ssl_) {
                const int chunk = static_cast<int>(std::min<std::size_t>(len - written, 16384U));
                const int rc = ::SSL_write(ssl_.get(), data + written, chunk);
                if (rc > 0) {
                    written += static_cast<std::size_t>(rc);
                    continue;
                }
                const int ssl_err = ::SSL_get_error(ssl_.get(), rc);
                if (ssl_err == SSL_ERROR_WANT_READ) {
                    auto pres = poll_fd_until(sock_.get(), POLLIN, deadline_, stop_);
                    if (!pres) {
                        return pres;
                    }
                    continue;
                }
                if (ssl_err == SSL_ERROR_WANT_WRITE) {
                    auto pres = poll_fd_until(sock_.get(), POLLOUT, deadline_, stop_);
                    if (!pres) {
                        return pres;
                    }
                    continue;
                }
                return core::Result<void>::fail(core::ErrorCode::TlsError,
                                                "TLS write failed: " + last_openssl_error());
            }
#endif
            const ssize_t n = ::send(sock_.get(), data + written, len - written, MSG_NOSIGNAL);
            if (n > 0) {
                written += static_cast<std::size_t>(n);
                continue;
            }
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    auto pres = poll_fd_until(sock_.get(), POLLOUT, deadline_, stop_);
                    if (!pres) {
                        return pres;
                    }
                    continue;
                }
                return core::Result<void>::fail(core::ErrorCode::SocketError,
                                                std::string("socket send failed: ") + std::strerror(errno));
            }
            return core::Result<void>::fail(core::ErrorCode::SocketError, "socket closed during write");
        }
        return core::Result<void>::ok();
    }

    // Returns bytes read, or 0 on clean EOF.
    core::Result<std::size_t> read_some(char* dst, std::size_t cap) {
        if (cap == 0U) {
            return core::Result<std::size_t>::ok(0U);
        }

        for (;;) {
            if (stop_.stop_requested()) {
                return core::Result<std::size_t>::fail(core::ErrorCode::Cancelled, "read cancelled");
            }
            if (std::chrono::steady_clock::now() >= deadline_) {
                return core::Result<std::size_t>::fail(core::ErrorCode::Timeout, "read timed out");
            }

#if IPPEEK_TLS_ENABLED
            if (ssl_) {
                const int chunk = static_cast<int>(std::min<std::size_t>(cap, 16384U));
                const int rc = ::SSL_read(ssl_.get(), dst, chunk);
                if (rc > 0) {
                    return core::Result<std::size_t>::ok(static_cast<std::size_t>(rc));
                }
                const int ssl_err = ::SSL_get_error(ssl_.get(), rc);
                if (ssl_err == SSL_ERROR_ZERO_RETURN) {
                    return core::Result<std::size_t>::ok(0U);
                }
                if (ssl_err == SSL_ERROR_WANT_READ) {
                    auto pres = poll_fd_until(sock_.get(), POLLIN, deadline_, stop_);
                    if (!pres) {
                        return core::Result<std::size_t>::fail(pres.error());
                    }
                    continue;
                }
                if (ssl_err == SSL_ERROR_WANT_WRITE) {
                    auto pres = poll_fd_until(sock_.get(), POLLOUT, deadline_, stop_);
                    if (!pres) {
                        return core::Result<std::size_t>::fail(pres.error());
                    }
                    continue;
                }
                if (ssl_err == SSL_ERROR_SYSCALL && rc == 0 && ::ERR_peek_error() == 0UL) {
                    return core::Result<std::size_t>::ok(0U);
                }
                return core::Result<std::size_t>::fail(core::ErrorCode::TlsError,
                                                       "TLS read failed: " + last_openssl_error());
            }
#endif
            const ssize_t n = ::recv(sock_.get(), dst, cap, 0);
            if (n > 0) {
                return core::Result<std::size_t>::ok(static_cast<std::size_t>(n));
            }
            if (n == 0) {
                return core::Result<std::size_t>::ok(0U);
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                auto pres = poll_fd_until(sock_.get(), POLLIN, deadline_, stop_);
                if (!pres) {
                    return core::Result<std::size_t>::fail(pres.error());
                }
                continue;
            }
            return core::Result<std::size_t>::fail(core::ErrorCode::SocketError,
                                                   std::string("socket recv failed: ") + std::strerror(errno));
        }
    }

private:
    ScopedFd sock_;
    core::SteadyTimePoint deadline_;
    std::stop_token stop_;
#if IPPEEK_TLS_ENABLED
    SslCtxPtr ssl_ctx_{nullptr, &::SSL_CTX_free};
    SslPtr ssl_{nullptr, &::SSL_free};
#endif
};

class BufferedHttpReader {
public:
    explicit BufferedHttpReader(StreamTransport& transport) : transport_(transport) {}

    // Reads a single CRLF/LF terminated line enforcing max_len BEFORE growing unboundedly.
    core::Result<std::string> read_line_limited(std::size_t max_len) {
        std::string line;
        line.reserve(std::min<std::size_t>(max_len, 256U));

        for (;;) {
            if (pos_ == end_) {
                auto fill = refill();
                if (!fill) {
                    return core::Result<std::string>::fail(fill.error());
                }
                if (fill.value() == 0U) {
                    return core::Result<std::string>::fail(core::ErrorCode::HttpError,
                                                           "unexpected EOF while reading HTTP line");
                }
            }

            while (pos_ < end_) {
                const char c = buf_[pos_++];
                if (c == '\n') {
                    if (!line.empty() && line.back() == '\r') {
                        line.pop_back();
                    }
                    return core::Result<std::string>::ok(std::move(line));
                }
                if (line.size() >= max_len) {
                    return core::Result<std::string>::fail(core::ErrorCode::HttpError,
                                                           "HTTP header or status line exceeds limit");
                }
                line.push_back(c);
            }
        }
    }

    // Reads exactly `count` bytes and appends them to `out`.
    core::Result<void> read_exact_append(std::string& out, std::size_t count) {
        std::size_t remaining = count;
        out.reserve(out.size() + count);

        while (remaining > 0U) {
            if (pos_ < end_) {
                const std::size_t take = std::min<std::size_t>(end_ - pos_, remaining);
                out.append(buf_.data() + pos_, take);
                pos_ += take;
                remaining -= take;
                continue;
            }
            auto fill = refill();
            if (!fill) {
                return core::Result<void>::fail(fill.error());
            }
            if (fill.value() == 0U) {
                return core::Result<void>::fail(core::ErrorCode::HttpError,
                                                "unexpected EOF while reading HTTP body");
            }
        }
        return core::Result<void>::ok();
    }

    // Reads until EOF or until `out.size()` reaches `max_bytes`.
    core::Result<void> read_to_eof_limited(std::string& out, std::size_t max_bytes) {
        while (out.size() < max_bytes) {
            if (pos_ < end_) {
                const std::size_t take = std::min<std::size_t>(end_ - pos_, max_bytes - out.size());
                out.append(buf_.data() + pos_, take);
                pos_ += take;
                continue;
            }
            auto fill = refill();
            if (!fill) {
                return core::Result<void>::fail(fill.error());
            }
            if (fill.value() == 0U) {
                break;
            }
        }
        return core::Result<void>::ok();
    }

    core::Result<void> read_chunked_limited(std::string& out, std::size_t max_bytes) {
        while (out.size() < max_bytes) {
            auto size_line_res = read_line_limited(kMaxChunkLineBytes);
            if (!size_line_res) {
                return core::Result<void>::fail(size_line_res.error());
            }

            std::string_view size_sv = size_line_res.value();
            if (const std::size_t semi = size_sv.find(';'); semi != std::string_view::npos) {
                size_sv = size_sv.substr(0U, semi);
            }
            size_sv = trim_ows(size_sv);

            std::uint64_t chunk_size = 0U;
            if (!parse_u64_hex(size_sv, chunk_size)) {
                return core::Result<void>::fail(core::ErrorCode::HttpError, "invalid HTTP chunk size");
            }
            if (chunk_size == 0U) {
                break;
            }

            const std::uint64_t remaining_limit = static_cast<std::uint64_t>(max_bytes - out.size());
            const std::uint64_t to_read_u64 = std::min<std::uint64_t>(chunk_size, remaining_limit);
            const auto to_read = static_cast<std::size_t>(to_read_u64);

            auto rres = read_exact_append(out, to_read);
            if (!rres) {
                return rres;
            }

            if (to_read_u64 < chunk_size) {
                // Reached max_response_bytes cap cleanly without 32-bit truncation.
                break;
            }

            // Consume trailing CRLF after the chunk payload.
            auto crlf_res = read_line_limited(16U);
            if (!crlf_res) {
                return core::Result<void>::fail(crlf_res.error());
            }
            if (!crlf_res.value().empty()) {
                return core::Result<void>::fail(core::ErrorCode::HttpError,
                                                "malformed chunked encoding delimiter");
            }
        }
        return core::Result<void>::ok();
    }

private:
    core::Result<std::size_t> refill() {
        pos_ = 0U;
        end_ = 0U;
        auto res = transport_.read_some(buf_.data(), buf_.size());
        if (!res) {
            return res;
        }
        end_ = res.value();
        return res;
    }

    StreamTransport& transport_;
    std::array<char, 4096> buf_{};
    std::size_t pos_{0U};
    std::size_t end_{0U};
};

}  // namespace

core::Result<ParsedUrl> parse_http_url(std::string_view raw_url) {
    if (raw_url.empty() || raw_url.size() > kMaxUrlLength) {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument, "empty or oversized URL");
    }
    if (has_ctl_chars(raw_url)) {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                             "URL contains control characters");
    }

    const std::size_t scheme_pos = raw_url.find("://");
    if (scheme_pos == std::string_view::npos) {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument, "URL missing scheme");
    }

    const std::string scheme = to_lower_copy(raw_url.substr(0U, scheme_pos));
    std::uint16_t default_port = 80U;
    if (scheme == "http") {
        default_port = 80U;
    } else if (scheme == "https") {
        default_port = 443U;
    } else {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                             "unsupported URL scheme: " + scheme);
    }

    std::string_view rest = raw_url.substr(scheme_pos + 3U);
    if (rest.empty()) {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument, "URL missing host");
    }

    // Strip fragment (#...) which is never sent over HTTP.
    if (const std::size_t hash = rest.find('#'); hash != std::string_view::npos) {
        rest = rest.substr(0U, hash);
    }

    // Separate authority and path/query; handle both '/' and '?' right after host (e.g. http://host?a=1).
    std::string_view authority;
    std::string path_and_query;
    const std::size_t sep = rest.find_first_of("/?");
    if (sep == std::string_view::npos) {
        authority = rest;
        path_and_query = "/";
    } else if (rest[sep] == '/') {
        authority = rest.substr(0U, sep);
        path_and_query = std::string(rest.substr(sep));
    } else {
        authority = rest.substr(0U, sep);
        path_and_query = "/" + std::string(rest.substr(sep));
    }

    if (authority.empty()) {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument, "empty URL host");
    }
    if (authority.find('@') != std::string_view::npos ||
        authority.find(' ') != std::string_view::npos ||
        authority.find('\\') != std::string_view::npos ||
        path_and_query.find(' ') != std::string::npos) {
        return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                             "URL contains disallowed characters");
    }

    ParsedUrl out;
    out.scheme = scheme;
    out.port = default_port;
    out.path_and_query = std::move(path_and_query);

    bool explicit_port = false;
    if (authority.front() == '[') {
        const std::size_t close_bracket = authority.find(']');
        if (close_bracket == std::string_view::npos || close_bracket <= 1U) {
            return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                                 "malformed IPv6 bracketed host");
        }
        const std::string_view ipv6_lit = authority.substr(1U, close_bracket - 1U);
        const auto parsed_v6 = IpAddr::parse(ipv6_lit);
        if (!parsed_v6.has_value() || !parsed_v6->is_v6()) {
            return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                                 "invalid IPv6 literal in URL");
        }
        out.host = std::string(ipv6_lit);

        const std::string_view tail = authority.substr(close_bracket + 1U);
        if (!tail.empty()) {
            if (tail.front() != ':' || !parse_port(tail.substr(1U), out.port)) {
                return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                                     "invalid port after IPv6 host");
            }
            explicit_port = true;
        }

        out.host_header = "[" + out.host + "]";
        if (explicit_port && out.port != default_port) {
            out.host_header += ":" + std::to_string(out.port);
        }
    } else {
        if (authority.find('[') != std::string_view::npos ||
            authority.find(']') != std::string_view::npos) {
            return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                                 "unexpected bracket in URL host");
        }

        const std::size_t colon = authority.find(':');
        if (colon != std::string_view::npos) {
            // Multiple colons without brackets => unbracketed IPv6 literal (invalid in URL).
            if (authority.find(':', colon + 1U) != std::string_view::npos) {
                return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                                     "unbracketed IPv6 literal in URL");
            }
            const std::string_view host_part = authority.substr(0U, colon);
            const std::string_view port_part = authority.substr(colon + 1U);
            if (host_part.empty() || !parse_port(port_part, out.port)) {
                return core::Result<ParsedUrl>::fail(core::ErrorCode::InvalidArgument,
                                                     "invalid host or port in URL");
            }
            out.host = std::string(host_part);
            explicit_port = true;
        } else {
            out.host = std::string(authority);
        }

        out.host_header = out.host;
        if (explicit_port && out.port != default_port) {
            out.host_header += ":" + std::to_string(out.port);
        }
    }

    return core::Result<ParsedUrl>::ok(std::move(out));
}

HttpClient::HttpClient(std::shared_ptr<ISocketBinder> binder,
                       std::shared_ptr<IDnsResolver> dns,
                       std::shared_ptr<core::IClock> clock)
    : binder_(std::move(binder)),
      dns_(std::move(dns)),
      clock_(clock ? std::move(clock) : core::default_clock()) {}

core::Result<HttpClientResponse> HttpClient::send(const HttpClientRequest& req, std::stop_token stop) const {
    if (stop.stop_requested()) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::Cancelled, "HTTP request cancelled");
    }
    if (!is_valid_http_token(req.method)) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::InvalidArgument,
                                                      "invalid HTTP method");
    }
    for (const auto& [k, v] : req.headers) {
        if (!is_valid_http_token(k) || has_ctl_chars(v)) {
            return core::Result<HttpClientResponse>::fail(core::ErrorCode::InvalidArgument,
                                                          "invalid HTTP request header");
        }
    }

    auto parsed_res = parse_http_url(req.url);
    if (!parsed_res) {
        return core::Result<HttpClientResponse>::fail(parsed_res.error());
    }
    const ParsedUrl& url = parsed_res.value();

    if (url.scheme == "https" && !kTlsEnabled) {
        return core::Result<HttpClientResponse>::fail(
            core::ErrorCode::TlsError,
            "HTTPS requested but ippeek was built without OpenSSL TLS support");
    }

    if (!binder_ || !dns_) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::InternalError,
                                                      "HTTP client missing binder or DNS resolver");
    }
    if (req.timeout <= core::Milliseconds{0}) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::Timeout, "HTTP timeout <= 0");
    }

    const auto deadline = std::chrono::steady_clock::now() + req.timeout;

    IpFamily resolve_family = req.force_family;
    if (resolve_family == IpFamily::None && req.bind.local_ip.has_value() && req.bind.local_ip->is_valid()) {
        resolve_family = req.bind.local_ip->family();
    }

    auto dns_res = dns_->resolve(url.host, resolve_family, req.bind, deadline, stop);
    if (!dns_res) {
        return core::Result<HttpClientResponse>::fail(dns_res.error());
    }

    ScopedFd connected_sock;
    core::Error last_conn_err{core::ErrorCode::SocketError, "failed to connect to any resolved IP"};
    for (const auto& ip : dns_res.value()) {
        if (req.force_family != IpFamily::None && ip.family() != req.force_family) {
            continue;
        }
        auto conn_res = binder_->connect_tcp(ip, url.port, req.bind, deadline, stop);
        if (conn_res.has_value()) {
            connected_sock = std::move(conn_res.value());
            break;
        }
        if (conn_res.error().is(core::ErrorCode::NoRoutableAddress) ||
            conn_res.error().is(core::ErrorCode::Cancelled) ||
            conn_res.error().is(core::ErrorCode::Timeout)) {
            return core::Result<HttpClientResponse>::fail(conn_res.error());
        }
        last_conn_err = conn_res.error();
    }

    if (!connected_sock.valid()) {
        return core::Result<HttpClientResponse>::fail(std::move(last_conn_err));
    }

    StreamTransport transport(std::move(connected_sock), deadline, stop);

#if IPPEEK_TLS_ENABLED
    if (url.scheme == "https") {
        auto tls_res = transport.upgrade_tls(url.host, req.tls_verify, req.ca_file);
        if (!tls_res) {
            return core::Result<HttpClientResponse>::fail(tls_res.error());
        }
    }
#endif

    // Build HTTP/1.1 wire request.
    bool has_host = false;
    bool has_ua = false;
    bool has_conn = false;
    bool has_cl = false;
    for (const auto& [k, v] : req.headers) {
        (void)v;
        if (equals_ci(k, "host")) has_host = true;
        if (equals_ci(k, "user-agent")) has_ua = true;
        if (equals_ci(k, "connection")) has_conn = true;
        if (equals_ci(k, "content-length")) has_cl = true;
    }

    std::string wire;
    wire.reserve(256U + req.body.size());
    wire += req.method;
    wire += ' ';
    wire += url.path_and_query;
    wire += " HTTP/1.1\r\n";

    if (!has_host) {
        wire += "Host: ";
        wire += url.host_header;
        wire += "\r\n";
    }
    if (!has_ua) {
        wire += "User-Agent: ippeek/";
        wire += kVersion;
        wire += "\r\n";
    }
    if (!has_conn) {
        wire += "Connection: close\r\n";
    }
    if (!has_cl && (!req.body.empty() || req.method == "POST" || req.method == "PUT" || req.method == "PATCH")) {
        wire += "Content-Length: ";
        wire += std::to_string(req.body.size());
        wire += "\r\n";
    }
    for (const auto& [k, v] : req.headers) {
        wire += k;
        wire += ": ";
        wire += v;
        wire += "\r\n";
    }
    wire += "\r\n";
    wire += req.body;

    auto write_res = transport.write_all(wire.data(), wire.size());
    if (!write_res) {
        return core::Result<HttpClientResponse>::fail(write_res.error());
    }

    BufferedHttpReader reader(transport);

    // Parse status line (max 512B).
    auto status_line_res = reader.read_line_limited(kMaxStatusLineBytes);
    if (!status_line_res) {
        return core::Result<HttpClientResponse>::fail(status_line_res.error());
    }
    const std::string& status_line = status_line_res.value();
    const std::size_t sp1 = status_line.find(' ');
    if (sp1 == std::string::npos ||
        (status_line.substr(0U, sp1) != "HTTP/1.1" && status_line.substr(0U, sp1) != "HTTP/1.0")) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                      "invalid HTTP response status line");
    }
    std::size_t code_start = sp1 + 1U;
    while (code_start < status_line.size() && status_line[code_start] == ' ') {
        ++code_start;
    }
    if (code_start + 3U > status_line.size()) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                      "missing HTTP status code");
    }
    const std::string_view code_sv(status_line.data() + code_start, 3U);
    if (code_start + 3U < status_line.size() && status_line[code_start + 3U] != ' ') {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                      "malformed HTTP status code");
    }
    int status_code = 0;
    for (char c : code_sv) {
        if (c < '0' || c > '9') {
            return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                          "non-numeric HTTP status code");
        }
        status_code = status_code * 10 + (c - '0');
    }
    if (status_code < 100 || status_code > 599) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                      "out-of-range HTTP status code");
    }

    HttpClientResponse resp;
    resp.status_code = status_code;

    bool chunked = false;
    bool has_content_length = false;
    std::uint64_t content_length = 0U;
    bool headers_complete = false;

    for (std::size_t i = 0; i <= kMaxHeaderCount; ++i) {
        auto hline_res = reader.read_line_limited(kMaxHeaderLineBytes);
        if (!hline_res) {
            return core::Result<HttpClientResponse>::fail(hline_res.error());
        }
        const std::string& hline = hline_res.value();
        if (hline.empty()) {
            headers_complete = true;
            break;
        }
        if (i == kMaxHeaderCount) {
            return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                          "response exceeded maximum header count");
        }

        const std::size_t colon = hline.find(':');
        if (colon == std::string::npos || colon == 0U) {
            return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                          "malformed HTTP response header");
        }

        const std::string key = to_lower_copy(trim_ows(std::string_view(hline).substr(0U, colon)));
        const std::string val(trim_ows(std::string_view(hline).substr(colon + 1U)));

        if (key == "transfer-encoding") {
            if (contains_ci(val, "chunked")) {
                chunked = true;
            }
        } else if (key == "content-length") {
            std::uint64_t cl = 0U;
            if (!parse_u64_dec(val, cl)) {
                return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                              "invalid Content-Length header");
            }
            if (has_content_length && cl != content_length) {
                return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                              "conflicting Content-Length headers");
            }
            has_content_length = true;
            content_length = cl;
        }

        if (auto it = resp.headers.find(key); it != resp.headers.end()) {
            it->second += ", ";
            it->second += val;
        } else {
            resp.headers.emplace(key, val);
        }
    }

    if (!headers_complete) {
        return core::Result<HttpClientResponse>::fail(core::ErrorCode::HttpError,
                                                      "response exceeded maximum header count");
    }

    if (req.reject_redirects && status_code >= 300 && status_code < 400) {
        return core::Result<HttpClientResponse>::fail(
            core::ErrorCode::RedirectBlocked,
            "HTTP redirect blocked (status " + std::to_string(status_code) + ")");
    }

    const bool no_body = (req.method == "HEAD") || status_code == 204 || status_code == 304 ||
                         (status_code >= 100 && status_code < 200);
    if (no_body || req.max_response_bytes == 0U) {
        return core::Result<HttpClientResponse>::ok(std::move(resp));
    }

    if (chunked) {
        auto bres = reader.read_chunked_limited(resp.body, req.max_response_bytes);
        if (!bres) {
            return core::Result<HttpClientResponse>::fail(bres.error());
        }
    } else if (has_content_length) {
        const std::uint64_t target_u64 =
            std::min<std::uint64_t>(content_length, static_cast<std::uint64_t>(req.max_response_bytes));
        const auto target = static_cast<std::size_t>(target_u64);
        if (target > 0U) {
            auto bres = reader.read_exact_append(resp.body, target);
            if (!bres) {
                return core::Result<HttpClientResponse>::fail(bres.error());
            }
        }
    } else {
        auto bres = reader.read_to_eof_limited(resp.body, req.max_response_bytes);
        if (!bres) {
            return core::Result<HttpClientResponse>::fail(bres.error());
        }
    }

    return core::Result<HttpClientResponse>::ok(std::move(resp));
}

}  // namespace ippeek::net
