#pragma once

#include "ippeek/core/clock.hpp"
#include "ippeek/core/expected.hpp"
#include "ippeek/net/dns_resolver.hpp"
#include "ippeek/net/ip_addr.hpp"
#include "ippeek/net/socket_binder.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>

namespace ippeek::net {

struct ParsedUrl {
    std::string scheme;  // "http" or "https"
    std::string host;    // bare host without brackets
    std::uint16_t port{80};
    std::string path_and_query;  // starts with '/'
    std::string host_header;     // host[:port] with IPv6 brackets if needed
};

// Strictly parses an HTTP/HTTPS URL, rejecting control characters, malformed IPv6, and unsupported schemes.
[[nodiscard]] core::Result<ParsedUrl> parse_http_url(std::string_view raw_url);

struct HttpClientRequest {
    std::string method{"GET"};
    std::string url;
    std::map<std::string, std::string> headers;
    std::string body;

    IpFamily force_family{IpFamily::None};  // None => allow V4/V6
    BindOptions bind;
    core::Milliseconds timeout{3000};
    std::size_t max_response_bytes{4096};
    bool reject_redirects{true};
    bool tls_verify{true};
    std::string ca_file;
};

struct HttpClientResponse {
    int status_code{0};
    std::map<std::string, std::string> headers;  // lower-cased header names
    std::string body;
};

class IHttpClient {
public:
    virtual ~IHttpClient() = default;
    [[nodiscard]] virtual core::Result<HttpClientResponse> send(const HttpClientRequest& req,
                                                                std::stop_token stop = {}) const = 0;
};

// Safe streaming non-blocking HTTP/1.1 (+ optional OpenSSL TLS) client.
// Guards against header/body flooding, 32-bit chunk size truncation, and redirect SSRF.
class HttpClient final : public IHttpClient {
public:
    HttpClient(std::shared_ptr<ISocketBinder> binder,
               std::shared_ptr<IDnsResolver> dns,
               std::shared_ptr<core::IClock> clock = core::default_clock());

    [[nodiscard]] core::Result<HttpClientResponse> send(const HttpClientRequest& req,
                                                        std::stop_token stop = {}) const override;

private:
    std::shared_ptr<ISocketBinder> binder_;
    std::shared_ptr<IDnsResolver> dns_;
    std::shared_ptr<core::IClock> clock_;
};

}  // namespace ippeek::net
