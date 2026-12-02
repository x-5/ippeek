#pragma once

#include "ippeek/core/expected.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ippeek::http {

struct HttpRequest {
    std::string method;       // GET, HEAD, POST, ...
    std::string raw_target;   // exact request target from request line
    std::string path;         // path portion before '?'
    std::string raw_query;    // query portion after '?'
    std::string version;      // "HTTP/1.1" or "HTTP/1.0"
    // Header keys stored in lowercase.
    std::map<std::string, std::string> headers;
    bool keep_alive{false};

    // Populated by server / proxy layer
    std::string peer_ip;
    std::string client_ip;

    [[nodiscard]] std::string_view header(std::string_view lower_name) const noexcept;
};

struct HttpResponse {
    int status_code{200};
    std::string reason_phrase{"OK"};
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    bool drop_444{false};          // true => close socket immediately with 0 bytes written
    std::string drop_reason;       // internal drop reason for rate-limited drop logging
    bool force_close{false};       // true => send Connection: close and close after response

    static HttpResponse drop(std::string reason);
    static HttpResponse text(int status, std::string body);
    static HttpResponse json(int status, std::string body);
    static HttpResponse json_error(int status, std::string_view code, std::string_view message);

    [[nodiscard]] std::string serialize(bool head_only, bool keep_alive) const;
};

[[nodiscard]] std::string_view default_reason_phrase(int status) noexcept;

// Strictly parses query string:
// - Rejects empty segments (&&, leading/trailing &), semicolons (;), invalid %XX, duplicate keys.
// - Decodes keys and values using standard URL query decoding (note: '+' treated literally or decoded consistently;
//   in ippeek '+' is preserved to avoid altering secrets/params unless percent-encoded).
[[nodiscard]] core::Result<std::map<std::string, std::string>> parse_strict_query(std::string_view raw_query);

// Checks whether an Accept header explicitly prefers text/plain over application/json.
[[nodiscard]] bool accept_prefers_text(std::string_view accept_header) noexcept;
[[nodiscard]] bool accept_prefers_json(std::string_view accept_header) noexcept;

}  // namespace ippeek::http
