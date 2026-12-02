#include "ippeek/http/types.hpp"

#include "ippeek/core/json.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <optional>
#include <string>
#include <string_view>

namespace ippeek::http {

namespace {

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

[[nodiscard]] std::string_view trim_ows(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

[[nodiscard]] std::optional<std::uint8_t> hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return static_cast<std::uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<std::uint8_t>(10 + (c - 'a'));
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<std::uint8_t>(10 + (c - 'A'));
    }
    return std::nullopt;
}

// Strict percent-decoding preserving '+' literally (prevents corrupting Base64/tokens).
[[nodiscard]] std::optional<std::string> strict_percent_decode(std::string_view s) {
    if (s.find('%') == std::string_view::npos) {
        return std::string(s);
    }
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            if (i + 2 >= s.size()) {
                return std::nullopt;
            }
            const auto hi = hex_value(s[i + 1]);
            const auto lo = hex_value(s[i + 2]);
            if (!hi.has_value() || !lo.has_value()) {
                return std::nullopt;
            }
            const auto decoded = static_cast<std::uint8_t>((*hi << 4U) | *lo);
            out.push_back(static_cast<char>(decoded));
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// Parses RFC 7231 qvalue: ("0" [ "." 0*3DIGIT ]) / ("1" [ "." 0*3("0") ]).
[[nodiscard]] bool parse_qvalue(std::string_view s, double& out_q) noexcept {
    s = trim_ows(s);
    if (s.empty() || s.size() > 5) {
        return false;
    }
    if (s == "0" || s == "0." || s == "0.0" || s == "0.00" || s == "0.000") {
        out_q = 0.0;
        return true;
    }
    if (s == "1" || s == "1." || s == "1.0" || s == "1.00" || s == "1.000") {
        out_q = 1.0;
        return true;
    }
    if (s.size() >= 3 && s[0] == '0' && s[1] == '.') {
        int frac = 0;
        int scale = 1;
        for (std::size_t i = 2; i < s.size(); ++i) {
            if (s[i] < '0' || s[i] > '9') {
                return false;
            }
            frac = frac * 10 + (s[i] - '0');
            scale *= 10;
        }
        out_q = static_cast<double>(frac) / static_cast<double>(scale);
        return true;
    }
    return false;
}

struct AcceptScores {
    double text_q{-1.0};
    double json_q{-1.0};
    std::size_t text_pos{0};
    std::size_t json_pos{0};
};

[[nodiscard]] AcceptScores evaluate_accept(std::string_view accept_header) noexcept {
    AcceptScores scores;
    if (accept_header.empty()) {
        return scores;
    }

    std::size_t pos = 0;
    std::size_t index = 0;
    while (pos <= accept_header.size()) {
        const std::size_t comma = accept_header.find(',', pos);
        const std::string_view item = (comma == std::string_view::npos)
                                          ? accept_header.substr(pos)
                                          : accept_header.substr(pos, comma - pos);

        const std::size_t semi = item.find(';');
        const std::string_view media_type =
            trim_ows(semi == std::string_view::npos ? item : item.substr(0, semi));

        double q = 1.0;
        bool valid_q = true;
        if (semi != std::string_view::npos) {
            std::size_t ppos = semi + 1;
            while (ppos <= item.size()) {
                const std::size_t next_semi = item.find(';', ppos);
                const std::string_view param = trim_ows(
                    next_semi == std::string_view::npos ? item.substr(ppos)
                                                        : item.substr(ppos, next_semi - ppos));
                const std::size_t eq = param.find('=');
                if (eq != std::string_view::npos) {
                    const std::string_view k = trim_ows(param.substr(0, eq));
                    const std::string_view v = trim_ows(param.substr(eq + 1));
                    if (ascii_iequals(k, "q")) {
                        if (!parse_qvalue(v, q)) {
                            valid_q = false;
                        }
                        break;
                    }
                }
                if (next_semi == std::string_view::npos) {
                    break;
                }
                ppos = next_semi + 1;
            }
        }

        if (valid_q) {
            if (ascii_iequals(media_type, "text/plain")) {
                if (scores.text_q < 0.0 || q > scores.text_q) {
                    scores.text_q = q;
                    scores.text_pos = index;
                }
            } else if (ascii_iequals(media_type, "application/json")) {
                if (scores.json_q < 0.0 || q > scores.json_q) {
                    scores.json_q = q;
                    scores.json_pos = index;
                }
            }
        }

        ++index;
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }

    return scores;
}

}  // namespace

std::string_view HttpRequest::header(std::string_view lower_name) const noexcept {
    // Bounded by kMaxHeaderLines (64); linear scan avoids heap allocation and stays strictly noexcept.
    for (const auto& [k, v] : headers) {
        if (k == lower_name) {
            return v;
        }
    }
    return {};
}

std::string_view default_reason_phrase(int status) noexcept {
    switch (status) {
        case 200: return "OK";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default: return "Unknown";
    }
}

HttpResponse HttpResponse::drop(std::string reason) {
    HttpResponse resp;
    resp.status_code = 444;
    resp.reason_phrase.clear();
    resp.drop_444 = true;
    resp.drop_reason = std::move(reason);
    resp.force_close = true;
    return resp;
}

HttpResponse HttpResponse::text(int status, std::string body) {
    HttpResponse resp;
    resp.status_code = status;
    resp.reason_phrase = std::string(default_reason_phrase(status));
    resp.headers.emplace_back("Content-Type", "text/plain; charset=utf-8");
    resp.headers.emplace_back("Cache-Control", "no-store");
    resp.body = std::move(body);
    return resp;
}

HttpResponse HttpResponse::json(int status, std::string body) {
    HttpResponse resp;
    resp.status_code = status;
    resp.reason_phrase = std::string(default_reason_phrase(status));
    resp.headers.emplace_back("Content-Type", "application/json; charset=utf-8");
    resp.headers.emplace_back("Cache-Control", "no-store");
    resp.body = std::move(body);
    return resp;
}

HttpResponse HttpResponse::json_error(int status, std::string_view code, std::string_view message) {
    core::JsonValue obj = core::JsonValue::object();
    obj.set("error", core::JsonValue(message));
    obj.set("code", core::JsonValue(code));
    return json(status, obj.dump());
}

std::string HttpResponse::serialize(bool head_only, bool keep_alive) const {
    const std::string_view reason =
        reason_phrase.empty() ? default_reason_phrase(status_code) : std::string_view(reason_phrase);
    const bool effective_keep_alive = keep_alive && !force_close;

    std::string out;
    out.reserve(256 + (head_only ? 0 : body.size()));

    out.append("HTTP/1.1 ");
    out.append(std::to_string(status_code));
    out.push_back(' ');
    out.append(reason);
    out.append("\r\n");

    for (const auto& [k, v] : headers) {
        if (ascii_iequals(k, "content-length") || ascii_iequals(k, "connection")) {
            continue;
        }
        out.append(k);
        out.append(": ");
        out.append(v);
        out.append("\r\n");
    }

    out.append("Content-Length: ");
    out.append(std::to_string(body.size()));
    out.append("\r\nConnection: ");
    out.append(effective_keep_alive ? "keep-alive" : "close");
    out.append("\r\n\r\n");

    if (!head_only && !body.empty()) {
        out.append(body);
    }

    return out;
}

core::Result<std::map<std::string, std::string>> parse_strict_query(std::string_view raw_query) {
    std::map<std::string, std::string> out;
    if (raw_query.empty()) {
        return out;
    }

    std::size_t pos = 0;
    while (pos <= raw_query.size()) {
        const std::size_t amp = raw_query.find('&', pos);
        const std::string_view part = (amp == std::string_view::npos)
                                          ? raw_query.substr(pos)
                                          : raw_query.substr(pos, amp - pos);

        if (part.empty()) {
            return core::Result<std::map<std::string, std::string>>::fail(
                core::ErrorCode::ParseError, "empty query segment");
        }
        if (part.find(';') != std::string_view::npos) {
            return core::Result<std::map<std::string, std::string>>::fail(
                core::ErrorCode::ParseError, "semicolon not allowed in query");
        }

        const std::size_t eq = part.find('=');
        const std::string_view raw_key = (eq == std::string_view::npos) ? part : part.substr(0, eq);
        const std::string_view raw_val = (eq == std::string_view::npos) ? std::string_view{} : part.substr(eq + 1);

        auto decoded_key = strict_percent_decode(raw_key);
        if (!decoded_key.has_value()) {
            return core::Result<std::map<std::string, std::string>>::fail(
                core::ErrorCode::ParseError, "invalid percent-encoding in query key");
        }
        if (decoded_key->empty()) {
            return core::Result<std::map<std::string, std::string>>::fail(
                core::ErrorCode::ParseError, "empty query key");
        }

        auto decoded_val = strict_percent_decode(raw_val);
        if (!decoded_val.has_value()) {
            return core::Result<std::map<std::string, std::string>>::fail(
                core::ErrorCode::ParseError, "invalid percent-encoding in query value");
        }

        auto [it, inserted] = out.emplace(std::move(*decoded_key), std::move(*decoded_val));
        if (!inserted) {
            return core::Result<std::map<std::string, std::string>>::fail(
                core::ErrorCode::ParseError, "duplicate query key");
        }

        if (amp == std::string_view::npos) {
            break;
        }
        pos = amp + 1;
    }

    return out;
}

bool accept_prefers_text(std::string_view accept_header) noexcept {
    const AcceptScores s = evaluate_accept(accept_header);
    if (s.text_q <= 0.0) {
        return false;
    }
    if (s.json_q <= 0.0) {
        return true;
    }
    if (s.text_q > s.json_q) {
        return true;
    }
    if (s.text_q < s.json_q) {
        return false;
    }
    return s.text_pos < s.json_pos;
}

bool accept_prefers_json(std::string_view accept_header) noexcept {
    const AcceptScores s = evaluate_accept(accept_header);
    if (s.json_q <= 0.0) {
        return false;
    }
    if (s.text_q <= 0.0) {
        return true;
    }
    if (s.json_q > s.text_q) {
        return true;
    }
    if (s.json_q < s.text_q) {
        return false;
    }
    return s.json_pos < s.text_pos;
}

}  // namespace ippeek::http
