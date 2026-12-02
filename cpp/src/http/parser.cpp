#include "ippeek/http/parser.hpp"

#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

namespace ippeek::http {

namespace {

// RFC 7230 Section 3.2.6 tchar:
// "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
[[nodiscard]] bool is_tchar(unsigned char c) noexcept {
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
        return true;
    }
    switch (c) {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~':
            return true;
        default:
            return false;
    }
}

[[nodiscard]] char ascii_to_lower(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c + ('a' - 'A'));
    }
    return c;
}

[[nodiscard]] bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_to_lower(a[i]) != ascii_to_lower(b[i])) {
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

[[nodiscard]] bool is_valid_header_value(std::string_view v) noexcept {
    for (const char ch : v) {
        const auto uc = static_cast<unsigned char>(ch);
        // Reject CTLs except HTAB (0x09); also reject DEL (0x7f).
        if ((uc < 0x20U && uc != 0x09U) || uc == 0x7fU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool parse_zero_content_length(std::string_view val) noexcept {
    if (val.empty()) {
        return false;
    }
    for (const char ch : val) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    std::uint64_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), parsed);
    if (ec != std::errc{} || ptr != val.data() + val.size()) {
        return false;
    }
    return parsed == 0U;
}

}  // namespace

void HttpRequestParser::reset() {
    state_ = State::RequestLine;
    line_buf_.clear();
    total_bytes_ = 0;
    header_lines_ = 0;
    seen_content_length_ = false;
    seen_host_ = false;
    req_ = HttpRequest{};
    error_reason_.clear();
}

HttpRequestParser::Status HttpRequestParser::fail(std::string reason) {
    state_ = State::Failed;
    error_reason_ = std::move(reason);
    return Status::Error;
}

HttpRequestParser::Status HttpRequestParser::feed(std::string_view data, std::size_t& consumed) {
    consumed = 0;
    if (state_ == State::Done) {
        return Status::Complete;
    }
    if (state_ == State::Failed) {
        return Status::Error;
    }

    for (std::size_t i = 0; i < data.size(); ++i) {
        const char c = data[i];
        ++total_bytes_;
        consumed = i + 1;

        if (total_bytes_ > kMaxHeaderBytes) {
            return fail("headers_too_large");
        }

        if (!line_buf_.empty() && line_buf_.back() == '\r') {
            if (c != '\n') {
                return fail("bare_cr");
            }
            if (line_buf_.size() + 1 > kMaxLineBytes) {
                return fail("line_too_long");
            }
            line_buf_.pop_back();  // strip trailing '\r'

            if (state_ == State::RequestLine) {
                if (!parse_request_line(line_buf_)) {
                    return Status::Error;
                }
                state_ = State::Headers;
            } else {
                if (line_buf_.empty()) {
                    if (!finalize_headers()) {
                        return Status::Error;
                    }
                    state_ = State::Done;
                    line_buf_.clear();
                    return Status::Complete;
                }
                ++header_lines_;
                if (header_lines_ > kMaxHeaderLines) {
                    return fail("too_many_headers");
                }
                if (!parse_header_line(line_buf_)) {
                    return Status::Error;
                }
            }
            line_buf_.clear();
            continue;
        }

        if (c == '\n') {
            if (line_buf_.size() + 1 > kMaxLineBytes) {
                return fail("line_too_long");
            }
            if (state_ == State::RequestLine) {
                if (!parse_request_line(line_buf_)) {
                    return Status::Error;
                }
                state_ = State::Headers;
            } else {
                if (line_buf_.empty()) {
                    if (!finalize_headers()) {
                        return Status::Error;
                    }
                    state_ = State::Done;
                    line_buf_.clear();
                    return Status::Complete;
                }
                ++header_lines_;
                if (header_lines_ > kMaxHeaderLines) {
                    return fail("too_many_headers");
                }
                if (!parse_header_line(line_buf_)) {
                    return Status::Error;
                }
            }
            line_buf_.clear();
            continue;
        }

        line_buf_.push_back(c);
        if (line_buf_.size() > kMaxLineBytes) {
            return fail("line_too_long");
        }
    }

    return Status::Incomplete;
}

bool HttpRequestParser::parse_request_line(std::string_view line) {
    if (line.empty()) {
        (void)fail("malformed_request_line");
        return false;
    }

    for (const char ch : line) {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc < 0x20U || uc >= 0x7fU) {
            (void)fail("malformed_request_line");
            return false;
        }
    }

    const std::size_t sp1 = line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) {
        (void)fail("malformed_request_line");
        return false;
    }

    const std::string_view rest = line.substr(sp1 + 1);
    const std::size_t sp2 = rest.find(' ');
    if (sp2 == std::string_view::npos || sp2 == 0) {
        (void)fail("malformed_request_line");
        return false;
    }

    const std::string_view method = line.substr(0, sp1);
    const std::string_view target = rest.substr(0, sp2);
    const std::string_view version = rest.substr(sp2 + 1);

    // Reject extra spaces or unsupported HTTP versions.
    if (version.find(' ') != std::string_view::npos) {
        (void)fail("malformed_request_line");
        return false;
    }
    if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        (void)fail("unsupported_http_version");
        return false;
    }

    for (const char ch : method) {
        if (!is_tchar(static_cast<unsigned char>(ch))) {
            (void)fail("malformed_request_line");
            return false;
        }
    }

    // Strict origin-form target: must start with '/', no fragment '#', no whitespace/control chars.
    if (target.empty() || target.front() != '/') {
        (void)fail("invalid_request_target");
        return false;
    }
    for (const char ch : target) {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc < 0x21U || uc >= 0x7fU || ch == '#') {
            (void)fail("invalid_request_target");
            return false;
        }
    }

    req_.method.assign(method);
    req_.raw_target.assign(target);
    req_.version.assign(version);

    const std::size_t qpos = target.find('?');
    if (qpos == std::string_view::npos) {
        req_.path.assign(target);
        req_.raw_query.clear();
    } else {
        req_.path.assign(target.substr(0, qpos));
        req_.raw_query.assign(target.substr(qpos + 1));
    }

    return true;
}

bool HttpRequestParser::parse_header_line(std::string_view line) {
    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        (void)fail("malformed_header_line");
        return false;
    }

    const std::string_view raw_name = line.substr(0, colon);
    std::string lower_name;
    lower_name.reserve(raw_name.size());
    for (const char ch : raw_name) {
        if (!is_tchar(static_cast<unsigned char>(ch))) {
            (void)fail("malformed_header_line");
            return false;
        }
        lower_name.push_back(ascii_to_lower(ch));
    }

    const std::string_view val = trim_ows(line.substr(colon + 1));
    if (!is_valid_header_value(val)) {
        (void)fail("malformed_header_line");
        return false;
    }

    if (lower_name == "transfer-encoding") {
        (void)fail("body_header");
        return false;
    }

    if (lower_name == "content-length") {
        if (seen_content_length_ || !parse_zero_content_length(val)) {
            (void)fail("body_header");
            return false;
        }
        seen_content_length_ = true;
    } else if (lower_name == "host") {
        if (seen_host_) {
            (void)fail("duplicate_host");
            return false;
        }
        if (val.empty()) {
            (void)fail("empty_host");
            return false;
        }
        seen_host_ = true;
    }

    auto [it, inserted] = req_.headers.emplace(std::move(lower_name), std::string(val));
    if (!inserted) {
        if (!val.empty()) {
            if (!it->second.empty()) {
                it->second.append(", ");
            }
            it->second.append(val);
        }
    }

    return true;
}

bool HttpRequestParser::finalize_headers() {
    if (req_.version == "HTTP/1.1" && !seen_host_) {
        (void)fail("missing_host");
        return false;
    }

    bool has_close = false;
    bool has_keep_alive = false;
    const std::string_view conn = req_.header("connection");
    if (!conn.empty()) {
        std::size_t pos = 0;
        while (pos <= conn.size()) {
            const std::size_t comma = conn.find(',', pos);
            const std::string_view tok = trim_ows(
                comma == std::string_view::npos ? conn.substr(pos) : conn.substr(pos, comma - pos));
            if (ascii_iequals(tok, "close")) {
                has_close = true;
            } else if (ascii_iequals(tok, "keep-alive")) {
                has_keep_alive = true;
            }
            if (comma == std::string_view::npos) {
                break;
            }
            pos = comma + 1;
        }
    }

    if (req_.version == "HTTP/1.1") {
        req_.keep_alive = !has_close;
    } else {
        req_.keep_alive = has_keep_alive && !has_close;
    }

    return true;
}

}  // namespace ippeek::http
