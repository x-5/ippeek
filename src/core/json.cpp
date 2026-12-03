#include "ippeek/core/json.hpp"

#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

namespace ippeek::core {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

void dump_value(std::string& out, const JsonValue& v);

void append_int64(std::string& out, std::int64_t v) {
    char buf[32]{};
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        out.append(buf, static_cast<std::size_t>(ptr - buf));
    } else {
        out.append("0");
    }
}

void append_uint64(std::string& out, std::uint64_t v) {
    char buf[32]{};
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        out.append(buf, static_cast<std::size_t>(ptr - buf));
    } else {
        out.append("0");
    }
}

void append_double(std::string& out, double v) {
    if (!std::isfinite(v)) {
        out.append("null");
        return;
    }
    if (v == 0.0) {
        out.append("0");
        return;
    }
    char buf[64]{};
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        out.append(buf, static_cast<std::size_t>(ptr - buf));
    } else {
        out.append("null");
    }
}

void dump_value(std::string& out, const JsonValue& v) {
    switch (v.type()) {
        case JsonValue::Type::Null:
            out.append("null");
            return;
        case JsonValue::Type::Bool:
            out.append(v.as_bool() ? "true" : "false");
            return;
        case JsonValue::Type::Int:
            append_int64(out, v.as_int());
            return;
        case JsonValue::Type::UInt:
            append_uint64(out, v.as_uint());
            return;
        case JsonValue::Type::Double:
            append_double(out, v.as_double());
            return;
        case JsonValue::Type::String:
            JsonValue::append_escaped_string(out, v.as_string());
            return;
        case JsonValue::Type::Array: {
            out.push_back('[');
            const auto& arr = v.as_array();
            for (std::size_t i = 0; i < arr.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                dump_value(out, arr[i]);
            }
            out.push_back(']');
            return;
        }
        case JsonValue::Type::Object: {
            out.push_back('{');
            const auto& obj = v.as_object();
            for (std::size_t i = 0; i < obj.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                JsonValue::append_escaped_string(out, obj[i].first);
                out.push_back(':');
                dump_value(out, obj[i].second);
            }
            out.push_back('}');
            return;
        }
    }
}

bool hex_value(char c, std::uint32_t& out) noexcept {
    if (c >= '0' && c <= '9') {
        out = static_cast<std::uint32_t>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        out = static_cast<std::uint32_t>(c - 'a' + 10);
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        out = static_cast<std::uint32_t>(c - 'A' + 10);
        return true;
    }
    return false;
}

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class JsonParser {
public:
    JsonParser(std::string_view input, std::size_t max_depth)
        : input_(input), max_depth_(max_depth) {}

    Result<JsonValue> parse_root() {
        skip_ws();
        if (pos_ >= input_.size()) {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "empty JSON input");
        }
        auto val = parse_value(0);
        if (!val) {
            return val;
        }
        skip_ws();
        if (pos_ != input_.size()) {
            return Result<JsonValue>::fail(ErrorCode::ParseError,
                                           "unexpected trailing characters in JSON");
        }
        return val;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    Result<JsonValue> parse_value(std::size_t depth) {
        skip_ws();
        if (pos_ >= input_.size()) {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "unexpected end of JSON");
        }
        const char c = input_[pos_];
        switch (c) {
            case 'n':
                return parse_literal("null", JsonValue(nullptr));
            case 't':
                return parse_literal("true", JsonValue(true));
            case 'f':
                return parse_literal("false", JsonValue(false));
            case '"': {
                auto s = parse_string();
                if (!s) {
                    return Result<JsonValue>::fail(s.error());
                }
                return Result<JsonValue>::ok(JsonValue(std::move(s.value())));
            }
            case '[':
                return parse_array(depth);
            case '{':
                return parse_object(depth);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    return parse_number();
                }
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "unexpected character in JSON value");
        }
    }

    Result<JsonValue> parse_literal(std::string_view lit, JsonValue val) {
        if (input_.substr(pos_, lit.size()) != lit) {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "invalid JSON literal");
        }
        pos_ += lit.size();
        return Result<JsonValue>::ok(std::move(val));
    }

    bool parse_hex4(std::uint32_t& out) noexcept {
        if (pos_ + 4 > input_.size()) {
            return false;
        }
        std::uint32_t val = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            std::uint32_t d = 0;
            if (!hex_value(input_[pos_ + i], d)) {
                return false;
            }
            val = (val << 4) | d;
        }
        pos_ += 4;
        out = val;
        return true;
    }

    Result<std::string> parse_string() {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            return Result<std::string>::fail(ErrorCode::ParseError, "expected '\"'");
        }
        ++pos_;
        std::string out;
        while (pos_ < input_.size()) {
            const char c = input_[pos_++];
            const auto uc = static_cast<unsigned char>(c);
            if (c == '"') {
                return Result<std::string>::ok(std::move(out));
            }
            if (uc < 0x20u) {
                return Result<std::string>::fail(ErrorCode::ParseError,
                                                 "unescaped control character in JSON string");
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= input_.size()) {
                return Result<std::string>::fail(ErrorCode::ParseError,
                                                 "unterminated escape sequence in JSON string");
            }
            const char esc = input_[pos_++];
            switch (esc) {
                case '"':
                    out.push_back('"');
                    break;
                case '\\':
                    out.push_back('\\');
                    break;
                case '/':
                    out.push_back('/');
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u': {
                    std::uint32_t code = 0;
                    if (!parse_hex4(code)) {
                        return Result<std::string>::fail(ErrorCode::ParseError,
                                                         "invalid \\u escape in JSON string");
                    }
                    if (code >= 0xD800u && code <= 0xDBFFu) {
                        if (pos_ + 2 > input_.size() || input_[pos_] != '\\' ||
                            input_[pos_ + 1] != 'u') {
                            return Result<std::string>::fail(
                                ErrorCode::ParseError,
                                "missing low surrogate after high surrogate in JSON string");
                        }
                        pos_ += 2;
                        std::uint32_t low = 0;
                        if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) {
                            return Result<std::string>::fail(
                                ErrorCode::ParseError, "invalid low surrogate in JSON string");
                        }
                        const std::uint32_t cp =
                            0x10000u + (((code - 0xD800u) << 10) | (low - 0xDC00u));
                        append_utf8(out, cp);
                    } else if (code >= 0xDC00u && code <= 0xDFFFu) {
                        return Result<std::string>::fail(
                            ErrorCode::ParseError, "unexpected lone low surrogate in JSON string");
                    } else {
                        append_utf8(out, code);
                    }
                    break;
                }
                default:
                    return Result<std::string>::fail(ErrorCode::ParseError,
                                                     "invalid escape character in JSON string");
            }
        }
        return Result<std::string>::fail(ErrorCode::ParseError, "unterminated JSON string");
    }

    Result<JsonValue> parse_number() {
        const std::size_t start = pos_;
        bool is_negative = false;
        if (input_[pos_] == '-') {
            is_negative = true;
            ++pos_;
            if (pos_ >= input_.size()) {
                return Result<JsonValue>::fail(ErrorCode::ParseError, "invalid JSON number");
            }
        }
        if (input_[pos_] == '0') {
            ++pos_;
            if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "leading zero in JSON number");
            }
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            ++pos_;
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "invalid JSON number");
        }

        bool is_float = false;
        if (pos_ < input_.size() && input_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "missing fractional digits in JSON number");
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "missing exponent digits in JSON number");
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        }

        const std::string_view token = input_.substr(start, pos_ - start);
        const char* begin = token.data();
        const char* end = token.data() + token.size();

        if (!is_float) {
            if (is_negative) {
                std::int64_t iv = 0;
                const auto [ptr, ec] = std::from_chars(begin, end, iv);
                if (ec == std::errc{} && ptr == end) {
                    return Result<JsonValue>::ok(JsonValue(iv));
                }
            } else {
                std::int64_t iv = 0;
                const auto [ptr_i, ec_i] = std::from_chars(begin, end, iv);
                if (ec_i == std::errc{} && ptr_i == end) {
                    return Result<JsonValue>::ok(JsonValue(iv));
                }
                std::uint64_t uv = 0;
                const auto [ptr_u, ec_u] = std::from_chars(begin, end, uv);
                if (ec_u == std::errc{} && ptr_u == end) {
                    return Result<JsonValue>::ok(JsonValue(uv));
                }
            }
        }

        double dv = 0.0;
        const auto [ptr, ec] = std::from_chars(begin, end, dv);
        if (ec != std::errc{} || ptr != end || !std::isfinite(dv)) {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "JSON number out of range");
        }
        return Result<JsonValue>::ok(JsonValue(dv));
    }

    Result<JsonValue> parse_array(std::size_t depth) {
        if (depth + 1 > max_depth_) {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "JSON max depth exceeded");
        }
        ++pos_;  // consume '['
        JsonValue arr = JsonValue::array();
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            return Result<JsonValue>::ok(std::move(arr));
        }
        for (;;) {
            auto elem = parse_value(depth + 1);
            if (!elem) {
                return elem;
            }
            arr.push_back(std::move(elem.value()));
            skip_ws();
            if (pos_ >= input_.size()) {
                return Result<JsonValue>::fail(ErrorCode::ParseError, "unterminated JSON array");
            }
            if (input_[pos_] == ']') {
                ++pos_;
                return Result<JsonValue>::ok(std::move(arr));
            }
            if (input_[pos_] != ',') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "expected ',' or ']' in JSON array");
            }
            ++pos_;
        }
    }

    Result<JsonValue> parse_object(std::size_t depth) {
        if (depth + 1 > max_depth_) {
            return Result<JsonValue>::fail(ErrorCode::ParseError, "JSON max depth exceeded");
        }
        ++pos_;  // consume '{'
        JsonValue obj = JsonValue::object();
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            return Result<JsonValue>::ok(std::move(obj));
        }
        for (;;) {
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != '"') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "expected string key in JSON object");
            }
            auto key = parse_string();
            if (!key) {
                return Result<JsonValue>::fail(key.error());
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "expected ':' after key in JSON object");
            }
            ++pos_;
            auto val = parse_value(depth + 1);
            if (!val) {
                return val;
            }
            obj.set(std::move(key.value()), std::move(val.value()));
            skip_ws();
            if (pos_ >= input_.size()) {
                return Result<JsonValue>::fail(ErrorCode::ParseError, "unterminated JSON object");
            }
            if (input_[pos_] == '}') {
                ++pos_;
                return Result<JsonValue>::ok(std::move(obj));
            }
            if (input_[pos_] != ',') {
                return Result<JsonValue>::fail(ErrorCode::ParseError,
                                               "expected ',' or '}' in JSON object");
            }
            ++pos_;
        }
    }

    std::string_view input_;
    std::size_t max_depth_;
    std::size_t pos_{0};
};

}  // namespace

JsonValue::Type JsonValue::type() const noexcept {
    return static_cast<Type>(data_.index());
}

bool JsonValue::as_bool(bool def) const noexcept {
    if (const auto* p = std::get_if<bool>(&data_)) {
        return *p;
    }
    return def;
}

std::int64_t JsonValue::as_int(std::int64_t def) const noexcept {
    if (const auto* p = std::get_if<std::int64_t>(&data_)) {
        return *p;
    }
    if (const auto* p = std::get_if<std::uint64_t>(&data_)) {
        if (*p <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
            return static_cast<std::int64_t>(*p);
        }
        return def;
    }
    if (const auto* p = std::get_if<double>(&data_)) {
        if (std::isfinite(*p) && *p >= -9223372036854775808.0 && *p < 9223372036854775808.0) {
            return static_cast<std::int64_t>(*p);
        }
        return def;
    }
    return def;
}

std::uint64_t JsonValue::as_uint(std::uint64_t def) const noexcept {
    if (const auto* p = std::get_if<std::uint64_t>(&data_)) {
        return *p;
    }
    if (const auto* p = std::get_if<std::int64_t>(&data_)) {
        if (*p >= 0) {
            return static_cast<std::uint64_t>(*p);
        }
        return def;
    }
    if (const auto* p = std::get_if<double>(&data_)) {
        if (std::isfinite(*p) && *p >= 0.0 && *p < 18446744073709551616.0) {
            return static_cast<std::uint64_t>(*p);
        }
        return def;
    }
    return def;
}

double JsonValue::as_double(double def) const noexcept {
    if (const auto* p = std::get_if<double>(&data_)) {
        return *p;
    }
    if (const auto* p = std::get_if<std::int64_t>(&data_)) {
        return static_cast<double>(*p);
    }
    if (const auto* p = std::get_if<std::uint64_t>(&data_)) {
        return static_cast<double>(*p);
    }
    return def;
}

const std::string& JsonValue::as_string() const {
    return std::get<std::string>(data_);
}

const JsonValue::Array& JsonValue::as_array() const {
    return std::get<Array>(data_);
}

JsonValue::Array& JsonValue::as_array() {
    return std::get<Array>(data_);
}

const JsonValue::Object& JsonValue::as_object() const {
    return std::get<Object>(data_);
}

JsonValue::Object& JsonValue::as_object() {
    return std::get<Object>(data_);
}

void JsonValue::push_back(JsonValue val) {
    if (!is_array()) {
        data_ = Array{};
    }
    std::get<Array>(data_).push_back(std::move(val));
}

void JsonValue::set(std::string key, JsonValue val) {
    if (!is_object()) {
        data_ = Object{};
    }
    auto& obj = std::get<Object>(data_);
    for (auto& kv : obj) {
        if (kv.first == key) {
            kv.second = std::move(val);
            return;
        }
    }
    obj.emplace_back(std::move(key), std::move(val));
}

const JsonValue* JsonValue::find(std::string_view key) const noexcept {
    const auto* obj = std::get_if<Object>(&data_);
    if (obj == nullptr) {
        return nullptr;
    }
    for (const auto& kv : *obj) {
        if (kv.first == key) {
            return &kv.second;
        }
    }
    return nullptr;
}

void JsonValue::append_escaped_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (char ch : s) {
        const auto uc = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\b':
                out.append("\\b");
                break;
            case '\f':
                out.append("\\f");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (uc < 0x20u) {
                    out.append("\\u00");
                    out.push_back(kHexDigits[(uc >> 4) & 0x0Fu]);
                    out.push_back(kHexDigits[uc & 0x0Fu]);
                } else {
                    out.push_back(ch);
                }
                break;
        }
    }
    out.push_back('"');
}

std::string JsonValue::dump() const {
    std::string out;
    dump_value(out, *this);
    return out;
}

Result<JsonValue> JsonValue::parse(std::string_view text, std::size_t max_depth) {
    JsonParser parser(text, max_depth);
    return parser.parse_root();
}

}  // namespace ippeek::core
