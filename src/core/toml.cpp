#include "ippeek/core/toml.hpp"

#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::core {

namespace {

constexpr std::size_t kMaxTomlNestingDepth = 32;

bool is_bare_key_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '-';
}

bool is_hex_char(char c, std::uint32_t& out) noexcept {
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

bool append_utf8_scalar(std::string& out, std::uint32_t cp) {
    if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
        return false;
    }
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
    return true;
}

class TomlParser {
public:
    explicit TomlParser(std::string_view input) : input_(input) {
        if (input_.size() >= 3 && static_cast<unsigned char>(input_[0]) == 0xEFu &&
            static_cast<unsigned char>(input_[1]) == 0xBBu &&
            static_cast<unsigned char>(input_[2]) == 0xBFu) {
            pos_ = 3;
        }
    }

    Result<TomlTable> parse() {
        TomlTable root;
        TomlTable* current = &root;

        while (pos_ < input_.size()) {
            skip_ws_and_comments_and_newlines();
            if (pos_ >= input_.size()) {
                break;
            }

            if (input_[pos_] == '[') {
                const bool is_array_table = (pos_ + 1 < input_.size() && input_[pos_ + 1] == '[');
                pos_ += is_array_table ? 2u : 1u;
                skip_hspace();
                auto path_res = parse_key_path();
                if (!path_res) {
                    return Result<TomlTable>::fail(path_res.error());
                }
                skip_hspace();
                if (is_array_table) {
                    if (pos_ + 1 >= input_.size() || input_[pos_] != ']' ||
                        input_[pos_ + 1] != ']') {
                        return error("expected ']]' to close array-of-tables header");
                    }
                    pos_ += 2;
                } else {
                    if (pos_ >= input_.size() || input_[pos_] != ']') {
                        return error("expected ']' to close table header");
                    }
                    ++pos_;
                }
                if (!expect_line_end()) {
                    return error("unexpected trailing characters after table header");
                }

                auto nav = navigate_header(root, path_res.value(), is_array_table);
                if (!nav) {
                    return Result<TomlTable>::fail(nav.error());
                }
                current = nav.value();
            } else {
                auto key_res = parse_key_path();
                if (!key_res) {
                    return Result<TomlTable>::fail(key_res.error());
                }
                skip_hspace();
                if (pos_ >= input_.size() || input_[pos_] != '=') {
                    return error("expected '=' after key");
                }
                ++pos_;
                skip_hspace();
                auto val_res = parse_value(0);
                if (!val_res) {
                    return Result<TomlTable>::fail(val_res.error());
                }
                if (!expect_line_end()) {
                    return error("unexpected trailing characters after value");
                }
                auto ins = insert_dotted_value(*current, key_res.value(), std::move(val_res.value()));
                if (!ins) {
                    return Result<TomlTable>::fail(ins.error());
                }
            }
        }
        return Result<TomlTable>::ok(std::move(root));
    }

private:
    Result<TomlTable> error(std::string msg) const {
        return Result<TomlTable>::fail(ErrorCode::ParseError,
                                       "line " + std::to_string(line_) + ": " + std::move(msg));
    }

    Error make_err(std::string msg) const {
        return Error{ErrorCode::ParseError, "line " + std::to_string(line_) + ": " + std::move(msg)};
    }

    void skip_hspace() noexcept {
        while (pos_ < input_.size() && (input_[pos_] == ' ' || input_[pos_] == '\t')) {
            ++pos_;
        }
    }

    void skip_comment_to_eol() noexcept {
        while (pos_ < input_.size() && input_[pos_] != '\n' && input_[pos_] != '\r') {
            ++pos_;
        }
    }

    void skip_ws_and_comments_and_newlines() noexcept {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\r') {
                ++pos_;
            } else if (c == '\n') {
                ++pos_;
                ++line_;
            } else if (c == '#') {
                skip_comment_to_eol();
            } else {
                break;
            }
        }
    }

    bool expect_line_end() noexcept {
        skip_hspace();
        if (pos_ >= input_.size()) {
            return true;
        }
        if (input_[pos_] == '#') {
            skip_comment_to_eol();
        }
        if (pos_ >= input_.size()) {
            return true;
        }
        if (input_[pos_] == '\r') {
            ++pos_;
            if (pos_ < input_.size() && input_[pos_] == '\n') {
                ++pos_;
            }
            ++line_;
            return true;
        }
        if (input_[pos_] == '\n') {
            ++pos_;
            ++line_;
            return true;
        }
        return false;
    }

    Result<std::vector<std::string>> parse_key_path() {
        std::vector<std::string> path;
        for (;;) {
            skip_hspace();
            auto seg = parse_single_key();
            if (!seg) {
                return Result<std::vector<std::string>>::fail(seg.error());
            }
            path.push_back(std::move(seg.value()));
            skip_hspace();
            if (pos_ < input_.size() && input_[pos_] == '.') {
                ++pos_;
                continue;
            }
            break;
        }
        return Result<std::vector<std::string>>::ok(std::move(path));
    }

    Result<std::string> parse_single_key() {
        if (pos_ >= input_.size()) {
            return Result<std::string>::fail(make_err("unexpected end of input while parsing key"));
        }
        if (input_[pos_] == '"') {
            return parse_basic_string(false);
        }
        if (input_[pos_] == '\'') {
            return parse_literal_string(false);
        }
        const std::size_t start = pos_;
        while (pos_ < input_.size() && is_bare_key_char(input_[pos_])) {
            ++pos_;
        }
        if (pos_ == start) {
            return Result<std::string>::fail(make_err("invalid or empty key"));
        }
        return Result<std::string>::ok(std::string(input_.substr(start, pos_ - start)));
    }

    Result<TomlTable*> navigate_header(TomlTable& root,
                                       const std::vector<std::string>& path,
                                       bool is_array_table) {
        if (path.empty()) {
            return Result<TomlTable*>::fail(make_err("empty table header"));
        }
        TomlTable* cur = &root;
        for (std::size_t i = 0; i + 1 < path.size(); ++i) {
            const std::string& seg = path[i];
            auto it = cur->find(seg);
            if (it == cur->end()) {
                auto [inserted, _] = cur->emplace(seg, TomlValue(TomlTable{}));
                cur = &inserted->second.as_table();
            } else if (it->second.is_table()) {
                cur = &it->second.as_table();
            } else if (it->second.is_array()) {
                auto& arr = it->second.as_array();
                if (arr.empty() || !arr.back().is_table()) {
                    return Result<TomlTable*>::fail(
                        make_err("cannot traverse non-table array element for '" + seg + "'"));
                }
                cur = &arr.back().as_table();
            } else {
                return Result<TomlTable*>::fail(
                    make_err("key '" + seg + "' is already defined as a non-table value"));
            }
        }

        const std::string& last = path.back();
        auto it = cur->find(last);
        if (is_array_table) {
            if (it == cur->end()) {
                TomlArray arr;
                arr.emplace_back(TomlTable{});
                auto [inserted, _] = cur->emplace(last, TomlValue(std::move(arr)));
                return Result<TomlTable*>::ok(&inserted->second.as_array().back().as_table());
            }
            if (!it->second.is_array()) {
                return Result<TomlTable*>::fail(
                    make_err("cannot redefine non-array key '" + last + "' as array of tables"));
            }
            auto& arr = it->second.as_array();
            if (!arr.empty() && !arr.back().is_table()) {
                return Result<TomlTable*>::fail(
                    make_err("cannot append table to non-table array '" + last + "'"));
            }
            arr.emplace_back(TomlTable{});
            return Result<TomlTable*>::ok(&arr.back().as_table());
        }

        if (it == cur->end()) {
            auto [inserted, _] = cur->emplace(last, TomlValue(TomlTable{}));
            return Result<TomlTable*>::ok(&inserted->second.as_table());
        }
        if (!it->second.is_table()) {
            return Result<TomlTable*>::fail(
                make_err("key '" + last + "' is already defined as non-table"));
        }
        return Result<TomlTable*>::ok(&it->second.as_table());
    }

    Result<void> insert_dotted_value(TomlTable& table,
                                     const std::vector<std::string>& path,
                                     TomlValue value) {
        if (path.empty()) {
            return Result<void>::fail(make_err("empty key path"));
        }
        TomlTable* cur = &table;
        for (std::size_t i = 0; i + 1 < path.size(); ++i) {
            const std::string& seg = path[i];
            auto it = cur->find(seg);
            if (it == cur->end()) {
                auto [inserted, _] = cur->emplace(seg, TomlValue(TomlTable{}));
                cur = &inserted->second.as_table();
            } else if (it->second.is_table()) {
                cur = &it->second.as_table();
            } else {
                return Result<void>::fail(
                    make_err("cannot traverse non-table key '" + seg + "' in dotted key"));
            }
        }
        const std::string& leaf = path.back();
        if (cur->find(leaf) != cur->end()) {
            return Result<void>::fail(make_err("duplicate key '" + leaf + "'"));
        }
        cur->emplace(leaf, std::move(value));
        return Result<void>::ok();
    }

    Result<TomlValue> parse_value(std::size_t depth) {
        if (depth > kMaxTomlNestingDepth) {
            return Result<TomlValue>::fail(make_err("maximum TOML nesting depth exceeded"));
        }
        if (pos_ >= input_.size()) {
            return Result<TomlValue>::fail(make_err("unexpected end of input while parsing value"));
        }
        const char c = input_[pos_];
        if (c == '"') {
            const bool multiline = (pos_ + 2 < input_.size() && input_[pos_ + 1] == '"' &&
                                    input_[pos_ + 2] == '"');
            auto s = parse_basic_string(multiline);
            if (!s) {
                return Result<TomlValue>::fail(s.error());
            }
            return Result<TomlValue>::ok(TomlValue(std::move(s.value())));
        }
        if (c == '\'') {
            const bool multiline = (pos_ + 2 < input_.size() && input_[pos_ + 1] == '\'' &&
                                    input_[pos_ + 2] == '\'');
            auto s = parse_literal_string(multiline);
            if (!s) {
                return Result<TomlValue>::fail(s.error());
            }
            return Result<TomlValue>::ok(TomlValue(std::move(s.value())));
        }
        if (c == '[') {
            return parse_array(depth + 1);
        }
        if (c == '{') {
            return parse_inline_table(depth + 1);
        }
        return parse_bare_value();
    }

    bool parse_hex_n(std::size_t digits, std::uint32_t& out) noexcept {
        if (pos_ + digits > input_.size()) {
            return false;
        }
        std::uint32_t val = 0;
        for (std::size_t i = 0; i < digits; ++i) {
            std::uint32_t d = 0;
            if (!is_hex_char(input_[pos_ + i], d)) {
                return false;
            }
            val = (val << 4) | d;
        }
        pos_ += digits;
        out = val;
        return true;
    }

    Result<std::string> parse_basic_string(bool multiline) {
        if (multiline) {
            pos_ += 3;
            if (pos_ < input_.size() && input_[pos_] == '\r') {
                ++pos_;
            }
            if (pos_ < input_.size() && input_[pos_] == '\n') {
                ++pos_;
                ++line_;
            }
        } else {
            ++pos_;
        }

        std::string out;
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (multiline) {
                if (c == '"' && pos_ + 2 < input_.size() && input_[pos_ + 1] == '"' &&
                    input_[pos_ + 2] == '"') {
                    pos_ += 3;
                    return Result<std::string>::ok(std::move(out));
                }
            } else {
                if (c == '"') {
                    ++pos_;
                    return Result<std::string>::ok(std::move(out));
                }
                if (c == '\n' || c == '\r') {
                    return Result<std::string>::fail(make_err("unterminated basic string"));
                }
            }

            ++pos_;
            if (c == '\n') {
                ++line_;
                out.push_back('\n');
                continue;
            }
            const auto uc = static_cast<unsigned char>(c);
            if (uc < 0x20u && c != '\t' && !(multiline && c == '\r')) {
                return Result<std::string>::fail(make_err("unescaped control character in string"));
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= input_.size()) {
                return Result<std::string>::fail(make_err("unterminated escape sequence"));
            }
            const char esc = input_[pos_++];
            switch (esc) {
                case 'b':
                    out.push_back('\b');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case '"':
                    out.push_back('"');
                    break;
                case '\\':
                    out.push_back('\\');
                    break;
                case 'u': {
                    std::uint32_t cp = 0;
                    if (!parse_hex_n(4, cp) || !append_utf8_scalar(out, cp)) {
                        return Result<std::string>::fail(make_err("invalid \\u escape"));
                    }
                    break;
                }
                case 'U': {
                    std::uint32_t cp = 0;
                    if (!parse_hex_n(8, cp) || !append_utf8_scalar(out, cp)) {
                        return Result<std::string>::fail(make_err("invalid \\U escape"));
                    }
                    break;
                }
                case '\n':
                case '\r':
                case ' ':
                case '\t':
                    if (!multiline) {
                        return Result<std::string>::fail(make_err("invalid escape sequence"));
                    }
                    if (esc == '\n') {
                        ++line_;
                    }
                    while (pos_ < input_.size() &&
                           (input_[pos_] == ' ' || input_[pos_] == '\t' ||
                            input_[pos_] == '\r' || input_[pos_] == '\n')) {
                        if (input_[pos_] == '\n') {
                            ++line_;
                        }
                        ++pos_;
                    }
                    break;
                default:
                    return Result<std::string>::fail(make_err("invalid escape character in string"));
            }
        }
        return Result<std::string>::fail(make_err("unterminated basic string"));
    }

    Result<std::string> parse_literal_string(bool multiline) {
        if (multiline) {
            pos_ += 3;
            if (pos_ < input_.size() && input_[pos_] == '\r') {
                ++pos_;
            }
            if (pos_ < input_.size() && input_[pos_] == '\n') {
                ++pos_;
                ++line_;
            }
        } else {
            ++pos_;
        }

        std::string out;
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (multiline) {
                if (c == '\'' && pos_ + 2 < input_.size() && input_[pos_ + 1] == '\'' &&
                    input_[pos_ + 2] == '\'') {
                    pos_ += 3;
                    return Result<std::string>::ok(std::move(out));
                }
                if (c == '\n') {
                    ++line_;
                }
            } else {
                if (c == '\'') {
                    ++pos_;
                    return Result<std::string>::ok(std::move(out));
                }
                if (c == '\n' || c == '\r') {
                    return Result<std::string>::fail(make_err("unterminated literal string"));
                }
            }
            out.push_back(c);
            ++pos_;
        }
        return Result<std::string>::fail(make_err("unterminated literal string"));
    }

    Result<TomlValue> parse_array(std::size_t depth) {
        ++pos_;  // consume '['
        TomlArray arr;
        for (;;) {
            skip_ws_and_comments_and_newlines();
            if (pos_ >= input_.size()) {
                return Result<TomlValue>::fail(make_err("unterminated array"));
            }
            if (input_[pos_] == ']') {
                ++pos_;
                return Result<TomlValue>::ok(TomlValue(std::move(arr)));
            }
            auto elem = parse_value(depth);
            if (!elem) {
                return elem;
            }
            arr.push_back(std::move(elem.value()));
            skip_ws_and_comments_and_newlines();
            if (pos_ >= input_.size()) {
                return Result<TomlValue>::fail(make_err("unterminated array"));
            }
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                return Result<TomlValue>::ok(TomlValue(std::move(arr)));
            }
            return Result<TomlValue>::fail(make_err("expected ',' or ']' in array"));
        }
    }

    Result<TomlValue> parse_inline_table(std::size_t depth) {
        ++pos_;  // consume '{'
        TomlTable tbl;
        skip_hspace();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            return Result<TomlValue>::ok(TomlValue(std::move(tbl)));
        }
        for (;;) {
            skip_hspace();
            auto key_res = parse_key_path();
            if (!key_res) {
                return Result<TomlValue>::fail(key_res.error());
            }
            skip_hspace();
            if (pos_ >= input_.size() || input_[pos_] != '=') {
                return Result<TomlValue>::fail(make_err("expected '=' in inline table"));
            }
            ++pos_;
            skip_hspace();
            auto val_res = parse_value(depth);
            if (!val_res) {
                return val_res;
            }
            auto ins = insert_dotted_value(tbl, key_res.value(), std::move(val_res.value()));
            if (!ins) {
                return Result<TomlValue>::fail(ins.error());
            }
            skip_hspace();
            if (pos_ >= input_.size()) {
                return Result<TomlValue>::fail(make_err("unterminated inline table"));
            }
            if (input_[pos_] == '}') {
                ++pos_;
                return Result<TomlValue>::ok(TomlValue(std::move(tbl)));
            }
            if (input_[pos_] == ',') {
                ++pos_;
                continue;
            }
            return Result<TomlValue>::fail(make_err("expected ',' or '}' in inline table"));
        }
    }

    Result<TomlValue> parse_bare_value() {
        const std::size_t start = pos_;
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '#' || c == ',' ||
                c == ']' || c == '}') {
                break;
            }
            ++pos_;
        }
        const std::string_view token = input_.substr(start, pos_ - start);
        if (token.empty()) {
            return Result<TomlValue>::fail(make_err("empty value"));
        }
        if (token == "true") {
            return Result<TomlValue>::ok(TomlValue(true));
        }
        if (token == "false") {
            return Result<TomlValue>::ok(TomlValue(false));
        }
        if (token == "inf" || token == "+inf") {
            return Result<TomlValue>::ok(TomlValue(std::numeric_limits<double>::infinity()));
        }
        if (token == "-inf") {
            return Result<TomlValue>::ok(TomlValue(-std::numeric_limits<double>::infinity()));
        }
        if (token == "nan" || token == "+nan" || token == "-nan") {
            return Result<TomlValue>::ok(TomlValue(std::numeric_limits<double>::quiet_NaN()));
        }
        return parse_number_token(token);
    }

    Result<TomlValue> parse_number_token(std::string_view token) const {
        if (token.empty()) {
            return Result<TomlValue>::fail(make_err("empty number"));
        }

        // Handle prefixed integer bases: 0x, 0o, 0b
        if (token.size() >= 3 && token[0] == '0' &&
            (token[1] == 'x' || token[1] == 'o' || token[1] == 'b')) {
            const int base = (token[1] == 'x') ? 16 : ((token[1] == 'o') ? 8 : 2);
            const std::string_view digits = token.substr(2);
            if (digits.empty() || digits.front() == '_' || digits.back() == '_') {
                return Result<TomlValue>::fail(make_err("invalid prefixed integer"));
            }
            std::string cleaned;
            cleaned.reserve(digits.size());
            bool prev_us = false;
            for (char c : digits) {
                if (c == '_') {
                    if (prev_us) {
                        return Result<TomlValue>::fail(make_err("consecutive underscores in integer"));
                    }
                    prev_us = true;
                    continue;
                }
                prev_us = false;
                cleaned.push_back(c);
            }
            if (cleaned.empty()) {
                return Result<TomlValue>::fail(make_err("invalid prefixed integer"));
            }
            std::int64_t val = 0;
            const auto [ptr, ec] =
                std::from_chars(cleaned.data(), cleaned.data() + cleaned.size(), val, base);
            if (ec != std::errc{} || ptr != cleaned.data() + cleaned.size()) {
                return Result<TomlValue>::fail(make_err("invalid integer literal: " + std::string(token)));
            }
            return Result<TomlValue>::ok(TomlValue(val));
        }

        const bool is_float =
            (token.find('.') != std::string_view::npos || token.find('e') != std::string_view::npos ||
             token.find('E') != std::string_view::npos);

        // Validate underscores and strip them.
        if (token.front() == '_' || token.back() == '_') {
            return Result<TomlValue>::fail(make_err("leading/trailing underscore in number"));
        }
        std::string cleaned;
        cleaned.reserve(token.size());
        for (std::size_t i = 0; i < token.size(); ++i) {
            const char c = token[i];
            if (c == '_') {
                if (i == 0 || i + 1 >= token.size()) {
                    return Result<TomlValue>::fail(make_err("invalid underscore in number"));
                }
                const char prev = token[i - 1];
                const char next = token[i + 1];
                if (prev < '0' || prev > '9' || next < '0' || next > '9') {
                    return Result<TomlValue>::fail(make_err("underscore must be between digits"));
                }
                continue;
            }
            cleaned.push_back(c);
        }

        // Validate sign and leading zeros.
        std::size_t num_start = 0;
        if (!cleaned.empty() && (cleaned[0] == '+' || cleaned[0] == '-')) {
            num_start = 1;
        }
        if (num_start >= cleaned.size()) {
            return Result<TomlValue>::fail(make_err("invalid number: " + std::string(token)));
        }

        if (!is_float) {
            if (cleaned[num_start] == '0' && cleaned.size() - num_start > 1) {
                return Result<TomlValue>::fail(make_err("leading zero in integer: " + std::string(token)));
            }
            const char* begin = cleaned.data() + (cleaned[0] == '+' ? 1 : 0);
            const char* end = cleaned.data() + cleaned.size();
            std::int64_t iv = 0;
            const auto [ptr, ec] = std::from_chars(begin, end, iv);
            if (ec != std::errc{} || ptr != end) {
                return Result<TomlValue>::fail(make_err("invalid integer: " + std::string(token)));
            }
            return Result<TomlValue>::ok(TomlValue(iv));
        }

        // Validate float structure (digits around '.', digits after 'e'/'E').
        std::size_t p = num_start;
        if (cleaned[p] == '0' && p + 1 < cleaned.size() && cleaned[p + 1] >= '0' &&
            cleaned[p + 1] <= '9') {
            return Result<TomlValue>::fail(make_err("leading zero in float: " + std::string(token)));
        }
        if (cleaned[p] < '0' || cleaned[p] > '9') {
            return Result<TomlValue>::fail(make_err("invalid float: " + std::string(token)));
        }
        while (p < cleaned.size() && cleaned[p] >= '0' && cleaned[p] <= '9') {
            ++p;
        }
        if (p < cleaned.size() && cleaned[p] == '.') {
            ++p;
            if (p >= cleaned.size() || cleaned[p] < '0' || cleaned[p] > '9') {
                return Result<TomlValue>::fail(make_err("missing fractional digits in float"));
            }
            while (p < cleaned.size() && cleaned[p] >= '0' && cleaned[p] <= '9') {
                ++p;
            }
        }
        if (p < cleaned.size() && (cleaned[p] == 'e' || cleaned[p] == 'E')) {
            ++p;
            if (p < cleaned.size() && (cleaned[p] == '+' || cleaned[p] == '-')) {
                ++p;
            }
            if (p >= cleaned.size() || cleaned[p] < '0' || cleaned[p] > '9') {
                return Result<TomlValue>::fail(make_err("missing exponent digits in float"));
            }
            while (p < cleaned.size() && cleaned[p] >= '0' && cleaned[p] <= '9') {
                ++p;
            }
        }
        if (p != cleaned.size()) {
            return Result<TomlValue>::fail(make_err("invalid float: " + std::string(token)));
        }

        const char* begin = cleaned.data() + (cleaned[0] == '+' ? 1 : 0);
        const char* end = cleaned.data() + cleaned.size();
        double dv = 0.0;
        const auto [ptr, ec] = std::from_chars(begin, end, dv);
        if (ec != std::errc{} || ptr != end) {
            return Result<TomlValue>::fail(make_err("float out of range: " + std::string(token)));
        }
        return Result<TomlValue>::ok(TomlValue(dv));
    }

    std::string_view input_;
    std::size_t pos_{0};
    std::size_t line_{1};
};

std::string_view trim_view(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

bool safe_add_u64(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
    if (a > std::numeric_limits<std::uint64_t>::max() - b) {
        return false;
    }
    out = a + b;
    return true;
}

bool safe_mul_u64(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
    if (a != 0 && b > std::numeric_limits<std::uint64_t>::max() / a) {
        return false;
    }
    out = a * b;
    return true;
}

}  // namespace

TomlValue::Type TomlValue::type() const noexcept {
    return static_cast<Type>(data.index());
}

const std::string& TomlValue::as_string() const {
    return std::get<std::string>(data);
}

std::int64_t TomlValue::as_int() const {
    return std::get<std::int64_t>(data);
}

double TomlValue::as_double() const {
    if (const auto* d = std::get_if<double>(&data)) {
        return *d;
    }
    if (const auto* i = std::get_if<std::int64_t>(&data)) {
        return static_cast<double>(*i);
    }
    return std::get<double>(data);
}

bool TomlValue::as_bool() const {
    return std::get<bool>(data);
}

const TomlArray& TomlValue::as_array() const {
    return std::get<TomlArray>(data);
}

TomlArray& TomlValue::as_array() {
    return std::get<TomlArray>(data);
}

const TomlTable& TomlValue::as_table() const {
    return std::get<TomlTable>(data);
}

TomlTable& TomlValue::as_table() {
    return std::get<TomlTable>(data);
}

Result<TomlTable> parse_toml(std::string_view input) {
    TomlParser parser(input);
    return parser.parse();
}

Result<std::chrono::milliseconds> parse_duration(std::string_view text) {
    const std::string_view s = trim_view(text);
    if (s.empty()) {
        return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError, "empty duration");
    }
    if (s == "0") {
        return Result<std::chrono::milliseconds>::ok(std::chrono::milliseconds{0});
    }
    if (s.front() == '-') {
        return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                       "negative duration is not allowed: " +
                                                           std::string(s));
    }

    std::size_t pos = 0;
    std::uint64_t total_ms = 0;
    std::uint64_t sub_ns = 0;
    constexpr std::uint64_t kNsPerMs = 1'000'000u;
    constexpr std::uint64_t kMaxMs =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

    while (pos < s.size()) {
        if (s[pos] < '0' || s[pos] > '9') {
            return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                           "invalid duration: " + std::string(s));
        }
        std::uint64_t int_part = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
            const auto d = static_cast<std::uint64_t>(s[pos] - '0');
            if (int_part > (std::numeric_limits<std::uint64_t>::max() - d) / 10u) {
                return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                               "duration overflow");
            }
            int_part = int_part * 10u + d;
            ++pos;
        }

        double frac = 0.0;
        if (pos < s.size() && s[pos] == '.') {
            ++pos;
            if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
                return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                               "invalid fractional duration");
            }
            double scale = 0.1;
            while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
                frac += static_cast<double>(s[pos] - '0') * scale;
                scale *= 0.1;
                ++pos;
            }
        }

        const std::size_t unit_start = pos;
        while (pos < s.size() && (s[pos] < '0' || s[pos] > '9') && s[pos] != '.') {
            ++pos;
        }
        const std::string_view unit = s.substr(unit_start, pos - unit_start);
        if (unit.empty()) {
            return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                           "missing duration unit in: " +
                                                               std::string(s));
        }

        std::uint64_t unit_ms = 0;
        std::uint64_t unit_ns = 0;
        if (unit == "h") {
            unit_ms = 3'600'000u;
        } else if (unit == "m") {
            unit_ms = 60'000u;
        } else if (unit == "s") {
            unit_ms = 1'000u;
        } else if (unit == "ms") {
            unit_ms = 1u;
        } else if (unit == "us" || unit == "\xC2\xB5s" || unit == "\xCE\xBCs") {
            unit_ns = 1'000u;
        } else if (unit == "ns") {
            unit_ns = 1u;
        } else {
            return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                           "unknown duration unit '" +
                                                               std::string(unit) + "'");
        }

        if (unit_ms > 0) {
            std::uint64_t add_ms = 0;
            if (!safe_mul_u64(int_part, unit_ms, add_ms) ||
                !safe_add_u64(total_ms, add_ms, total_ms)) {
                return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                               "duration overflow");
            }
            if (frac > 0.0) {
                const double frac_ns_d = frac * static_cast<double>(unit_ms) * 1e6;
                const auto frac_ns = static_cast<std::uint64_t>(std::llround(frac_ns_d));
                if (!safe_add_u64(sub_ns, frac_ns, sub_ns)) {
                    return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                                   "duration overflow");
                }
            }
        } else {
            const std::uint64_t whole_ms = int_part / (kNsPerMs / unit_ns);
            const std::uint64_t rem_units = int_part % (kNsPerMs / unit_ns);
            const std::uint64_t rem_ns = rem_units * unit_ns;
            if (!safe_add_u64(total_ms, whole_ms, total_ms) ||
                !safe_add_u64(sub_ns, rem_ns, sub_ns)) {
                return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                               "duration overflow");
            }
            if (frac > 0.0) {
                const auto frac_ns =
                    static_cast<std::uint64_t>(std::llround(frac * static_cast<double>(unit_ns)));
                if (!safe_add_u64(sub_ns, frac_ns, sub_ns)) {
                    return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                                   "duration overflow");
                }
            }
        }

        if (sub_ns >= kNsPerMs) {
            const std::uint64_t carry_ms = sub_ns / kNsPerMs;
            sub_ns %= kNsPerMs;
            if (!safe_add_u64(total_ms, carry_ms, total_ms)) {
                return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                               "duration overflow");
            }
        }
        if (total_ms > kMaxMs) {
            return Result<std::chrono::milliseconds>::fail(ErrorCode::ParseError,
                                                           "duration overflow");
        }
    }

    return Result<std::chrono::milliseconds>::ok(
        std::chrono::milliseconds{static_cast<std::int64_t>(total_ms)});
}

}  // namespace ippeek::core
