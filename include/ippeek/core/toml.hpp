#pragma once

#include "ippeek/core/expected.hpp"

#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ippeek::core {

struct TomlValue;
using TomlTable = std::map<std::string, TomlValue, std::less<>>;
using TomlArray = std::vector<TomlValue>;

struct TomlValue {
    enum class Type : std::uint8_t {
        String = 0,
        Int,
        Double,
        Bool,
        Array,
        Table,
    };

    std::variant<std::string, std::int64_t, double, bool, TomlArray, TomlTable> data;

    TomlValue() : data(std::string{}) {}
    TomlValue(std::string s) : data(std::move(s)) {}
    TomlValue(std::int64_t v) : data(v) {}
    TomlValue(double v) : data(v) {}
    TomlValue(bool b) : data(b) {}
    TomlValue(TomlArray arr) : data(std::move(arr)) {}
    TomlValue(TomlTable tbl) : data(std::move(tbl)) {}

    [[nodiscard]] Type type() const noexcept;
    [[nodiscard]] bool is_string() const noexcept { return type() == Type::String; }
    [[nodiscard]] bool is_int() const noexcept { return type() == Type::Int; }
    [[nodiscard]] bool is_double() const noexcept { return type() == Type::Double; }
    [[nodiscard]] bool is_bool() const noexcept { return type() == Type::Bool; }
    [[nodiscard]] bool is_array() const noexcept { return type() == Type::Array; }
    [[nodiscard]] bool is_table() const noexcept { return type() == Type::Table; }

    [[nodiscard]] const std::string& as_string() const;
    [[nodiscard]] std::int64_t as_int() const;
    [[nodiscard]] double as_double() const;
    [[nodiscard]] bool as_bool() const;
    [[nodiscard]] const TomlArray& as_array() const;
    [[nodiscard]] TomlArray& as_array();
    [[nodiscard]] const TomlTable& as_table() const;
    [[nodiscard]] TomlTable& as_table();
};

// Parses a TOML document supporting comments, [tables], [nested.tables], [[array.of.tables]],
// inline arrays (including multi-line arrays), strings (basic & literal), ints, floats, and bools.
[[nodiscard]] Result<TomlTable> parse_toml(std::string_view input);

// Parses human-readable duration strings such as "500ms", "3s", "1m30s", "2h", "0", or integer seconds when suffixed.
[[nodiscard]] Result<std::chrono::milliseconds> parse_duration(std::string_view text);

}  // namespace ippeek::core
