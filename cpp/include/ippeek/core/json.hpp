#pragma once

#include "ippeek/core/expected.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace ippeek::core {

class JsonValue {
public:
    using Array = std::vector<JsonValue>;
    // Ordered vector of key-value pairs preserves insertion order for clean, deterministic JSON output.
    using Object = std::vector<std::pair<std::string, JsonValue>>;

    enum class Type : std::uint8_t {
        Null = 0,
        Bool,
        Int,
        UInt,
        Double,
        String,
        Array,
        Object,
    };

    JsonValue() : data_(std::monostate{}) {}
    JsonValue(std::nullptr_t) : data_(std::monostate{}) {}
    JsonValue(bool b) : data_(b) {}
    JsonValue(std::int64_t v) : data_(v) {}
    JsonValue(int v) : data_(static_cast<std::int64_t>(v)) {}
    JsonValue(std::uint64_t v) : data_(v) {}
    JsonValue(double v) : data_(v) {}
    JsonValue(std::string s) : data_(std::move(s)) {}
    JsonValue(std::string_view sv) : data_(std::string(sv)) {}
    JsonValue(const char* s) : data_(s ? std::string(s) : std::string{}) {}
    JsonValue(Array arr) : data_(std::move(arr)) {}
    JsonValue(Object obj) : data_(std::move(obj)) {}

    static JsonValue array() { return JsonValue(Array{}); }
    static JsonValue object() { return JsonValue(Object{}); }

    [[nodiscard]] Type type() const noexcept;
    [[nodiscard]] bool is_null() const noexcept { return type() == Type::Null; }
    [[nodiscard]] bool is_bool() const noexcept { return type() == Type::Bool; }
    [[nodiscard]] bool is_int() const noexcept { return type() == Type::Int; }
    [[nodiscard]] bool is_uint() const noexcept { return type() == Type::UInt; }
    [[nodiscard]] bool is_number() const noexcept {
        const auto t = type();
        return t == Type::Int || t == Type::UInt || t == Type::Double;
    }
    [[nodiscard]] bool is_string() const noexcept { return type() == Type::String; }
    [[nodiscard]] bool is_array() const noexcept { return type() == Type::Array; }
    [[nodiscard]] bool is_object() const noexcept { return type() == Type::Object; }

    [[nodiscard]] bool as_bool(bool def = false) const noexcept;
    [[nodiscard]] std::int64_t as_int(std::int64_t def = 0) const noexcept;
    [[nodiscard]] std::uint64_t as_uint(std::uint64_t def = 0) const noexcept;
    [[nodiscard]] double as_double(double def = 0.0) const noexcept;
    [[nodiscard]] const std::string& as_string() const;
    [[nodiscard]] const Array& as_array() const;
    [[nodiscard]] Array& as_array();
    [[nodiscard]] const Object& as_object() const;
    [[nodiscard]] Object& as_object();

    void push_back(JsonValue val);
    void set(std::string key, JsonValue val);
    [[nodiscard]] const JsonValue* find(std::string_view key) const noexcept;

    [[nodiscard]] std::string dump() const;

    static Result<JsonValue> parse(std::string_view text, std::size_t max_depth = 32);
    static void append_escaped_string(std::string& out, std::string_view s);

private:
    std::variant<std::monostate, bool, std::int64_t, std::uint64_t, double, std::string, Array, Object>
        data_;
};

}  // namespace ippeek::core
