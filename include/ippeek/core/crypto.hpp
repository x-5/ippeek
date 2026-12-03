#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ippeek::core {

inline constexpr std::size_t kSha256DigestSize = 32;
using Sha256Digest = std::array<std::uint8_t, kSha256DigestSize>;

// Constant-time equality comparison resistant to timing side channels and compiler optimization.
[[nodiscard]] bool constant_time_equals(std::string_view a, std::string_view b) noexcept;

// Pure C++20 SHA-256 and HMAC-SHA256 (always available regardless of OpenSSL build toggle).
[[nodiscard]] Sha256Digest sha256(std::string_view data) noexcept;
[[nodiscard]] Sha256Digest hmac_sha256(std::string_view key, std::string_view data) noexcept;

[[nodiscard]] std::string to_hex_lower(const std::uint8_t* data, std::size_t len);
[[nodiscard]] std::string to_hex_lower(const Sha256Digest& digest);

// Generates cryptographically strong random bytes encoded as lowercase hex.
[[nodiscard]] std::string random_hex(std::size_t num_bytes);

}  // namespace ippeek::core
