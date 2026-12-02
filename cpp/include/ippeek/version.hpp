#pragma once

#include <string_view>

#ifndef IPPEEK_VERSION_STRING
#define IPPEEK_VERSION_STRING "2.0.0-cpp"
#endif

#ifndef IPPEEK_TLS_ENABLED
#define IPPEEK_TLS_ENABLED 0
#endif

namespace ippeek {

inline constexpr std::string_view kVersion = IPPEEK_VERSION_STRING;
inline constexpr std::string_view kApiVersion = "v1";
inline constexpr bool kTlsEnabled = (IPPEEK_TLS_ENABLED != 0);

}  // namespace ippeek
