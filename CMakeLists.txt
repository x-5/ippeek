cmake_minimum_required(VERSION 3.20)
project(ippeek VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(IPPEEK_BUILD_TESTS "Build ippeek unit and integration tests" ON)
option(IPPEEK_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(IPPEEK_ENABLE_TSAN "Enable ThreadSanitizer" OFF)
option(IPPEEK_ENABLE_LTO "Enable Link Time Optimization for release builds" OFF)
option(IPPEEK_STATIC_LINK "Build fully static ippeek executable (for Alpine/musl releases)" OFF)
set(IPPEEK_ENABLE_TLS "AUTO" CACHE STRING "Enable OpenSSL TLS support (AUTO, ON, OFF)")
set_property(CACHE IPPEEK_ENABLE_TLS PROPERTY STRINGS AUTO ON OFF)

set(IPPEEK_VERSION_STRING "${PROJECT_VERSION}-cpp" CACHE STRING "Version string reported by ippeek")

if(IPPEEK_STATIC_LINK)
    set(OPENSSL_USE_STATIC_LIBS ON)
endif()

# Resolve TLS setting
set(IPPEEK_USE_OPENSSL OFF)
if(IPPEEK_ENABLE_TLS STREQUAL "ON")
    find_package(OpenSSL REQUIRED)
    set(IPPEEK_USE_OPENSSL ON)
elseif(IPPEEK_ENABLE_TLS STREQUAL "AUTO")
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
        set(IPPEEK_USE_OPENSSL ON)
    endif()
elseif(NOT IPPEEK_ENABLE_TLS STREQUAL "OFF")
    message(FATAL_ERROR "Invalid IPPEEK_ENABLE_TLS value: ${IPPEEK_ENABLE_TLS} (expected AUTO, ON, or OFF)")
endif()

message(STATUS "ippeek version: ${IPPEEK_VERSION_STRING}")
message(STATUS "ippeek TLS (OpenSSL): ${IPPEEK_USE_OPENSSL}")
message(STATUS "ippeek static link: ${IPPEEK_STATIC_LINK}")

find_package(Threads REQUIRED)

set(IPPEEK_CORE_SOURCES
    src/core/clock.cpp
    src/core/log.cpp
    src/core/json.cpp
    src/core/toml.cpp
    src/core/crypto.cpp
    src/core/thread_pool.cpp
    src/config/config.cpp
    src/net/ip_addr.cpp
    src/net/netlink_linux.cpp
    src/net/socket_binder.cpp
    src/net/dns_resolver.cpp
    src/net/http_client.cpp
    src/probe/prober.cpp
    src/resolver/resolver.cpp
    src/http/types.cpp
    src/http/parser.cpp
    src/http/rate_limiter.cpp
    src/http/router.cpp
    src/http/server.cpp
    src/reporter/reporter.cpp
    src/app/application.cpp
)

add_library(ippeek_core STATIC ${IPPEEK_CORE_SOURCES})

target_include_directories(ippeek_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(ippeek_core
    PUBLIC
        IPPEEK_VERSION_STRING="${IPPEEK_VERSION_STRING}"
        IPPEEK_TLS_ENABLED=$<BOOL:${IPPEEK_USE_OPENSSL}>
)

target_compile_options(ippeek_core
    PUBLIC
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Werror=return-type
)

target_link_libraries(ippeek_core
    PUBLIC
        Threads::Threads
)

if(IPPEEK_USE_OPENSSL)
    target_link_libraries(ippeek_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

# Auto-detect whether 64-bit atomics require linking libatomic (needed on 32-bit MIPS/ARM, e.g. MT7620)
include(CheckCXXSourceCompiles)
set(IPPEEK_ATOMIC_TEST_CODE "
#include <atomic>
#include <cstdint>
int main() {
    std::atomic<std::uint64_t> x{0};
    x.fetch_add(1, std::memory_order_relaxed);
    return static_cast<int>(x.load());
}
")
check_cxx_source_compiles("${IPPEEK_ATOMIC_TEST_CODE}" IPPEEK_HAS_BUILTIN_ATOMIC64)
if(NOT IPPEEK_HAS_BUILTIN_ATOMIC64)
    set(CMAKE_REQUIRED_LIBRARIES atomic)
    check_cxx_source_compiles("${IPPEEK_ATOMIC_TEST_CODE}" IPPEEK_HAS_LIBATOMIC)
    unset(CMAKE_REQUIRED_LIBRARIES)
    if(IPPEEK_HAS_LIBATOMIC)
        target_link_libraries(ippeek_core PUBLIC atomic)
        message(STATUS "ippeek linking libatomic: ON")
    endif()
endif()

if(IPPEEK_ENABLE_ASAN AND IPPEEK_ENABLE_TSAN)
    message(FATAL_ERROR "IPPEEK_ENABLE_ASAN and IPPEEK_ENABLE_TSAN cannot both be enabled")
endif()

if(IPPEEK_ENABLE_ASAN)
    target_compile_options(ippeek_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(ippeek_core PUBLIC -fsanitize=address,undefined)
endif()

if(IPPEEK_ENABLE_TSAN)
    target_compile_options(ippeek_core PUBLIC -fsanitize=thread -fno-omit-frame-pointer -g)
    target_link_options(ippeek_core PUBLIC -fsanitize=thread)
endif()

if(IPPEEK_ENABLE_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT ipo_supported)
    if(ipo_supported)
        set_property(TARGET ippeek_core PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    endif()
endif()

add_executable(ippeek src/main.cpp)
target_link_libraries(ippeek PRIVATE ippeek_core)

if(IPPEEK_ENABLE_LTO AND ipo_supported)
    set_property(TARGET ippeek PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

if(CMAKE_BUILD_TYPE STREQUAL "MinSizeRel")
    target_compile_options(ippeek_core PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(ippeek PRIVATE -Wl,--gc-sections -s)
endif()

if(IPPEEK_STATIC_LINK)
    target_compile_options(ippeek_core PRIVATE -ffunction-sections -fdata-sections)
    target_link_options(ippeek PRIVATE -static -Wl,--gc-sections -s)
endif()

if(IPPEEK_BUILD_TESTS)
    enable_testing()

    function(ippeek_add_test test_name test_src)
        add_executable(${test_name} ${test_src})
        target_link_libraries(${test_name} PRIVATE ippeek_core)
        target_include_directories(${test_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        if(IPPEEK_STATIC_LINK)
            target_link_options(${test_name} PRIVATE -static)
        endif()
        add_test(NAME ${test_name} COMMAND ${test_name})
    endfunction()

    ippeek_add_test(test_core tests/test_core.cpp)
    ippeek_add_test(test_ip_and_resolver tests/test_ip_and_resolver.cpp)
    ippeek_add_test(test_http_parser_and_limiter tests/test_http_parser_and_limiter.cpp)
    ippeek_add_test(test_prober_and_client tests/test_prober_and_client.cpp)
    ippeek_add_test(test_server_api tests/test_server_api.cpp)
    ippeek_add_test(test_reporter tests/test_reporter.cpp)
endif()
