#pragma once

#include <chrono>
#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace ippeek::test {

struct Failure : public std::exception {
    std::string message;
    explicit Failure(std::string msg) : message(std::move(msg)) {}
    const char* what() const noexcept override { return message.c_str(); }
};

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

struct Registrar {
    Registrar(std::string name, std::function<void()> fn) {
        registry().push_back(TestCase{std::move(name), std::move(fn)});
    }
};

template <typename T>
inline std::string to_str(const T& v) {
    if constexpr (std::is_same_v<T, bool>) {
        return v ? "true" : "false";
    } else if constexpr (std::is_same_v<T, std::string>) {
        return "\"" + v + "\"";
    } else if constexpr (std::is_same_v<T, std::string_view>) {
        return "\"" + std::string(v) + "\"";
    } else if constexpr (std::is_same_v<T, const char*>) {
        return v ? ("\"" + std::string(v) + "\"") : "nullptr";
    } else {
        std::ostringstream oss;
        oss << v;
        return oss.str();
    }
}

inline int run_all(int argc, char** argv) {
    std::string filter;
    if (argc > 1 && argv[1] != nullptr) {
        filter = argv[1];
    }

    int passed = 0;
    int failed = 0;
    const auto suite_start = std::chrono::steady_clock::now();

    for (const auto& tc : registry()) {
        if (!filter.empty() && tc.name.find(filter) == std::string::npos) {
            continue;
        }
        const auto start = std::chrono::steady_clock::now();
        try {
            tc.fn();
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - start)
                                .count();
            std::cout << "[ PASS ] " << tc.name << " (" << ms << " ms)\n";
            ++passed;
        } catch (const Failure& f) {
            std::cerr << "[ FAIL ] " << tc.name << "\n" << f.message << "\n";
            ++failed;
        } catch (const std::exception& e) {
            std::cerr << "[ FAIL ] " << tc.name << "\n  unexpected exception: " << e.what() << "\n";
            ++failed;
        } catch (...) {
            std::cerr << "[ FAIL ] " << tc.name << "\n  unknown exception\n";
            ++failed;
        }
    }

    const auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - suite_start)
                              .count();
    std::cout << "Summary: " << passed << " passed, " << failed << " failed (" << total_ms << " ms)\n";
    return failed == 0 ? 0 : 1;
}

}  // namespace ippeek::test

#define IPPEEK_TEST_CONCAT_IMPL(a, b) a##b
#define IPPEEK_TEST_CONCAT(a, b) IPPEEK_TEST_CONCAT_IMPL(a, b)

#define TEST_CASE(name)                                                                           \
    static void IPPEEK_TEST_CONCAT(ippeek_test_fn_, __LINE__)();                                  \
    static ::ippeek::test::Registrar IPPEEK_TEST_CONCAT(ippeek_test_reg_, __LINE__)(              \
        (name), &IPPEEK_TEST_CONCAT(ippeek_test_fn_, __LINE__));                                  \
    static void IPPEEK_TEST_CONCAT(ippeek_test_fn_, __LINE__)()

#define REQUIRE(cond)                                                                             \
    do {                                                                                          \
        if (!(cond)) {                                                                            \
            std::ostringstream oss_;                                                              \
            oss_ << "  " << __FILE__ << ":" << __LINE__ << ": REQUIRE(" #cond ") failed";         \
            throw ::ippeek::test::Failure(oss_.str());                                            \
        }                                                                                         \
    } while (false)

#define REQUIRE_EQ(lhs, rhs)                                                                      \
    do {                                                                                          \
        const auto& l_ = (lhs);                                                                   \
        const auto& r_ = (rhs);                                                                   \
        if (!(l_ == r_)) {                                                                        \
            std::ostringstream oss_;                                                              \
            oss_ << "  " << __FILE__ << ":" << __LINE__ << ": REQUIRE_EQ(" #lhs ", " #rhs         \
                 << ") failed: got " << ::ippeek::test::to_str(l_) << " vs "                      \
                 << ::ippeek::test::to_str(r_);                                                   \
            throw ::ippeek::test::Failure(oss_.str());                                            \
        }                                                                                         \
    } while (false)

#define REQUIRE_NE(lhs, rhs)                                                                      \
    do {                                                                                          \
        const auto& l_ = (lhs);                                                                   \
        const auto& r_ = (rhs);                                                                   \
        if (!(l_ != r_)) {                                                                        \
            std::ostringstream oss_;                                                              \
            oss_ << "  " << __FILE__ << ":" << __LINE__ << ": REQUIRE_NE(" #lhs ", " #rhs         \
                 << ") failed: both equal " << ::ippeek::test::to_str(l_);                        \
            throw ::ippeek::test::Failure(oss_.str());                                            \
        }                                                                                         \
    } while (false)

#define REQUIRE_CONTAINS(haystack, needle)                                                        \
    do {                                                                                          \
        const std::string h_(haystack);                                                           \
        const std::string n_(needle);                                                             \
        if (h_.find(n_) == std::string::npos) {                                                   \
            std::ostringstream oss_;                                                              \
            oss_ << "  " << __FILE__ << ":" << __LINE__ << ": expected substring \"" << n_        \
                 << "\" in \"" << h_ << "\"";                                                     \
            throw ::ippeek::test::Failure(oss_.str());                                            \
        }                                                                                         \
    } while (false)

#define REQUIRE_NOT_CONTAINS(haystack, needle)                                                    \
    do {                                                                                          \
        const std::string h_(haystack);                                                           \
        const std::string n_(needle);                                                             \
        if (h_.find(n_) != std::string::npos) {                                                   \
            std::ostringstream oss_;                                                              \
            oss_ << "  " << __FILE__ << ":" << __LINE__ << ": unexpected substring \"" << n_      \
                 << "\" found in \"" << h_ << "\"";                                               \
            throw ::ippeek::test::Failure(oss_.str());                                            \
        }                                                                                         \
    } while (false)

#define IPPEEK_TEST_MAIN()                                                                        \
    int main(int argc, char** argv) { return ::ippeek::test::run_all(argc, argv); }
