#include "ippeek/core/crypto.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <random>
#include <sys/random.h>
#include <unistd.h>
#include <vector>

namespace ippeek::core {

namespace {

constexpr std::array<std::uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u,
};

constexpr std::uint32_t rotr32(std::uint32_t x, unsigned int n) noexcept {
    return (x >> n) | (x << (32u - n));
}

void secure_zero(std::uint8_t* ptr, std::size_t len) noexcept {
    volatile std::uint8_t* p = ptr;
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0u;
    }
}

class Sha256Context {
public:
    Sha256Context() noexcept { reset(); }

    void reset() noexcept {
        state_[0] = 0x6a09e667u;
        state_[1] = 0xbb67ae85u;
        state_[2] = 0x3c6ef372u;
        state_[3] = 0xa54ff53au;
        state_[4] = 0x510e527fu;
        state_[5] = 0x9b05688cu;
        state_[6] = 0x1f83d9abu;
        state_[7] = 0x5be0cd19u;
        total_bytes_ = 0;
        buf_len_ = 0;
    }

    void update(const std::uint8_t* data, std::size_t len) noexcept {
        if (len == 0 || data == nullptr) {
            return;
        }
        total_bytes_ += static_cast<std::uint64_t>(len);

        std::size_t offset = 0;
        if (buf_len_ > 0) {
            const std::size_t need = 64u - buf_len_;
            const std::size_t take = (len < need) ? len : need;
            std::memcpy(buf_.data() + buf_len_, data, take);
            buf_len_ += take;
            offset += take;
            if (buf_len_ == 64u) {
                compress(buf_.data());
                buf_len_ = 0;
            }
        }

        while (offset + 64u <= len) {
            compress(data + offset);
            offset += 64u;
        }

        if (offset < len) {
            buf_len_ = len - offset;
            std::memcpy(buf_.data(), data + offset, buf_len_);
        }
    }

    Sha256Digest finalize() noexcept {
        const std::uint64_t total_bits = total_bytes_ * 8u;

        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56u) {
            std::memset(buf_.data() + buf_len_, 0, 64u - buf_len_);
            compress(buf_.data());
            buf_len_ = 0;
        }
        std::memset(buf_.data() + buf_len_, 0, 56u - buf_len_);

        for (std::size_t i = 0; i < 8u; ++i) {
            buf_[56u + i] = static_cast<std::uint8_t>((total_bits >> (56u - 8u * i)) & 0xFFu);
        }
        compress(buf_.data());

        Sha256Digest out{};
        for (std::size_t i = 0; i < 8u; ++i) {
            out[4u * i + 0u] = static_cast<std::uint8_t>((state_[i] >> 24) & 0xFFu);
            out[4u * i + 1u] = static_cast<std::uint8_t>((state_[i] >> 16) & 0xFFu);
            out[4u * i + 2u] = static_cast<std::uint8_t>((state_[i] >> 8) & 0xFFu);
            out[4u * i + 3u] = static_cast<std::uint8_t>(state_[i] & 0xFFu);
        }
        secure_zero(buf_.data(), buf_.size());
        return out;
    }

private:
    void compress(const std::uint8_t block[64]) noexcept {
        std::uint32_t w[64]{};
        for (std::size_t i = 0; i < 16u; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[4u * i + 0u]) << 24) |
                   (static_cast<std::uint32_t>(block[4u * i + 1u]) << 16) |
                   (static_cast<std::uint32_t>(block[4u * i + 2u]) << 8) |
                   static_cast<std::uint32_t>(block[4u * i + 3u]);
        }
        for (std::size_t i = 16u; i < 64u; ++i) {
            const std::uint32_t s0 = rotr32(w[i - 15u], 7) ^ rotr32(w[i - 15u], 18) ^ (w[i - 15u] >> 3);
            const std::uint32_t s1 = rotr32(w[i - 2u], 17) ^ rotr32(w[i - 2u], 19) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }

        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];

        for (std::size_t i = 0; i < 64u; ++i) {
            const std::uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
            const std::uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buf_{};
    std::uint64_t total_bytes_{0};
    std::size_t buf_len_{0};
};

}  // namespace

bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
    const std::size_t max_len = (a.size() > b.size()) ? a.size() : b.size();
    volatile std::uint8_t diff = static_cast<std::uint8_t>(a.size() != b.size());
    for (std::size_t i = 0; i < max_len; ++i) {
        const std::uint8_t ca = (i < a.size()) ? static_cast<std::uint8_t>(a[i]) : 0u;
        const std::uint8_t cb = (i < b.size()) ? static_cast<std::uint8_t>(b[i]) : 0u;
        diff = static_cast<std::uint8_t>(diff | static_cast<std::uint8_t>(ca ^ cb));
    }
    return diff == 0u;
}

Sha256Digest sha256(std::string_view data) noexcept {
    Sha256Context ctx;
    if (!data.empty()) {
        ctx.update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    }
    return ctx.finalize();
}

Sha256Digest hmac_sha256(std::string_view key, std::string_view data) noexcept {
    constexpr std::size_t kBlockSize = 64u;
    std::array<std::uint8_t, kBlockSize> key_block{};

    if (key.size() > kBlockSize) {
        const Sha256Digest hashed = sha256(key);
        std::memcpy(key_block.data(), hashed.data(), hashed.size());
    } else if (!key.empty()) {
        std::memcpy(key_block.data(), key.data(), key.size());
    }

    std::array<std::uint8_t, kBlockSize> ipad{};
    std::array<std::uint8_t, kBlockSize> opad{};
    for (std::size_t i = 0; i < kBlockSize; ++i) {
        ipad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<std::uint8_t>(key_block[i] ^ 0x5cu);
    }

    Sha256Context inner;
    inner.update(ipad.data(), ipad.size());
    if (!data.empty()) {
        inner.update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    }
    const Sha256Digest inner_digest = inner.finalize();

    Sha256Context outer;
    outer.update(opad.data(), opad.size());
    outer.update(inner_digest.data(), inner_digest.size());
    const Sha256Digest result = outer.finalize();

    secure_zero(key_block.data(), key_block.size());
    secure_zero(ipad.data(), ipad.size());
    secure_zero(opad.data(), opad.size());
    return result;
}

std::string to_hex_lower(const std::uint8_t* data, std::size_t len) {
    if (data == nullptr || len == 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (std::size_t i = 0; i < len; ++i) {
        const std::uint8_t b = data[i];
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::string to_hex_lower(const Sha256Digest& digest) {
    return to_hex_lower(digest.data(), digest.size());
}

std::string random_hex(std::size_t num_bytes) {
    if (num_bytes == 0) {
        return {};
    }
    std::vector<std::uint8_t> buf(num_bytes, 0u);
    std::size_t filled = 0;

    while (filled < num_bytes) {
        const ssize_t n = ::getrandom(buf.data() + filled, num_bytes - filled, 0);
        if (n > 0) {
            filled += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    if (filled < num_bytes) {
        const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            while (filled < num_bytes) {
                const ssize_t n = ::read(fd, buf.data() + filled, num_bytes - filled);
                if (n > 0) {
                    filled += static_cast<std::size_t>(n);
                    continue;
                }
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            ::close(fd);
        }
    }

    if (filled < num_bytes) {
        std::random_device rd;
        while (filled < num_bytes) {
            const auto r = rd();
            buf[filled++] = static_cast<std::uint8_t>(r & 0xFFu);
        }
    }

    return to_hex_lower(buf.data(), buf.size());
}

}  // namespace ippeek::core
