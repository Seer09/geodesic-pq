#include "core/pi.h"

#include <cstring>

namespace geodesic::core {
namespace {

constexpr std::size_t kMaxHex = kPiMaxHexDigits;
constexpr std::size_t kScaleBits = 4 * kMaxHex + 128;
constexpr std::size_t kWords = kScaleBits / 32 + 8;

struct Big {
    uint32_t w[kWords];
};

void big_zero(Big* a) noexcept {
    std::memset(a->w, 0, sizeof a->w);
}

void big_set_bit(Big* a, std::size_t bit) noexcept {
    big_zero(a);
    a->w[bit / 32] = static_cast<uint32_t>(1u << (bit % 32));
}

/* a += b */
void big_add(Big* a, const Big* b) noexcept {
    uint64_t carry = 0;
    for (std::size_t i = 0; i < kWords; ++i) {
        const uint64_t t = static_cast<uint64_t>(a->w[i]) + b->w[i] + carry;
        a->w[i] = static_cast<uint32_t>(t);
        carry = t >> 32;
    }
}

/* a -= b, requires a >= b */
void big_sub(Big* a, const Big* b) noexcept {
    uint64_t borrow = 0;
    for (std::size_t i = 0; i < kWords; ++i) {
        const uint64_t cur = static_cast<uint64_t>(a->w[i]);
        const uint64_t sub = static_cast<uint64_t>(b->w[i]) + borrow;
        a->w[i] = static_cast<uint32_t>(cur - sub);
        borrow = (cur < sub) ? 1u : 0u;
    }
}

/* q = floor(n / d) for 1 <= d < 2^32 */
void big_div_small(Big* q, const Big* n, uint32_t d) noexcept {
    uint64_t rem = 0;
    for (std::size_t i = kWords; i-- > 0;) {
        const uint64_t cur = (rem << 32) | n->w[i];
        q->w[i] = static_cast<uint32_t>(cur / d);
        rem = cur % d;
    }
}

/* a >>= bits; bits < 32*64 */
void big_shr(Big* a, std::size_t bits) noexcept {
    const std::size_t words = bits / 32;
    const unsigned shift = static_cast<unsigned>(bits % 32);
    if (words >= kWords) {
        big_zero(a);
        return;
    }
    if (shift == 0) {
        for (std::size_t i = 0; i + words < kWords; ++i)
            a->w[i] = a->w[i + words];
        for (std::size_t i = kWords - words; i < kWords; ++i)
            a->w[i] = 0;
        return;
    }
    for (std::size_t i = 0; i + words < kWords; ++i) {
        const uint32_t lo = a->w[i + words] >> shift;
        const uint32_t hi =
            (i + words + 1 < kWords)
                ? static_cast<uint32_t>(a->w[i + words + 1] << (32 - shift))
                : 0u;
        a->w[i] = lo | hi;
    }
    for (std::size_t i = kWords - words; i < kWords; ++i)
        a->w[i] = 0;
}

void big_shl4(Big* a) noexcept {
    uint32_t carry = 0;
    for (std::size_t i = 0; i < kWords; ++i) {
        const uint32_t v = a->w[i];
        a->w[i] = (v << 4) | carry;
        carry = v >> 28;
    }
}

/* value of n bits starting at bit pos (n <= 16) */
uint32_t big_bits(const Big* a, std::size_t pos, unsigned n) noexcept {
    const std::size_t i = pos / 32;
    const unsigned off = static_cast<unsigned>(pos % 32);
    uint64_t v = static_cast<uint64_t>(a->w[i]) >> off;
    if (off != 0 && i + 1 < kWords)
        v |= static_cast<uint64_t>(a->w[i + 1]) << (32 - off);
    return static_cast<uint32_t>(v & ((static_cast<uint64_t>(1) << n) - 1));
}

/* a -= value << pos; value <= 15 */
void big_sub_at(Big* a, std::size_t pos, uint32_t value) noexcept {
    const std::size_t i = pos / 32;
    const unsigned off = static_cast<unsigned>(pos % 32);
    const uint64_t sub = static_cast<uint64_t>(value) << off;
    uint64_t borrow = 0;
    std::size_t j = i;
    uint64_t word = sub & 0xffffffffu;
    while (j < kWords) {
        const uint64_t cur = static_cast<uint64_t>(a->w[j]);
        const uint64_t cand = word + borrow;
        a->w[j] = static_cast<uint32_t>(cur - cand);
        borrow = (cur < cand) ? 1u : 0u;
        if (borrow == 0)
            return;
        word = sub >> 32;
        ++j;
    }
}

} // namespace

bool pi_hex_digits(uint8_t* out, std::size_t n) noexcept {
    if (out == nullptr || n > kMaxHex) {
        return false;
    }
    static const char kHex[] = "0123456789ABCDEF";

    const std::size_t scale = 4 * n + 128;
    const std::size_t terms = n + 8;

    Big positive, negative, numer, quot;
    big_zero(&positive);
    big_zero(&negative);

    for (std::size_t k = 0; k <= terms; ++k) {
        const uint32_t d1 = static_cast<uint32_t>(8 * k + 1);
        big_set_bit(&numer, scale + 4);
        big_div_small(&quot, &numer, d1);
        big_shr(&quot, 4 * k);
        big_add(&positive, &quot);

        const uint32_t d2 = static_cast<uint32_t>(2 * (8 * k + 4));
        big_set_bit(&numer, scale + 4);
        big_div_small(&quot, &numer, d2);
        big_shr(&quot, 4 * k);
        big_add(&negative, &quot);

        const uint32_t d3 = static_cast<uint32_t>(4 * (8 * k + 5));
        big_set_bit(&numer, scale + 4);
        big_div_small(&quot, &numer, d3);
        big_shr(&quot, 4 * k);
        big_add(&negative, &quot);

        const uint32_t d4 = static_cast<uint32_t>(4 * (8 * k + 6));
        big_set_bit(&numer, scale + 4);
        big_div_small(&quot, &numer, d4);
        big_shr(&quot, 4 * k);
        big_add(&negative, &quot);
    }

    /* value = 3.frac in fixed point at scale 2^(scale+2) */
    big_sub(&positive, &negative);
    big_sub_at(&positive, scale + 2, 3);

    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t pos = scale + 2 - 4;
        const uint32_t digit = big_bits(&positive, pos, 4);
        out[i] = static_cast<uint8_t>(kHex[digit]);
        big_sub_at(&positive, pos, digit);
        big_shl4(&positive);
    }
    return true;
}

} // namespace geodesic::core
