#include "sigma/fp.h"

#include "core/random.h"

#include <cstring>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

namespace geodesic::sigma {

namespace {

constexpr std::size_t N = kFpLimbs;

struct U128 {
  uint64_t lo, hi;
};

inline U128 mul_u64(uint64_t a, uint64_t b) noexcept {
#if defined(_MSC_VER) && defined(_M_X64)
  U128 r;
  r.lo = _umul128(a, b, &r.hi);
  return r;
#elif defined(__SIZEOF_INT128__)
  const unsigned __int128 m = (unsigned __int128)a * b;
  return U128{(uint64_t)m, (uint64_t)(m >> 64)};
#else
  const uint64_t a0 = a & 0xffffffffu, a1 = a >> 32;
  const uint64_t b0 = b & 0xffffffffu, b1 = b >> 32;
  const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  const uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
  U128 r;
  r.lo = (p00 & 0xffffffffu) | (mid << 32);
  r.hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
  return r;
#endif
}

/* out = (a*b + m*p) / R with m = t[0]*k_inv; schoolbook product followed
 * by word-by-word Montgomery reduction. Inputs are below p < 2^511, so the
 * reduction output is below 2p < R and one conditional subtraction fixes
 * the range. */
void montmul_limbs(uint64_t out[N], const uint64_t a[N], const uint64_t b[N],
                   const uint64_t p[N], uint64_t k_inv) noexcept {
  uint64_t t[2 * N + 1];
  for (std::size_t i = 0; i < 2 * N + 1; ++i) t[i] = 0;

  for (std::size_t i = 0; i < N; ++i) {
    uint64_t carry = 0;
    for (std::size_t j = 0; j < N; ++j) {
      const U128 pr = mul_u64(a[i], b[j]);
      const uint64_t lo = t[i + j];
      const uint64_t s1 = lo + pr.lo;
      const uint64_t c1 = (s1 < lo) ? 1 : 0;
      const uint64_t s2 = s1 + carry;
      const uint64_t c2 = (s2 < s1) ? 1 : 0;
      t[i + j] = s2;
      carry = pr.hi + c1 + c2;
    }
    t[i + N] = carry;
  }

  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t m = t[i] * k_inv;
    uint64_t carry = 0;
    for (std::size_t j = 0; j < N; ++j) {
      const U128 pr = mul_u64(m, p[j]);
      const uint64_t lo = t[i + j];
      const uint64_t s1 = lo + pr.lo;
      const uint64_t c1 = (s1 < lo) ? 1 : 0;
      const uint64_t s2 = s1 + carry;
      const uint64_t c2 = (s2 < s1) ? 1 : 0;
      t[i + j] = s2;
      carry = pr.hi + c1 + c2;
    }
    std::size_t k = i + N;
    while (carry != 0) {
      const uint64_t s = t[k] + carry;
      carry = (s < carry) ? 1 : 0;
      t[k] = s;
      ++k;
    }
  }

  uint64_t r[N];
  for (std::size_t i = 0; i < N; ++i) r[i] = t[N + i];

  uint64_t sub[N];
  uint64_t borrow = 0;
  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t t1 = r[i] - p[i];
    const uint64_t b1 = (r[i] < p[i]) ? 1 : 0;
    const uint64_t t2 = t1 - borrow;
    const uint64_t b2 = (t1 < borrow) ? 1 : 0;
    sub[i] = t2;
    borrow = b1 | b2;
  }
  const uint64_t take = borrow ^ 1;
  const uint64_t mask = 0 - take;
  for (std::size_t i = 0; i < N; ++i)
    out[i] = (sub[i] & mask) | (r[i] & ~mask);
}

/* Reduces r (any N limbs) modulo p in place: at most two subtractions are
 * needed because callers pass values below 2^512 < 8p. */
void reduce_once(Fp* out, const uint64_t r[N]) noexcept {
  uint64_t sub[N];
  uint64_t borrow = 0;
  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t t1 = r[i] - kP.v[i];
    const uint64_t b1 = (r[i] < kP.v[i]) ? 1 : 0;
    const uint64_t t2 = t1 - borrow;
    const uint64_t b2 = (t1 < borrow) ? 1 : 0;
    sub[i] = t2;
    borrow = b1 | b2;
  }
  const uint64_t take = borrow ^ 1;
  const uint64_t mask = 0 - take;
  for (std::size_t i = 0; i < N; ++i)
    out->v[i] = (sub[i] & mask) | (r[i] & ~mask);
}

int cmp_limbs(const uint64_t a[N], const uint64_t b[N]) noexcept {
  for (std::size_t i = 0; i < N; ++i) {
    const std::size_t j = N - 1 - i;
    if (a[j] != b[j]) return a[j] < b[j] ? -1 : 1;
  }
  return 0;
}

} // namespace

const Fp kP = {{
    0x1b81b90533c6c87bULL, 0xc2721bf457aca835ULL, 0x516730cc1f0b4f25ULL,
    0xa7aac6c567f35507ULL, 0x5afbfcc69322c9cdULL, 0xb42d083aedc88c42ULL,
    0xfc8ab0d15e3e4c4aULL, 0x65b48e8f740f89bfULL}};

const Fp kOne = {{
    0xc8fc8df598726f0aULL, 0x7b1bc81750a6af95ULL, 0x5d319e67c1e961b4ULL,
    0xb0aa7275301955f1ULL, 0x4a080672d9ba6c64ULL, 0x97a5ef8a246ee77bULL,
    0x06ea9e5d4383676aULL, 0x3496e2e117e0ec80ULL}};

const Fp kR2 = {{
    0x36905b572ffc1724ULL, 0x67086f4525f1f27dULL, 0x4faf3fbfd22370caULL,
    0x192ea214bcc584b1ULL, 0x5dae03ee2f5de3d0ULL, 0x1e9248731776b371ULL,
    0xad5f166e20e4f52dULL, 0x4ed759aea6f3917eULL}};

const uint64_t kInv = 0x66c1301f632e294dULL;

const Fp kPMinus2 = {{
    0x1b81b90533c6c879ULL, 0xc2721bf457aca835ULL, 0x516730cc1f0b4f25ULL,
    0xa7aac6c567f35507ULL, 0x5afbfcc69322c9cdULL, 0xb42d083aedc88c42ULL,
    0xfc8ab0d15e3e4c4aULL, 0x65b48e8f740f89bfULL}};

namespace {
const uint64_t kOnePlain[N] = {1, 0, 0, 0, 0, 0, 0, 0};

/* (p-1)/2, the Euler-criterion exponent. */
const uint64_t kPMinus1Over2[N] = {
    0x8dc0dc8299e3643dULL, 0xe1390dfa2bd6541aULL, 0xa8b398660f85a792ULL,
    0xd3d56362b3f9aa83ULL, 0x2d7dfe63499164e6ULL, 0x5a16841d76e44621ULL,
    0xfe455868af1f2625ULL, 0x32da4747ba07c4dfULL};
}

void fp_zero(Fp* out) noexcept {
  for (std::size_t i = 0; i < N; ++i) out->v[i] = 0;
}

void fp_one(Fp* out) noexcept { *out = kOne; }

void fp_set_u64(Fp* out, uint64_t x) noexcept {
  uint64_t t[N] = {0, 0, 0, 0, 0, 0, 0, 0};
  t[0] = x;
  montmul_limbs(out->v, t, kR2.v, kP.v, kInv);
}

bool fp_from_bytes(Fp* out, const uint8_t b[kFpBytes]) noexcept {
  uint64_t t[N];
  for (std::size_t i = 0; i < N; ++i) {
    uint64_t w = 0;
    for (std::size_t j = 0; j < 8; ++j)
      w |= (uint64_t)b[i * 8 + j] << (8 * j);
    t[i] = w;
  }
  if (cmp_limbs(t, kP.v) >= 0) return false;
  montmul_limbs(out->v, t, kR2.v, kP.v, kInv);
  return true;
}

void fp_to_bytes(uint8_t b[kFpBytes], const Fp* in) noexcept {
  uint64_t r[N];
  montmul_limbs(r, in->v, kOnePlain, kP.v, kInv);
  for (std::size_t i = 0; i < N; ++i)
    for (std::size_t j = 0; j < 8; ++j)
      b[i * 8 + j] = (uint8_t)(r[i] >> (8 * j));
}

void fp_add(Fp* out, const Fp* a, const Fp* b) noexcept {
  uint64_t r[N];
  uint64_t carry = 0;
  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t s1 = a->v[i] + b->v[i];
    const uint64_t c1 = (s1 < a->v[i]) ? 1 : 0;
    const uint64_t s2 = s1 + carry;
    const uint64_t c2 = (s2 < s1) ? 1 : 0;
    r[i] = s2;
    carry = c1 | c2;
  }
  /* a+b < 2p < R, so carry is zero. */
  reduce_once(out, r);
}

void fp_sub(Fp* out, const Fp* a, const Fp* b) noexcept {
  uint64_t r[N];
  uint64_t borrow = 0;
  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t t1 = a->v[i] - b->v[i];
    const uint64_t b1 = (a->v[i] < b->v[i]) ? 1 : 0;
    const uint64_t t2 = t1 - borrow;
    const uint64_t b2 = (t1 < borrow) ? 1 : 0;
    r[i] = t2;
    borrow = b1 | b2;
  }
  const uint64_t mask = 0 - borrow;
  uint64_t addcarry = 0;
  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t s1 = r[i] + (kP.v[i] & mask);
    const uint64_t c1 = (s1 < r[i]) ? 1 : 0;
    const uint64_t s2 = s1 + addcarry;
    const uint64_t c2 = (s2 < s1) ? 1 : 0;
    r[i] = s2;
    addcarry = c1 | c2;
  }
  for (std::size_t i = 0; i < N; ++i) out->v[i] = r[i];
}

void fp_neg(Fp* out, const Fp* a) noexcept {
  Fp z;
  fp_zero(&z);
  fp_sub(out, &z, a);
}

void fp_mul(Fp* out, const Fp* a, const Fp* b) noexcept {
  montmul_limbs(out->v, a->v, b->v, kP.v, kInv);
}

void fp_sq(Fp* out, const Fp* a) noexcept { fp_mul(out, a, a); }

void fp_inv(Fp* out, const Fp* a) noexcept {
  Fp r = kOne;
  for (int bit = 511; bit >= 0; --bit) {
    fp_sq(&r, &r);
    if ((kPMinus2.v[(std::size_t)bit >> 6] >> ((unsigned)bit & 63)) & 1)
      fp_mul(&r, &r, a);
  }
  *out = r;
}

bool fp_issquare(const Fp* a) noexcept {
  Fp r = kOne;
  for (int bit = 511; bit >= 0; --bit) {
    fp_sq(&r, &r);
    if ((kPMinus1Over2[(std::size_t)bit >> 6] >> ((unsigned)bit & 63)) & 1)
      fp_mul(&r, &r, a);
  }
  return fp_eq(&r, &kOne);
}

bool fp_is_zero(const Fp* a) noexcept {
  uint64_t acc = 0;
  for (std::size_t i = 0; i < N; ++i) acc |= a->v[i];
  return acc == 0;
}

bool fp_eq(const Fp* a, const Fp* b) noexcept {
  uint64_t acc = 0;
  for (std::size_t i = 0; i < N; ++i) acc |= a->v[i] ^ b->v[i];
  return acc == 0;
}

void fp_cswap(Fp* a, Fp* b, uint64_t bit) noexcept {
  const uint64_t mask = 0 - (bit & 1);
  for (std::size_t i = 0; i < N; ++i) {
    const uint64_t x = a->v[i] ^ b->v[i];
    const uint64_t t = x & mask;
    a->v[i] ^= t;
    b->v[i] ^= t;
  }
}

bool fp_random(Fp* out) noexcept {
  uint8_t buf[kFpBytes];
  for (int attempt = 0; attempt < 1024; ++attempt) {
    if (!core::random_bytes(buf, sizeof buf)) return false;
    if (fp_from_bytes(out, buf)) return true;
  }
  return false;
}

} // namespace geodesic::sigma
