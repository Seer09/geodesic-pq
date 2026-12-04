#include "ecc/curve25519.h"

#include <cstring>

namespace geodesic::ecc {
namespace {

constexpr uint64_t MASK51 = (1ull << 51) - 1;

/* An element of GF(2^255-19) as five 51-bit limbs, little-endian. */
struct Fe {
  uint64_t v[5];
};

inline void fe_0(Fe* h) noexcept {
  h->v[0] = h->v[1] = h->v[2] = h->v[3] = h->v[4] = 0;
}

inline void fe_1(Fe* h) noexcept {
  fe_0(h);
  h->v[0] = 1;
}

inline void fe_copy(Fe* h, const Fe* f) noexcept {
  std::memcpy(h->v, f->v, sizeof h->v);
}

inline uint64_t load64le(const uint8_t* p) noexcept {
  uint64_t r = 0;
  for (int i = 0; i < 8; ++i) {
    r |= static_cast<uint64_t>(p[i]) << (8 * i);
  }
  return r;
}

inline void store64le(uint8_t* p, uint64_t x) noexcept {
  for (int i = 0; i < 8; ++i) {
    p[i] = static_cast<uint8_t>(x >> (8 * i));
  }
}

/* Unsigned 64x64 -> 128 multiply built from 32-bit halves, so no
 * compiler-specific intrinsic is needed. */
inline void mul64(uint64_t a, uint64_t b, uint64_t* lo, uint64_t* hi) noexcept {
  const uint64_t a0 = a & 0xffffffffu;
  const uint64_t a1 = a >> 32;
  const uint64_t b0 = b & 0xffffffffu;
  const uint64_t b1 = b >> 32;
  const uint64_t p00 = a0 * b0;
  const uint64_t p01 = a0 * b1;
  const uint64_t p10 = a1 * b0;
  const uint64_t p11 = a1 * b1;
  const uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
  *lo = (mid << 32) | (p00 & 0xffffffffu);
  *hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}

struct U128 {
  uint64_t lo;
  uint64_t hi;
};

inline void acc(U128* s, const U128& p) noexcept {
  s->lo += p.lo;
  s->hi += p.hi + (s->lo < p.lo ? 1u : 0u);
}

inline U128 mul_u64(uint64_t a, uint64_t b) noexcept {
  U128 r;
  mul64(a, b, &r.lo, &r.hi);
  return r;
}

inline void acc_mul(U128* s, uint64_t a, uint64_t b) noexcept {
  acc(s, mul_u64(a, b));
}

/* a*b*19: the factor is folded into one operand so no 128-bit scaling is
 * needed, and 19*a still fits comfortably in 64 bits. */
inline void acc_mul19(U128* s, uint64_t a, uint64_t b) noexcept {
  acc(s, mul_u64(19 * a, b));
}

void fe_mul(Fe* h, const Fe* f, const Fe* g) noexcept {
  const uint64_t f0 = f->v[0], f1 = f->v[1], f2 = f->v[2], f3 = f->v[3],
                 f4 = f->v[4];
  const uint64_t g0 = g->v[0], g1 = g->v[1], g2 = g->v[2], g3 = g->v[3],
                 g4 = g->v[4];

  /* Every accumulator holds a full 128-bit value; with limbs below 2^54
   * each term stays under 2^115, so the high word never reaches 2^51 and
   * the (hi << 13) carry extraction below is exact. */
  U128 r0 = mul_u64(f0, g0);
  acc_mul19(&r0, f1, g4);
  acc_mul19(&r0, f2, g3);
  acc_mul19(&r0, f3, g2);
  acc_mul19(&r0, f4, g1);

  U128 r1 = mul_u64(f0, g1);
  acc_mul(&r1, f1, g0);
  acc_mul19(&r1, f2, g4);
  acc_mul19(&r1, f3, g3);
  acc_mul19(&r1, f4, g2);

  U128 r2 = mul_u64(f0, g2);
  acc_mul(&r2, f1, g1);
  acc_mul(&r2, f2, g0);
  acc_mul19(&r2, f3, g4);
  acc_mul19(&r2, f4, g3);

  U128 r3 = mul_u64(f0, g3);
  acc_mul(&r3, f1, g2);
  acc_mul(&r3, f2, g1);
  acc_mul(&r3, f3, g0);
  acc_mul19(&r3, f4, g4);

  U128 r4 = mul_u64(f0, g4);
  acc_mul(&r4, f1, g3);
  acc_mul(&r4, f2, g2);
  acc_mul(&r4, f3, g1);
  acc_mul(&r4, f4, g0);

  const U128 in[5] = {r0, r1, r2, r3, r4};
  uint64_t out[5];
  uint64_t carry = 0;
  for (int i = 0; i < 5; ++i) {
    const uint64_t lo = in[i].lo + carry;
    const uint64_t hi = in[i].hi + (lo < carry ? 1u : 0u);
    out[i] = lo & MASK51;
    carry = (lo >> 51) | (hi << 13);
  }
  out[0] += 19 * carry;
  out[1] += out[0] >> 51;
  out[0] &= MASK51;
  h->v[0] = out[0];
  h->v[1] = out[1];
  h->v[2] = out[2];
  h->v[3] = out[3];
  h->v[4] = out[4];
}

inline void fe_sq(Fe* h, const Fe* f) noexcept { fe_mul(h, f, f); }

/* Brings limbs back below 2^51 (plus a stray bit) after additions. */
void fe_weak_reduce(Fe* f) noexcept {
  uint64_t carry = 0;
  for (int i = 0; i < 5; ++i) {
    const uint64_t t = f->v[i] + carry;
    f->v[i] = t & MASK51;
    carry = t >> 51;
  }
  f->v[0] += 19 * carry;
  f->v[1] += f->v[0] >> 51;
  f->v[0] &= MASK51;
}

inline void fe_add(Fe* h, const Fe* f, const Fe* g) noexcept {
  for (int i = 0; i < 5; ++i) {
    h->v[i] = f->v[i] + g->v[i];
  }
}

inline void fe_sub(Fe* h, const Fe* f, const Fe* g) noexcept {
  /* Adding the limbs of 2p keeps the subtraction free of borrows. */
  constexpr uint64_t P2[5] = {2 * (MASK51 - 18), 2 * MASK51, 2 * MASK51,
                              2 * MASK51, 2 * MASK51};
  for (int i = 0; i < 5; ++i) {
    h->v[i] = f->v[i] + P2[i] - g->v[i];
  }
}

void fe_mul121665(Fe* h, const Fe* f) noexcept {
  U128 s;
 s.lo = 0;
 s.hi = 0;
  for (int i = 0; i < 5; ++i) {
    acc(&s, mul_u64(f->v[i], 121665u));
    h->v[i] = s.lo & MASK51;
    s.lo = (s.lo >> 51) | (s.hi << 13);
 s.hi >>= 51;
  }
  h->v[0] += 19 * s.lo;
  h->v[1] += h->v[0] >> 51;
  h->v[0] &= MASK51;
}

/* out <- z^(p-2) = z^(2^255-21). */
void fe_invert(Fe* out, const Fe* z) noexcept {
  Fe t0, t1, t2, t3;
  fe_sq(&t0, z);
  fe_sq(&t1, &t0);
  fe_sq(&t1, &t1);
  fe_mul(&t1, z, &t1);
  fe_mul(&t0, &t0, &t1);
  fe_sq(&t2, &t0);
  fe_mul(&t1, &t1, &t2);
  fe_sq(&t2, &t1);
  for (int i = 1; i < 5; ++i) fe_sq(&t2, &t2);
  fe_mul(&t1, &t2, &t1);
  fe_sq(&t2, &t1);
  for (int i = 1; i < 10; ++i) fe_sq(&t2, &t2);
  fe_mul(&t2, &t2, &t1);
  fe_sq(&t3, &t2);
  for (int i = 1; i < 20; ++i) fe_sq(&t3, &t3);
  fe_mul(&t2, &t3, &t2);
  fe_sq(&t2, &t2);
  for (int i = 1; i < 10; ++i) fe_sq(&t2, &t2);
  fe_mul(&t1, &t2, &t1);
  fe_sq(&t2, &t1);
  for (int i = 1; i < 50; ++i) fe_sq(&t2, &t2);
  fe_mul(&t2, &t2, &t1);
  fe_sq(&t3, &t2);
  for (int i = 1; i < 100; ++i) fe_sq(&t3, &t3);
  fe_mul(&t2, &t3, &t2);
  fe_sq(&t2, &t2);
  for (int i = 1; i < 50; ++i) fe_sq(&t2, &t2);
  fe_mul(&t1, &t2, &t1);
  fe_sq(&t1, &t1);
  for (int i = 1; i < 5; ++i) fe_sq(&t1, &t1);
  fe_mul(out, &t1, &t0);
}

void fe_frombytes(Fe* h, const uint8_t s[32]) noexcept {
  /* The top bit of s[31] falls outside the mask of the last limb and is
   * therefore discarded, as RFC 7748 requires. */
  h->v[0] = load64le(s) & MASK51;
  h->v[1] = (load64le(s + 6) >> 3) & MASK51;
  h->v[2] = (load64le(s + 12) >> 6) & MASK51;
  h->v[3] = (load64le(s + 19) >> 1) & MASK51;
  h->v[4] = (load64le(s + 24) >> 12) & MASK51;
}

void fe_tobytes(uint8_t s[32], const Fe* f) noexcept {
  uint64_t r[5];
  uint64_t carry = 0;
  for (int i = 0; i < 5; ++i) {
    const uint64_t t = f->v[i] + carry;
    r[i] = t & MASK51;
    carry = t >> 51;
  }
  r[0] += 19 * carry;
  r[1] += r[0] >> 51;
  r[0] &= MASK51;

  /* r is a valid representative below 2^255; subtract p when needed by
   * adding 19 and watching for the carry out of bit 254. */
  uint64_t q[5];
  carry = 19;
  for (int i = 0; i < 5; ++i) {
    const uint64_t t = r[i] + carry;
    q[i] = t & MASK51;
    carry = t >> 51;
  }
  const uint64_t mask = 0ull - carry; /* all ones when r >= p */
  for (int i = 0; i < 5; ++i) {
    r[i] = (r[i] & ~mask) | (q[i] & mask);
  }

  const uint64_t t0 = r[0] | (r[1] << 51);
  const uint64_t t1 = (r[1] >> 13) | (r[2] << 38);
  const uint64_t t2 = (r[2] >> 26) | (r[3] << 25);
  const uint64_t t3 = (r[3] >> 39) | (r[4] << 12);
  store64le(s + 0, t0);
  store64le(s + 8, t1);
  store64le(s + 16, t2);
  store64le(s + 24, t3);
}

inline void fe_cswap(Fe* f, Fe* g, uint64_t mask) noexcept {
  for (int i = 0; i < 5; ++i) {
    const uint64_t x = (f->v[i] ^ g->v[i]) & mask;
    f->v[i] ^= x;
    g->v[i] ^= x;
  }
}

} // namespace

void x25519(uint8_t out[32], const uint8_t scalar[32],
            const uint8_t u[32]) noexcept {
  uint8_t e[32];
  std::memcpy(e, scalar, 32);
  e[0] &= 248;
  e[31] &= 127;
  e[31] |= 64;

  Fe x1, x2, z2, x3, z3;
  fe_frombytes(&x1, u);
  fe_1(&x2);
  fe_0(&z2);
  fe_copy(&x3, &x1);
  fe_1(&z3);

  uint64_t swap = 0;
  for (int pos = 254; pos >= 0; --pos) {
    const uint64_t b = (e[pos >> 3] >> (pos & 7)) & 1;
    swap ^= b;
    fe_cswap(&x2, &x3, 0ull - swap);
    fe_cswap(&z2, &z3, 0ull - swap);
    swap = b;

    Fe A, AA, B, BB, E, C, D, DA, CB, t;
    fe_add(&A, &x2, &z2);
    fe_sq(&AA, &A);
    fe_sub(&B, &x2, &z2);
    fe_sq(&BB, &B);
    fe_sub(&E, &AA, &BB);
    fe_add(&C, &x3, &z3);
    fe_sub(&D, &x3, &z3);
    fe_mul(&DA, &D, &A);
    fe_mul(&CB, &C, &B);
    fe_add(&t, &DA, &CB);
    fe_sq(&x3, &t);
    fe_sub(&t, &DA, &CB);
    fe_sq(&t, &t);
    fe_mul(&z3, &x1, &t);
    fe_mul(&x2, &AA, &BB);
    fe_weak_reduce(&E);
    fe_mul121665(&t, &E);
    fe_add(&t, &AA, &t);
    fe_mul(&z2, &E, &t);
  }
  fe_cswap(&x2, &x3, 0ull - swap);
  fe_cswap(&z2, &z3, 0ull - swap);

  fe_invert(&z2, &z2);
  fe_mul(&x2, &x2, &z2);
  fe_tobytes(out, &x2);
}

void x25519_base(uint8_t out[32], const uint8_t scalar[32]) noexcept {
  const uint8_t base[32] = {9};
  x25519(out, scalar, base);
}

} // namespace geodesic::ecc
