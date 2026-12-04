#include "sigma/action.h"

#include "core/ct.h"
#include "sigma/mont.h"

#include <cstring>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

namespace geodesic::sigma {

const uint64_t kPrimes[kNumPrimes] = {
    3,     5,     7,     11,    13,    17,    19,    23,    29,    31,
    37,    41,    43,    47,    53,    59,    61,    67,    71,    73,
    79,    83,    89,    97,    101,   103,   107,   109,   113,   127,
    131,   137,   139,   149,   151,   157,   163,   167,   173,   179,
    181,   191,   193,   197,   199,   211,   223,   227,   229,   233,
    239,   241,   251,   257,   263,   269,   271,   277,   281,   283,
    293,   307,   311,   313,   317,   331,   337,   347,   349,   353,
    359,   367,   373,   587};

namespace {

constexpr std::size_t N = kFpLimbs;

/* Plain (non-Montgomery) 512-bit helpers for the validator's order
 * arithmetic. Values stay below p, so no wide reduction is needed. */
using Ui = Fp;

void ui_set(Ui* x, uint64_t y) noexcept {
  for (std::size_t i = 0; i < N; ++i) x->v[i] = 0;
  x->v[0] = y;
}

bool ui_lt(const Ui* a, const Ui* b) noexcept {
  for (std::size_t i = N - 1; i < N; --i) {
    if (a->v[i] != b->v[i]) return a->v[i] < b->v[i];
  }
  return false;
}

void ui_sub(Ui* d, const Ui* a, const Ui* b) noexcept {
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
  for (std::size_t i = 0; i < N; ++i) d->v[i] = r[i];
}

void ui_mul_small(Ui* x, const Ui* y, uint64_t z) noexcept {
  uint64_t r[N];
  uint64_t carry = 0;
  for (std::size_t i = 0; i < N; ++i) {
#if defined(_MSC_VER) && defined(_M_X64)
    uint64_t hi;
    const uint64_t lo = _umul128(y->v[i], z, &hi);
#elif defined(__SIZEOF_INT128__)
    const unsigned __int128 p = (unsigned __int128)y->v[i] * z;
    const uint64_t lo = (uint64_t)p, hi = (uint64_t)(p >> 64);
#else
    const uint64_t a0 = y->v[i] & 0xffffffffu, a1 = y->v[i] >> 32;
    const uint64_t b0 = z & 0xffffffffu, b1 = z >> 32;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
    const uint64_t lo = (p00 & 0xffffffffu) | (mid << 32);
    const uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
#endif
    const uint64_t s = lo + carry;
    const uint64_t c = (s < lo) ? 1 : 0;
    r[i] = s;
    carry = hi + c;
  }
  for (std::size_t i = 0; i < N; ++i) x->v[i] = r[i];
}

const Ui kFourSqrtP = {{
    0x17895e71e1a20b3fULL, 0x38d0cd95f8636a56ULL, 0x142b9541e59682cdULL,
    0x856f1399d91d6592ULL, 0x0000000000000002ULL, 0x0000000000000000ULL,
    0x0000000000000000ULL, 0x0000000000000000ULL}};

/* x^3 + A*x^2 + x, in Montgomery form. */
void montgomery_rhs(Fp* rhs, const Fp* a, const Fp* x) noexcept {
  Fp tmp;
  *rhs = *x;
  fp_sq(rhs, rhs);
  fp_mul(&tmp, a, x);
  fp_add(rhs, rhs, &tmp);
  fp_add(rhs, rhs, &kOne);
  fp_mul(rhs, rhs, x);
}

bool validate_rec(Proj* p, const Proj* a, std::size_t lower, std::size_t upper,
                  Ui* order, bool* is_supersingular) noexcept {
  if (upper - lower == 1) {
    /* p is [(p+1) / primes[lower]] times the original point; only a
     * nonzero multiple carries information. */
    if (!fp_is_zero(&p->z)) {
      Ui tmp;
      ui_set(&tmp, kPrimes[lower]);
      xmul(p, a, p, tmp.v);
      if (!fp_is_zero(&p->z)) {
        /* order does not divide p+1 */
        *is_supersingular = false;
        return true;
      }
      ui_mul_small(order, order, kPrimes[lower]);
      if (ui_lt(&kFourSqrtP, order)) {
        /* order > 4 sqrt(p): the curve order must be p+1 */
        *is_supersingular = true;
        return true;
      }
    }
    return false; /* inconclusive */
  }

  const std::size_t mid = lower + (upper - lower + 1) / 2;

  Ui cl, cu;
  ui_set(&cl, 1);
  ui_set(&cu, 1);
  for (std::size_t i = lower; i < mid; ++i) ui_mul_small(&cu, &cu, kPrimes[i]);
  for (std::size_t i = mid; i < upper; ++i) ui_mul_small(&cl, &cl, kPrimes[i]);

  Proj q;
  xmul(&q, a, p, cu.v);
  xmul(p, a, p, cl.v);

  /* bigger primes first: they are more likely to settle the question */
  return validate_rec(&q, a, mid, upper, order, is_supersingular) ||
         validate_rec(p, a, lower, mid, order, is_supersingular);
}

} // namespace

void exponent_zero(Exponent* e) noexcept {
  for (std::size_t i = 0; i < kNumPrimes; ++i) e->digits[i] = 0;
}

void exponent_from_packed(Exponent* e, const uint8_t packed[kNumPrimes / 2]) noexcept {
  /* Canonical packing: digit i is the high nibble for even i and the low
   * nibble for odd i, sign-extended from four bits. This is the
* convention under which the reference sample keys reproduce their
* public keys (the reference's packer writes the other nibble, so its
* packed bytes and its decoder disagree; we follow its decoder). */
  for (std::size_t i = 0; i < kNumPrimes; ++i) {
    const int shift = (int)(i & 1u) * 4;
    const int8_t byte = (int8_t)((uint8_t)(packed[i / 2] << shift));
    e->digits[i] = (int8_t)(byte >> 4);
  }
}

void exponent_to_packed(uint8_t packed[kNumPrimes / 2], const Exponent* e) noexcept {
for (std::size_t i = 0; i < kNumPrimes / 2; ++i) packed[i] = 0;
for (std::size_t i = 0; i < kNumPrimes; ++i) {
const uint8_t nibble = static_cast<uint8_t>(e->digits[i]) & 0x0Fu;
const int shift = (int)(1u - (i & 1u)) * 4;
packed[i / 2] = static_cast<uint8_t>(packed[i / 2] | (nibble << shift));
}
}

bool validate_bytes(const uint8_t in[kFpBytes]) noexcept {
  Fp a;
  if (!fp_from_bytes(&a, in)) return false; /* A >= p */

  Fp two, mtwo;
  fp_set_u64(&two, 2);
  fp_neg(&mtwo, &two);
  if (fp_eq(&a, &two) || fp_eq(&a, &mtwo)) return false; /* singular */

  const Proj A = {a, kOne};

  for (;;) {
    Proj p;
    if (!fp_random(&p.x)) return false;
    p.z = kOne;

    /* remove the maximal 2-power in p+1 */
    xdbl(&p, &A, &p);
    xdbl(&p, &A, &p);

    Ui order;
    ui_set(&order, 1);
    bool is_supersingular = false;
    if (validate_rec(&p, &A, 0, kNumPrimes, &order, &is_supersingular))
      return is_supersingular;
    /* p did not have a big enough order to decide; sample another. */
  }
}

void action(Fp* out, const Fp* in, const Exponent* e) noexcept {
  Ui k[2];
  ui_set(&k[0], 4); /* maximal 2-power in p+1 */
  ui_set(&k[1], 4);

  uint8_t ee[2][kNumPrimes];
  for (std::size_t i = 0; i < kNumPrimes; ++i) {
    const int8_t t = e->digits[i];
    if (t > 0) {
      ee[0][i] = (uint8_t)t;
      ee[1][i] = 0;
      ui_mul_small(&k[1], &k[1], kPrimes[i]);
    } else if (t < 0) {
      ee[1][i] = (uint8_t)(-t);
      ee[0][i] = 0;
      ui_mul_small(&k[0], &k[0], kPrimes[i]);
    } else {
      ee[0][i] = 0;
      ee[1][i] = 0;
      ui_mul_small(&k[0], &k[0], kPrimes[i]);
      ui_mul_small(&k[1], &k[1], kPrimes[i]);
    }
  }

  Proj A = {*in, kOne};
  bool done[2] = {false, false};

  do {
    Proj p;
    if (!fp_random(&p.x)) return; /* RNG failure: leave the input unchanged */
    p.z = kOne;

    Fp rhs;
    montgomery_rhs(&rhs, &A.x, &p.x);
    const bool sign = !fp_issquare(&rhs);

    if (done[sign]) continue;

    xmul(&p, &A, &p, k[sign].v);
    done[sign] = true;

    for (std::size_t i = kNumPrimes - 1; i < kNumPrimes; --i) {
      if (ee[sign][i]) {
        Ui cof;
        ui_set(&cof, 1);
        for (std::size_t j = 0; j < i; ++j)
          if (ee[sign][j]) ui_mul_small(&cof, &cof, kPrimes[j]);

        Proj K;
        xmul(&K, &A, &p, cof.v);

        if (!fp_is_zero(&K.z)) {
          xisog(&A, &p, &K, kPrimes[i]);
          if (!--ee[sign][i]) ui_mul_small(&k[sign], &k[sign], kPrimes[i]);
        }
      }
      done[sign] = done[sign] && !ee[sign][i];
    }

    fp_inv(&A.z, &A.z);
    fp_mul(&A.x, &A.x, &A.z);
    A.z = kOne;
  } while (!(done[0] && done[1]));

  *out = A.x;
}

} // namespace geodesic::sigma