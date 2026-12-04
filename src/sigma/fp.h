/* Sigma layer: arithmetic in F_p for the CSIDH-512 parameter set
 * p = 4 * prod(primes) - 1, 511 bits, p = 3 (mod 4).
 *
 * Elements are kept in Montgomery form with R = 2^512, i.e. a value a is
 * stored as a*R mod p. Multiplication is schoolbook plus Montgomery
 * reduction on 8 x 64-bit limbs; everything is limb-uniform and
 * branch-free except for arithmetic on public constants. */
#ifndef GEODESIC_SIGMA_FP_H
#define GEODESIC_SIGMA_FP_H

#include <cstddef>
#include <cstdint>

namespace geodesic::sigma {

inline constexpr std::size_t kFpLimbs = 8;
inline constexpr std::size_t kFpBytes = 64;

struct Fp {
  uint64_t v[kFpLimbs];
};

/* ----------------------------------------------------------------
 * Constants (little-endian limbs)
 * ---------------------------------------------------------------- */

/* p, as a plain integer. */
extern const Fp kP;
/* R mod p: the Montgomery representation of 1. */
extern const Fp kOne;
/* R^2 mod p, used to convert plain integers into Montgomery form. */
extern const Fp kR2;
/* -p^{-1} mod 2^64. */
extern const uint64_t kInv;
/* p - 2, as plain limbs (Fermat inversion exponent). */
extern const Fp kPMinus2;

/* ----------------------------------------------------------------
 * Basic operations; all arguments may alias.
 * ---------------------------------------------------------------- */

void fp_zero(Fp* out) noexcept;
void fp_one(Fp* out) noexcept;
void fp_set_u64(Fp* out, uint64_t x) noexcept;

/* Interprets b as a little-endian 512-bit plain integer below p and
 * stores the Montgomery form. Returns false when b >= p. */
bool fp_from_bytes(Fp* out, const uint8_t b[kFpBytes]) noexcept;

/* Writes the canonical plain integer in little-endian order. */
void fp_to_bytes(uint8_t b[kFpBytes], const Fp* in) noexcept;

void fp_add(Fp* out, const Fp* a, const Fp* b) noexcept;
void fp_sub(Fp* out, const Fp* a, const Fp* b) noexcept;
void fp_neg(Fp* out, const Fp* a) noexcept;
void fp_mul(Fp* out, const Fp* a, const Fp* b) noexcept;
void fp_sq(Fp* out, const Fp* a) noexcept;

/* Fermat inversion, a^(p-2); maps 0 to 0. */
void fp_inv(Fp* out, const Fp* a) noexcept;

/* Euler criterion: true iff a is a nonzero quadratic residue. */
bool fp_issquare(const Fp* a) noexcept;

bool fp_is_zero(const Fp* a) noexcept;
bool fp_eq(const Fp* a, const Fp* b) noexcept;

/* Exchanges *a and *b when bit is 1, leaves them when bit is 0. */
void fp_cswap(Fp* a, Fp* b, uint64_t bit) noexcept;

/* Uniform element of F_p; returns false if the platform RNG fails. */
bool fp_random(Fp* out) noexcept;

} // namespace geodesic::sigma

#endif // GEODESIC_SIGMA_FP_H
