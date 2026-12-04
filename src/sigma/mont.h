/* Montgomery-curve x-only arithmetic and odd-degree isogenies. */
#ifndef GEODESIC_SIGMA_MONT_H
#define GEODESIC_SIGMA_MONT_H

#include <cstdint>

#include "sigma/fp.h"

namespace geodesic::sigma {

/* Projective x-coordinate (X:Z) of a point on a Montgomery curve; the
 * point at infinity is represented by (x:0). */
struct Proj {
  Fp x, z;
};

/* Q = 2*P on E_A: y^2 = x^3 + A*x^2 + x, with A = a.x/a.z. */
void xdbl(Proj* q, const Proj* a, const Proj* p) noexcept;

/* S = P + Q, given the difference P - Q as pq. */
void xadd(Proj* s, const Proj* p, const Proj* q, const Proj* pq) noexcept;

/* R = 2*P and S = P + Q in one pass; pq is P - Q. All aliasing allowed. */
void xdbladd(Proj* r, Proj* s, const Proj* p, const Proj* q, const Proj* pq,
             const Proj* a) noexcept;

/* out = [k]*P for a public scalar k given as little-endian 64-bit limbs. */
void xmul(Proj* out, const Proj* a, const Proj* p, const uint64_t k[kFpLimbs]) noexcept;

/* The unique ell-isogeny with kernel <k>, where k has order ell (odd, at
 * least 3). Updates the codomain coefficient a and evaluates the image of p.
 * All coordinates are projective: a.x/a.z is the codomain coefficient and
 * the codomain is not returned normalized (a.z becomes a.z*T3^4). */
void xisog(Proj* a, Proj* p, const Proj* k, uint64_t ell) noexcept;

} // namespace geodesic::sigma

#endif // GEODESIC_SIGMA_MONT_H
