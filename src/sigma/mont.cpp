#include "sigma/mont.h"

#include <cstddef>

namespace geodesic::sigma {

namespace {

constexpr std::size_t N = kFpLimbs;

inline uint64_t bit_at(const uint64_t k[N], int bit) noexcept {
  return (k[(std::size_t)bit >> 6] >> ((unsigned)bit & 63)) & 1;
}

} // namespace

void xdbl(Proj* q, const Proj* a, const Proj* p) noexcept {
  Fp t0, t1, t2;
  fp_add(&t0, &p->x, &p->z);
  fp_sq(&t0, &t0); /* (X+Z)^2 */
  fp_sub(&t1, &p->x, &p->z);
  fp_sq(&t1, &t1); /* (X-Z)^2 */
  fp_sub(&t2, &t0, &t1); /* 4XZ */
  fp_add(&t1, &t1, &t1);
  fp_add(&t1, &t1, &t1);
  fp_mul(&t1, &t1, &a->z); /* 4(X-Z)^2 Az */
  fp_mul(&q->x, &t0, &t1);
  fp_add(&t0, &a->z, &a->z);
  fp_add(&t0, &t0, &a->x); /* 2Az + Ax */
  fp_mul(&t0, &t0, &t2);
  fp_add(&t0, &t0, &t1);
  fp_mul(&q->z, &t0, &t2);
}

void xadd(Proj* s, const Proj* p, const Proj* q, const Proj* pq) noexcept {
  Fp a, b, c, d;
  fp_add(&a, &p->x, &p->z);
  fp_sub(&b, &p->x, &p->z);
  fp_add(&c, &q->x, &q->z);
  fp_sub(&d, &q->x, &q->z);
  fp_mul(&a, &a, &d);
  fp_mul(&b, &b, &c);
  fp_add(&c, &a, &b);
  fp_sq(&c, &c);
  fp_sub(&d, &a, &b);
  fp_sq(&d, &d);
  fp_mul(&s->x, &pq->z, &c);
  fp_mul(&s->z, &pq->x, &d);
}

void xdbladd(Proj* r, Proj* s, const Proj* p, const Proj* q, const Proj* pq,
             const Proj* a) noexcept {
  Fp a0, b0, c0, d0;
  fp_add(&a0, &q->x, &q->z);
  fp_sub(&b0, &q->x, &q->z);
  fp_add(&c0, &p->x, &p->z);
  fp_sub(&d0, &p->x, &p->z);
  fp_sq(&r->x, &c0);
  fp_sq(&s->x, &d0);
  fp_mul(&c0, &c0, &b0);
  fp_mul(&d0, &d0, &a0);
  fp_sub(&b0, &r->x, &s->x);
  fp_add(&a0, &a->z, &a->z);
  fp_mul(&r->z, &a0, &s->x);
  fp_add(&s->x, &a->x, &a0);
  fp_add(&r->z, &r->z, &r->z);
  fp_mul(&r->x, &r->x, &r->z);
  fp_mul(&s->x, &s->x, &b0);
  fp_sub(&s->z, &c0, &d0);
  fp_add(&r->z, &r->z, &s->x);
  fp_add(&s->x, &c0, &d0);
  fp_mul(&r->z, &r->z, &b0);
  fp_sq(&d0, &s->z);
  fp_sq(&b0, &s->x);
  fp_mul(&s->x, &pq->z, &b0);
  fp_mul(&s->z, &pq->x, &d0);
}

void xmul(Proj* out, const Proj* a, const Proj* p, const uint64_t k[N]) noexcept {
  Proj r = *p;
  const Proj pcopy = *p;
  fp_one(&out->x);
  fp_zero(&out->z);

  int i = (int)(64 * N) - 1;
  while (i > 0 && bit_at(k, i) == 0) --i;

  for (;;) {
    const uint64_t b = bit_at(k, i);
    fp_cswap(&out->x, &r.x, b);
    fp_cswap(&out->z, &r.z, b);
    xdbladd(out, &r, out, &r, &pcopy, a);
    fp_cswap(&out->x, &r.x, b);
    fp_cswap(&out->z, &r.z, b);
    if (i == 0) break;
    --i;
  }
}

void xisog(Proj* a, Proj* p, const Proj* ker, uint64_t ell) noexcept {
  Fp t0, t1, t2, t3, u, v;
  t0 = ker->z;
  t1 = ker->x;
  t2 = ker->x;
  t3 = ker->z;

  Proj q;
  fp_mul(&q.x, &p->x, &ker->x);
  fp_mul(&u, &p->z, &ker->z);
  fp_sub(&q.x, &q.x, &u);
  fp_mul(&q.z, &p->x, &ker->z);
  fp_mul(&u, &p->z, &ker->x);
  fp_sub(&q.z, &q.z, &u);

  Proj m[3];
  m[0] = *ker;
  xdbl(&m[1], a, ker);

  const uint64_t half = ell / 2;
  for (uint64_t i = 1; i < half; ++i) {
    const std::size_t cur = (std::size_t)(i % 3);
    if (i >= 2)
      xadd(&m[cur], &m[(std::size_t)((i - 1) % 3)], ker,
           &m[(std::size_t)((i - 2) % 3)]);

    fp_mul(&u, &m[cur].x, &t0);
    fp_mul(&v, &m[cur].z, &t1);
    fp_add(&t0, &u, &v);
    fp_mul(&t1, &t1, &m[cur].x);

    fp_mul(&u, &m[cur].z, &t2);
    fp_mul(&v, &m[cur].x, &t3);
    fp_add(&t2, &u, &v);
    fp_mul(&t3, &t3, &m[cur].z);

    fp_mul(&u, &p->x, &m[cur].x);
    fp_mul(&v, &p->z, &m[cur].z);
    fp_sub(&u, &u, &v);
    fp_mul(&q.x, &q.x, &u);

    fp_mul(&u, &p->x, &m[cur].z);
    fp_mul(&v, &p->z, &m[cur].x);
    fp_sub(&u, &u, &v);
    fp_mul(&q.z, &q.z, &u);
  }

  fp_mul(&t0, &t0, &t1);
  fp_add(&t0, &t0, &t0);
  fp_sq(&t1, &t1);
  fp_mul(&t2, &t2, &t3);
  fp_add(&t2, &t2, &t2);
  fp_sq(&t3, &t3);

  /* Ax := T1*T3*Ax - 3*Az*(T1*T2 - T0*T3) */
  fp_mul(&u, &t1, &t2);
  fp_mul(&v, &t0, &t3);
  fp_sub(&u, &u, &v);
  fp_mul(&u, &u, &a->z);
  fp_add(&v, &u, &u);
  fp_add(&u, &v, &u); /* 3*Az*(...) */
  fp_mul(&v, &t1, &t3);
  fp_mul(&v, &v, &a->x);
  fp_sub(&a->x, &v, &u);

  /* Az := Az * T3^2 */
  fp_sq(&t3, &t3);
  fp_mul(&a->z, &a->z, &t3);

  /* X := X * Xim^2, Z := Z * Zim^2 */
  fp_sq(&q.x, &q.x);
  fp_sq(&q.z, &q.z);
  fp_mul(&p->x, &p->x, &q.x);
  fp_mul(&p->z, &p->z, &q.z);
}

} // namespace geodesic::sigma
