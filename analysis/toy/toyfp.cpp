/* Toy CSIDH field adapter: p = 2222219 (p+1 = 4*3*5*7*11*13*37).
 * Plain (non-Montgomery) representation: limb 0 holds the residue, all
 * higher limbs are zero.  Only used for offline analysis, never for
 * real keys. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "params.h"
#include "ui.h"
#include "fp.h"
#include "rng.h"

#define TOY_P 2222219ULL

extern const uint64_t pbits = 21;
extern const ui p = {{2222219ULL, 0, 0, 0, 0, 0, 0, 0}};
extern const fp fp_0 = {{0, 0, 0, 0, 0, 0, 0, 0}};
extern const fp fp_1 = {{1, 0, 0, 0, 0, 0, 0, 0}};
extern const ui four_sqrt_p = {{5960ULL, 0, 0, 0, 0, 0, 0, 0}};

static uint64_t xs_state[2] = {
    0x9e3779b97f4a7c15ULL, 0xbf58476d1ce4e5b9ULL
};

static uint64_t xs_next(void)
{
    uint64_t x = xs_state[0];
    const uint64_t y = xs_state[1];
    xs_state[0] = y;
    x ^= x << 23;
    xs_state[1] = x ^ y ^ (x >> 17) ^ (y >> 26);
    return xs_state[1] + y;
}

void randombytes(void *x, size_t l)
{
    uint8_t *b = (uint8_t *) x;
    size_t i = 0;
    while (i < l) {
        const uint64_t w = xs_next();
        for (size_t k = 0; k < 8 && i < l; ++k, ++i)
            b[i] = (uint8_t) (w >> (8 * k));
    }
}

static uint64_t mod_add(uint64_t a, uint64_t b)
{
    const uint64_t s = a + b;
    return (s >= TOY_P) ? s - TOY_P : s;
}

static uint64_t mod_sub(uint64_t a, uint64_t b)
{
    return (a >= b) ? a - b : a + TOY_P - b;
}

static uint64_t mod_mul(uint64_t a, uint64_t b) { return (a * b) % TOY_P; }

static uint64_t mod_pow(uint64_t a, uint64_t e)
{
    uint64_t r = 1;
    while (e) {
        if (e & 1)
            r = mod_mul(r, a);
        a = mod_mul(a, a);
        e >>= 1;
    }
    return r;
}

static void setv(fp *x, uint64_t v)
{
    x->c[0] = v % TOY_P;
    for (size_t i = 1; i < LIMBS; ++i)
        x->c[i] = 0;
}

static uint64_t getv(const fp *x) { return x->c[0]; }

static uint64_t ui_mod_p(const ui *y)
{
    uint64_t r = 0;
    for (size_t i = LIMBS; i-- > 0;) {
        const uint64_t w = y->c[i];
        for (int k = 3; k >= 0; --k)
            r = ((r << 16) | ((w >> (16 * k)) & 0xffff)) % TOY_P;
    }
    return r;
}

void fp_set(fp *x, uint64_t y) { setv(x, y); }

void fp_cswap(fp *x, fp *y, bool c)
{
    const uint64_t mask = 0 - (uint64_t) (c ? 1 : 0);
    for (size_t i = 0; i < LIMBS; ++i) {
        const uint64_t t = mask & (x->c[i] ^ y->c[i]);
        x->c[i] ^= t;
        y->c[i] ^= t;
    }
}

void fp_enc(fp *x, ui const *y) { setv(x, ui_mod_p(y)); }

void fp_dec(ui *x, fp const *y)
{
    for (size_t i = 0; i < LIMBS; ++i)
        x->c[i] = 0;
    x->c[0] = getv(y);
}

void fp_add3(fp *x, fp const *y, fp const *z) { setv(x, mod_add(getv(y), getv(z))); }
void fp_add2(fp *x, fp const *y) { fp_add3(x, x, y); }
void fp_sub3(fp *x, fp const *y, fp const *z) { setv(x, mod_sub(getv(y), getv(z))); }
void fp_sub2(fp *x, fp const *y) { fp_sub3(x, x, y); }
void fp_mul3(fp *x, fp const *y, fp const *z) { setv(x, mod_mul(getv(y), getv(z))); }
void fp_mul2(fp *x, fp const *y) { fp_mul3(x, x, y); }
void fp_sq2(fp *x, fp const *y) { setv(x, mod_mul(getv(y), getv(y))); }
void fp_sq1(fp *x) { fp_sq2(x, x); }

void fp_inv(fp *x) { setv(x, mod_pow(getv(x), TOY_P - 2)); }

bool fp_issquare(fp *x) { return mod_pow(getv(x), (TOY_P - 1) / 2) == 1; }

void fp_random(fp *x) { setv(x, xs_next() % TOY_P); }
