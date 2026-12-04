#include <intrin.h>

#include <stddef.h>

#include "params.h"
#include "ui.h"

/* assumes little-endian throughout. */

ui const ui_1 = {{1}};

void ui_set(ui *x, uint64_t y)
{
    x->c[0] = y;
    for (size_t i = 1; i < LIMBS; ++i)
        x->c[i] = 0;
}

bool ui_bit(ui const *x,  uint64_t k)
{
    return 1 & (x->c[k / 64] >> k % 64);
}


bool ui_add3(ui *x, ui const *y, ui const *z)
{
    uint64_t carry = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        const uint64_t t = y->c[i] + carry;
        const uint64_t c1 = (t < y->c[i]) ? 1 : 0;
        const uint64_t s = t + z->c[i];
        const uint64_t c2 = (s < t) ? 1 : 0;
        x->c[i] = s;
        carry = c1 | c2;
    }
    return carry != 0;
}

bool ui_sub3(ui *x, ui const *y, ui const *z)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        const uint64_t t = y->c[i] - borrow;
        const uint64_t b1 = (y->c[i] < borrow) ? 1 : 0;
        const uint64_t s = t - z->c[i];
        const uint64_t b2 = (t < z->c[i]) ? 1 : 0;
        x->c[i] = s;
        borrow = b1 | b2;
    }
    return borrow != 0;
}

void ui_mul3_64(ui *x, ui const *y, uint64_t z)
{
    uint64_t c = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        uint64_t hi;
        const uint64_t lo = _umul128(y->c[i], z, &hi);
        const uint64_t sl = lo + c;
        const uint64_t cy = (sl < lo) ? 1 : 0;
        x->c[i] = sl;
        c = hi + cy;
    }
}
