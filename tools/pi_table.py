#!/usr/bin/env python3
"""Generate the pinned hexadecimal digit table of pi.

The table is a provenance artifact only: no key, seed, salt, nonce or
digest in GEODESIC-PQ is derived from it (see docs/hodge.md). The default
output is 4 MiB of uppercase hex digits (one ASCII digit per byte, no
newline): the first 4 194 304 hexadecimal digits of pi after the point.

The value is computed with GMP/MPFR (gmpy2) at two different guard widths
and rejected if they disagree. Optionally the first K digits are compared
against an independent binary-splitting computation (mpmath).

Requires: pip install gmpy2  (and mpmath for --verify-prefix)
"""

import argparse
import hashlib
import sys

import gmpy2


def digits(n: int, guard_bits: int) -> str:
    """First n hex digits of the fractional part of pi, uppercase."""
    with gmpy2.context(precision=4 * n + guard_bits):
        frac = gmpy2.const_pi() - 3
        num, den = frac.as_integer_ratio()
    e = den.bit_length() - 1  # den == 2**e because frac is dyadic
    if den != gmpy2.mpz(1) << e:
        raise SystemExit('internal: non-dyadic value')
    if 4 * n >= e:
        z = num << (4 * n - e)
    else:
        z = num >> (e - 4 * n)
    if z >= gmpy2.mpz(1) << (4 * n):
        raise SystemExit('internal: digit extraction overflow')
    h = format(int(z), 'x').rjust(n, '0')
    if len(h) != n:
        raise SystemExit('internal: wrong digit count')
    return h.upper()


def verify_mpmath(table: str, k: int) -> None:
    from mpmath import mp, ldexp

    mp.prec = 4 * k + 256
    z = int(ldexp(mp.pi - 3, 4 * k))
    want = format(z, 'x').rjust(k, '0').upper()
    if table[:k] != want:
        for i in range(k):
            if table[i] != want[i]:
                break
        raise SystemExit(
            'mpmath mismatch at hex digit %d: %s vs %s'
            % (i + 1, table[i:i + 32], want[i:i + 32]))
    print('mpmath prefix: %d digits agree' % k)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--digits', type=int, default=4 * 1024 * 1024)
    ap.add_argument('--out', required=True)
    ap.add_argument('--verify-prefix', type=int, default=0,
                    help='compare this many leading digits with mpmath')
    args = ap.parse_args()
    if args.digits <= 0 or args.digits > 64 * 1024 * 1024:
        ap.error('--digits out of range')

    table = digits(args.digits, 256)
    if table != digits(args.digits, 8192):
        raise SystemExit('guard-width cross-check failed')
    print('guard widths: 256 and 8192 bits agree')

    if args.verify_prefix:
        verify_mpmath(table, min(args.verify_prefix, args.digits))

    data = table.encode('ascii')
    with open(args.out, 'wb') as f:
        f.write(data)
    print('wrote %s: %d bytes' % (args.out, len(data)))
    print('sha256  %s' % hashlib.sha256(data).hexdigest())
    print('sha3-256 %s' % hashlib.sha3_256(data).hexdigest())
    return 0


if __name__ == '__main__':
    sys.exit(main())