/* toy CSIDH-512-scale analysis driver.
 *
 * 1. sanity checks for the group action on the toy curve set (p = 2222219,
 *    p+1 = 4*3*5*7*11*13*37, proper class number h = 2865);
 * 2. BFS over the Cayley graph of Cl(O) to measure the orbit size and
 *    check it against an independent class-number computation from
 *    primitive reduced binary quadratic forms;
 * 3. meet-in-the-middle private-key recovery (the CSIDH collision attack)
 *    for several BFS depths;
 * 4. exact distribution of the uniform exponent box on Cl(O) for several
 *    box radii (RQ2: distance of the CSIDH box from uniform). */

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <utility>
#include <vector>

#include "params.h"
#include "fp.h"
#include "csidh.h"
#include "rng.h"

using vec_t = std::array<int8_t, NUM_PRIMES>;
using key_t = std::array<uint64_t, LIMBS>;
using clock_t_ = std::chrono::steady_clock;

void action_raw(public_key *out, public_key const *in, private_key const *priv);

static double ms_since(clock_t_::time_point t0)
{
    return std::chrono::duration<double, std::milli>(clock_t_::now() - t0).count();
}

static long isqrt_long(long x)
{
    long r = 0;
    while ((r + 1) * (r + 1) <= x)
        ++r;
    return r;
}

static long gcd_long(long a, long b)
{
    while (b) {
        const long t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/* proper class number of discriminant D < 0: primitive reduced forms only */
static long class_number(long D)
{
    const long amax = isqrt_long((-D) / 3);
    long count = 0;
    for (long a = 1; a <= amax; ++a) {
        for (long b = -a; b <= a; ++b) {
            const long t = b * b - D;
            if (t % (4 * a))
                continue;
            const long c = t / (4 * a);
            if (c < a)
                continue;
            if (gcd_long(gcd_long(a, std::abs(b)), c) != 1)
                continue;
            if ((std::abs(b) == a || a == c) && b < 0)
                continue;
            ++count;
        }
    }
    return count;
}

static key_t key_of(public_key const &pk)
{
    key_t k;
    std::memcpy(k.data(), &pk.A, sizeof(k));
    return k;
}

static public_key pk_from(key_t const &k)
{
    public_key pk;
    std::memcpy(&pk.A, k.data(), sizeof(pk.A));
    return pk;
}

static void pack(private_key *priv, vec_t const &v)
{
    std::memset(priv, 0, sizeof(*priv));
    for (size_t i = 0; i < NUM_PRIMES; ++i) {
        const uint8_t nib = (uint8_t) v[i] & 0x0f;
        const int shift = (i & 1) ? 0 : 4;
        priv->e[i / 2] = (int8_t) (priv->e[i / 2] | (int8_t) (nib << shift));
    }
}

static void apply(public_key *out, public_key const &in, vec_t const &v)
{
    private_key priv;
    pack(&priv, v);
    action_raw(out, &in, &priv);
}

static uint8_t rnd_byte(void)
{
    uint8_t b;
    randombytes(&b, 1);
    return b;
}

static vec_t rnd_vec_box(void)
{
    vec_t v{};
    for (size_t i = 0; i < NUM_PRIMES; ++i)
        v[i] = (int8_t) ((int) (rnd_byte() % 11) - 5);
    return v;
}

static std::map<key_t, vec_t> bfs(public_key const &start, int depth)
{
    std::map<key_t, vec_t> seen;
    std::deque<std::pair<key_t, vec_t>> frontier;
    seen.emplace(key_of(start), vec_t{});
    frontier.emplace_back(key_of(start), vec_t{});
    for (int d = 0; d < depth && !frontier.empty(); ++d) {
        std::deque<std::pair<key_t, vec_t>> next;
        for (auto const &node : frontier) {
            const public_key cur = pk_from(node.first);
            for (size_t i = 0; i < NUM_PRIMES; ++i) {
                for (int s = -1; s <= 1; s += 2) {
                    vec_t step{};
                    step[i] = (int8_t) s;
                    public_key out;
                    apply(&out, cur, step);
                    const key_t k = key_of(out);
                    if (seen.count(k))
                        continue;
                    vec_t v = node.second;
                    v[i] = (int8_t) (v[i] + s);
                    seen.emplace(k, v);
                    next.emplace_back(k, v);
                }
            }
        }
        frontier.swap(next);
    }
    return seen;
}

static std::map<key_t, vec_t> full_orbit(public_key const &start, long long *actions, bool check_closed)
{
    std::map<key_t, vec_t> seen;
    std::deque<std::pair<key_t, vec_t>> frontier;
    seen.emplace(key_of(start), vec_t{});
    frontier.emplace_back(key_of(start), vec_t{});
    bool closed = true;
    while (!frontier.empty()) {
        std::deque<std::pair<key_t, vec_t>> next;
        for (auto const &node : frontier) {
            const public_key cur = pk_from(node.first);
            for (size_t i = 0; i < NUM_PRIMES; ++i) {
                for (int s = -1; s <= 1; s += 2) {
                    vec_t step{};
                    step[i] = (int8_t) s;
                    public_key out;
                    apply(&out, cur, step);
                    ++*actions;
                    const key_t k = key_of(out);
                    if (seen.count(k))
                        continue;
                    vec_t v = node.second;
                    v[i] = (int8_t) (v[i] + s);
                    seen.emplace(k, v);
                    next.emplace_back(k, v);
                }
            }
        }
        frontier.swap(next);
    }
    if (check_closed) {
        for (auto const &node : seen) {
            const public_key cur = pk_from(node.first);
            for (size_t i = 0; i < NUM_PRIMES && closed; ++i) {
                for (int s = -1; s <= 1 && closed; s += 2) {
                    vec_t step{};
                    step[i] = (int8_t) s;
                    public_key out;
                    apply(&out, cur, step);
                    closed &= seen.count(key_of(out)) != 0;
                }
            }
        }
    }
    return seen;
}

static bool euclidean_equal(public_key const &a, public_key const &b)
{
    return std::memcmp(&a.A, &b.A, sizeof(a.A)) == 0;
}

int main(int argc, char **argv)
{
    (void) argc;
    (void) argv;

    const long h_class = class_number(-4L * 2222219L);
    std::printf("[toy] p=2222219 h_class=%ld\n", h_class);

    bool ok = true;

    /* --- action sanity --- */
    {
        vec_t zero{};
        public_key out;
        apply(&out, base, zero);
        const bool id = euclidean_equal(out, base);
        ok &= id;
        std::printf("[toy] action identity=%d\n", (int) id);

        const vec_t e = rnd_vec_box();
        const vec_t f = rnd_vec_box();
        public_key a1, a2, a3, a4;
        apply(&a1, base, e);
        apply(&a2, a1, f);
        apply(&a3, base, f);
        apply(&a4, a3, e);
        const bool comm = euclidean_equal(a2, a4);
        ok &= comm;
        std::printf("[toy] action commutative=%d\n", (int) comm);

        vec_t neg{};
        for (size_t i = 0; i < NUM_PRIMES; ++i)
            neg[i] = (int8_t) -e[i];
        public_key back;
        apply(&back, a1, neg);
        const bool inv = euclidean_equal(back, base);
        ok &= inv;
        std::printf("[toy] action inverse=%d\n", (int) inv);

        /* csidh() with validation on the supersingular base curve. */
        private_key priv;
        pack(&priv, e);
        public_key vout;
        const bool valid = csidh(&vout, &base, &priv);
        const bool same = euclidean_equal(vout, a1);
        ok &= valid && same;
        std::printf("[toy] csidh(valid)=%d match=%d\n", (int) valid, (int) same);

        /* invalid curves must be rejected. */
        public_key bad;
        bad.A = fp_1; /* A = 1: nonsingular, ordinary */
        const bool r1 = csidh(&vout, &bad, &priv);
        public_key bad2;
        fp_set(&bad2.A, 2);
        const bool r2 = csidh(&vout, &bad2, &priv);
        public_key bad3;
        for (size_t i = 0; i < LIMBS; ++i)
            bad3.A.c[i] = p.c[i];
        const bool r3 = csidh(&vout, &bad3, &priv);
        std::printf("[toy] validate A=1:%d A=2:%d A=p:%d\n", (int) r1, (int) r2, (int) r3);
        ok &= !r1 && !r2 && !r3;
    }

    /* --- orbit size vs class number --- */
    std::map<key_t, vec_t> orbit;
    {
        const auto t0 = clock_t_::now();
        long long actions = 0;
        orbit = full_orbit(base, &actions, true);
        const double ms = ms_since(t0);
        std::printf("[toy] orbit size=%zu h_class=%ld match=%d actions=%lld %.1fms\n",
                    orbit.size(), h_class, (int) ((long) orbit.size() == h_class), actions, ms);
        ok &= (long) orbit.size() == h_class;
    }

    /* --- meet-in-the-middle key recovery --- */
    for (int depth = 1; depth <= 3; ++depth) {
        const int trials = (depth == 3) ? 3 : 20;
        int wins = 0;
        long long actions = 0;
        const auto t0 = clock_t_::now();
        for (int t = 0; t < trials; ++t) {
            const vec_t secret = rnd_vec_box();
            public_key target;
            apply(&target, base, secret);
            const auto F = bfs(base, depth);
            const auto B = bfs(target, depth);
            actions += (long long) (F.size() + B.size()) * (long long) NUM_PRIMES * 2;
            bool win = false;
            for (auto const &fnode : F) {
                auto it = B.find(fnode.first);
                if (it == B.end())
                    continue;
                vec_t rec{};
                for (size_t i = 0; i < NUM_PRIMES; ++i)
                    rec[i] = (int8_t) (fnode.second[i] - it->second[i]);
                public_key chk;
                apply(&chk, base, rec);
                if (euclidean_equal(chk, target)) {
                    win = true;
                    break;
                }
            }
            if (win)
                ++wins;
        }
        std::printf("[toy] mitm depth=%d trials=%d wins=%d approx_actions=%lld %.1fms\n",
                    depth, trials, wins, actions, ms_since(t0));
        if (depth == 3)
            ok &= wins == trials;
    }

    /* --- exact distribution of the exponent box on Cl(O) --- */
    {
        const double h = (double) orbit.size();
        for (int radius : { 1, 2, 5 }) {
            const long long base_b = 2 * radius + 1;
            long long total = 1;
            for (int i = 0; i < NUM_PRIMES; ++i)
                total *= base_b;
            std::map<key_t, int> counts;
            const auto t0 = clock_t_::now();
            for (long long idx = 0; idx < total; ++idx) {
                long long r = idx;
                vec_t v{};
                for (size_t i = 0; i < NUM_PRIMES; ++i) {
                    v[i] = (int8_t) ((int) (r % base_b) - radius);
                    r /= base_b;
                }
                public_key out;
                apply(&out, base, v);
                ++counts[key_of(out)];
            }
            long long collisions = 0;
            double delta = 0.0;
            long long seen = 0;
            for (auto const &c : counts)
                seen += c.second;
            for (auto const &node : orbit) {
                const auto it = counts.find(node.first);
                const long long n = (it == counts.end()) ? 0 : it->second;
                delta += std::abs((double) n / (double) total - 1.0 / h);
            }
            for (auto const &c : counts)
                collisions += (long long) c.second * (c.second - 1) / 2;
            delta *= 0.5;
            const double uniform_coll = (double) total * (double) (total - 1) / (2.0 * h);
            std::printf("[toy] box r=%d size=%lld distinct=%zu delta=%.6f coll=%lld uniform_coll=%.1f %.1fms\n",
                        radius, total, counts.size(), delta, collisions, uniform_coll, ms_since(t0));
            ok &= seen == total;
        }
    }

    std::printf("[toy] ok=%d\n", (int) ok);
    return ok ? 0 : 1;
}
