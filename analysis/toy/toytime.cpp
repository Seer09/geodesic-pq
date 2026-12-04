#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "params.h"
#include "csidh.h"
#include "rng.h"

void action_raw(public_key *out, public_key const *in, private_key const *priv);

using vec_t = std::array<int8_t, NUM_PRIMES>;

static void pack(private_key *priv, vec_t const &v)
{
    std::memset(priv, 0, sizeof(*priv));
    for (size_t i = 0; i < NUM_PRIMES; ++i) {
        const uint8_t nib = (uint8_t) v[i] & 0x0f;
        const int shift = (i & 1) ? 0 : 4;
        priv->e[i / 2] = (int8_t) (priv->e[i / 2] | (int8_t) (nib << shift));
    }
}

int main(void)
{
    uint8_t b;
    vec_t v{};
    for (size_t i = 0; i < NUM_PRIMES; ++i) {
        randombytes(&b, 1);
        v[i] = (int8_t) ((int) (b % 11) - 5);
    }
    private_key priv;
    pack(&priv, v);
    public_key out;
    const int n = 200;
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < n; ++i)
        action_raw(&out, &base, &priv);
    const double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / n;
    std::printf("[toytime] %.2f us/action (%d actions)\n", us, n);
    return 0;
}
