/* GEODESIC-PQ benchmarking harness.
 *
 * Measures every primitive in the default stack plus the Sigma LAB layer.
 * Numbers are single-threaded and unnormalised; they exist to make the
 * performance claims in docs/parameters.md reproducible. Build with the
 * Release preset for meaningful numbers (Debug is ~10x slower). */
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "core/random.h"
#include "dem/aead.h"
#include "dem/container.h"
#include "dem/keyfile.h"
#include "ecc/curve25519.h"
#include "kem/hybrid.h"
#include "kem/mlkem.h"
#include "sigma/action.h"
#include "sigma/fp.h"
#include "sigma/kem.h"

using namespace geodesic;
using clk = std::chrono::steady_clock;

namespace {

template <typename F>
void bench(const char* name, int iters, F&& f)
{
    f(); /* warm-up outside the timed section */
    const auto t0 = clk::now();
    for (int i = 0; i < iters; ++i)
        f();
    const double ms =
        std::chrono::duration<double, std::milli>(clk::now() - t0).count() /
        iters;
    std::printf("%-34s %10.3f ms/op %10.1f ops/s\n", name, ms, 1000.0 / ms);
}

} // namespace

int main(void)
{
    uint8_t seed[32] = {0};
    if (!core::random_bytes(seed, sizeof seed))
        return 1;

    std::printf("[bench] GEODESIC-PQ primitives (single thread)\n");

    std::array<uint8_t, kem::MLKEM768_EK_BYTES> ek;
    std::array<uint8_t, kem::MLKEM768_DK_BYTES> dk;
    std::array<uint8_t, kem::MLKEM768_CT_BYTES> kct;
    std::array<uint8_t, 32> kss1, kss2;
    bench("mlkem768 keypair", 200, [&] {
        if (!kem::mlkem768_keypair(ek.data(), dk.data())) std::exit(1);
    });
    if (!kem::mlkem768_keypair(ek.data(), dk.data()))
        return 1;
    bench("mlkem768 encaps", 200, [&] {
        if (!kem::mlkem768_encaps(kct.data(), kss1.data(), ek.data())) std::exit(1);
    });
    if (!kem::mlkem768_encaps(kct.data(), kss1.data(), ek.data()))
        return 1;
    bench("mlkem768 decaps", 200, [&] {
        (void) kem::mlkem768_decaps(kss2.data(), kct.data(), dk.data());
    });

    std::array<uint8_t, 32> xp, xq;
    ecc::x25519_base(xp.data(), seed);
    bench("x25519 base", 2000, [&] { ecc::x25519_base(xp.data(), seed); });
    bench("x25519", 2000, [&] { ecc::x25519(xq.data(), seed, xp.data()); });

    std::array<uint8_t, kem::HYBRID_PK_BYTES> pk;
    std::array<uint8_t, kem::HYBRID_SK_BYTES> sk;
    std::array<uint8_t, kem::HYBRID_CT_BYTES> ct;
    std::array<uint8_t, 32> ss1, ss2;
    bench("hybrid keypair", 200, [&] {
        if (!kem::hybrid_keypair(pk.data(), sk.data())) std::exit(1);
    });
    if (!kem::hybrid_keypair(pk.data(), sk.data()))
        return 1;
    bench("hybrid encaps", 200, [&] {
        if (!kem::hybrid_encaps(ct.data(), ss1.data(), pk.data())) std::exit(1);
    });
    if (!kem::hybrid_encaps(ct.data(), ss1.data(), pk.data()))
        return 1;
    bench("hybrid decaps", 200, [&] {
        if (!kem::hybrid_decaps(ss2.data(), ct.data(), sk.data())) std::exit(1);
    });

    const std::size_t mlen = 64 * 1024;
    std::vector<uint8_t> pt(mlen), ctbuf(mlen), outbuf(mlen), tag(16);
    if (!core::random_bytes(pt.data(), mlen))
        return 1;
    std::array<uint8_t, 12> nonce{};
    bench("aead seal 64KiB", 100, [&] {
        dem::aead_seal(ctbuf.data(), tag.data(), ss1.data(), nonce.data(),
                       nullptr, 0, pt.data(), mlen);
    });
    bench("aead open 64KiB", 100, [&] {
        if (!dem::aead_open(outbuf.data(), ss1.data(), nonce.data(), nullptr, 0,
                            ctbuf.data(), mlen, tag.data()))
            std::exit(1);
    });

    const std::size_t clen = 1 << 20;
    std::vector<uint8_t> cpt(clen), sealed(dem::container_bound(clen));
    std::vector<uint8_t> opened(clen);
    if (!core::random_bytes(cpt.data(), clen))
        return 1;
    std::size_t slen = 0, olen = 0;
    bench("container seal 1MiB", 20, [&] {
        if (!dem::container_seal(sealed.data(), sealed.size(), &slen,
                                 cpt.data(), clen, pk.data()))
            std::exit(1);
    });
    if (!dem::container_seal(sealed.data(), sealed.size(), &slen, cpt.data(),
                             clen, pk.data()))
        return 1;
    bench("container open 1MiB", 20, [&] {
        if (!dem::container_open(opened.data(), opened.size(), &olen,
                                 sealed.data(), slen, sk.data()))
            std::exit(1);
    });

    /* Sealed secret-key file: dominated by PBKDF2-HMAC-SHA3-256, so the
     * iteration count is small; one derivation is meant to cost ~1/3 s. */
    std::vector<uint8_t> kf(dem::keyfile_bound(kem::HYBRID_SK_BYTES));
    std::size_t kflen = 0;
    bench("keyfile seal sk", 2, [&] {
        if (!dem::keyfile_seal(kf.data(), kf.size(), &kflen, sk.data(),
                               sk.size(),
                               reinterpret_cast<const uint8_t*>("bench"), 5))
            std::exit(1);
    });
    std::vector<uint8_t> kfout(kem::HYBRID_SK_BYTES);
    bench("keyfile open sk", 2, [&] {
        std::size_t n = 0;
        if (!dem::keyfile_open(kfout.data(), kfout.size(), &n, kf.data(),
                               kflen,
                               reinterpret_cast<const uint8_t*>("bench"), 5))
            std::exit(1);
    });

    /* Sigma LAB layer: slow, keep iteration counts modest. */
    sigma::Fp base, out;
    sigma::fp_zero(&base);
    sigma::Exponent e;
    sigma::exponent_from_packed(&e, seed);
    for (std::size_t i = 0; i < sigma::kNumPrimes; ++i)
        e.digits[i] = (int8_t) (((int) seed[i % 32] % 11) - 5);
    uint8_t spk[sigma::kPkBytes], ssk[sigma::kSkBytes];
    uint8_t sct[sigma::kCtBytes], sss1[32], sss2[32];
    sigma::action(&out, &base, &e);
    sigma::fp_to_bytes(spk, &out);
    bench("sigma action (512-bit)", 20, [&] { sigma::action(&out, &base, &e); });
    bench("sigma validate", 20, [&] { (void) sigma::validate_bytes(spk); });
    bench("sigma kem keypair", 20, [&] { (void) sigma::keypair(spk, ssk); });
    if (!sigma::keypair(spk, ssk))
        return 1;
    if (!sigma::encaps(sct, sss1, spk))
        return 1;
    bench("sigma kem encaps", 20, [&] {
        if (!sigma::encaps(sct, sss1, spk)) std::exit(1);
    });
    bench("sigma kem decaps", 20, [&] {
        if (!sigma::decaps(sss2, ssk, sct)) std::exit(1);
    });

    std::printf("[bench] done\n");
    return 0;
}
