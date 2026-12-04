/* Dudect-style leak-detection campaign for the shipped primitives.
 *
 * Each case times two classes of inputs (class 0 and class 1) with rdtsc,
 * interleaves them in random order, and reports the Welch t statistic of
 * the two cycle distributions. A data-dependent secret should not produce
 * a statistically significant difference; the pass threshold here is
 * |t| < 10, deliberately looser than dudect's 4.5 because this runs on a
 * noisy general-purpose Windows host rather than a pinned test rig.
 *
 * The campaign is a smoke test for gross control-flow or cache leaks, not
 * a substitute for formal constant-time verification or a review of the
 * compiled code. Run it on an unloaded machine; repeat runs for confidence.
 *
 * Usage: geodesic_ct [measurements_per_class] [class_seed]
 */
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64))
#include <intrin.h>
#endif

#include "core/ct.h"
#include "ecc/curve25519.h"
#include "kem/hybrid.h"
#include "kem/mlkem.h"

using namespace geodesic;

namespace {

uint64_t g_state = 0x9E3779B97F4A7C15ull;
volatile uint64_t g_sink = 0;

uint64_t next_u64() {
  g_state += 0x9E3779B97F4A7C15ull;
  uint64_t z = g_state;
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
  return z ^ (z >> 31);
}

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64))
uint64_t read_cycles() {
  _mm_lfence();
  const uint64_t t = __rdtsc();
  _mm_lfence();
  return t;
}
#else
uint64_t read_cycles() {
  return static_cast<uint64_t>(clock());
}
#endif

struct CaseResult {
  double t = 0.0;
  double t_crop = 0.0;
  double mean0 = 0.0;
  double mean1 = 0.0;
  std::size_t n0 = 0;
  std::size_t n1 = 0;
};

double mean_of(const std::vector<double>& v) {
  double s = 0.0;
  for (double x : v) s += x;
  return v.empty() ? 0.0 : s / static_cast<double>(v.size());
}

double welch(const std::vector<double>& a, const std::vector<double>& b) {
  if (a.size() < 2 || b.size() < 2) return 0.0;
  const double ma = mean_of(a);
  const double mb = mean_of(b);
  double va = 0.0, vb = 0.0;
  for (double x : a) va += (x - ma) * (x - ma);
  for (double x : b) vb += (x - mb) * (x - mb);
  va /= static_cast<double>(a.size() - 1);
  vb /= static_cast<double>(b.size() - 1);
  const double denom = std::sqrt(va / static_cast<double>(a.size()) +
                                 vb / static_cast<double>(b.size()));
  if (!(denom > 0.0)) return 0.0;
  return (ma - mb) / denom;
}

template <typename Fn>
CaseResult run_case(const char* name, std::size_t per_class, Fn op) {
  std::vector<uint8_t> classes(2 * per_class, 0);
  for (std::size_t i = per_class; i < classes.size(); ++i) classes[i] = 1;
  for (std::size_t i = classes.size(); i > 1; --i) {
    const std::size_t j = static_cast<std::size_t>(next_u64() % i);
    std::swap(classes[i - 1], classes[j]);
  }

  for (int i = 0; i < 128; ++i) {
    op(0);
    op(1);
  }

  std::vector<double> c0, c1;
  c0.reserve(per_class);
  c1.reserve(per_class);
  for (uint8_t cls : classes) {
    const uint64_t t0 = read_cycles();
    op(static_cast<int>(cls));
    const uint64_t t1 = read_cycles();
    (cls == 0 ? c0 : c1).push_back(static_cast<double>(t1 - t0));
  }

  CaseResult r;
  r.n0 = c0.size();
  r.n1 = c1.size();
  r.t = welch(c0, c1);

  std::vector<double> s0 = c0, s1 = c1;
  std::sort(s0.begin(), s0.end());
  std::sort(s1.begin(), s1.end());
  const std::size_t trim0 = s0.size() / 100;
  const std::size_t trim1 = s1.size() / 100;
  s0.resize(s0.size() - trim0);
  s1.resize(s1.size() - trim1);
  r.t_crop = welch(s0, s1);
  r.mean0 = mean_of(c0);
  r.mean1 = mean_of(c1);

  const double worst = std::max(std::fabs(r.t), std::fabs(r.t_crop));
  std::printf("[%-22s] t=%8.2f  t_crop=%8.2f  mean=%11.1f/%11.1f cyc  %s\n",
              name, r.t, r.t_crop, r.mean0, r.mean1,
              worst < 10.0 ? "ok" : "LEAK-SUSPECT");
  return r;
}

bool random_bytes(uint8_t* out, std::size_t len) {
  for (std::size_t i = 0; i < len; ++i) out[i] = static_cast<uint8_t>(next_u64());
  return true;
}

int run_campaign(std::size_t per_class) {
#ifdef _WIN32
  SetThreadAffinityMask(GetCurrentThread(), 1);
  SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
#endif

  /* ML-KEM-768 decapsulation: the secret key is the secret; the ciphertext
   * is valid under key A and is an implicit rejection under key B. */
  uint8_t d0[32], z0[32], d1[32], z1[32];
  random_bytes(d0, sizeof d0);
  random_bytes(z0, sizeof z0);
  random_bytes(d1, sizeof d1);
  random_bytes(z1, sizeof z1);
  uint8_t ek0[kem::MLKEM768_EK_BYTES], dk0[kem::MLKEM768_DK_BYTES];
  uint8_t ek1[kem::MLKEM768_EK_BYTES], dk1[kem::MLKEM768_DK_BYTES];
  if (!kem::mlkem768_keypair_derand(ek0, dk0, d0, z0) ||
      !kem::mlkem768_keypair_derand(ek1, dk1, d1, z1)) {
    std::fprintf(stderr, "keygen failed\n");
    return 1;
  }
  uint8_t m[32];
  random_bytes(m, sizeof m);
  uint8_t ct[kem::MLKEM768_CT_BYTES];
  uint8_t ss[kem::MLKEM768_SS_BYTES];
  if (!kem::mlkem768_encaps_derand(ct, ss, ek0, m)) {
    std::fprintf(stderr, "encapsulation failed\n");
    return 1;
  }
  const uint8_t* dks[2] = {dk0, dk1};
  (void)ek1;
  auto decaps = [&](int c) {
    uint8_t out[32];
    const int rc = kem::mlkem768_decaps(out, ct, dks[c]);
    g_sink ^= static_cast<uint64_t>(rc) ^ out[0] ^ (static_cast<uint64_t>(out[31]) << 8);
  };

  /* Encapsulation: the random message m is the secret input. */
  uint8_t m1[32];
  std::memcpy(m1, m, sizeof m1);
  m1[0] ^= 0x80;
  const uint8_t* ms[2] = {m, m1};
  auto encaps = [&](int c) {
    uint8_t ctout[1088], ssout[32];
    const bool ok = kem::mlkem768_encaps_derand(ctout, ssout, ek0, ms[c]);
    g_sink ^= static_cast<uint64_t>(ok) ^ ctout[0] ^ ssout[0];
  };

  /* X25519: the scalar is the secret. */
  uint8_t s0[32], s1[32];
  random_bytes(s0, sizeof s0);
  random_bytes(s1, sizeof s1);
  const uint8_t* ss_s[2] = {s0, s1};
  auto x25519 = [&](int c) {
    uint8_t out[32];
    ecc::x25519_base(out, ss_s[c]);
    g_sink ^= out[0] ^ (static_cast<uint64_t>(out[31]) << 8);
  };

  /* Constant-time comparison: equal vs. one differing byte. */
  uint8_t a[32], b[32], c[32];
  random_bytes(a, sizeof a);
  std::memcpy(b, a, sizeof b);
  std::memcpy(c, a, sizeof c);
  c[31] ^= 1;
  const uint8_t* rhs[2] = {b, c};
  auto cmp = [&](int cls) {
    uint32_t acc = 0;
    for (int i = 0; i < 64; ++i) {
      acc += core::ct_memcmp(a, rhs[cls], sizeof a);
    }
    g_sink ^= acc;
  };

  /* Hybrid decapsulation over both components and the HKDF combiner. */
  uint8_t hpk0[kem::HYBRID_PK_BYTES], hsk0[kem::HYBRID_SK_BYTES];
  uint8_t hpk1[kem::HYBRID_PK_BYTES], hsk1[kem::HYBRID_SK_BYTES];
  uint8_t x0[32], x1[32];
  random_bytes(x0, sizeof x0);
  random_bytes(x1, sizeof x1);
  if (!kem::hybrid_keypair_derand(hpk0, hsk0, d0, z0, x0) ||
      !kem::hybrid_keypair_derand(hpk1, hsk1, d1, z1, x1)) {
    std::fprintf(stderr, "hybrid keygen failed\n");
    return 1;
  }
  uint8_t hct[kem::HYBRID_CT_BYTES];
  if (!kem::hybrid_encaps_derand(hct, ss, hpk0, m, x0)) {
    std::fprintf(stderr, "hybrid encapsulation failed\n");
    return 1;
  }
  const uint8_t* hsks[2] = {hsk0, hsk1};
  auto hdecaps = [&](int cls) {
    uint8_t out[32];
    const bool ok = kem::hybrid_decaps(out, hct, hsks[cls]);
    g_sink ^= static_cast<uint64_t>(ok) ^ out[0] ^ (static_cast<uint64_t>(out[31]) << 8);
  };

  std::printf("per class: %zu measurements", per_class);
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64))
  std::printf(" (rdtsc, lfenced)");
#endif
  std::printf("\n");

  std::vector<CaseResult> results;
  results.push_back(run_case("mlkem768 decaps (dk)", per_class, decaps));
  results.push_back(run_case("mlkem768 encaps (m)", per_class, encaps));
  results.push_back(run_case("x25519 (scalar)", per_class, x25519));
  results.push_back(run_case("ct_memcmp (equal/diff)", per_class, cmp));
  results.push_back(run_case("hybrid decaps (sk)", per_class, hdecaps));

  unsigned bad = 0;
  for (const CaseResult& r : results) {
    if (!(std::fabs(r.t) < 10.0) || !(std::fabs(r.t_crop) < 10.0)) ++bad;
  }
  std::printf("sink %016llx\n", static_cast<unsigned long long>(g_sink));
  if (bad != 0) {
    std::printf("%u case(s) exceeded |t| = 10; repeat on an idle host\n", bad);
    return 1;
  }
  std::printf("no timing leak detected at |t| = 10\n");
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  std::size_t per_class = 20000;
  if (argc > 1) {
    const long v = std::strtol(argv[1], nullptr, 10);
    if (v <= 0) {
      std::fprintf(stderr, "usage: geodesic_ct [measurements_per_class] [seed]\n");
      return 2;
    }
    per_class = static_cast<std::size_t>(v);
  }
  if (argc > 2) {
    g_state = static_cast<uint64_t>(std::strtoull(argv[2], nullptr, 10));
  }
  return run_campaign(per_class);
}