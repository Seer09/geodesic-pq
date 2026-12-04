/* geodesic: command line front end for the GEODESIC-PQ library. */
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <conio.h>
#include <windows.h>
#endif

#include "acvp/acvp.h"
#include "core/ct.h"
#include "core/hkdf.h"
#include "core/keccak.h"
#include "core/pi.h"
#include "dem/container.h"
#include "dem/keyfile.h"
#include "geodesic/geodesic.h"
#include "kem/hybrid.h"
#include "sigma/fp.h"
#include "sigma/kem.h"

using namespace geodesic;

namespace {

int fail(const char* msg) {
  std::fprintf(stderr, "geodesic: %s\n", msg);
  return 1;
}

void usage() {
  std::fprintf(stderr,
               "usage: geodesic <command> [args]\n"
               "\n"
               "  version                        print the library version\n"
               "  selftest                       run the known-answer "
               "self-test\n"
               "  keygen <prefix> [--passphrase]  write <prefix>.pk and\n"
               "                                 <prefix>.sk\n"
               "  encaps <pk> <ct> <ss>          hybrid encapsulation\n"
               "  decaps <sk> <ct> <ss>          hybrid decapsulation\n"
               "  seal <pk> <plain> <container>  encrypt a file\n"
               "  open <sk> <container> <plain>  decrypt a file\n"
               "  fingerprint <file>             SHA3-256 of a key or any file\n"
               "  preshared-encaps <pk> <ct> <psk>  hybrid KEM -> WireGuard PSK\n"
               "  preshared-decaps <sk> <ct> <psk>  recover the same PSK\n"
               "\n"
               " --passphrase seals <prefix>.sk under a passphrase (PBKDF2-\n"
               " HMAC-SHA3-256 + ChaCha20-Poly1305). It is prompted on the\n"
               " console, or read as the first line of stdin when piped\n"
               "\n"
               " sigma-keygen <prefix>  write <prefix>.pk and <prefix>.sk\n"
               " sigma-encaps <pk> <ct> <ss>  LAB: experimental CSIDH-512 KEM\n"
               " sigma-decaps <sk> <ct> <ss>  sigma encapsulation/decapsulation\n"
  "\n"
  " pi <count> [out] provenance: first <count> hex digits of pi\n"
  "  acvp <prompt.json> <expected.json>  NIST ML-KEM-768 ACVP vectors\n\n");
}

bool read_file(const char* path, std::vector<uint8_t>* out) {
  std::FILE* f = std::fopen(path, "rb");
  if (f == nullptr) {
    return false;
  }
  out->clear();
  uint8_t buf[65536];
  std::size_t n = 0;
  while ((n = std::fread(buf, 1, sizeof buf, f)) != 0) {
    out->insert(out->end(), buf, buf + n);
  }
  const bool ok = std::ferror(f) == 0;
  std::memset(buf, 0, sizeof buf);
  std::fclose(f);
  return ok;
}

bool write_file(const char* path, const uint8_t* data, std::size_t len) {
  std::FILE* f = std::fopen(path, "wb");
  if (f == nullptr) {
    return false;
  }
  const bool ok = len == 0 || std::fwrite(data, 1, len, f) == len;
  const bool closed = std::fclose(f) == 0;
  return ok && closed;
}

void print_hex(const char* label, const uint8_t* p, std::size_t n) {
  std::printf("%s", label);
  for (std::size_t i = 0; i < n; ++i) {
    std::printf("%02x", p[i]);
  }
  std::printf("\n");
}

char* join_path(const char* prefix, const char* suffix) {
  const std::size_t a = std::strlen(prefix);
  const std::size_t b = std::strlen(suffix);
  char* out = static_cast<char*>(std::malloc(a + b + 1));
  if (out == nullptr) {
    return nullptr;
  }
  std::memcpy(out, prefix, a);
  std::memcpy(out + a, suffix, b + 1);
  return out;
}

int cmd_version() {
  std::printf("geodesic-pq %s\n", geodesic_version());
  return 0;
}

int cmd_selftest() {
  const int rc = geodesic_selftest();
  std::printf("selftest: %s\n", rc == 0 ? "ok" : "FAILED");
  return rc == 0 ? 0 : 1;
}

/* ---- passphrase input and sealed secret keys ------------------------- */

constexpr std::size_t kMaxPassphraseBytes = 1024;
constexpr char kBase64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void wipe(std::vector<uint8_t>* v) {
  if (!v->empty()) {
    core::secure_zero(v->data(), v->size());
  }
  v->clear();
}

void print_base64(const char* label, const uint8_t* p, std::size_t n) {
  std::printf("%s", label);
  std::size_t i = 0;
  for (; i + 3 <= n; i += 3) {
    const uint32_t v = (static_cast<uint32_t>(p[i]) << 16) |
                       (static_cast<uint32_t>(p[i + 1]) << 8) | p[i + 2];
    std::fputc(kBase64Alphabet[(v >> 18) & 63], stdout);
    std::fputc(kBase64Alphabet[(v >> 12) & 63], stdout);
    std::fputc(kBase64Alphabet[(v >> 6) & 63], stdout);
    std::fputc(kBase64Alphabet[v & 63], stdout);
  }
  if (n - i == 1) {
    const uint32_t v = static_cast<uint32_t>(p[i]) << 16;
    std::fputc(kBase64Alphabet[(v >> 18) & 63], stdout);
    std::fputc(kBase64Alphabet[(v >> 12) & 63], stdout);
    std::fputc('=', stdout);
    std::fputc('=', stdout);
  } else if (n - i == 2) {
    const uint32_t v = (static_cast<uint32_t>(p[i]) << 16) |
                       (static_cast<uint32_t>(p[i + 1]) << 8);
    std::fputc(kBase64Alphabet[(v >> 18) & 63], stdout);
    std::fputc(kBase64Alphabet[(v >> 12) & 63], stdout);
    std::fputc(kBase64Alphabet[(v >> 6) & 63], stdout);
    std::fputc('=', stdout);
  }
  std::fputc('\n', stdout);
}

bool stdin_has_console() noexcept {
#ifdef _WIN32
  HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
  DWORD mode = 0;
  return in != INVALID_HANDLE_VALUE && GetConsoleMode(in, &mode) != 0;
#else
  return false;
#endif
}

/* One line of stdin, used when the passphrase is piped in. The line is
 * echoed by the producer, not by this program. */
bool read_passphrase_line(std::vector<uint8_t>* out) noexcept {
  out->clear();
  int c = 0;
  while ((c = std::fgetc(stdin)) != EOF && c != '\n') {
    if (c == '\r') {
      continue;
    }
    if (out->size() >= kMaxPassphraseBytes) {
      return false;
    }
    out->push_back(static_cast<uint8_t>(c));
  }
  return c != EOF || !out->empty();
}

#ifdef _WIN32
/* Console input without echo: _getch never echoes and does not wait for
 * Enter per character, so the passphrase is not rendered on screen. */
bool read_console_passphrase(std::vector<uint8_t>* out) noexcept {
  out->clear();
  for (;;) {
    const int ch = _getch();
    if (ch == '\r' || ch == '\n') {
      break;
    }
    if (ch == 3 || ch == 27) { /* ctrl-c or esc aborts */
      wipe(out);
      return false;
    }
    if (ch == 8) { /* backspace */
      if (!out->empty()) {
        out->pop_back();
        std::fputs("\b \b", stderr);
      }
      continue;
    }
    if (ch == 0 || ch == 0xE0) { /* function/arrow key sequence */
      (void)_getch();
      continue;
    }
    if (out->size() >= kMaxPassphraseBytes) {
      continue;
    }
    out->push_back(static_cast<uint8_t>(ch));
    std::fputc('*', stderr);
  }
  std::fputc('\n', stderr);
  return true;
}
#endif

bool read_passphrase(std::vector<uint8_t>* out, bool confirm) {
  out->clear();
  const bool console = stdin_has_console();
  if (console) {
    std::fputs("passphrase: ", stderr);
    std::fflush(stderr);
  }
#ifdef _WIN32
  const bool got = console ? read_console_passphrase(out)
                           : read_passphrase_line(out);
#else
  const bool got = read_passphrase_line(out);
#endif
  if (!got) {
    wipe(out);
    fail("could not read the passphrase");
    return false;
  }
  if (out->empty()) {
    fail("passphrase must not be empty");
    return false;
  }
  if (!confirm) {
    return true;
  }

  std::vector<uint8_t> again;
  if (console) {
    std::fputs("repeat passphrase: ", stderr);
    std::fflush(stderr);
  }
#ifdef _WIN32
  const bool got_again = console ? read_console_passphrase(&again)
                                 : read_passphrase_line(&again);
#else
  const bool got_again = read_passphrase_line(&again);
#endif
  const bool same = got_again && again.size() == out->size() &&
                    core::ct_memcmp(again.data(), out->data(),
                                    again.size()) == 1;
  wipe(&again);
  if (!same) {
    wipe(out);
    fail("passphrases do not match");
    return false;
  }
  return true;
}

bool load_sk(const char* path, std::vector<uint8_t>* sk) {
  std::vector<uint8_t> raw;
  if (!read_file(path, &raw)) {
    fail("cannot read the secret key file");
    return false;
  }
  if (raw.size() == kem::HYBRID_SK_BYTES) {
    sk->swap(raw);
    return true;
  }
  if (!dem::keyfile_is_sealed(raw.data(), raw.size())) {
    fail("secret key file is neither a raw hybrid key nor a GEODESIC-SK1 "
         "keyfile");
    return false;
  }
  std::vector<uint8_t> pass;
  if (!read_passphrase(&pass, false)) {
    return false;
  }
  sk->resize(kem::HYBRID_SK_BYTES);
  std::size_t n = 0;
  const bool ok = dem::keyfile_open(sk->data(), sk->size(), &n, raw.data(),
                                    raw.size(), pass.data(), pass.size());
  wipe(&pass);
  if (!ok || n != kem::HYBRID_SK_BYTES) {
    wipe(sk);
    if (ok) {
      fail("keyfile does not contain a hybrid secret key");
    } else {
      fail("wrong passphrase or corrupted keyfile");
    }
    return false;
  }
  return true;
}

int cmd_keygen(const char* prefix, bool wrap) {
  std::vector<uint8_t> pk(kem::HYBRID_PK_BYTES), sk(kem::HYBRID_SK_BYTES);
  if (!kem::hybrid_keypair(pk.data(), sk.data())) {
    return fail("random number generator failed");
  }

  std::vector<uint8_t> sk_file;
  const uint8_t* sk_out = sk.data();
  std::size_t sk_out_len = sk.size();
  if (wrap) {
    std::vector<uint8_t> pass;
    if (!read_passphrase(&pass, true)) {
      std::memset(sk.data(), 0, sk.size());
      return 1;
    }
    sk_file.resize(dem::keyfile_bound(sk.size()));
    std::size_t sealed_len = 0;
    if (!dem::keyfile_seal(sk_file.data(), sk_file.size(), &sealed_len,
                           sk.data(), sk.size(), pass.data(),
                           pass.size())) {
      wipe(&pass);
      std::memset(sk.data(), 0, sk.size());
      return fail("could not seal the secret key");
    }
    sk_file.resize(sealed_len);
    wipe(&pass);
    sk_out = sk_file.data();
    sk_out_len = sk_file.size();
  }

  char* pk_path = join_path(prefix, ".pk");
  char* sk_path = join_path(prefix, ".sk");
  if (pk_path == nullptr || sk_path == nullptr) {
    std::free(pk_path);
    std::free(sk_path);
    return fail("out of memory");
  }
  bool ok = write_file(pk_path, pk.data(), pk.size());
  ok = ok && write_file(sk_path, sk_out, sk_out_len);
  if (ok) {
    std::printf("public key -> %s (%zu bytes)\n", pk_path, pk.size());
    std::printf("secret key -> %s (%zu bytes%s)\n", sk_path, sk_out_len,
                wrap ? ", passphrase-wrapped" : "");
  }
  std::memset(sk.data(), 0, sk.size());
  std::free(pk_path);
  std::free(sk_path);
  return ok ? 0 : fail("could not write the key files");
}

int cmd_encaps(const char* pk_path, const char* ct_path,
               const char* ss_path) {
  std::vector<uint8_t> pk;
  if (!read_file(pk_path, &pk) || pk.size() != kem::HYBRID_PK_BYTES) {
    return fail("cannot read a valid public key file");
  }
  std::vector<uint8_t> ct(kem::HYBRID_CT_BYTES);
  uint8_t ss[kem::HYBRID_SS_BYTES];
  if (!kem::hybrid_encaps(ct.data(), ss, pk.data())) {
    return fail("encapsulation rejected the public key");
  }
  const bool ok = write_file(ct_path, ct.data(), ct.size()) &&
                  write_file(ss_path, ss, sizeof ss);
  if (ok) {
    print_hex("shared secret: ", ss, sizeof ss);
  }
  std::memset(ss, 0, sizeof ss);
  return ok ? 0 : fail("could not write the output files");
}

int cmd_decaps(const char* sk_path, const char* ct_path,
               const char* ss_path) {
  std::vector<uint8_t> sk, ct;
  if (!load_sk(sk_path, &sk)) {
    return 1;
  }
  if (!read_file(ct_path, &ct) || ct.size() != kem::HYBRID_CT_BYTES) {
    return fail("cannot read a valid ciphertext file");
  }
  uint8_t ss[kem::HYBRID_SS_BYTES];
  const bool dec = kem::hybrid_decaps(ss, ct.data(), sk.data());
  std::memset(sk.data(), 0, sk.size());
  if (!dec) {
    return fail("decapsulation rejected the ciphertext");
  }
  const bool ok = write_file(ss_path, ss, sizeof ss);
  if (ok) {
    print_hex("shared secret: ", ss, sizeof ss);
  }
  std::memset(ss, 0, sizeof ss);
  return ok ? 0 : fail("could not write the shared secret file");
}

int cmd_seal(const char* pk_path, const char* in_path,
             const char* out_path) {
  std::vector<uint8_t> pk, pt;
  if (!read_file(pk_path, &pk) || pk.size() != kem::HYBRID_PK_BYTES) {
    return fail("cannot read a valid public key file");
  }
  if (!read_file(in_path, &pt)) {
    return fail("cannot read the plaintext file");
  }
  std::vector<uint8_t> ct(dem::container_bound(pt.size()));
  std::size_t ctlen = 0;
  const bool sealed =
      dem::container_seal(ct.data(), ct.size(), &ctlen,
                          pt.empty() ? nullptr : pt.data(), pt.size(),
                          pk.data());
  const std::size_t plain_len = pt.size();
  std::memset(pt.data(), 0, pt.size());
  if (!sealed) {
    return fail("sealing failed");
  }
  const bool ok = write_file(out_path, ct.data(), ctlen);
  if (ok) {
    std::printf("sealed %zu plaintext bytes into %zu container bytes\n",
                plain_len, ctlen);
  }
  return ok ? 0 : fail("could not write the container");
}

int cmd_open(const char* sk_path, const char* in_path,
             const char* out_path) {
  std::vector<uint8_t> sk, ct;
  if (!load_sk(sk_path, &sk)) {
    return 1;
  }
  if (!read_file(in_path, &ct)) {
    return fail("cannot read the container");
  }
  const std::size_t room =
      ct.size() > dem::kHeaderBytes ? ct.size() - dem::kHeaderBytes : 0;
  std::vector<uint8_t> pt(room == 0 ? 1 : room);
  std::size_t ptlen = 0;
  const bool opened =
      dem::container_open(pt.data(), room, &ptlen, ct.data(), ct.size(),
                          sk.data());
  std::memset(sk.data(), 0, sk.size());
  if (!opened) {
    return fail("authentication failed: wrong key or corrupted container");
  }
  const bool ok = write_file(out_path, pt.data(), ptlen);
  if (ok) {
    std::printf("opened %zu plaintext bytes\n", ptlen);
  }
  return ok ? 0 : fail("could not write the plaintext file");
}

/* ---- key fingerprint and WireGuard preshared keys -------------------- */

int cmd_fingerprint(const char* path) {
  std::vector<uint8_t> data;
  if (!read_file(path, &data)) {
    return fail("cannot read the file");
  }
  uint8_t digest[32];
  core::sha3_256(digest, data.data(), data.size());
  std::printf("size:     %zu bytes\n", data.size());
  print_hex("sha3-256: ", digest, sizeof digest);
  return 0;
}

constexpr char kWireguardPskLabel[] =
    "GEODESIC-PQ WireGuard preshared key v1";

/* psk = HKDF-SHA3-256(ikm = ss, salt = empty, info = label || ct, L = 32).
 * ct is public and binds the value to one specific encapsulation, so the
 * same PSK cannot be transplanted to another session. */
bool derive_psk(uint8_t psk[32], const uint8_t ss[32],
                const uint8_t ct[kem::HYBRID_CT_BYTES]) noexcept {
  uint8_t info[sizeof(kWireguardPskLabel) - 1 + kem::HYBRID_CT_BYTES];
  std::memcpy(info, kWireguardPskLabel, sizeof(kWireguardPskLabel) - 1);
  std::memcpy(info + sizeof(kWireguardPskLabel) - 1, ct,
              kem::HYBRID_CT_BYTES);
  uint8_t prk[32];
  core::hkdf_extract(prk, nullptr, 0, ss, 32);
  const bool ok = core::hkdf_expand(psk, 32, prk, info, sizeof info);
  core::secure_zero(prk, sizeof prk);
  core::secure_zero(info, sizeof info);
  return ok;
}

int cmd_preshared_encaps(const char* pk_path, const char* ct_path,
                         const char* psk_path) {
  std::vector<uint8_t> pk;
  if (!read_file(pk_path, &pk) || pk.size() != kem::HYBRID_PK_BYTES) {
    return fail("cannot read a valid public key file");
  }
  uint8_t ct[kem::HYBRID_CT_BYTES];
  uint8_t ss[kem::HYBRID_SS_BYTES];
  if (!kem::hybrid_encaps(ct, ss, pk.data())) {
    return fail("encapsulation rejected the public key");
  }
  uint8_t psk[32];
  bool ok = derive_psk(psk, ss, ct);
  ok = ok && write_file(ct_path, ct, sizeof ct);
  ok = ok && write_file(psk_path, psk, sizeof psk);
  core::secure_zero(ss, sizeof ss);
  if (!ok) {
    core::secure_zero(psk, sizeof psk);
    return fail("could not write the output files");
  }
  print_base64("preshared key (base64): ", psk, sizeof psk);
  std::printf("install it as PresharedKey under [Peer] on both ends;\n"
              "keep the raw files out of the VPN configuration directory\n");
  core::secure_zero(psk, sizeof psk);
  return 0;
}

int cmd_preshared_decaps(const char* sk_path, const char* ct_path,
                         const char* psk_path) {
  std::vector<uint8_t> sk, ct;
  if (!load_sk(sk_path, &sk)) {
    return 1;
  }
  if (!read_file(ct_path, &ct) || ct.size() != kem::HYBRID_CT_BYTES) {
    std::memset(sk.data(), 0, sk.size());
    return fail("cannot read a valid ciphertext file");
  }
  uint8_t ss[kem::HYBRID_SS_BYTES];
  const bool dec = kem::hybrid_decaps(ss, ct.data(), sk.data());
  std::memset(sk.data(), 0, sk.size());
  if (!dec) {
    return fail("decapsulation rejected the ciphertext");
  }
  uint8_t psk[32];
  const bool ok = derive_psk(psk, ss, ct.data()) &&
                  write_file(psk_path, psk, sizeof psk);
  core::secure_zero(ss, sizeof ss);
  if (!ok) {
    core::secure_zero(psk, sizeof psk);
    return fail("could not write the preshared key file");
  }
  print_base64("preshared key (base64): ", psk, sizeof psk);
  core::secure_zero(psk, sizeof psk);
  return 0;
}

int cmd_sigma_keygen(const char* prefix) {
uint8_t pk[sigma::kPkBytes], sk[sigma::kSkBytes];
if (!sigma::keypair(pk, sk)) {
return fail("random number generator failed");
}
char* pk_path = join_path(prefix, ".pk");
char* sk_path = join_path(prefix, ".sk");
if (pk_path == nullptr || sk_path == nullptr) {
std::free(pk_path);
std::free(sk_path);
std::memset(sk, 0, sizeof sk);
return fail("out of memory");
}
bool ok = write_file(pk_path, pk, sizeof pk);
ok = ok && write_file(sk_path, sk, sizeof sk);
std::memset(sk, 0, sizeof sk);
if (ok) {
std::printf("public key -> %s (%zu bytes)\n", pk_path, sizeof pk);
std::printf("secret key -> %s (%zu bytes)\n", sk_path, sizeof sk);
}
std::free(pk_path);
std::free(sk_path);
return ok ? 0 : fail("could not write the key files");
}

int cmd_sigma_encaps(const char* pk_path, const char* ct_path,
const char* ss_path) {
std::vector<uint8_t> pk;
if (!read_file(pk_path, &pk) || pk.size() != sigma::kPkBytes) {
return fail("cannot read a valid sigma public key file");
}
uint8_t ct[sigma::kCtBytes];
uint8_t ss[sigma::kSsBytes];
if (!sigma::encaps(ct, ss, pk.data())) {
return fail("encapsulation rejected the public key");
}
const bool ok = write_file(ct_path, ct, sizeof ct) &&
write_file(ss_path, ss, sizeof ss);
if (ok) {
print_hex("shared secret: ", ss, sizeof ss);
}
std::memset(ss, 0, sizeof ss);
return ok ? 0 : fail("could not write the output files");
}

int cmd_sigma_decaps(const char* sk_path, const char* ct_path,
const char* ss_path) {
std::vector<uint8_t> sk, ct;
if (!read_file(sk_path, &sk) || sk.size() != sigma::kSkBytes) {
return fail("cannot read a valid sigma secret key file");
}
if (!read_file(ct_path, &ct) || ct.size() != sigma::kCtBytes) {
return fail("cannot read a valid sigma ciphertext file");
}
uint8_t ss[sigma::kSsBytes];
const bool dec = sigma::decaps(ss, sk.data(), ct.data());
std::memset(sk.data(), 0, sk.size());
if (!dec) {
/* The secret is still written (implicit rejection) but flagged. */
print_hex("rejection secret: ", ss, sizeof ss);
return fail("decapsulation rejected the ciphertext");
}
const bool ok = write_file(ss_path, ss, sizeof ss);
if (ok) {
print_hex("shared secret: ", ss, sizeof ss);
}
std::memset(ss, 0, sizeof ss);
return ok ? 0 : fail("could not write the shared secret file");
}

bool read_text_file(const char* path, std::string* out) {
  std::FILE* f = std::fopen(path, "rb");
  if (f == nullptr) {
    return false;
  }
  out->clear();
  char buf[65536];
  std::size_t n = 0;
  while ((n = std::fread(buf, 1, sizeof buf, f)) != 0) {
    out->append(buf, n);
  }
  const bool ok = std::ferror(f) == 0;
  std::fclose(f);
  return ok;
}

int cmd_acvp(const char* prompt_path, const char* expected_path) {
  std::string prompt;
  std::string expected;
  std::string error;
  if (!read_text_file(prompt_path, &prompt)) {
    return fail("cannot read the ACVP prompt file");
  }
  if (!read_text_file(expected_path, &expected)) {
    return fail("cannot read the ACVP expected-results file");
  }
  acvp::Report report;
  if (!acvp::mlkem768_run(prompt, expected, &report, &error)) {
    std::fprintf(stderr, "geodesic: ACVP: %s\n", error.c_str());
    return 1;
  }
  std::printf("ACVP ML-KEM-768: %u checks, %u failures, %u skipped\n",
              report.checked(), report.failures, report.skipped);
  std::printf("  keyGen %u  encaps %u  decaps %u  ek-check %u  dk-check %u\n",
              report.keygen, report.encapsulation, report.decapsulation,
              report.ek_check, report.dk_check);
  for (const std::string& line : report.diagnostics) {
    std::fprintf(stderr, "  %s\n", line.c_str());
  }
  if (report.checked() == 0) {
    return fail("no ML-KEM-768 tests were executed");
  }
  return report.failures == 0 ? 0 : 1;
}

int cmd_pi(int argc, char** argv) {
 if (argc != 3 && argc != 4) {
 return fail("usage: geodesic pi <count> [out]");
 }
 const unsigned long want = std::strtoul(argv[2], nullptr, 10);
 if (want == 0 || want > core::kPiMaxHexDigits) {
 return fail("count must be in 1..4096");
 }
 std::vector<uint8_t> digits(want + 1);
 if (!core::pi_hex_digits(digits.data(), want)) {
 return fail("pi digit generation failed");
 }
 digits[want] = '\n';
 if (argc == 4) {
 return write_file(argv[3], digits.data(), digits.size())
 ? 0
 : fail("could not write the digit file");
 }
 std::fwrite(digits.data(), 1, digits.size(), stdout);
 return 0;
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    usage();
    return 2;
  }
  const char* cmd = argv[1];
  if (std::strcmp(cmd, "version") == 0 && argc == 2) {
    return cmd_version();
  }
  if (std::strcmp(cmd, "selftest") == 0 && argc == 2) {
    return cmd_selftest();
  }
  if (std::strcmp(cmd, "keygen") == 0 && (argc == 3 || argc == 4)) {
    const bool wrap = argc == 4;
    if (wrap && std::strcmp(argv[3], "--passphrase") != 0) {
      usage();
      return 2;
    }
    return cmd_keygen(argv[2], wrap);
  }
  if (std::strcmp(cmd, "fingerprint") == 0 && argc == 3) {
    return cmd_fingerprint(argv[2]);
  }
  if (std::strcmp(cmd, "preshared-encaps") == 0 && argc == 5) {
    return cmd_preshared_encaps(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "preshared-decaps") == 0 && argc == 5) {
    return cmd_preshared_decaps(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "encaps") == 0 && argc == 5) {
    return cmd_encaps(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "decaps") == 0 && argc == 5) {
    return cmd_decaps(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "seal") == 0 && argc == 5) {
    return cmd_seal(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "open") == 0 && argc == 5) {
    return cmd_open(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "sigma-keygen") == 0 && argc == 3) {
    return cmd_sigma_keygen(argv[2]);
  }
  if (std::strcmp(cmd, "sigma-encaps") == 0 && argc == 5) {
    return cmd_sigma_encaps(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "sigma-decaps") == 0 && argc == 5) {
    return cmd_sigma_decaps(argv[2], argv[3], argv[4]);
  }
  if (std::strcmp(cmd, "acvp") == 0 && argc == 4) {
    return cmd_acvp(argv[2], argv[3]);
  }
  if (std::strcmp(cmd, "pi") == 0) {
    return cmd_pi(argc, argv);
  }
  usage();
  return 2;
}