#include <cstring>
#include <string>

#include "dem/aead.h"
#include "dem/chacha20.h"
#include "dem/poly1305.h"
#include "harness.h"

using namespace geodesic::dem;

namespace {

void test_chacha20_block() {
  uint8_t key[32];
  for (int i = 0; i < 32; ++i) {
    key[i] = static_cast<uint8_t>(i);
  }
  const uint8_t nonce[12] = {0x00, 0x00, 0x00, 0x09, 0x00, 0x00,
                             0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};
  uint8_t out[64];
  chacha20_block(out, key, 1, nonce);
  gt::check_hex(out, sizeof out,
                "10f1e7e4d13b5915500fdd1fa32071c4"
                "c7d1f4c733c068030422aa9ac3d46c4e"
                "d2826446079faa0914c2d705d98b02a2"
                "b5129cd1de164eb9cbd083e8a2503c4e",
                "chacha20 block 1");
}

void test_poly1305() {
  const std::vector<uint8_t> key = gt::from_hex(
      "85d6be7857556d337f4452fe42d506a8"
      "0103808afb0db2fd4abff6af4149f51b");
  const char* msg = "Cryptographic Forum Research Group";
  Poly1305 mac;
  mac.init(key.data());
  mac.update(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
  uint8_t tag[16];
  mac.finish(tag);
  gt::check_hex(tag, sizeof tag,
                "a8061dc1305136c6c22b8baf0c0127a9", "poly1305 rfc8439");
}

void test_aead_rfc8439() {
  uint8_t key[32];
  for (int i = 0; i < 32; ++i) {
    key[i] = static_cast<uint8_t>(0x80 + i);
  }
  const uint8_t nonce[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41,
                             0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
  const std::vector<uint8_t> aad = gt::from_hex("50515253c0c1c2c3c4c5c6c7");
  const char* text =
      "Ladies and Gentlemen of the class of '99: If I could offer you only "
      "one tip for the future, sunscreen would be it.";
  const std::size_t textlen = std::strlen(text);

  std::vector<uint8_t> ct(textlen);
  uint8_t tag[16];
  aead_seal(ct.data(), tag, key, nonce, aad.data(), aad.size(),
            reinterpret_cast<const uint8_t*>(text), textlen);

  gt::check_hex(ct.data(), ct.size(),
                "d31a8d34648e60db7b86afbc53ef7ec2"
                "a4aded51296e08fea9e2b5a736ee62d6"
                "3dbea45e8ca9671282fafb69da92728b"
                "1a71de0a9e060b2905d6a5b67ecd3b36"
                "92ddbd7f2d778b8c9803aee328091b58"
                "fab324e4fad675945585808b4831d7bc"
                "3ff4def08e4b7a9de576d26586cec64b"
                "6116",
                "aead ciphertext");
  gt::check_hex(tag, sizeof tag, "1ae10b594f09e26a7e902ecbd0600691",
                "aead tag");

  std::vector<uint8_t> pt(textlen);
  CHECK(aead_open(pt.data(), key, nonce, aad.data(), aad.size(), ct.data(),
                  ct.size(), tag));
  CHECK(std::memcmp(pt.data(), text, textlen) == 0);
}

void test_aead_rejects_tampering() {
  const uint8_t key[32] = {1};
  const uint8_t nonce[12] = {2};
  const uint8_t aad[4] = {3, 4, 5, 6};
  uint8_t msg[40];
  for (int i = 0; i < 40; ++i) {
    msg[i] = static_cast<uint8_t>(i * 7);
  }

  uint8_t ct[40];
  uint8_t tag[16];
  aead_seal(ct, tag, key, nonce, aad, sizeof aad, msg, sizeof msg);

  uint8_t pt[40];
  CHECK(aead_open(pt, key, nonce, aad, sizeof aad, ct, sizeof ct, tag));
  CHECK(std::memcmp(pt, msg, sizeof msg) == 0);

  uint8_t bad_tag[16];
  std::memcpy(bad_tag, tag, sizeof tag);
  bad_tag[0] ^= 0x01;
  std::memset(pt, 0xA5, sizeof pt);
  CHECK(!aead_open(pt, key, nonce, aad, sizeof aad, ct, sizeof ct, bad_tag));

  uint8_t bad_ct[40];
  std::memcpy(bad_ct, ct, sizeof ct);
  bad_ct[39] ^= 0x80;
  CHECK(!aead_open(pt, key, nonce, aad, sizeof aad, bad_ct, sizeof bad_ct,
                   tag));

  uint8_t bad_aad[4];
  std::memcpy(bad_aad, aad, sizeof aad);
  bad_aad[3] ^= 0x10;
  CHECK(!aead_open(pt, key, nonce, bad_aad, sizeof bad_aad, ct, sizeof ct,
                   tag));
}

void test_aead_lengths() {
  const uint8_t key[32] = {9};
  const uint8_t nonce[12] = {8};
  for (std::size_t len = 0; len <= 130; len += 13) {
    std::vector<uint8_t> msg(len);
    for (std::size_t i = 0; i < len; ++i) {
      msg[i] = static_cast<uint8_t>(i * 31u + 5u);
    }
    std::vector<uint8_t> ct(len);
    uint8_t tag[16];
    aead_seal(ct.data(), tag, key, nonce, nullptr, 0, msg.data(), len);

    std::vector<uint8_t> pt(len);
    CHECK(aead_open(pt.data(), key, nonce, nullptr, 0, ct.data(), len, tag));
    CHECK(std::memcmp(pt.data(), msg.data(), len) == 0);
  }
}

}  // namespace

int test_aead() {
  gt::begin_suite();
  test_chacha20_block();
  test_poly1305();
  test_aead_rfc8439();
  test_aead_rejects_tampering();
  test_aead_lengths();
  return gt::summary("aead");
}
