#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "harness.h"
#include "kem/mlkem.h"

using namespace geodesic;

#ifndef GEODESIC_VECTORS_DIR
#define GEODESIC_VECTORS_DIR "tests/vectors"
#endif

namespace {

using Block = std::map<std::string, std::vector<uint8_t>>;

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool hex_decode(const std::string& s, std::vector<uint8_t>& out) {
  if (s.size() % 2 != 0) return false;
  out.clear();
  out.reserve(s.size() / 2);
  for (std::size_t i = 0; i < s.size(); i += 2) {
    const int hi = hex_digit(s[i]);
    const int lo = hex_digit(s[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

bool read_file(const std::string& path, std::string& out) {
  FILE* f = std::fopen(path.c_str(), "rb");
  if (f == nullptr) return false;
  char buf[4096];
  std::size_t n = 0;
  while ((n = std::fread(buf, 1, sizeof buf, f)) != 0) {
    out.append(buf, n);
  }
  std::fclose(f);
  return true;
}

/* Vector files are blocks of "label: hex" lines separated by blank lines. */
bool parse_blocks(const std::string& text, std::vector<Block>& blocks) {
  Block cur;
  std::size_t pos = 0;
  while (pos <= text.size()) {
    const std::size_t eol = text.find('\n', pos);
    const std::string line =
        text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
    pos = (eol == std::string::npos) ? text.size() + 1 : eol + 1;

    std::string trimmed;
    for (char c : line) {
      if (c != ' ' && c != '\t' && c != '\r' && c != '[' && c != ']') {
        trimmed.push_back(c);
      }
    }
    if (trimmed.empty()) {
      if (!cur.empty()) {
        blocks.push_back(cur);
        cur.clear();
      }
      continue;
    }
    const std::size_t colon = trimmed.find(':');
    if (colon == std::string::npos) return false;
    const std::string label = trimmed.substr(0, colon);
    std::vector<uint8_t> value;
    if (!hex_decode(trimmed.substr(colon + 1), value)) return false;
    cur[label] = value;
  }
  if (!cur.empty()) blocks.push_back(cur);
  return true;
}

} // namespace

int test_kem_kat() {
  gt::begin_suite();
  const std::string dir = GEODESIC_VECTORS_DIR;

  /* KeyGen vectors: (d, z) -> (ek, dk), from the NIST ACVP material. */
  {
    std::string text;
    const std::string path = dir + "/mlkem768_nist_keygen.txt";
    if (!read_file(path, text)) {
      std::printf("[kem-kat] cannot read %s\n", path.c_str());
      CHECK(false);
    } else {
      std::vector<Block> blocks;
      CHECK(parse_blocks(text, blocks));
      CHECK(blocks.size() >= 13);
      unsigned idx = 0;
      for (const Block& b : blocks) {
        const auto itD = b.find("d");
        const auto itZ = b.find("z");
        const auto itEk = b.find("ek");
        const auto itDk = b.find("dk");
        if (itD == b.end() || itZ == b.end() || itEk == b.end() || itDk == b.end()) {
          CHECK(false);
          continue;
        }
        uint8_t ek[kem::MLKEM768_EK_BYTES];
        uint8_t dk[kem::MLKEM768_DK_BYTES];
        CHECK(kem::mlkem768_keypair_derand(ek, dk, itD->second.data(),
                                           itZ->second.data()));
        ++idx;
        const bool ekOk =
            itEk->second.size() == sizeof ek &&
            std::memcmp(ek, itEk->second.data(), sizeof ek) == 0;
        const bool dkOk =
            itDk->second.size() == sizeof dk &&
            std::memcmp(dk, itDk->second.data(), sizeof dk) == 0;
        CHECK(ekOk);
        CHECK(dkOk);
        if (!ekOk || !dkOk) {
          std::printf("[kem-kat] keygen vector %u mismatch\n", idx);
        }
      }
      std::printf("[kem-kat] keygen vectors: %u\n", idx);
    }
  }

  /* Decapsulation vectors: one dk, several (c, k) pairs. */
  {
    std::string text;
    const std::string path = dir + "/mlkem768_nist_decap.txt";
    if (!read_file(path, text)) {
      std::printf("[kem-kat] cannot read %s\n", path.c_str());
      CHECK(false);
    } else {
      std::vector<Block> blocks;
      CHECK(parse_blocks(text, blocks));
      CHECK(!blocks.empty());
      const auto itDk = blocks[0].find("dk");
      CHECK(itDk != blocks[0].end());
      if (itDk != blocks[0].end() &&
          itDk->second.size() == kem::MLKEM768_DK_BYTES) {
        const uint8_t* dk = itDk->second.data();
        CHECK(kem::mlkem768_ek_valid(dk + 1152));
        unsigned idx = 0;
        for (std::size_t i = 1; i < blocks.size(); ++i) {
          const auto itC = blocks[i].find("c");
          const auto itK = blocks[i].find("k");
          if (itC == blocks[i].end() || itK == blocks[i].end()) {
            CHECK(false);
            continue;
          }
          uint8_t ss[32];
          CHECK(kem::mlkem768_decaps(ss, itC->second.data(), dk) == 0);
          ++idx;
          const bool ok = itK->second.size() == 32 &&
                          std::memcmp(ss, itK->second.data(), 32) == 0;
          CHECK(ok);
          if (!ok) {
            std::printf("[kem-kat] decap vector %u mismatch\n", idx);
          }
        }
        std::printf("[kem-kat] decap vectors: %u\n", idx);
      }
    }
  }

  return gt::summary("kem-kat");
}
