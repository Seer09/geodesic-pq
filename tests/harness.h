#ifndef GEODESIC_TESTS_HARNESS_H
#define GEODESIC_TESTS_HARNESS_H

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace gt {

inline int& checks() {
  static int v = 0;
  return v;
}

inline int& failures() {
  static int v = 0;
  return v;
}

inline void begin_suite() {
  checks() = 0;
  failures() = 0;
}

inline void check(bool ok, const char* expr, const char* file, int line) {
  ++checks();
  if (!ok) {
    ++failures();
    std::printf("FAIL %s:%d  %s\n", file, line, expr);
  }
}

inline std::string to_hex(const uint8_t* p, std::size_t n) {
  static const char* digits = "0123456789abcdef";
  std::string s;
  s.reserve(2 * n);
  for (std::size_t i = 0; i < n; ++i) {
    s.push_back(digits[p[i] >> 4]);
    s.push_back(digits[p[i] & 0x0Fu]);
  }
  return s;
}

inline void check_hex(const uint8_t* got, std::size_t n, const char* want,
                      const char* what) {
  const std::string g = to_hex(got, n);
  ++checks();
  if (g != want) {
    ++failures();
    std::printf("FAIL %s\n  want %s\n  got  %s\n", what, want, g.c_str());
  }
}

inline std::vector<uint8_t> from_hex(const char* s) {
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::vector<uint8_t> v;
  while (s[0] != '\0') {
    const int hi = nib(s[0]);
    const int lo = (s[1] != '\0') ? nib(s[1]) : -1;
    if (hi < 0 || lo < 0) {
      break;
    }
    v.push_back(static_cast<uint8_t>((hi << 4) | lo));
    s += 2;
  }
  return v;
}

inline int summary(const char* name) {
  std::printf("[%-12s] %4d checks, %d failures\n", name, checks(), failures());
  return failures() == 0 ? 0 : 1;
}

}  // namespace gt

#define CHECK(x) ::gt::check((x), #x, __FILE__, __LINE__)

#endif  // GEODESIC_TESTS_HARNESS_H
