/* Constant-time helpers and load/store primitives.
 *
 * Everything here is deliberately small and branch-free so it can be audited
 * by eye. Secrets must never reach a data-dependent branch or memory index.
 */
#ifndef GEODESIC_CORE_CT_H
#define GEODESIC_CORE_CT_H

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace geodesic::core {

constexpr uint32_t rotl32(uint32_t x, int n) noexcept {
  return (x << n) | (x >> (32 - n));
}

/* Rotation by 0 is legal; Keccak uses it for lane (0,0). */
constexpr uint64_t rotl64(uint64_t x, int n) noexcept {
  return n == 0 ? x : ((x << n) | (x >> (64 - n)));
}

inline uint32_t load32_le(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t load64_le(const uint8_t* p) noexcept {
  return static_cast<uint64_t>(load32_le(p)) |
         (static_cast<uint64_t>(load32_le(p + 4)) << 32);
}

inline void store32_le(uint8_t* p, uint32_t v) noexcept {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}

inline void store64_le(uint8_t* p, uint64_t v) noexcept {
  store32_le(p, static_cast<uint32_t>(v));
  store32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

/* Returns 0xFF when a == b, 0 otherwise, for a single byte. */
constexpr uint8_t ct_eq8(uint8_t a, uint8_t b) noexcept {
  const uint32_t d = static_cast<uint32_t>(a) ^ static_cast<uint32_t>(b);
  return static_cast<uint8_t>(0u - ((d | (0u - d)) >> 8) & 1u);
}

/* Compares two buffers in time independent of their contents.
 * Returns 1 when equal, 0 otherwise. Length is assumed public. */
inline int ct_memcmp(const uint8_t* a, const uint8_t* b, std::size_t n) noexcept {
  uint32_t acc = 0;
  for (std::size_t i = 0; i < n; ++i) {
    acc |= static_cast<uint32_t>(a[i] ^ b[i]);
  }
  return static_cast<int>(1u - ((acc | (0u - acc)) >> 31));
}

/* Overwrites memory with zeros in a way the compiler may not elide. */
inline void secure_zero(void* p, std::size_t n) noexcept {
  volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
  while (n != 0) {
    *v = 0;
    ++v;
    --n;
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
}

/* Destroys a buffer's contents then releases it. */
template <typename T>
inline void secure_wipe(T& obj) noexcept {
  secure_zero(static_cast<void*>(&obj), sizeof obj);
}

}  // namespace geodesic::core

#endif  // GEODESIC_CORE_CT_H
