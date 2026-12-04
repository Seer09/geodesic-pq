/* Operating-system randomness. */
#ifndef GEODESIC_CORE_RANDOM_H
#define GEODESIC_CORE_RANDOM_H

#include <cstddef>
#include <cstdint>

namespace geodesic::core {

/* Fills out with len bytes from the platform CSPRNG.
 * Returns false if the system call fails; the buffer contents are then
 * unspecified and must not be used. */
bool random_bytes(uint8_t* out, std::size_t len) noexcept;

} // namespace geodesic::core

#endif // GEODESIC_CORE_RANDOM_H
