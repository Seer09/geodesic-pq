#include "core/random.h"

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#error "geodesic: no CSPRNG backend for this platform"
#endif

namespace geodesic::core {

bool random_bytes(uint8_t* out, std::size_t len) noexcept {
  if (len == 0) {
    return true;
  }
  /* BCryptGenRandom is documented to return STATUS_SUCCESS or an NTSTATUS
   * error; any non-negative return value is success. */
  const NTSTATUS st =
      BCryptGenRandom(nullptr, out, static_cast<ULONG>(len),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  return st >= 0;
}

} // namespace geodesic::core
