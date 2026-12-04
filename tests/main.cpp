#include <cstdio>

int test_acvp();
int test_keccak();
int test_pi();
int test_aead();
int test_ntt();
int test_sigma_fp();
int test_sigma_mont();
int test_sigma_action();
int test_sigma_kem();
int test_curve25519();
int test_kem();
int test_kem_kat();
int test_hkdf();
int test_kdf();
int test_keyfile();
int test_container();
int test_hybrid();

int main() {
  int rc = 0;
  rc |= test_acvp();
  rc |= test_keccak();
  rc |= test_pi();
  rc |= test_aead();
  rc |= test_ntt();
  rc |= test_sigma_fp();
  rc |= test_sigma_mont();
  rc |= test_sigma_action();
rc |= test_sigma_kem();
  rc |= test_curve25519();
  rc |= test_kem();
  rc |= test_kem_kat();
  rc |= test_hkdf();
  rc |= test_kdf();
  rc |= test_keyfile();
  rc |= test_container();
  rc |= test_hybrid();

  if (rc == 0) {
    std::printf("ALL TESTS PASSED\n");
  } else {
    std::printf("TESTS FAILED\n");
  }
  return rc == 0 ? 0 : 1;
}