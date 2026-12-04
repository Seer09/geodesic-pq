cmake_minimum_required(VERSION 3.28)
project(geodesic_pq VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
add_compile_options(/W4 /WX /permissive- /utf-8 /Zc:__cplusplus /fp:precise)
add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX)
endif()

add_library(geodesic STATIC
src/acvp/acvp.cpp
src/acvp/json.cpp
src/api/geodesic.cpp
src/core/hkdf.cpp
src/core/kdf.cpp
src/core/keccak.cpp
src/core/pi.cpp
src/core/random.cpp
src/dem/aead.cpp
src/dem/container.cpp
src/dem/keyfile.cpp
src/dem/chacha20.cpp
src/dem/poly1305.cpp
src/ecc/curve25519.cpp
src/kem/hybrid.cpp
src/kem/mlkem.cpp
src/lat/compress.cpp
src/lat/kpke.cpp
src/lat/ntt.cpp
src/lat/poly.cpp
src/lat/sample.cpp
src/lat/serialize.cpp
src/sigma/fp.cpp
src/sigma/mont.cpp
src/sigma/action.cpp
src/sigma/kem.cpp)

if(WIN32)
target_link_libraries(geodesic PRIVATE bcrypt)
endif()

# Relative include paths resolve against this directory (CMAKE_CURRENT_SOURCE_DIR).
target_include_directories(geodesic PUBLIC include PRIVATE src)

enable_testing()

add_executable(geodesic_tests
tests/main.cpp
tests/test_acvp.cpp
tests/test_aead.cpp
tests/test_container.cpp
tests/test_curve25519.cpp
tests/test_hkdf.cpp
tests/test_hybrid.cpp
tests/test_kdf.cpp
tests/test_keyfile.cpp
tests/test_keccak.cpp
tests/test_pi.cpp
tests/test_kem.cpp
tests/test_kem_kat.cpp
tests/test_ntt.cpp
tests/test_sigma_fp.cpp
tests/test_sigma_mont.cpp
tests/test_sigma_action.cpp
tests/test_sigma_kem.cpp)
target_link_libraries(geodesic_tests PRIVATE geodesic)
target_include_directories(geodesic_tests PRIVATE src tests)
target_compile_definitions(geodesic_tests PRIVATE
  GEODESIC_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")

add_executable(geodesic_cli src/cli/main.cpp)
target_link_libraries(geodesic_cli PRIVATE geodesic)
target_include_directories(geodesic_cli PRIVATE src)

# Reproducible timing harness; numbers are quoted in docs/parameters.md.
add_executable(geodesic_bench analysis/bench/bench.cpp)

# Dudect-style constant-time smoke test (timing, so not a ctest).
add_executable(geodesic_ct analysis/ct/dudect_driver.cpp)
target_link_libraries(geodesic_ct PRIVATE geodesic)
target_include_directories(geodesic_ct PRIVATE src)
target_link_libraries(geodesic_bench PRIVATE geodesic)
target_include_directories(geodesic_bench PRIVATE src)

set_target_properties(geodesic_cli PROPERTIES OUTPUT_NAME geodesic)
target_link_libraries(geodesic_cli PRIVATE geodesic)
target_include_directories(geodesic_cli PRIVATE src)

# Deterministic mutation fuzz campaign (no external fuzzer required).
add_executable(geodesic_fuzz analysis/fuzz/fuzz_driver.cpp)
target_link_libraries(geodesic_fuzz PRIVATE geodesic)
target_include_directories(geodesic_fuzz PRIVATE src)

add_test(NAME geodesic_tests COMMAND geodesic_tests)
add_test(NAME geodesic_acvp_keygen COMMAND geodesic_cli acvp
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/acvp/keygen_prompt.json
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/acvp/keygen_expected.json)
add_test(NAME geodesic_acvp_encapdecap COMMAND geodesic_cli acvp
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/acvp/encapdecap_prompt.json
  ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/acvp/encapdecap_expected.json)
add_test(NAME geodesic_fuzz COMMAND geodesic_fuzz 2000 61453)
set_tests_properties(geodesic_fuzz PROPERTIES TIMEOUT 600)