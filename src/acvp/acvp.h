/* NIST ACVP ML-KEM-768 harness.
 *
 * Consumes the prompt/expectedResults JSON pair published for FIPS 203 and
 * checks GEODESIC-PQ's ML-KEM-768 implementation against every ML-KEM-768
 * test in the file: keyGen, encapsulation, decapsulation, encapsulation-key
 * check and decapsulation-key check. Non-768 parameter sets are counted as
 * skipped, not silently ignored. */
#ifndef GEODESIC_ACVP_ACVP_H
#define GEODESIC_ACVP_ACVP_H

#include <string>
#include <vector>

namespace geodesic::acvp {

struct Report {
    unsigned keygen = 0;
    unsigned encapsulation = 0;
    unsigned decapsulation = 0;
    unsigned ek_check = 0;
    unsigned dk_check = 0;
    unsigned skipped = 0;
    unsigned failures = 0;
    std::vector<std::string> diagnostics; /* first failures only */

    unsigned checked() const noexcept {
        return keygen + encapsulation + decapsulation + ek_check + dk_check;
    }
};

/* Runs both files, filling *report. Returns false only for a malformed or
 * inconsistent pair (parse error, algorithm/mode mismatch, bad structure);
 * vector mismatches are reported in failures. */
bool mlkem768_run(const std::string& prompt_json,
                  const std::string& expected_json, Report* report,
                  std::string* error);

} // namespace geodesic::acvp

#endif // GEODESIC_ACVP_ACVP_H