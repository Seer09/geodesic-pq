#include <cstdio>
#include <fstream>
#include <string>

#include "acvp/acvp.h"
#include "harness.h"

using namespace geodesic;

namespace {

bool read_text(const std::string& path, std::string* out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        return false;
    }
    out->assign(std::istreambuf_iterator<char>(f),
                std::istreambuf_iterator<char>());
    return true;
}

} // namespace

int test_acvp() {
    gt::begin_suite();

    const std::string dir = std::string(GEODESIC_VECTORS_DIR) + "/acvp";
    std::string kp, ke, ep, ee, error;
    CHECK(read_text(dir + "/keygen_prompt.json", &kp));
    CHECK(read_text(dir + "/keygen_expected.json", &ke));
    CHECK(read_text(dir + "/encapdecap_prompt.json", &ep));
    CHECK(read_text(dir + "/encapdecap_expected.json", &ee));

    acvp::Report keygen;
    CHECK(acvp::mlkem768_run(kp, ke, &keygen, &error));
    CHECK(keygen.failures == 0);
    CHECK(keygen.keygen == 25);
    CHECK(keygen.skipped == 50);
    CHECK(keygen.checked() == 25);
    for (const std::string& line : keygen.diagnostics) {
        std::fprintf(stderr, "  keygen: %s\n", line.c_str());
    }

    acvp::Report encap;
    CHECK(acvp::mlkem768_run(ep, ee, &encap, &error));
    CHECK(encap.failures == 0);
    CHECK(encap.encapsulation == 25);
    CHECK(encap.decapsulation == 10);
    CHECK(encap.ek_check == 10);
    CHECK(encap.dk_check == 10);
    CHECK(encap.skipped == 110);
    CHECK(encap.checked() == 55);
    for (const std::string& line : encap.diagnostics) {
        std::fprintf(stderr, "  encap: %s\n", line.c_str());
    }

    /* A one-digit change in the expected ek must be reported as a vector
     * mismatch, not as a structural error. */
    std::string mutated = ke;
    const std::string field = "\"ek\": \"";
    /* Groups are ordered 512, 768, 1024 with 25 tests each: the 26th ek
     * belongs to the first ML-KEM-768 keyGen test. */
    std::size_t at = std::string::npos;
    std::size_t from = 0;
    for (int i = 0; i < 26 && from != std::string::npos; ++i) {
        at = mutated.find(field, from);
        if (at != std::string::npos) {
            from = at + field.size();
        }
    }
    CHECK(at != std::string::npos);
    if (at != std::string::npos) {
        const std::size_t digit = at + field.size();
        mutated[digit] = mutated[digit] == '0' ? '1' : '0';
        acvp::Report bad;
        CHECK(acvp::mlkem768_run(kp, mutated, &bad, &error));
        CHECK(bad.failures == 1);
        CHECK(bad.keygen == 25);
    }

    /* Malformed JSON is a hard error, not a test-vector failure. */
    acvp::Report broken;
    CHECK(!acvp::mlkem768_run("{", ke, &broken, &error));
    CHECK(!error.empty());

    return gt::summary("acvp");
}