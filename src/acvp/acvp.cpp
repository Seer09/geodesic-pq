#include "acvp/acvp.h"

#include <cstdio>
#include <cstring>
#include <map>
#include <utility>

#include "acvp/json.h"
#include "core/keccak.h"
#include "kem/mlkem.h"

namespace geodesic::acvp {
namespace {

constexpr std::size_t kEkBytes = kem::MLKEM768_EK_BYTES;
constexpr std::size_t kDkBytes = kem::MLKEM768_DK_BYTES;
constexpr std::size_t kCtBytes = kem::MLKEM768_CT_BYTES;
constexpr std::size_t kSsBytes = kem::MLKEM768_SS_BYTES;
constexpr std::size_t kDkPkeBytes = 384 * 3;  /* 1152 for k = 3 */
constexpr std::size_t kHashBytes = 32;

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hex_to_bytes(const Json* value, std::vector<uint8_t>* out) {
    if (value == nullptr || value->type != Json::Type::String) return false;
    const std::string& s = value->text;
    if (s.size() % 2 != 0) return false;
    out->assign(s.size() / 2, 0);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int hi = hex_digit(s[i]);
        const int lo = hex_digit(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        (*out)[i / 2] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool get_int(const Json& object, const char* key, long* out) {
    const Json* value = object.find(key);
    return value != nullptr && json_int(*value, out);
}

bool get_bytes(const Json& object, const char* key, std::size_t want,
               std::vector<uint8_t>* out) {
    return hex_to_bytes(object.find(key), out) && out->size() == want;
}

void fail(Report* report, long tg, long tc, const char* what) {
    ++report->failures;
    if (report->diagnostics.size() < 25) {
        char buf[192];
        std::snprintf(buf, sizeof buf, "tg %ld tc %ld: %s", tg, tc, what);
        report->diagnostics.emplace_back(buf);
    }
}

using TestMap = std::map<long, const Json*>;
struct ExpectedGroup {
    const Json* group = nullptr;
    TestMap tests;
};
using GroupMap = std::map<long, ExpectedGroup>;

bool collect_expected(const Json& root, GroupMap* out, std::string* error) {
    const Json* groups = root.find("testGroups");
    if (groups == nullptr || groups->type != Json::Type::Array) {
        *error = "expectedResults: missing testGroups array";
        return false;
    }
    for (const Json& group : groups->items) {
        long tg = 0;
        if (!get_int(group, "tgId", &tg)) {
            *error = "expectedResults: group without integer tgId";
            return false;
        }
        const Json* tests = group.find("tests");
        if (tests == nullptr || tests->type != Json::Type::Array) {
            *error = "expectedResults: group without tests array";
            return false;
        }
        ExpectedGroup eg;
        eg.group = &group;
        for (const Json& test : tests->items) {
            long tc = 0;
            if (!get_int(test, "tcId", &tc)) {
                *error = "expectedResults: test without integer tcId";
                return false;
            }
            eg.tests[tc] = &test;
        }
        (*out)[tg] = std::move(eg);
    }
    return true;
}

const Json* expected_test(const GroupMap& groups, long tg, long tc) {
    const auto group = groups.find(tg);
    if (group == groups.end()) return nullptr;
    const auto test = group->second.tests.find(tc);
    return test == group->second.tests.end() ? nullptr : test->second;
}

bool check_bool(const Json& test, const char* key, bool* out) {
    const Json* value = test.find(key);
    if (value == nullptr || value->type != Json::Type::Bool) return false;
    *out = value->boolean;
    return true;
}

bool run_keygen(const Json& prompt_test, const Json* want, Report* report,
                long tg, long tc) {
    std::vector<uint8_t> d, z, ek, dk;
    if (!get_bytes(prompt_test, "d", 32, &d) ||
        !get_bytes(prompt_test, "z", 32, &z)) {
        fail(report, tg, tc, "malformed seeds");
        return false;
    }
    if (want == nullptr || !get_bytes(*want, "ek", kEkBytes, &ek) ||
        !get_bytes(*want, "dk", kDkBytes, &dk)) {
        fail(report, tg, tc, "missing expected ek/dk");
        return false;
    }
    uint8_t got_ek[kEkBytes];
    uint8_t got_dk[kDkBytes];
    if (!kem::mlkem768_keypair_derand(got_ek, got_dk, d.data(), z.data())) {
        fail(report, tg, tc, "keypair_derand rejected");
        return false;
    }
    ++report->keygen;
    if (std::memcmp(got_ek, ek.data(), kEkBytes) != 0) {
        fail(report, tg, tc, "encapsulation key mismatch");
    } else if (std::memcmp(got_dk, dk.data(), kDkBytes) != 0) {
        fail(report, tg, tc, "decapsulation key mismatch");
    }
    return true;
}

bool run_encapsulation(const Json& prompt_test, const Json* want,
                       Report* report, long tg, long tc) {
    std::vector<uint8_t> ek, m, ct, ss;
    if (!get_bytes(prompt_test, "ek", kEkBytes, &ek) ||
        !get_bytes(prompt_test, "m", 32, &m)) {
        fail(report, tg, tc, "malformed ek/m");
        return false;
    }
    if (want == nullptr || !get_bytes(*want, "c", kCtBytes, &ct) ||
        !get_bytes(*want, "k", kSsBytes, &ss)) {
        fail(report, tg, tc, "missing expected c/k");
        return false;
    }
    uint8_t got_ct[kCtBytes];
    uint8_t got_ss[kSsBytes];
    if (!kem::mlkem768_encaps_derand(got_ct, got_ss, ek.data(), m.data())) {
        fail(report, tg, tc, "encapsulation key rejected");
        return false;
    }
    ++report->encapsulation;
    if (std::memcmp(got_ct, ct.data(), kCtBytes) != 0) {
        fail(report, tg, tc, "ciphertext mismatch");
    } else if (std::memcmp(got_ss, ss.data(), kSsBytes) != 0) {
        fail(report, tg, tc, "shared secret mismatch");
    }
    return true;
}

bool run_decapsulation(const Json& prompt_test, const Json* want,
                       Report* report, long tg, long tc) {
    std::vector<uint8_t> dk, ct, ss;
    if (!get_bytes(prompt_test, "dk", kDkBytes, &dk) ||
        !get_bytes(prompt_test, "c", kCtBytes, &ct)) {
        fail(report, tg, tc, "malformed dk/c");
        return false;
    }
    if (want == nullptr || !get_bytes(*want, "k", kSsBytes, &ss)) {
        fail(report, tg, tc, "missing expected k");
        return false;
    }
    uint8_t got[kSsBytes];
    kem::mlkem768_decaps(got, ct.data(), dk.data());
    ++report->decapsulation;
    if (std::memcmp(got, ss.data(), kSsBytes) != 0) {
        fail(report, tg, tc, "shared secret mismatch");
    }
    return true;
}

bool run_ek_check(const Json& prompt_test, const Json* want, Report* report,
                  long tg, long tc) {
    std::vector<uint8_t> ek;
    bool expected = false;
    if (!get_bytes(prompt_test, "ek", kEkBytes, &ek) || want == nullptr ||
        !check_bool(*want, "testPassed", &expected)) {
        fail(report, tg, tc, "malformed key-check vector");
        return false;
    }
    ++report->ek_check;
    if (kem::mlkem768_ek_valid(ek.data()) != expected) {
        fail(report, tg, tc, "encapsulation key check mismatch");
    }
    return true;
}

/* FIPS 203 decapsulation key check: the embedded ek passes the modulus
 * check and dk stores H(ek) correctly (dk = dkPKE || ek || H(ek) || z). */
bool dk_is_valid(const uint8_t* dk) {
    const uint8_t* ek = dk + kDkPkeBytes;
    if (!kem::mlkem768_ek_valid(ek)) return false;
    uint8_t digest[kHashBytes];
    core::sha3_256(digest, ek, kEkBytes);
    return std::memcmp(digest, ek + kEkBytes, kHashBytes) == 0;
}

bool run_dk_check(const Json& prompt_test, const Json* want, Report* report,
                  long tg, long tc) {
    std::vector<uint8_t> dk;
    bool expected = false;
    if (!get_bytes(prompt_test, "dk", kDkBytes, &dk) || want == nullptr ||
        !check_bool(*want, "testPassed", &expected)) {
        fail(report, tg, tc, "malformed key-check vector");
        return false;
    }
    ++report->dk_check;
    if (dk_is_valid(dk.data()) != expected) {
        fail(report, tg, tc, "decapsulation key check mismatch");
    }
    return true;
}

bool run_group(const Json& group, const char* mode, const GroupMap& expected,
               Report* report) {
    long tg = 0;
    if (!get_int(group, "tgId", &tg)) return false;
    const Json* tests = group.find("tests");
    if (tests == nullptr || tests->type != Json::Type::Array) return false;

    const Json* parameter = group.find("parameterSet");
    if (parameter == nullptr || parameter->type != Json::Type::String) {
        return false;
    }
    if (parameter->text != "ML-KEM-768") {
        report->skipped += static_cast<unsigned>(tests->items.size());
        return true;
    }

    enum class Fn { Keygen, Encaps, Decaps, EkCheck, DkCheck };
    Fn fn = Fn::Keygen;
    if (std::strcmp(mode, "keyGen") == 0) {
        fn = Fn::Keygen;
    } else if (std::strcmp(mode, "encapDecap") == 0) {
        const Json* f = group.find("function");
        if (f == nullptr || f->type != Json::Type::String) return false;
        if (f->text == "encapsulation") {
            fn = Fn::Encaps;
        } else if (f->text == "decapsulation") {
            fn = Fn::Decaps;
        } else if (f->text == "encapsulationKeyCheck") {
            fn = Fn::EkCheck;
        } else if (f->text == "decapsulationKeyCheck") {
            fn = Fn::DkCheck;
        } else {
            return false;
        }
    } else {
        return false;
    }

    for (const Json& test : tests->items) {
        long tc = 0;
        if (!get_int(test, "tcId", &tc)) return false;
        const Json* want = expected_test(expected, tg, tc);
        switch (fn) {
            case Fn::Keygen:
                run_keygen(test, want, report, tg, tc);
                break;
            case Fn::Encaps:
                run_encapsulation(test, want, report, tg, tc);
                break;
            case Fn::Decaps:
                run_decapsulation(test, want, report, tg, tc);
                break;
            case Fn::EkCheck:
                run_ek_check(test, want, report, tg, tc);
                break;
            case Fn::DkCheck:
                run_dk_check(test, want, report, tg, tc);
                break;
        }
    }
    return true;
}

} // namespace

bool mlkem768_run(const std::string& prompt_json,
                  const std::string& expected_json, Report* report,
                  std::string* error) {
    if (report == nullptr) return false;
    *report = Report{};
    if (error != nullptr) error->clear();

    Json prompt;
    Json expected;
    if (!json_parse(prompt_json, &prompt, error)) return false;
    if (!json_parse(expected_json, &expected, error)) return false;

    const Json* algorithm = prompt.find("algorithm");
    const Json* expected_algorithm = expected.find("algorithm");
    if (algorithm == nullptr || expected_algorithm == nullptr ||
        algorithm->type != Json::Type::String ||
        expected_algorithm->type != Json::Type::String ||
        algorithm->text != "ML-KEM" || expected_algorithm->text != "ML-KEM") {
        *error = "not an ML-KEM ACVP pair";
        return false;
    }

    const Json* mode = prompt.find("mode");
    const Json* expected_mode = expected.find("mode");
    if (mode == nullptr || expected_mode == nullptr ||
        mode->type != Json::Type::String ||
        expected_mode->type != Json::Type::String ||
        mode->text != expected_mode->text) {
        *error = "prompt and expected modes disagree";
        return false;
    }
    if (mode->text != "keyGen" && mode->text != "encapDecap") {
        *error = "unsupported ACVP mode";
        return false;
    }

    GroupMap groups;
    if (!collect_expected(expected, &groups, error)) return false;

    const Json* prompt_groups = prompt.find("testGroups");
    if (prompt_groups == nullptr ||
        prompt_groups->type != Json::Type::Array) {
        *error = "prompt: missing testGroups array";
        return false;
    }
    for (const Json& group : prompt_groups->items) {
        if (!run_group(group, mode->text.c_str(), groups, report)) {
            *error = "malformed prompt group";
            return false;
        }
    }
    return true;
}

} // namespace geodesic::acvp