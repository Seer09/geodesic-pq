#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "core/keccak.h"
#include "core/pi.h"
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

int test_pi() {
    gt::begin_suite();

    uint8_t head[8];
    CHECK(core::pi_hex_digits(head, sizeof head));
    CHECK(std::memcmp(head, "243F6A88", sizeof head) == 0);
    CHECK(!core::pi_hex_digits(nullptr, 8));
    CHECK(!core::pi_hex_digits(head, core::kPiMaxHexDigits + 1));

    std::string want;
    const std::string path = std::string(GEODESIC_VECTORS_DIR) +
                             "/pi_hex.txt";
    CHECK(read_text(path, &want));
    while (!want.empty() && (want.back() == '\n' || want.back() == '\r'))
        want.pop_back();
    CHECK(want.size() >= 128);

    std::vector<uint8_t> got(want.size());
    CHECK(core::pi_hex_digits(got.data(), got.size()));
    CHECK(std::memcmp(got.data(), want.data(), want.size()) == 0);
    if (std::memcmp(got.data(), want.data(), want.size()) != 0) {
        std::printf("got  %.*s\nwant %.*s\n", 32,
                    reinterpret_cast<const char*>(got.data()), 32,
                    want.c_str());
    }

    /* A later block must also match the same independent computation. */
    std::vector<uint8_t> tail(256);
    CHECK(core::pi_hex_digits(tail.data(), tail.size()));
    CHECK(std::memcmp(tail.data(), want.data(), 128) == 0);

    /* The pinned 4 MiB table: exact size, pinned digest, and a prefix that
     * the in-repo BPP generator reproduces without any external tool. */
    std::string table;
    const std::string table_path = std::string(GEODESIC_VECTORS_DIR) +
                                   "/pi_table_4MiB.txt";
    CHECK(read_text(table_path, &table));
    CHECK(table.size() == 4u * 1024u * 1024u);
    if (table.size() == 4u * 1024u * 1024u) {
        std::vector<uint8_t> first(4096);
        CHECK(core::pi_hex_digits(first.data(), first.size()));
        CHECK(table.compare(0, first.size(),
                            reinterpret_cast<const char*>(first.data()),
                            first.size()) == 0);
    }

    std::string digests;
    const std::string digest_path = std::string(GEODESIC_VECTORS_DIR) +
                                    "/pi_table_4MiB.digests";
    CHECK(read_text(digest_path, &digests));
    const std::string marker = "sha3-256 ";
    const std::size_t at = digests.find(marker);
    CHECK(at != std::string::npos);
    std::string pin;
    if (at != std::string::npos) {
        pin = digests.substr(at + marker.size(), 64);
    }
    uint8_t digest[32];
    core::sha3_256(digest,
                   reinterpret_cast<const uint8_t*>(table.data()),
                   table.size());
    CHECK(pin.size() == 64 && gt::to_hex(digest, sizeof digest) == pin);

    return gt::summary("pi");
}
