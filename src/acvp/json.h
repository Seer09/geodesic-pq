/* Minimal JSON reader for NIST ACVP prompt/expectedResults files.
 *
 * ACVP files are plain RFC 8259 JSON. This parser supports the subset they
 * use (objects, arrays, strings with escapes, integers, booleans, null) and
 * rejects anything malformed with a byte offset. It is not a general-purpose
 * library: it exists so the ACVP harness can be built without a third-party
 * dependency. */
#ifndef GEODESIC_ACVP_JSON_H
#define GEODESIC_ACVP_JSON_H

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace geodesic::acvp {

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool boolean = false;
    std::string text;   /* string value, or the number literal */
    std::vector<Json> items;
    std::vector<std::pair<std::string, Json>> members;

    /* First member with this key, or nullptr. */
    const Json* find(const char* key) const noexcept;
};

/* Parses a complete JSON document. On failure returns false, leaves out
 * unspecified and writes a message with a byte offset to *error. */
bool json_parse(const std::string& text, Json* out, std::string* error);

/* True when value is an integer that fits in long. */
bool json_int(const Json& value, long* out) noexcept;

} // namespace geodesic::acvp

#endif // GEODESIC_ACVP_JSON_H