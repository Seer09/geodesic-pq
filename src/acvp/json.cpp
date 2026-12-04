#include "acvp/json.h"

#include <cstdio>
#include <cstdlib>
#include <limits>

namespace geodesic::acvp {
namespace {

constexpr int kMaxDepth = 128;

class Parser {
public:
    Parser(const std::string& text, std::string* error)
        : begin_(text.data()), p_(text.data()), end_(text.data() + text.size()),
          error_(error) {}

    bool parse(Json* out) {
        if (!value(out, 0)) return false;
        skip_ws();
        if (p_ != end_) return fail("trailing characters after document");
        return true;
    }

private:
    const char* begin_;
    const char* p_;
    const char* end_;
    std::string* error_;

    bool fail(const char* what) {
        if (error_ != nullptr && error_->empty()) {
            char buf[160];
            std::snprintf(buf, sizeof buf, "%s at byte %lld", what,
                          static_cast<long long>(p_ - begin_));
            *error_ = buf;
        }
        return false;
    }

    void skip_ws() {
        while (p_ != end_ && (*p_ == ' ' || *p_ == '\t' || *p_ == '\n' ||
                              *p_ == '\r')) {
            ++p_;
        }
    }

    bool literal(const char* word) {
        for (const char* w = word; *w != '\0'; ++w, ++p_) {
            if (p_ == end_ || *p_ != *w) return false;
        }
        return true;
    }

    static int hex_value(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool hex4(unsigned* out) {
        if (end_ - p_ < 4) return fail("truncated \\u escape");
        unsigned v = 0;
        for (int i = 0; i < 4; ++i) {
            const int d = hex_value(p_[i]);
            if (d < 0) return fail("bad \\u escape");
            v = (v << 4) | static_cast<unsigned>(d);
        }
        p_ += 4;
        *out = v;
        return true;
    }

    static void append_utf8(std::string* out, unsigned cp) {
        if (cp < 0x80) {
            out->push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out->push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool string(std::string* out) {
        if (p_ == end_ || *p_ != '"') return fail("expected string");
        ++p_;
        out->clear();
        while (p_ != end_) {
            const unsigned char c = static_cast<unsigned char>(*p_++);
            if (c == '"') return true;
            if (c < 0x20) return fail("control character in string");
            if (c != '\\') {
                out->push_back(static_cast<char>(c));
                continue;
            }
            if (p_ == end_) return fail("truncated escape");
            const char e = *p_++;
            switch (e) {
                case '"': out->push_back('"'); break;
                case '\\': out->push_back('\\'); break;
                case '/': out->push_back('/'); break;
                case 'b': out->push_back('\b'); break;
                case 'f': out->push_back('\f'); break;
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case 'u': {
                    unsigned cp = 0;
                    if (!hex4(&cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (end_ - p_ < 6 || p_[0] != '\\' || p_[1] != 'u')
                            return fail("unpaired high surrogate");
                        p_ += 2;
                        unsigned lo = 0;
                        if (!hex4(&lo)) return false;
                        if (lo < 0xDC00 || lo > 0xDFFF)
                            return fail("bad low surrogate");
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return fail("unpaired low surrogate");
                    }
                    append_utf8(out, cp);
                    break;
                }
                default:
                    return fail("unknown escape");
            }
        }
        return fail("unterminated string");
    }

    bool number(Json* out) {
        const char* start = p_;
        if (p_ != end_ && *p_ == '-') ++p_;
        if (p_ == end_) return fail("truncated number");
        if (*p_ == '0') {
            ++p_;
            if (p_ != end_ && *p_ >= '0' && *p_ <= '9')
                return fail("leading zero in number");
        } else if (*p_ >= '1' && *p_ <= '9') {
            while (p_ != end_ && *p_ >= '0' && *p_ <= '9') ++p_;
        } else {
            return fail("bad number");
        }
        if (p_ != end_ && *p_ == '.') {
            ++p_;
            const char* digits = p_;
            while (p_ != end_ && *p_ >= '0' && *p_ <= '9') ++p_;
            if (p_ == digits) return fail("empty fraction");
        }
        if (p_ != end_ && (*p_ == 'e' || *p_ == 'E')) {
            ++p_;
            if (p_ != end_ && (*p_ == '+' || *p_ == '-')) ++p_;
            const char* digits = p_;
            while (p_ != end_ && *p_ >= '0' && *p_ <= '9') ++p_;
            if (p_ == digits) return fail("empty exponent");
        }
        out->type = Json::Type::Number;
        out->text.assign(start, static_cast<std::size_t>(p_ - start));
        return true;
    }

    bool value(Json* out, int depth) {
        if (depth > kMaxDepth) return fail("nesting too deep");
        skip_ws();
        if (p_ == end_) return fail("unexpected end of input");
        switch (*p_) {
            case '{': return object(out, depth);
            case '[': return array(out, depth);
            case '"':
                out->type = Json::Type::String;
                return string(&out->text);
            case 't':
                if (!literal("true")) return fail("bad literal");
                out->type = Json::Type::Bool;
                out->boolean = true;
                return true;
            case 'f':
                if (!literal("false")) return fail("bad literal");
                out->type = Json::Type::Bool;
                out->boolean = false;
                return true;
            case 'n':
                if (!literal("null")) return fail("bad literal");
                out->type = Json::Type::Null;
                return true;
            default:
                return number(out);
        }
    }

    bool array(Json* out, int depth) {
        ++p_; /* '[' */
        out->type = Json::Type::Array;
        out->items.clear();
        skip_ws();
        if (p_ != end_ && *p_ == ']') {
            ++p_;
            return true;
        }
        for (;;) {
            Json item;
            if (!value(&item, depth + 1)) return false;
            out->items.push_back(std::move(item));
            skip_ws();
            if (p_ == end_) return fail("unterminated array");
            if (*p_ == ',') {
                ++p_;
                continue;
            }
            if (*p_ == ']') {
                ++p_;
                return true;
            }
            return fail("expected ',' or ']'");
        }
    }

    bool object(Json* out, int depth) {
        ++p_; /* '{' */
        out->type = Json::Type::Object;
        out->members.clear();
        skip_ws();
        if (p_ != end_ && *p_ == '}') {
            ++p_;
            return true;
        }
        for (;;) {
            skip_ws();
            std::string key;
            if (!string(&key)) return false;
            skip_ws();
            if (p_ == end_ || *p_ != ':') return fail("expected ':'");
            ++p_;
            Json value_json;
            if (!value(&value_json, depth + 1)) return false;
            out->members.emplace_back(std::move(key), std::move(value_json));
            skip_ws();
            if (p_ == end_) return fail("unterminated object");
            if (*p_ == ',') {
                ++p_;
                continue;
            }
            if (*p_ == '}') {
                ++p_;
                return true;
            }
            return fail("expected ',' or '}'");
        }
    }
};

} // namespace

const Json* Json::find(const char* key) const noexcept {
    if (type != Type::Object) return nullptr;
    for (const auto& member : members) {
        if (member.first == key) return &member.second;
    }
    return nullptr;
}

bool json_parse(const std::string& text, Json* out, std::string* error) {
    if (out == nullptr) return false;
    if (error != nullptr) error->clear();
    Parser parser(text, error);
    Json root;
    if (!parser.parse(&root)) return false;
    *out = std::move(root);
    return true;
}

bool json_int(const Json& value, long* out) noexcept {
    if (value.type != Json::Type::Number || out == nullptr) return false;
    const std::string& s = value.text;
    if (s.empty()) return false;
    std::size_t i = 0;
    const bool negative = s[0] == '-';
    if (negative) ++i;
    if (i == s.size()) return false;
    unsigned long long acc = 0;
    const unsigned long long limit =
        static_cast<unsigned long long>(std::numeric_limits<long>::max());
    for (; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        const unsigned digit = static_cast<unsigned>(s[i] - '0');
        if (acc > (limit - digit) / 10) return false;
        acc = acc * 10 + digit;
    }
    *out = negative ? -static_cast<long>(acc) : static_cast<long>(acc);
    return true;
}

} // namespace geodesic::acvp