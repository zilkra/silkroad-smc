#pragma once
// Terminal-safe rendering of server/player-provided text for human-readable output: printable ASCII and
// bytes >= 0x80 pass through, every byte < 0x20 and 0x7f becomes \xNN (no escape-sequence injection).
#include <initializer_list>
#include <sstream>
#include <string>

namespace smc {

inline std::string SafeText(const std::string &s) {
    static const char *digits = "0123456789abcdef";
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7f) {
            out += "\\x";
            out.push_back(digits[c >> 4]);
            out.push_back(digits[c & 0xf]);
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

// Concatenate printable pieces into one message (for Fail).
template <typename... Parts>
std::string Cat(const Parts &...parts) {
    std::ostringstream o;
    (void)std::initializer_list<int>{(o << parts, 0)...};
    return o.str();
}

// A quoted JSON string literal: escapes " and \\, bytes < 0x20 and 0x7f as \u00XX, and every byte >= 0x80 that
// is not part of a well-formed UTF-8 sequence as \u00XX (valid multibyte sequences pass through unchanged).
inline std::string JsonString(const std::string &s) {
    static const char *digits = "0123456789abcdef";
    auto cont = [&](size_t i) { return i < s.size() && (static_cast<unsigned char>(s[i]) & 0xc0) == 0x80; };
    auto esc = [&](std::string &o, unsigned char c) {
        o += "\\u00";
        o.push_back(digits[c >> 4]);
        o.push_back(digits[c & 0xf]);
    };
    std::string out = "\"";
    out.reserve(s.size() + 2);
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
            ++i;
        } else if (c < 0x20 || c == 0x7f) {
            esc(out, c);
            ++i;
        } else if (c < 0x80) {
            out.push_back(static_cast<char>(c));
            ++i;
        } else {
            size_t n = 0;   // sequence length; 0 = invalid lead
            if (c >= 0xc2 && c <= 0xdf) n = 2;
            else if (c >= 0xe0 && c <= 0xef) n = 3;
            else if (c >= 0xf0 && c <= 0xf4) n = 4;
            bool ok = n != 0;
            for (size_t k = 1; ok && k < n; ++k) ok = cont(i + k);
            if (ok && n == 3) {
                const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
                if ((c == 0xe0 && c1 < 0xa0) || (c == 0xed && c1 > 0x9f)) ok = false;   // overlong, surrogate
            } else if (ok && n == 4) {
                const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
                if ((c == 0xf0 && c1 < 0x90) || (c == 0xf4 && c1 > 0x8f)) ok = false;   // overlong, > U+10FFFF
            }
            if (ok) {
                out.append(s, i, n);
                i += n;
            } else {
                esc(out, c);
                ++i;
            }
        }
    }
    out.push_back('"');
    return out;
}

}  // namespace smc
