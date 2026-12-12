// Minimal assertion helpers for the standalone test programs.
//
// Every tests/<name>.cpp is compiled into its own executable (see CMakeLists.txt)
// and prints one PASS/FAIL line per case. A case that fails increments
// check::g_failures; the generated main() reports the count and exits non-zero.
// Standard library only, no test framework.
#pragma once

#include <cstdio>
#include <string>

namespace check {

inline int g_failures = 0;
inline int g_skipped = 0;

// A check that needs an artifact which lives outside the repository reports a
// visible SKIP instead of passing silently, so a degraded run cannot read as full.
inline bool available(bool present, const char *what, const char *why) {
    if (!present) {
        std::printf("SKIP %s: %s\n", what, why);
        ++g_skipped;
        return false;
    }
    return true;
}

inline void eq(const std::string &a, const std::string &b, const char *what) {
    if (a != b) {
        std::printf("FAIL %s: '%s' != '%s'\n", what, a.c_str(), b.c_str());
        ++g_failures;
    }
}

inline void eq_u(unsigned a, unsigned b, const char *what) {
    if (a != b) {
        std::printf("FAIL %s: %u != %u\n", what, a, b);
        ++g_failures;
    }
}

inline void is_true(bool c, const char *what) {
    if (!c) {
        std::printf("FAIL %s: expected true\n", what);
        ++g_failures;
    }
}

}  // namespace check
