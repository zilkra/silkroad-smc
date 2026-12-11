// MD5 tests: the RFC 1321 appendix A.5 suite plus the byte-pointer overload.
#include "security/md5.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

namespace {

int g_failures = 0;

void CheckDigest(const char *text, const char *expected, int index) {
    const std::string got = dsf::Md5Hex(std::string(text));
    if (got != expected) {
        std::fprintf(stderr,
                     "FAIL: RFC 1321 A.5 case %d: got %s want %s\n",
                     index, got.c_str(), expected);
        ++g_failures;
        return;
    }
    if (got.size() != 32) {
        std::fprintf(stderr,
                     "FAIL: RFC 1321 A.5 case %d: digest is not 32 hex chars\n",
                     index);
        ++g_failures;
    }
    for (size_t i = 0; i < got.size(); ++i) {
        if (!((got[i] >= '0' && got[i] <= '9') ||
              (got[i] >= 'a' && got[i] <= 'f'))) {
            std::fprintf(stderr,
                         "FAIL: RFC 1321 A.5 case %d: digest is not lowercase hex\n",
                         index);
            ++g_failures;
            return;
        }
    }
}

void CheckByteOverload() {
    // The length-form overload must hash exactly len bytes, embedded NUL
    // included, and agree with the string overload on the same bytes.
    const uint8_t abc[3] = {'a', 'b', 'c'};
    if (dsf::Md5Hex(abc, sizeof(abc)) != dsf::Md5Hex(std::string("abc"))) {
        std::fprintf(stderr, "FAIL: byte overload disagrees on \"abc\"\n");
        ++g_failures;
    }

    const uint8_t nul[1] = {0x00};
    const std::string expected = "93b885adfe0da089cdf634904fd59f71";
    const std::string got = dsf::Md5Hex(nul, sizeof(nul));
    if (got != expected) {
        std::fprintf(stderr, "FAIL: single NUL byte: got %s want %s\n",
                     got.c_str(), expected.c_str());
        ++g_failures;
    }
}

} // namespace

int main() {
    // RFC 1321, appendix A.5, in order.
    CheckDigest("", "d41d8cd98f00b204e9800998ecf8427e", 1);
    CheckDigest("a", "0cc175b9c0f1b6a831c399e269772661", 2);
    CheckDigest("abc", "900150983cd24fb0d6963f7d28e17f72", 3);
    CheckDigest("message digest", "f96b697d7cb7938d525a2f31aaf161d0", 4);
    CheckDigest("abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b", 5);
    CheckDigest("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f", 6);
    CheckDigest("1234567890123456789012345678901234567890"
                "1234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a", 7);
    CheckByteOverload();
    if (g_failures != 0) {
        std::fprintf(stderr, "%d md5 check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("md5: all checks passed\n");
    return 0;
}
