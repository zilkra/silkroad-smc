// Known-answer and round-trip tests for the Blowfish ECB core.
//
// The key/plaintext/ciphertext rows are the published Blowfish test vectors
// (Schneier's tables, as circulated in Eric Young's bftest). Each row uses an
// 8-byte key and an 8-byte block; the ciphertext is the pair of 32-bit words
// EncodeBlock() returns.
#include "security/blowfish.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

int g_failures = 0;

void Fail(const char *check, const char *detail) {
    std::fprintf(stderr, "FAIL: %s (%s)\n", check, detail);
    ++g_failures;
}

bool FromHex(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        int value = 0;
        for (size_t half = 0; half < 2; ++half) {
            const char ch = hex[i * 2 + half];
            value <<= 4;
            if (ch >= '0' && ch <= '9') {
                value |= ch - '0';
            } else if (ch >= 'a' && ch <= 'f') {
                value |= ch - 'a' + 10;
            } else if (ch >= 'A' && ch <= 'F') {
                value |= ch - 'A' + 10;
            } else {
                return false;
            }
        }
        out[i] = static_cast<uint8_t>(value);
    }
    return hex[len * 2] == '\0';
}

uint32_t ReadBe32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

struct Vector {
    const char *key;
    const char *plain;
    uint32_t left;
    uint32_t right;
};

const Vector kVectors[] = {
    {"0000000000000000", "0000000000000000", 0x4ef99745u, 0x6198dd78u},
    {"ffffffffffffffff", "ffffffffffffffff", 0x51866fd5u, 0xb85ecb8au},
    {"3000000000000000", "1000000000000001", 0x7d856f9au, 0x613063f2u},
    {"1111111111111111", "1111111111111111", 0x2466dd87u, 0x8b963c9du},
    {"0123456789abcdef", "1111111111111111", 0x61f9c380u, 0x2281b096u},
    {"1111111111111111", "0123456789abcdef", 0x7d0cc630u, 0xafda1ec7u},
    {"fedcba9876543210", "0123456789abcdef", 0x0aceab0fu, 0xc6a0a28du},
    {"7ca110454a1a6e57", "01a1d6d039776742", 0x59c68245u, 0xeb05282bu},
};

void CheckVectors() {
    const size_t count = sizeof(kVectors) / sizeof(kVectors[0]);
    for (size_t i = 0; i < count; ++i) {
        const Vector &v = kVectors[i];
        uint8_t key[8];
        uint8_t plain[8];
        char detail[128];
        if (!FromHex(v.key, key, sizeof(key)) ||
            !FromHex(v.plain, plain, sizeof(plain))) {
            Fail("vector hex", v.key);
            continue;
        }

        dsf::Blowfish bf;
        bf.SetKey(key, sizeof(key));

        uint32_t left = ReadBe32(plain);
        uint32_t right = ReadBe32(plain + 4);
        bf.EncodeBlock(left, right);
        if (left != v.left || right != v.right) {
            std::snprintf(detail, sizeof(detail),
                          "row %u key %s: got %08x %08x want %08x %08x",
                          static_cast<unsigned>(i + 1), v.key, left, right,
                          v.left, v.right);
            Fail("encrypt matches published vector", detail);
        }

        // Decoding the ciphertext words must restore the plaintext words.
        bf.DecodeBlock(left, right);
        if (left != ReadBe32(plain) || right != ReadBe32(plain + 4)) {
            std::snprintf(detail, sizeof(detail), "row %u key %s",
                          static_cast<unsigned>(i + 1), v.key);
            Fail("decrypt restores the plaintext", detail);
        }
    }
}

void CheckBufferByteOrder() {
    // Encode() packs each 32-bit word little-endian: the zero key / zero block
    // row must serialise as 45 97 f9 4e 78 dd 98 61 on the wire.
    uint8_t key[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t block[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    const uint8_t expected[8] = {0x45, 0x97, 0xf9, 0x4e,
                                 0x78, 0xdd, 0x98, 0x61};
    dsf::Blowfish bf;
    bf.SetKey(key, sizeof(key));
    bf.Encode(block, sizeof(block));
    if (std::memcmp(block, expected, sizeof(block)) != 0) {
        Fail("Encode serialises words little-endian", "zero key, zero block");
    }
}

void CheckMultiBlockRoundTrip() {
    uint8_t key[16];
    for (size_t i = 0; i < sizeof(key); ++i) {
        key[i] = static_cast<uint8_t>(0x30 + i);
    }
    std::vector<uint8_t> buffer(24);  // three blocks
    for (size_t i = 0; i < buffer.size(); ++i) {
        buffer[i] = static_cast<uint8_t>(i * 37u + 11u);
    }
    const std::vector<uint8_t> original = buffer;

    dsf::Blowfish bf;
    bf.SetKey(key, sizeof(key));
    bf.Encode(buffer.data(), buffer.size());
    if (buffer == original) {
        Fail("encrypt changes a multi-block buffer", "ciphertext equals plaintext");
    }
    bf.Decode(buffer.data(), buffer.size());
    if (buffer != original) {
        Fail("decrypt restores a multi-block buffer", "buffer differs");
    }
}

} // namespace

int main() {
    CheckVectors();
    CheckBufferByteOrder();
    CheckMultiBlockRoundTrip();
    if (g_failures != 0) {
        std::fprintf(stderr, "%d blowfish check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("blowfish: all checks passed\n");
    return 0;
}
