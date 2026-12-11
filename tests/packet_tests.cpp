// Packet framing tests: header fields, payload round trips, the secure flag and
// short/oversized input. The packet layer carries an opaque body, so each
// scalar width the wire uses is encoded into the body and read back.
#include "net/packet.h"
#include "security/sro_security.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void Check(bool condition, const char *check, const char *detail) {
    if (condition) {
        return;
    }
    std::fprintf(stderr, "FAIL: %s (%s)\n", check, detail);
    ++g_failures;
}

size_t RoundUp8(size_t value) {
    return (value + 7u) & ~static_cast<size_t>(7u);
}

uint16_t Le16At(const std::vector<uint8_t> &bytes, size_t offset) {
    return static_cast<uint16_t>(bytes[offset] |
                                 (static_cast<uint16_t>(bytes[offset + 1]) << 8));
}

void PutU8(std::vector<uint8_t> &bytes, uint8_t value) {
    bytes.push_back(value);
}

void PutU16(std::vector<uint8_t> &bytes, uint16_t value) {
    bytes.push_back(static_cast<uint8_t>(value));
    bytes.push_back(static_cast<uint8_t>(value >> 8));
}

void PutU32(std::vector<uint8_t> &bytes, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        bytes.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }
}

void PutU64(std::vector<uint8_t> &bytes, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        bytes.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }
}

void PutText(std::vector<uint8_t> &bytes, const std::string &text) {
    PutU16(bytes, static_cast<uint16_t>(text.size()));
    bytes.insert(bytes.end(), text.begin(), text.end());
}

uint8_t ReadU8(const std::vector<uint8_t> &bytes, size_t offset) {
    return bytes[offset];
}

uint16_t ReadU16(const std::vector<uint8_t> &bytes, size_t offset) {
    return Le16At(bytes, offset);
}

uint32_t ReadU32(const std::vector<uint8_t> &bytes, size_t offset) {
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i) {
        value |= static_cast<uint32_t>(bytes[offset + i]) << (i * 8);
    }
    return value;
}

uint64_t ReadU64(const std::vector<uint8_t> &bytes, size_t offset) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<uint64_t>(bytes[offset + i]) << (i * 8);
    }
    return value;
}

std::string ReadText(const std::vector<uint8_t> &bytes, size_t offset) {
    const uint16_t len = ReadU16(bytes, offset);
    return std::string(bytes.begin() + offset + 2,
                       bytes.begin() + offset + 2 + len);
}

std::vector<uint8_t> BuildBody() {
    std::vector<uint8_t> body;
    PutU8(body, 0x5a);
    PutU16(body, 0x1234);
    PutU32(body, 0x89abcdefu);
    PutU64(body, 0x0123456789abcdefULL);
    PutText(body, "packet body");
    return body;
}

void CheckBodyFields(const std::vector<uint8_t> &body, const char *where) {
    Check(body.size() == 28, where, "payload length");
    Check(ReadU8(body, 0) == 0x5a, where, "u8 round trip");
    Check(ReadU16(body, 1) == 0x1234, where, "u16 round trip");
    Check(ReadU32(body, 3) == 0x89abcdefu, where, "u32 round trip");
    Check(ReadU64(body, 7) == 0x0123456789abcdefULL, where, "u64 round trip");
    Check(ReadText(body, 15) == "packet body", where, "length-prefixed text");
}

void CheckPlainFrame() {
    const std::vector<uint8_t> body = BuildBody();
    dsf::Packet packet;
    packet.opcode = 0x704c;
    packet.body = body;

    const std::vector<uint8_t> frame = packet.Frame();
    Check(frame.size() == 6 + body.size(), "Frame size", "header plus body");
    Check(static_cast<size_t>(Le16At(frame, 0)) == body.size(),
          "Frame size field", "body length");
    Check(Le16At(frame, 2) == 0x704c, "Frame opcode", "opcode low byte first");
    Check(frame[4] == 0 && frame[5] == 0, "Frame security bytes", "zero without a cipher");
    Check(std::memcmp(frame.data() + 6, body.data(), body.size()) == 0,
          "Frame body", "body copied verbatim");

    const dsf::Packet parsed = dsf::Packet::Parse(frame);
    Check(parsed.opcode == 0x704c, "Parse opcode", "plaintext frame");
    Check(parsed.body == body, "Parse body", "plaintext frame");
    Check(parsed.count == 0 && parsed.crc == 0,
          "Parse security bytes", "plaintext frame");
    Check(!parsed.encrypted, "Parse secure flag", "plaintext frame is unflagged");
    CheckBodyFields(parsed.body, "parsed plaintext body");
}

void CheckSecureFlagWithoutCipher() {
    std::vector<uint8_t> body(12, 0x11);
    dsf::Packet packet;
    packet.opcode = 0x0102;
    packet.body = body;
    const std::vector<uint8_t> frame = packet.Frame(nullptr, true);
    Check(static_cast<size_t>(Le16At(frame, 0)) == (0x8000u | body.size()),
          "Frame secure flag", "0x8000 bit marks an encrypted frame");
    Check(std::memcmp(frame.data() + 6, body.data(), body.size()) == 0,
          "Frame body without a cipher", "body left in the clear");
}

void CheckWiredCountAndCrc() {
    static const uint8_t key[8] = {0x11, 0x22, 0x33, 0x44,
                                   0x55, 0x66, 0x77, 0x88};
    const uint32_t count_seed = 0x01020304u;
    const uint32_t crc_seed = 0x77u;

    dsf::SroSecurity tx;
    tx.SetSessionKey(key);
    tx.InitializeCount(count_seed);
    tx.InitializeCrc(crc_seed);

    dsf::SroSecurity twin;
    twin.SetSessionKey(key);
    twin.InitializeCount(count_seed);
    const uint8_t expected_count = twin.NextCountByte();

    dsf::Packet packet;
    packet.opcode = 0x0b01;
    packet.body.assign(6, 0x40);
    const std::vector<uint8_t> frame = packet.Frame(&tx, false);
    Check(frame[4] == expected_count, "Frame count byte",
          "the cipher advances the count generator");
    // The crc field is zeroed while the crc is computed, then filled in.
    std::vector<uint8_t> covered = frame;
    covered[5] = 0;
    const uint8_t expected_crc = tx.ComputeCrcByte(covered.data(), covered.size());
    char detail[96];
    std::snprintf(detail, sizeof(detail), "frame %02x, recomputed %02x",
                  static_cast<unsigned>(frame[5]),
                  static_cast<unsigned>(expected_crc));
    Check(frame[5] == expected_crc, "Frame crc byte", detail);

    // Pinned values for this seed and frame: a regression guard on the count
    // generator and the crc table, not only on their wiring.
    Check(expected_count == 0x3b, "count generator known value",
          "seed 0x01020304 yields 0x3b on the first step");
    Check(frame[5] == 0xaf, "crc known value",
          "seed 0x77 over this frame yields 0xaf");
}

void CheckEncryptedRoundTrip() {
    static const uint8_t key[8] = {0x00, 0x11, 0x22, 0x33,
                                   0x44, 0x55, 0x66, 0x77};
    dsf::SroSecurity security;
    security.SetSessionKey(key);

    const std::vector<uint8_t> body = BuildBody();
    dsf::Packet packet;
    packet.opcode = 0x704c;
    packet.body = body;

    const uint8_t count = 0x34;
    const uint8_t crc = 0x56;
    const std::vector<uint8_t> frame =
        packet.FrameEncrypted(security, count, crc);
    Check(static_cast<size_t>(Le16At(frame, 0)) == (0x8000u | body.size()),
          "FrameEncrypted size field", "secure flag and body length");
    Check(frame.size() == 2 + RoundUp8(4 + body.size()),
          "FrameEncrypted size", "padded to an 8-byte multiple");

    const dsf::Packet parsed = dsf::Packet::ParseEncrypted(frame, security);
    Check(parsed.opcode == 0x704c, "ParseEncrypted opcode", "decrypted frame");
    Check(parsed.body == body, "ParseEncrypted body", "decrypted frame");
    Check(parsed.count == count && parsed.crc == crc,
          "ParseEncrypted security bytes", "count and crc survive encryption");
    Check(parsed.encrypted, "ParseEncrypted secure flag", "the 0x8000 bit is remembered");
    CheckBodyFields(parsed.body, "decrypted body");
}

void CheckPlaintextThroughParseEncrypted() {
    dsf::SroSecurity security;
    dsf::Packet packet;
    packet.opcode = 0x0901;
    packet.body = {1, 2, 3};
    const std::vector<uint8_t> frame = packet.Frame();
    const dsf::Packet parsed = dsf::Packet::ParseEncrypted(frame, security);
    Check(parsed.opcode == packet.opcode && parsed.body == packet.body,
          "ParseEncrypted plaintext frame", "delegates to Parse");
    Check(!parsed.encrypted, "ParseEncrypted plaintext flag", "left unflagged");
}

void CheckSecureRelay() {
    static const uint8_t body[3] = {0xde, 0xad, 0x01};
    std::vector<uint8_t> frame(2 + RoundUp8(4 + sizeof(body)), 0);
    const uint16_t size_field = static_cast<uint16_t>(0x8000u | sizeof(body));
    frame[0] = static_cast<uint8_t>(size_field);
    frame[1] = static_cast<uint8_t>(size_field >> 8);
    frame[2] = 0x4c;  // opcode 0x704c, low byte first
    frame[3] = 0x70;
    frame[4] = 0x07;  // client count
    frame[5] = 0x00;  // client crc
    std::memcpy(frame.data() + 6, body, sizeof(body));

    const dsf::Packet parsed = dsf::Packet::ParseSecureRelay(frame);
    Check(parsed.opcode == 0x704c, "ParseSecureRelay opcode", "clear-text secure frame");
    Check(parsed.body.size() == sizeof(body) &&
              std::memcmp(parsed.body.data(), body, sizeof(body)) == 0,
          "ParseSecureRelay body", "padding is not payload");
    Check(parsed.count == 0x07 && parsed.crc == 0x00,
          "ParseSecureRelay security bytes", "client count preserved");
    Check(parsed.encrypted, "ParseSecureRelay secure flag", "marked for relay");

    dsf::Packet plain;
    plain.opcode = 0x0b02;
    plain.body = {9, 9};
    const dsf::Packet via_relay = dsf::Packet::ParseSecureRelay(plain.Frame());
    Check(via_relay.opcode == plain.opcode && via_relay.body == plain.body,
          "ParseSecureRelay plaintext frame", "delegates to Parse");
}

void CheckShortInput() {
    const std::vector<uint8_t> nothing;
    const dsf::Packet empty_packet = dsf::Packet::Parse(nothing);
    Check(empty_packet.opcode == 0 && empty_packet.body.empty(),
          "Parse empty frame", "no read past the end");

    const std::vector<uint8_t> five = {0x10, 0x00, 0x4c, 0x70, 0x00};
    const dsf::Packet short_frame = dsf::Packet::Parse(five);
    Check(short_frame.opcode == 0 && short_frame.body.empty(),
          "Parse frame shorter than a header", "returns an empty packet");

    // A header that claims more body than the buffer holds must never expose
    // bytes that are not there; whether the frame is clamped or rejected is
    // left to the parser.
    const std::vector<uint8_t> truncated = {0x40, 0x00, 0x4c, 0x70,
                                            0x01, 0x02, 0xaa, 0xbb,
                                            0xcc, 0xdd};
    const dsf::Packet clamped = dsf::Packet::Parse(truncated);
    const size_t available = truncated.size() - 6;
    bool no_overread = clamped.body.size() <= available;
    if (no_overread && !clamped.body.empty()) {
        no_overread = std::memcmp(clamped.body.data(), truncated.data() + 6,
                                  clamped.body.size()) == 0;
    }
    Check(no_overread, "Parse truncated body",
          "body holds only bytes present in the frame");

    const std::vector<uint8_t> bad_secure = {0x04, 0x80, 0x4c, 0x70};
    const dsf::Packet bad = dsf::Packet::ParseEncrypted(bad_secure, dsf::SroSecurity());
    Check(bad.opcode == 0 && bad.body.empty(),
          "ParseEncrypted short frame", "rejected without a read past the end");

    const dsf::Packet bad_relay = dsf::Packet::ParseSecureRelay(bad_secure);
    Check(bad_relay.opcode == 0 && bad_relay.body.empty(),
          "ParseSecureRelay short frame", "rejected without a read past the end");
}

} // namespace

int main() {
    CheckPlainFrame();
    CheckSecureFlagWithoutCipher();
    CheckWiredCountAndCrc();
    CheckEncryptedRoundTrip();
    CheckPlaintextThroughParseEncrypted();
    CheckSecureRelay();
    CheckShortInput();
    if (g_failures != 0) {
        std::fprintf(stderr, "%d packet check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("packet: all checks passed\n");
    return 0;
}
