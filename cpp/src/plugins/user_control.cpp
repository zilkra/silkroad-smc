// UserControl.dll codec.
// follows. See cpp/include/silkroad/smc/plugins/user_control.h and docs/plugins/UserControl.md.
#include "silkroad/smc/plugins/user_control.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

namespace user_control {

namespace {

constexpr size_t kIpWidth = 0x10;   // the 16-byte login time (SYSTEMTIME)

// A strict little-endian body reader: every take checks the bytes are still inside the body.
class Reader {
public:
    explicit Reader(const std::vector<uint8_t> &body) : body_(body) {}

    bool U8(uint8_t &v) {
        if (pos_ + 1 > body_.size()) return Fail();
        v = body_[pos_++];
        return true;
    }
    bool U16(uint16_t &v) {
        if (pos_ + 2 > body_.size()) return Fail();
        v = static_cast<uint16_t>(body_[pos_] | (body_[pos_ + 1] << 8));
        pos_ += 2;
        return true;
    }
    bool U32(uint32_t &v) {
        if (pos_ + 4 > body_.size()) return Fail();
        v = static_cast<uint32_t>(body_[pos_]) | (static_cast<uint32_t>(body_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[pos_ + 2]) << 16) | (static_cast<uint32_t>(body_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    // Exactly `n` raw bytes (the 16-byte login time).
    bool Raw(size_t n, uint8_t *dest) {
        if (pos_ + n > body_.size()) return Fail();
        std::copy(body_.begin() + pos_, body_.begin() + pos_ + n, dest);
        pos_ += n;
        return true;
    }
    // [u16 len][bytes]: a length past the end of the body fails (reads the length/ the bytes).
    bool Str(std::string &v) {
        uint16_t len = 0;
        if (!U16(len)) {
            why_ = "truncated: missing a string length";
            return false;
        }
        if (pos_ + len > body_.size()) {
            why_ = "truncated: string length past the end of the body";
            return false;
        }
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + len);
        pos_ += len;
        return true;
    }

    const std::string &why() const { return why_; }

private:
    bool Fail() {
        if (why_.empty()) why_ = "truncated: incomplete user row";
        return false;
    }

    const std::vector<uint8_t> &body_;
    size_t pos_ = 0;
    std::string why_;
};

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

}  // namespace

namespace {
silkroad::net::Packet BuildTextRequest(uint16_t opcode, const std::string &text) {
    silkroad::net::Packet p;
    if (text.empty() || text.size() > kMaxRequestText) return p;
    p.opcode = opcode;
    p.body.push_back(static_cast<uint8_t>(text.size()));
    p.body.push_back(static_cast<uint8_t>(text.size() >> 8));
    p.body.insert(p.body.end(), text.begin(), text.end());
    return p;
}
}  // namespace

// push 0x7200 at 0x10001fe5, string append 0x100041b0.
silkroad::net::Packet BuildUserQuery(const std::string &text) { return BuildTextRequest(kOpUserQuery, text); }

// push 0x7201 at 0x1000216d, string append 0x100041b0.
silkroad::net::Packet BuildBan(const std::string &name) { return BuildTextRequest(kOpBan, name); }

// UserControl.dll -- result byte, the non-page byte, then flag/row/flag.
bool ParseUserList(const silkroad::net::Packet &pkt, UserListResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpUserList, why)) return false;
    Reader r(pkt.body);
    UserListResult result;
    if (!r.U8(result.result)) {
        why = "truncated: missing the result byte";
        return false;
    }
    if (result.result != kPageFollows) {
        // The handler reads one further byte and returns without touching the list.
        if (!r.U8(result.extra)) {
            why = "truncated: missing the byte after a non-page result";
            return false;
        }
        out = result;
        return true;
    }
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated: missing the row continuation byte";
        return false;
    }
    while (more != 0) {
        UserRow row;
        if (!r.U32(row.client_ip) || !r.U32(row.jid) || !r.U8(row.grade) || !r.Str(row.user_id) ||
            !r.U8(row.content_id) || !r.U16(row.shard_id) || !r.Raw(kIpWidth, row.login_time.data())) {
            why = r.why();
            return false;
        }
        result.rows.push_back(std::move(row));
        if (!r.U8(more)) {
            why = "truncated: missing the row continuation byte";
            return false;
        }
    }
    out = std::move(result);   // bytes after the final zero flag are ignored, as retail returns
    return true;
}

// UserControl.dll.
bool ParseBanResult(const silkroad::net::Packet &pkt, BanResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpBanResult, why)) return false;
    if (pkt.body.empty()) {
        why = "truncated: missing the result byte";
        return false;
    }
    BanResult result;
    result.result = pkt.body[0];
    if (result.result == kBanFailed) {
        if (pkt.body.size() < 2) {
            why = "truncated: missing the reason byte";
            return false;
        }
        result.reason = pkt.body[1];
    }
    out = result;
    return true;
}

const char *BanReasonText(uint8_t reason) {
    switch (reason) {
    case kBanReasonNoUser: return "cannot find user";
    case kBanReasonRelay: return "relay failed";
    default: return "";
    }
}

std::string Ipv4Text(uint32_t client_ip) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", client_ip & 0xffu, (client_ip >> 8) & 0xffu, (client_ip >> 16) & 0xffu,
                  client_ip >> 24);
    return buf;
}

LoginTime LoginTimeOf(const UserRow &row) {
    uint16_t w[8];
    for (int i = 0; i < 8; ++i) w[i] = static_cast<uint16_t>(row.login_time[2 * i] | (row.login_time[2 * i + 1] << 8));
    LoginTime t;
    t.year = w[0]; t.month = w[1]; t.day_of_week = w[2]; t.day = w[3];
    t.hour = w[4]; t.minute = w[5]; t.second = w[6]; t.milliseconds = w[7];
    return t;
}

std::string LoginTimeText(const UserRow &row) {
    const LoginTime t = LoginTimeOf(row);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u", t.year, t.month, t.day, t.hour, t.minute, t.second);
    return buf;
}

const char *GradeText(uint8_t grade) {
    switch (grade) {
    case 0: return "invalid";
    case 1: return "official";
    case 2: return "charged";
    case 3: return "franchised (pcbang)";
    case 4: return "gratis (free)";
    default: return "unknown";
    }
}

}  // namespace user_control

}  // namespace silkroad::smc
