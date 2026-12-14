// SR_UserData.dll codec. See cpp/include/silkroad/smc/plugins/sr_user_data.h and docs/plugins/SR_UserData.md.
#include "silkroad/smc/plugins/sr_user_data.h"

#include <cstring>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_data {

namespace {

void PutU8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PutU32(std::vector<uint8_t> &b, uint32_t v) {
    for (int shift = 0; shift < 32; shift += 8) b.push_back(static_cast<uint8_t>(v >> shift));
}

// [u16 len][bytes] (FUN_1000fba0, FUN_10011d80); false when the string does not fit.
bool PutStr(std::vector<uint8_t> &b, const std::string &s) {
    if (s.size() > 0xffff) return false;
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
    return true;
}

// A strict little-endian body reader: every take checks the bytes are still inside the body.
class Reader {
public:
    explicit Reader(const std::vector<uint8_t> &body) : body_(body) {}

    size_t Left() const { return body_.size() - pos_; }

    bool U8(uint8_t &v) {
        if (pos_ + 1 > body_.size()) return false;
        v = body_[pos_++];
        return true;
    }
    bool U16(uint16_t &v) {
        if (pos_ + 2 > body_.size()) return false;
        v = static_cast<uint16_t>(body_[pos_] | (body_[pos_ + 1] << 8));
        pos_ += 2;
        return true;
    }
    bool F32(float &v) {
        uint32_t bits = 0;
        if (!U32(bits)) return false;
        std::memcpy(&v, &bits, sizeof(v));
        return true;
    }
    bool U32(uint32_t &v) {
        if (pos_ + 4 > body_.size()) return false;
        v = static_cast<uint32_t>(body_[pos_]) | (static_cast<uint32_t>(body_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[pos_ + 2]) << 16) | (static_cast<uint32_t>(body_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    bool U64(uint64_t &v) {
        uint32_t lo = 0;
        uint32_t hi = 0;
        if (!U32(lo) || !U32(hi)) return false;
        v = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    }
    // One [u16 len][bytes] string (FUN_1000f5d0): a length past the end is a truncation, not a
    // clamp, because the reader's own copy would run off the message.
    bool Str(std::string &s) {
        uint16_t len = 0;
        if (!U16(len)) return false;
        if (pos_ + len > body_.size()) return false;
        s.assign(body_.begin() + pos_, body_.begin() + pos_ + len);
        pos_ += len;
        return true;
    }
    bool Raw(size_t n, std::vector<uint8_t> &out) {
        if (pos_ + n > body_.size()) return false;
        out.assign(body_.begin() + pos_, body_.begin() + pos_ + n);
        pos_ += n;
        return true;
    }
    size_t left() const { return body_.size() - pos_; }

private:
    const std::vector<uint8_t> &body_;
    size_t pos_ = 0;
};

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

// A NUL-terminated field inside a fixed-width record (FUN_1001cd40's two _strcpy_s calls).
std::string FixedText(const std::vector<uint8_t> &raw, size_t offset, size_t width) {
    std::string s;
    for (size_t i = 0; i < width && offset + i < raw.size(); ++i) {
        if (raw[offset + i] == 0) break;
        s.push_back(static_cast<char>(raw[offset + i]));
    }
    return s;
}

}  // namespace

// ---- requests -----------------------------------------------------------------------------------

// SR_UserData.dll FUN_10010380 / FUN_10013a30: 4, 0, "SMC", "", "", serial, then 0x32 (u32).
silkroad::net::Packet BuildHistoryBySerial(const std::string &serial) {
    silkroad::net::Packet p;
    p.opcode = kInnerHistory;
    PutU8(p.body, 4);
    PutU8(p.body, 0);
    if (!PutStr(p.body, "SMC")) return silkroad::net::Packet{};
    if (!PutStr(p.body, "")) return silkroad::net::Packet{};
    if (!PutStr(p.body, "")) return silkroad::net::Packet{};
    if (!PutStr(p.body, serial)) return silkroad::net::Packet{};
    PutU32(p.body, 0x32);
    return p;
}

// SR_UserData.dll, the page request sites listed in the header: page, name, then the tail of that page.
silkroad::net::Packet BuildCharDetail(uint8_t page, const std::string &name, uint32_t extra) {
    bool tail = false;
    switch (page) {
        case 1: case 2: case 3: case 4: case 5: case 6: case 8: case 9: case 0xc: case 0xe:
            if (extra != 0) return silkroad::net::Packet{};
            break;
        case 7: case 0xb:
            if (extra != 0) return silkroad::net::Packet{};
            tail = true;
            break;
        case 0xa:
            tail = true;
            break;
        default:
            return silkroad::net::Packet{};
    }
    silkroad::net::Packet p;
    p.opcode = kInnerDetail;
    PutU8(p.body, page);
    if (!PutStr(p.body, name)) return silkroad::net::Packet{};
    if (tail) PutU32(p.body, extra);
    return p;
}

// SR_UserData.dll FUN_1001c5b0 -- body id, 0x4008, the mode, [u16 len]nickname.
silkroad::net::Packet BuildNickSearch(uint8_t mode, const std::string &nickname) {
    silkroad::net::Packet p;
    p.opcode = kInnerNick;
    PutU8(p.body, mode);
    if (!PutStr(p.body, nickname)) return silkroad::net::Packet{};   // len 0 when the name is NULL
    return p;
}

// SR_UserData.dll FUN_10019a90 -- 0x4010, u8 1, u32 fortress id.
silkroad::net::Packet BuildSiegeSearch(uint32_t fortress_id) {
    silkroad::net::Packet p;
    p.opcode = kInnerSiege;
    PutU8(p.body, 1);
    PutU32(p.body, fortress_id);
    return p;
}

// SR_UserData.dll FUN_1001c000 -- 0x400c, the two combo bytes.
silkroad::net::Packet BuildTwoKeyRefresh(uint8_t first, uint8_t second) {
    silkroad::net::Packet p;
    p.opcode = kInnerRanking;
    PutU8(p.body, first);
    PutU8(p.body, second);
    return p;
}

// ---- answers ------------------------------------------------------------------------------------

// FUN_10001840: result, error code or page.
bool ParsePageData(const silkroad::net::Packet &pkt, PageDataResult &out, std::string &why) {
    out = PageDataResult();
    if (!ExpectOpcode(pkt, kOpPageData, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == 2) {
        out.failed = true;
        if (!r.U8(out.error_code)) {
            why = "truncated error code";
            return false;
        }
        return true;
    }
    if (!r.U8(out.page)) {
        why = "truncated page number";
        return false;
    }
    if (out.page != 1) {
        r.Raw(r.left(), out.payload);   // Unconfirmed: only page 1's field list is decoded
        return true;
    }
    // FUN_1000ea60, in the export's read order.
    UserPage &u = out.user;
    if (!r.U8(u.a) || !r.Str(u.ref_code) || !r.Str(u.b) || !r.U8(u.level) || !r.U8(u.max_level) || !r.U64(u.exp) ||
        !r.U32(u.skill_exp) || !r.U16(u.strength) || !r.U16(u.intellect) || !r.U64(u.gold) || !r.U32(u.skill_points) || !r.U16(u.j) ||
        !r.U8(u.hwan_count) || !r.U32(u.hp) || !r.U32(u.mp) || !r.Str(u.region_name) || !r.U16(u.region) || !r.F32(u.pos_x) ||
        !r.F32(u.pos_y) || !r.F32(u.pos_z) || !r.U8(u.s) || !r.U16(u.t) || !r.U32(u.u) || !r.Str(u.last_logout) ||
        !r.Str(u.w) || !r.Str(u.x) || !r.U8(u.y) || !r.U8(u.z) || !r.U32(u.aa) || !r.U32(u.ab) ||
        !r.U32(u.ac)) {
        why = "truncated page-1 field";
        return false;
    }
    out.has_user_page = true;
    return true;
}

// FUN_10001ce0 + FUN_1001cd40.
bool ParseNickPage(const silkroad::net::Packet &pkt, NickPageResult &out, std::string &why) {
    out = NickPageResult();
    if (!ExpectOpcode(pkt, kOpNickPage, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == 2) {
        out.failed = true;
        if (!r.U8(out.error_code)) {
            why = "truncated error code";
            return false;
        }
        return true;
    }
    if (!r.U8(out.flag) || !r.U16(out.shard)) {   // then
        why = "truncated page header";
        return false;
    }
    uint8_t more = 0;
    if (!r.U8(more)) {   // the first continuation byte
        why = "truncated entry flag";
        return false;
    }
    while (more != 0) {
        std::vector<uint8_t> raw;
        if (!r.Raw(0xc0, raw)) {
            why = "truncated 192-byte record";
            return false;
        }
        NickEntry e;
        e.name = FixedText(raw, 0, 128);    // (0x80 bytes)
        e.nick = FixedText(raw, 128, 64);   // (0x40 bytes)
        out.entries.push_back(std::move(e));
        if (!r.U8(more)) {
            why = "truncated continuation byte";
            return false;
        }
    }
    return true;
}

// FUN_10001c10 + FUN_1001c140.
bool ParseItemPage(const silkroad::net::Packet &pkt, ItemPageResult &out, std::string &why) {
    out = ItemPageResult();
    if (!ExpectOpcode(pkt, kOpItemPage, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == 2) {
        out.failed = true;
        if (!r.U8(out.error_code)) {
            why = "truncated error code";
            return false;
        }
        return true;
    }
    uint8_t more = 0;
    if (!r.U8(out.first) || !r.U8(out.second) || !r.U8(more)) {
        why = "truncated page header";
        return false;
    }
    while (more != 0) {
        std::vector<uint8_t> raw;
        if (!r.Raw(0x17, raw)) {
            why = "truncated 23-byte record";
            return false;
        }
        out.records.push_back(std::move(raw));
        if (!r.U8(more)) {
            why = "truncated continuation byte";
            return false;
        }
    }
    return true;
}

// FUN_10019110.
const char *UnionRankName(uint8_t rank) {
    switch (rank) {
        case 1: return "Commander";
        case 2: return "Vice Commander";
        case 4: return "Officer";
        case 8: return "Manufacturer";
        case 0x10: return "Tamer";
        case 0x20: return "Engineer";
        default: return "Unknown";
    }
}

// FUN_10001b30 + FUN_10019110.
bool ParseUnionPage(const silkroad::net::Packet &pkt, UnionPageResult &out, std::string &why) {
    out = UnionPageResult();
    if (!ExpectOpcode(pkt, kOpUnionPage, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == 2) {
        out.failed = true;
        if (!r.U8(out.error_code)) {
            why = "truncated error code";
            return false;
        }
        return true;
    }
    if (!r.U8(out.flag)) {
        why = "truncated flag byte";
        return false;
    }
    if (out.flag != 1) return true;   // only flag 1 runs the union parser
    out.has_union = true;
    if (!r.Str(out.union_name) || !r.U16(out.field) || !r.U64(out.value) ||
        !r.Str(out.introduction) || !r.U8(out.introduction_flag) || !r.U32(out.member_count)) {
        why = "truncated union header";
        return false;
    }
    for (uint32_t i = 0; i < out.member_count; ++i) {
        UnionMember m;
        if (!r.Str(m.name) || !r.U8(m.rank)) {
            why = "truncated union member";
            return false;
        }
        out.members.push_back(std::move(m));
    }
    uint32_t count = 0;
    if (!r.U32(count)) {
        why = "truncated second list count";
        return false;
    }
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t v = 0;
        if (!r.U32(v)) {
            why = "truncated second list record";
            return false;
        }
        out.records.push_back(v);
    }
    if (!r.U8(out.siege_flags)) {
        why = "truncated siege flags byte";
        return false;
    }
    uint32_t entries = 0;
    if (!r.U32(entries)) {
        why = "truncated siege entry count";
        return false;
    }
    for (uint32_t i = 0; i < entries && r.Left() > 0; ++i) {   // the server may send fewer than it announces
        uint8_t kind = 0;
        std::string text;
        if (!r.U8(kind) || !r.Str(text)) {
            why = "truncated siege entry";
            return false;
        }
        out.siege_entries.emplace_back(kind, std::move(text));
    }
    return true;   // trailing bytes are ignored, as retail does
}

// console-session.md c3: {u8 02, u16 target, u16 inner opcode}.
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why) {
    out = RelayError();
    if (!ExpectOpcode(pkt, kOpRelayError, why)) return false;
    Reader r(pkt.body);
    uint8_t kind = 0;
    if (!r.U8(kind) || !r.U16(out.body_id) || !r.U16(out.opcode)) {
        why = "truncated 0xb203 failure body";
        return false;
    }
    if (kind != 0x02) {
        why = "0xb203 body is not a relay failure (first byte is not 02)";
        return false;
    }
    return true;
}

}  // namespace silkroad::smc::sr_user_data