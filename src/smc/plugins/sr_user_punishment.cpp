// the SR_UserPunishment.dll wire codec.
// function is the builder or parser it follows. See src/smc/plugins/sr_user_punishment.h and
// docs/plugins/SR_UserPunishment.md.
#include "smc/plugins/sr_user_punishment.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace smc::sr_user_punishment {

namespace {
constexpr size_t kMassiveChunk = 4090;    // the GM's 0x600D data-chunk size (console-session.md d3)

void PutU8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PutU32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 24));
}

// [u16 len][bytes]; false when the string does not fit the u16 prefix.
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

    bool U8(uint8_t &v) {
        if (pos_ + 1 > body_.size()) return false;
        v = body_[pos_++];
        return true;
    }
    bool U32(uint32_t &v) {
        if (pos_ + 4 > body_.size()) return false;
        v = static_cast<uint32_t>(body_[pos_]) | (static_cast<uint32_t>(body_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[pos_ + 2]) << 16) | (static_cast<uint32_t>(body_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    bool Bytes(size_t n, std::vector<uint8_t> &v) {
        if (pos_ + n > body_.size()) return false;
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + n);
        pos_ += n;
        return true;
    }
    // A [u16 len][bytes] string; a length past the end fails (retail reads exactly `len` bytes,
    // :20225-20230).
    bool Str(std::string &v) {
        uint16_t len = 0;
        if (pos_ + 2 > body_.size()) return false;
        len = static_cast<uint16_t>(body_[pos_] | (body_[pos_ + 1] << 8));
        pos_ += 2;
        if (pos_ + len > body_.size()) return false;
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + len);
        pos_ += len;
        return true;
    }

private:
    const std::vector<uint8_t> &body_;
    size_t pos_ = 0;
};

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

}  // namespace

// ---- requests -----------------------------------------------------------------------------------

// SR_UserPunishment.dll (register) and :5909-5923 (update) -- the same payload:
// u8 job, u32 serialNo, u32 userJid, u8 blockType, [u16 len]template, u16 shardId, five strings,
// four 16-byte date fields.
silkroad::net::Packet BuildPunishmentChange(const PunishmentChange &change) {
    silkroad::net::Packet p;
    p.opcode = kInnerPunishmentChange;
    PutU8(p.body, change.job);
    PutU32(p.body, change.serial_no);
    PutU32(p.body, change.user_jid);
    PutU8(p.body, change.block_type);
    if (!PutStr(p.body, change.template_text)) return silkroad::net::Packet{};
    PutU16(p.body, change.shard_id);
    if (!PutStr(p.body, change.text1)) return silkroad::net::Packet{};
    if (!PutStr(p.body, change.text2)) return silkroad::net::Packet{};
    if (!PutStr(p.body, change.text3)) return silkroad::net::Packet{};
    if (!PutStr(p.body, change.text4)) return silkroad::net::Packet{};
    if (!PutStr(p.body, change.text5)) return silkroad::net::Packet{};
    for (const auto &date : change.dates) {
        p.body.insert(p.body.end(), date.begin(), date.end());
    }
    return p;
}

// 0x600D framing (console-session.md d1): announce [01][u16 chunks][u16 opcode], data [00][bytes].
std::vector<silkroad::net::Packet> MassiveFrames(const silkroad::net::Packet &inner) {
    std::vector<silkroad::net::Packet> frames;
    const size_t chunks = inner.body.empty() ? 0 : (inner.body.size() + kMassiveChunk - 1) / kMassiveChunk;
    if (chunks > 0xffff) return frames;
    silkroad::net::Packet announce;
    announce.opcode = 0x600d;
    PutU8(announce.body, 0x01);
    PutU16(announce.body, static_cast<uint16_t>(chunks));
    PutU16(announce.body, inner.opcode);
    frames.push_back(announce);
    for (size_t i = 0; i < chunks; ++i) {
        silkroad::net::Packet chunk;
        chunk.opcode = 0x600d;
        PutU8(chunk.body, 0x00);
        const size_t end = std::min(inner.body.size(), i * kMassiveChunk + kMassiveChunk);
        chunk.body.insert(chunk.body.end(), inner.body.begin() + i * kMassiveChunk, inner.body.begin() + end);
        frames.push_back(chunk);
    }
    return frames;
}

// SR_UserPunishment.dll -- 0x7407: one [u16 len] user id.
silkroad::net::Packet BuildPunishmentQuery(const std::string &user_id) {
    silkroad::net::Packet p;
    p.opcode = kOpPunishmentQuery;
    if (!PutStr(p.body, user_id)) return silkroad::net::Packet{};
    return p;
}

// SR_UserPunishment.dll -- 0x7405: one byte then the [u16 len] query.
silkroad::net::Packet BuildUserListQuery(uint8_t flag, const std::string &query) {
    silkroad::net::Packet p;
    p.opcode = kOpUserListQuery;
    PutU8(p.body, flag);
    if (!PutStr(p.body, query)) return silkroad::net::Packet{};
    return p;
}

// ---- answers ------------------------------------------------------------------------------------

namespace {
std::string CStr(const std::vector<uint8_t> &b, size_t off, size_t max) {
    size_t n = 0;
    while (n < max && b[off + n] != 0) ++n;
    return std::string(reinterpret_cast<const char *>(b.data()) + off, n);
}
uint32_t Le32At(const std::vector<uint8_t> &b, size_t o) {
    return static_cast<uint32_t>(b[o]) | (static_cast<uint32_t>(b[o + 1]) << 8) | (static_cast<uint32_t>(b[o + 2]) << 16) |
           (static_cast<uint32_t>(b[o + 3]) << 24);
}
void DecodePunishmentRecord(PunishmentRecord &rec) {
    if (rec.raw.size() != kPunishmentRecordBytes) return;
    const std::vector<uint8_t> &b = rec.raw;
    rec.serial_no = Le32At(b, 0);
    rec.user_jid = Le32At(b, 4);
    rec.block_type = b[8];
    rec.executor = CStr(b, 9, 128);
    rec.shard_id = static_cast<uint16_t>(b[0x89] | (b[0x8a] << 8));
    rec.char_name = CStr(b, 0x8b, 64);
    rec.char_info = CStr(b, 0xcb, 256);
    rec.pos_info = CStr(b, 0x1cb, 64);
    rec.guide = CStr(b, 0x20b, 512);
    rec.description = CStr(b, 0x40b, 1024);
    for (size_t i = 0; i < 4; ++i) {
        std::copy(b.begin() + 0x80b + 16 * i, b.begin() + 0x80b + 16 * (i + 1), rec.dates[i].begin());
    }
}
}  // namespace

std::array<uint8_t, 16> MakeDate16(uint16_t year, uint16_t month, uint16_t day, uint16_t hour, uint16_t minute,
                                   uint16_t second) {
    std::array<uint8_t, 16> d{};
    const uint16_t f[6] = {year, month, day, hour, minute, second};
    for (size_t i = 0; i < 6; ++i) {
        d[2 * i] = static_cast<uint8_t>(f[i] & 0xff);
        d[2 * i + 1] = static_cast<uint8_t>(f[i] >> 8);
    }
    return d;
}

PunishmentChange BuildLiftChange(const PunishmentRecord &record, const std::array<uint8_t, 16> &now) {
    PunishmentChange c;
    c.job = 1;
    c.serial_no = record.serial_no;
    c.user_jid = record.user_jid;
    c.block_type = record.block_type;
    c.template_text = record.executor;
    c.shard_id = record.shard_id;
    c.text1 = record.char_name;
    c.text2 = record.char_info;
    c.text3 = record.pos_info;
    c.text4 = record.guide;
    c.text5 = record.description;
    c.dates = {record.dates[0], record.dates[1], now, record.dates[3]};
    return c;
}


// SR_UserPunishment.dll -- [u8 result]; on 1, [u32 userJid]; when it is not -1, five
// strings, then (continuation byte, 0x84c record)* with the zero byte ending the page.
bool ParsePunishmentList(const silkroad::net::Packet &pkt, PunishmentListResult &out, std::string &why) {
    out = PunishmentListResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpPunishmentList, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result != kPunishmentListOk) return true;   // :5068 -- nothing else is read
    if (!r.U32(out.user_jid)) {
        why = "truncated user jid";
        return false;
    }
    if (out.user_jid == kPunishmentNoUserJid) return true;   // :5070-5071 "cannot find user"
    for (auto &text : out.text) {
        if (!r.Str(text)) {   // :5093-5097
            why = "truncated user field string";
            return false;
        }
    }
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated continuation flag";
        return false;
    }
    while (more != 0) {
        PunishmentRecord rec;
        if (!r.Bytes(kPunishmentRecordBytes, rec.raw)) {   // :5130
            why = "truncated punishment record";
            return false;
        }
        if (rec.raw.size() > 0x84b) rec.status = rec.raw[0x84b];   // :5138
        DecodePunishmentRecord(rec);
        out.records.push_back(std::move(rec));
        if (!r.U8(more)) {
            why = "truncated continuation flag";
            return false;
        }
    }
    return true;
}

// SR_UserPunishment.dll -- [u8 a][u8 b], then a third byte when a != 1.
bool ParsePunishmentResult(const silkroad::net::Packet &pkt, PunishmentResult &out, std::string &why) {
    out = PunishmentResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpPunishmentResult, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.a) || !r.U8(out.b)) {
        why = "truncated result";
        return false;
    }
    if (out.a != kPunishmentJobDone) {
        if (!r.U8(out.reason)) {   // :6020
            why = "truncated failure reason";
            return false;
        }
        out.has_reason = true;
    }
    return true;
}

// SR_UserPunishment.dll -- [u8 status]; only status 1 reads (continuation byte,
// 0xa5 record)* with the zero byte ending the page.
bool ParseUserListPage(const silkroad::net::Packet &pkt, PunishmentUserListResult &out, std::string &why) {
    out = PunishmentUserListResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpUserListPage, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.status)) {
        why = "truncated status byte";
        return false;
    }
    if (out.status != kUserListPageCheck) return true;   // :8526 -- no page follows
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated continuation flag";
        return false;
    }
    while (more != 0) {
        UserListRow row;
        if (!r.Bytes(kUserListRecordBytes, row.raw)) {   // :8532
            why = "truncated user record";
            return false;
        }
        row.block_state = row.raw[0x84];   // :8541-8549
        // +4 is a NUL-terminated char buffer (:8552), not a [u16 len] string.
        const size_t start = 4;
        size_t end = start;
        while (end < row.raw.size() && row.raw[end] != 0) ++end;
        row.user_id.assign(row.raw.begin() + start, row.raw.begin() + end);
        out.rows.push_back(std::move(row));
        if (!r.U8(more)) {
            why = "truncated continuation flag";
            return false;
        }
    }
    return true;
}

const char *PunishmentReasonText(uint8_t reason) {
    // Entries 2..5 of the six names pushed at :6014-6019; the server's reason byte is entry - 1.
    switch (reason) {
    case 1: return "db error";
    case 2: return "user already blocked";
    case 3: return "invalid serialno";
    case 4: return "invalid job";
    default: return "";
    }
}

const char *PunishmentJobText(uint8_t job) {
    switch (job) {
    case 0: return "register";
    case 1: return "update";
    default: return "";
    }
}

const char *PunishmentStatusText(uint8_t status) {
    // The 0xb407 record statuses at :5138-5153.
    switch (status) {
    case 0: return "executing";
    case 1: return "deleted for update";
    case 2: return "updated";
    case 4: return "expired";
    default: return "";
    }
}

}  // namespace smc::sr_user_punishment