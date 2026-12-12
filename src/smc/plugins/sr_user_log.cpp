// the SR_UserLog.dll wire codec.
// the builder or parser it follows. See src/smc/plugins/sr_user_log.h and
// docs/plugins/SR_UserLog.md.
#include "smc/plugins/sr_user_log.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace smc::sr_user_log {

namespace {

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
    bool U16(uint16_t &v) {
        if (pos_ + 2 > body_.size()) return false;
        v = static_cast<uint16_t>(body_[pos_] | (body_[pos_ + 1] << 8));
        pos_ += 2;
        return true;
    }
    bool U32(uint32_t &v) {
        if (pos_ + 4 > body_.size()) return false;
        v = static_cast<uint32_t>(body_[pos_]) | (static_cast<uint32_t>(body_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[pos_ + 2]) << 16) | (static_cast<uint32_t>(body_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    // Exactly n bytes, verbatim.
    bool Bytes(size_t n, std::vector<uint8_t> &v) {
        if (pos_ + n > body_.size()) return false;
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + n);
        pos_ += n;
        return true;
    }
    // A [u16 len][bytes] string; a length past the end fails (retail reads exactly `len` bytes, so a
    // short body would throw -- SR_UserLog.dll).
    bool Str(std::string &v) {
        uint16_t len = 0;
        if (!U16(len)) return false;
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

// SR_UserLog.dll / :3526-3530 -- inner 0x400b: three [u16 len] strings.
silkroad::net::Packet BuildCashLogQuery(const std::string &text1, const std::string &text2,
                              const std::string &text3) {
    silkroad::net::Packet p;
    p.opcode = kInnerCashLog;
    if (!PutStr(p.body, text1)) return silkroad::net::Packet{};
    if (!PutStr(p.body, text2)) return silkroad::net::Packet{};
    if (!PutStr(p.body, text3)) return silkroad::net::Packet{};
    return p;
}

// SR_UserLog.dll -- inner 0x4001: [u8 a][u8 b] four strings, an optional u32 0x32 marker
// (has_marker, the :15900 site only), and an optional u32 record limit (:16149 / :23211).
silkroad::net::Packet BuildGameLogQuery(const GameLogQuery &q) {
    silkroad::net::Packet p;
    p.opcode = kInnerGameLog;
    PutU8(p.body, q.selector_a);
    PutU8(p.body, q.selector_b);
    if (!PutStr(p.body, q.text1)) return silkroad::net::Packet{};
    if (!PutStr(p.body, q.text2)) return silkroad::net::Packet{};
    if (!PutStr(p.body, q.text3)) return silkroad::net::Packet{};
    if (!PutStr(p.body, q.text4)) return silkroad::net::Packet{};
    if (q.has_marker) PutU32(p.body, 0x00000032);    // :15902, only the :15900 site; u32 per the ShardManager reader (type 4)
    if (q.has_limit) PutU32(p.body, q.limit);        // :16149 / :23211
    return p;
}

// inner 0x4018: u32, u32, u8 then two [u16 len] strings (ShardManager reader sub_47b390).
silkroad::net::Packet BuildServerEventLogQuery(uint32_t field1, uint32_t field2, uint8_t field3,
                                     const std::string &text1, const std::string &text2) {
    silkroad::net::Packet p;
    p.opcode = kInnerServerEventLog;
    PutU32(p.body, field1);   // paging cursor, u32 record id (:24587)
    PutU32(p.body, field2);   // server event id, u32 (ShardManager reader sub_47b390: u32, u32, u8, str, str)
    PutU8(p.body, field3);    // stored as a byte (:24405)
    if (!PutStr(p.body, text1)) return silkroad::net::Packet{};
    if (!PutStr(p.body, text2)) return silkroad::net::Packet{};
    return p;
}

// SR_UserLog.dll -- inner 0x400e: u32, u8, two [u16 len] strings.
silkroad::net::Packet BuildSiegeLogQuery(uint32_t fortress_id, uint8_t category, const std::string &from,
                               const std::string &to) {
    silkroad::net::Packet p;
    p.opcode = kInnerSiegeLog;
    PutU32(p.body, fortress_id);
    PutU8(p.body, category);
    if (!PutStr(p.body, from)) return silkroad::net::Packet{};
    if (!PutStr(p.body, to)) return silkroad::net::Packet{};
    return p;
}

// GlobalManager reader sub_448030 -- 0x7404: string, u8 category, string, string.
silkroad::net::Packet BuildSmLogQuery(const std::string &user_id, uint8_t category, const std::string &begin,
                            const std::string &end) {
    silkroad::net::Packet p;
    p.opcode = kOpSmLog;
    if (!PutStr(p.body, user_id)) return silkroad::net::Packet{};
    PutU8(p.body, category);   // GlobalManager reader (sub_448030): one byte, the _GetSMLog @nCatagory
    if (!PutStr(p.body, begin)) return silkroad::net::Packet{};
    if (!PutStr(p.body, end)) return silkroad::net::Packet{};
    return p;
}

// ---- answers ------------------------------------------------------------------------------------

// SR_UserLog.dll -- [u8 result]; when result != 2, flag byte, then (0xa0 record, flag byte)*.
bool ParseCashLog(const silkroad::net::Packet &pkt, CashLogResult &out, std::string &why) {
    out = CashLogResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpCashLogAnswer, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == kQueryFailed) return true;   // :3559-:3562 stops here
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated continuation flag";
        return false;
    }
    while (more != 0) {
        CashLogRecord rec;
        if (!r.Bytes(kCashRecordBytes, rec.raw)) {
            why = "truncated log record";
            return false;
        }
        // The page's first record is formatted as "%d-%d-%d %02d:%02d" from five leading shorts
        // (:3580-3581); every record has the same layout.
        for (int i = 0; i < 5; ++i) {
            const size_t at = static_cast<size_t>(i) * 2;
            rec.date[i] = static_cast<uint16_t>(rec.raw[at] | (rec.raw[at + 1] << 8));
        }
        out.records.push_back(std::move(rec));
        if (!r.U8(more)) {
            why = "truncated continuation flag";
            return false;
        }
    }
    return true;
}

// SR_UserLog.dll -- [u8 result]; on 2 one error byte and stop (:16294-16296); else
// [u8 type][u8 unused][u16 count], count records shaped by type, then a trailing string when count != 0.
bool ParseGameLog(const silkroad::net::Packet &pkt, GameLogResult &out, std::string &why) {
    out = GameLogResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpGameLogAnswer, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == kQueryFailed) {
        if (!r.U8(out.extra)) {   // retail reads one more byte before the error text (:16294)
            why = "truncated error byte";
            return false;
        }
        return true;
    }
    if (!r.U8(out.type) || !r.U8(out.unused) || !r.U16(out.count)) {   // :16298 type, :16299 dead byte, :16300 count
        why = "truncated page header";
        return false;
    }
    for (uint16_t i = 0; i < out.count; ++i) {
        GameLogRecord rec;
        rec.type = out.type;
        size_t head = 0;
        bool has_tail = false;
        switch (out.type) {
        case 1:
        case 3:
            head = 0x10 + 1 + 4 + 4;   // :16315-16318
            break;
        case 2:
        case 4:
            head = 8 + 0x10 + 4 + 4 + 4;   // :14872-14879
            has_tail = true;
            break;
        default:
            break;   // :16310 switch default reads nothing
        }
        if (head != 0 && !r.Bytes(head, rec.head)) {
            why = "truncated log record";
            return false;
        }
        if (head != 0) {
            if (!r.Str(rec.text1) || !r.Str(rec.text2)) {   // :16319-16320 / :14880-14881
                why = "truncated record string";
                return false;
            }
        }
        if (has_tail && !r.Bytes(8, rec.tail)) {   // :14882
            why = "truncated record tail";
            return false;
        }
        out.records.push_back(std::move(rec));
    }
    if (out.count != 0) {   // :16363-16364
        if (!r.Str(out.tail)) {
            why = "truncated page string";
            return false;
        }
        out.has_tail = true;
    }
    return true;
}

namespace {
uint16_t Le16(const std::vector<uint8_t> &b, size_t o) {
    return static_cast<uint16_t>(b[o] | (b[o + 1] << 8));
}
uint32_t Le32(const std::vector<uint8_t> &b, size_t o) {
    return static_cast<uint32_t>(Le16(b, o)) | (static_cast<uint32_t>(Le16(b, o + 2)) << 16);
}
uint64_t Le64(const std::vector<uint8_t> &b, size_t o) {
    return static_cast<uint64_t>(Le32(b, o)) | (static_cast<uint64_t>(Le32(b, o + 4)) << 32);
}
LogTimestamp TimeAt(const std::vector<uint8_t> &b, size_t o) {
    LogTimestamp t;
    t.year = Le16(b, o);
    t.month = Le16(b, o + 2);
    t.day = Le16(b, o + 4);
    t.hour = Le16(b, o + 6);
    t.minute = Le16(b, o + 8);
    t.second = Le16(b, o + 10);
    t.fraction_ns = Le32(b, o + 12);
    return t;
}
}  // namespace

LogTimestamp DecodeLogTimestamp(const std::vector<uint8_t> &bytes, size_t offset) {
    if (bytes.size() < 16 || offset > bytes.size() - 16) return LogTimestamp{};   // no sum: a huge offset would wrap
    return TimeAt(bytes, offset);
}

bool DecodeCharEvent(const GameLogRecord &rec, CharEventFields &out) {
    if ((rec.type != 1 && rec.type != 3) || rec.head.size() != 25) return false;
    out.time = TimeAt(rec.head, 0);
    out.event_id = rec.head[16];
    out.data1 = Le32(rec.head, 17);
    out.data2 = Le32(rec.head, 21);
    return true;
}

bool DecodeItemEvent(const GameLogRecord &rec, ItemEventFields &out) {
    if ((rec.type != 2 && rec.type != 4) || rec.head.size() != 36 || rec.tail.size() != 8) return false;
    out.serial = Le64(rec.head, 0);
    out.time = TimeAt(rec.head, 8);
    out.item_ref_id = Le32(rec.head, 24);
    out.data = Le32(rec.head, 28);
    out.target_storage = rec.head[32];
    out.operation = rec.head[33];
    out.slot_from = rec.head[34];
    out.slot_to = rec.head[35];
    out.gold = Le64(rec.tail, 0);
    return true;
}


// SR_UserLog.dll -- [u8 result]; on 2 stop; else [u8 x][u8 count], records, trailing string.
bool ParseServerEventLog(const silkroad::net::Packet &pkt, ServerEventLogResult &out, std::string &why) {
    out = ServerEventLogResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpServerEventLogAnswer, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == kQueryFailed) return true;   // :24574-24576
    if (!r.U8(out.extra) || !r.U8(out.count)) {
        why = "truncated page header";
        return false;
    }
    for (uint8_t i = 0; i < out.count; ++i) {
        ServerEventLogRecord rec;
        if (!r.U32(rec.id) || !r.Bytes(0x10, rec.data) || !r.U32(rec.server_event_id) || !r.U8(rec.log_type) ||
            !r.Str(rec.text)) {   // live: u32 id, 16, u32 server event id, u8 log type, string
            why = "truncated log record";
            return false;
        }
        out.records.push_back(std::move(rec));
    }
    if (out.count != 0) {   // :24599-24600
        if (!r.Str(out.tail)) {
            why = "truncated page string";
            return false;
        }
        out.has_tail = true;
    }
    return true;
}

// SR_UserLog.dll -- [u8 result]; on 2 stop; else [u8 x][u16 count], records, trailing string.
bool ParseSiegeLog(const silkroad::net::Packet &pkt, SiegeLogResult &out, std::string &why) {
    out = SiegeLogResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpSiegeLogAnswer, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == kQueryFailed) return true;   // :25274-25276
    if (!r.U8(out.extra) || !r.U16(out.count)) {
        why = "truncated page header";
        return false;
    }
    for (uint16_t i = 0; i < out.count; ++i) {
        SiegeLogRecord rec;
        if (!r.U32(rec.fortress_id) || !r.Bytes(0x10, rec.data) || !r.U8(rec.event) || !r.U32(rec.char_id) || !r.U32(rec.data1) ||
            !r.U32(rec.data2) || !r.Str(rec.text)) {   // :25289-25295
            why = "truncated log record";
            return false;
        }
        out.records.push_back(std::move(rec));
    }
    if (out.count != 0) {   // :25311-25312
        if (!r.Str(out.tail)) {
            why = "truncated page string";
            return false;
        }
        out.has_tail = true;
    }
    return true;
}

// SR_UserLog.dll -- [u8 result]; on 2 stop; else flag byte, then (0x191 record, flag byte)*.
bool ParseSmLog(const silkroad::net::Packet &pkt, SmLogResult &out, std::string &why) {
    out = SmLogResult{};
    why.clear();
    if (!ExpectOpcode(pkt, kOpSmLogAnswer, why)) return false;
    Reader r(pkt.body);
    if (!r.U8(out.result)) {
        why = "truncated result byte";
        return false;
    }
    if (out.result == kQueryFailed) return true;   // :26446-26450
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated continuation flag";
        return false;
    }
    while (more != 0) {
        SmLogRecord rec;
        if (!r.Bytes(kSmLogRecordBytes, rec.raw)) {
            why = "truncated log record";
            return false;
        }
        if (rec.raw.size() > 0x80) rec.category = rec.raw[0x80];   // :26462
        if (rec.raw.size() == kSmLogRecordBytes) {
            auto cstr = [&](size_t off, size_t max) {
                size_t n = 0;
                while (n < max && rec.raw[off + n] != 0) ++n;
                return std::string(reinterpret_cast<const char *>(rec.raw.data()) + off, n);
            };
            rec.user_id = cstr(0, 0x80);
            rec.text = cstr(0x81, 0x100);
            rec.time = TimeAt(rec.raw, 0x181);
        }
        out.records.push_back(std::move(rec));
        if (!r.U8(more)) {
            why = "truncated continuation flag";
            return false;
        }
    }
    return true;
}

// docs/console-session.md c3 -- [u8 02][u16 body id][u16 inner opcode].
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why) {
    out = RelayError{};
    why.clear();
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

}  // namespace smc::sr_user_log