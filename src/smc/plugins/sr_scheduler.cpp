// the SR_Scheduler plugin's wire codec.
// site it follows. See src/smc/plugins/sr_scheduler.h and docs/plugins/SR_Scheduler.md.
#include "smc/plugins/sr_scheduler.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace smc {

namespace sr_scheduler {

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
    // A fixed-size NUL-terminated buffer, cut at the first NUL (retail hands the buffer to the list control).
    bool FixedText(size_t n, std::string &v) {
        if (pos_ + n > body_.size()) return false;
        size_t len = 0;
        while (len < n && body_[pos_ + len] != 0) ++len;
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + len);
        pos_ += n;
        return true;
    }
    bool Raw(size_t n, uint8_t *dest) {
        if (pos_ + n > body_.size()) return false;
        std::copy(body_.begin() + pos_, body_.begin() + pos_ + n, dest);
        pos_ += n;
        return true;
    }
    // Retail's FUN_10007a50 (SR_Scheduler.dll FUN_10007a50): [u16 len][bytes]. A length past the end fails.
    bool Str(std::string &v) {
        uint16_t len = 0;
        if (!U16(len)) return false;
        if (pos_ + len > body_.size()) return false;
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + len);
        pos_ += len;
        return true;
    }
    bool AtEnd() const { return pos_ == body_.size(); }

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

// SR_Scheduler.dll -- six appends: body id, inner opcode, then four payload fields; all u32 here
// (see the header's CAPTURE_GATED note).
silkroad::net::Packet BuildScheduleCreate(const ScheduleCreateRequest &req) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleCreate;
    PutU32(p.body, req.field1);
    PutU32(p.body, req.define_index);
    PutU32(p.body, req.field3);
    PutU32(p.body, req.field4);
    return p;
}

// SR_Scheduler.dll -- [u8 field1][u32 field2][u32 scheduleIndex][u32 field4], then the send.
silkroad::net::Packet BuildScheduleUpdate(const ScheduleUpdateRequest &req) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleUpdate;
    PutU8(p.body, req.field1);
    PutU32(p.body, req.field2);
    PutU32(p.body, req.schedule_index);
    PutU32(p.body, req.field4);
    return p;
}

// SR_Scheduler.dll -- the definition index only.
silkroad::net::Packet BuildScheduleList(uint32_t define_index) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleList;
    PutU32(p.body, define_index);
    return p;
}

// SR_Scheduler.dll FUN_10007f50 -- FUN_10007f50 x2 (:6762-6763) => [u16 len]begin[end].
silkroad::net::Packet BuildScheduleLog(const std::string &begin_time, const std::string &end_time) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleLog;
    if (!PutStr(p.body, begin_time)) return silkroad::net::Packet{};
    if (!PutStr(p.body, end_time)) return silkroad::net::Packet{};
    return p;
}

// ---- answers ------------------------------------------------------------------------------------

// SR_Scheduler.dll -- [u8 result][u32 count][u8 more] { [u32 index][124 name][2000 desc][u8 more] }.
bool ParseDefineList(const silkroad::net::Packet &pkt, DefineListResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpDefineListResult, why)) return false;
    Reader r(pkt.body);
    out = DefineListResult{};
    uint8_t more = 0;
    if (!r.U8(out.result) || !r.U32(out.count) || !r.U8(more)) {
        why = "truncated 0x8019 header (result, count, more)";
        return false;
    }
    while (more != 0) {
        DefineRow row;
        if (!r.U32(row.index) || !r.FixedText(kDefineNameBytes, row.name) ||
            !r.FixedText(kDefineDescBytes, row.description)) {
            why = "truncated 0x8019 record (index, name, description)";
            return false;
        }
        out.rows.push_back(std::move(row));
        if (!r.U8(more)) {
            why = "truncated 0x8019 record terminator";
            return false;
        }
    }
    return true;   // retail stops at the first zero flag; any bytes after it are ignored
}

// SR_Scheduler.dll -- the only two reads the export kept.
bool ParseScheduleList(const silkroad::net::Packet &pkt, ScheduleListResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpScheduleListResult, why)) return false;
    Reader r(pkt.body);
    out = ScheduleListResult{};
    if (!r.U8(out.field1) || !r.U8(out.field2)) {
        why = "truncated 0x801a body (two 1-byte fields)";
        return false;
    }
    return true;   // CAPTURE_GATED: the export cut the record loop, so nothing further is interpreted
}

// SR_Scheduler.dll -- the handler is a bare label; opcode checked, body kept verbatim.
bool ParseActionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpActionResult, why)) return false;
    out.body = pkt.body;
    return true;
}

// SR_Scheduler.dll -- [u8 result][u8 more] { record; [u8 more] }, record = u32, str, u32, str, u32,
// str, 16 bytes (:6843-6849).
bool ParseLogList(const silkroad::net::Packet &pkt, LogResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpLogResult, why)) return false;
    Reader r(pkt.body);
    out = LogResult{};
    uint8_t more = 0;
    if (!r.U8(out.result) || !r.U8(more)) {
        why = "truncated 0x8020 header (result, more)";
        return false;
    }
    if (out.result != 1) return true;   // retail walks rows only when result == 1 (:6837-6839)
    while (more != 0) {
        LogRow row;
        if (!r.U32(row.log_index) || !r.Str(row.server_type) || !r.U32(row.server_body_id) ||
            !r.Str(row.define_name) || !r.U32(row.schedule_index) || !r.Str(row.occurrence_type) ||
            !r.Raw(kOccurrenceTimeBytes, row.occurrence_time.data())) {
            why = "truncated 0x8020 record";
            return false;
        }
        out.rows.push_back(std::move(row));
        if (!r.U8(more)) {
            why = "truncated 0x8020 record terminator";
            return false;
        }
    }
    return true;   // retail stops at the first zero flag
}

// console-session.md c3 -- [u8 02][u16 body id][u16 inner opcode].
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why) {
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

}  // namespace sr_scheduler

}  // namespace smc