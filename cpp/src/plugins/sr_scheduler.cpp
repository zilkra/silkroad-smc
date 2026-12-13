// the SR_Scheduler plugin's wire codec. See cpp/include/silkroad/smc/plugins/sr_scheduler.h and docs/plugins/SR_Scheduler.md.
#include "silkroad/smc/plugins/sr_scheduler.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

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

// ---- the schedule record ------------------------------------------------------------------------

namespace {

void PutTime(std::vector<uint8_t> &b, const ScheduleTime &t) {
    PutU16(b, t.year);
    PutU16(b, t.month);
    PutU16(b, t.day);
    PutU16(b, t.hour);
    PutU16(b, t.minute);
    PutU16(b, t.second);
    PutU32(b, t.reserved);
}

bool GetTime(Reader &r, ScheduleTime &t) {
    return r.U16(t.year) && r.U16(t.month) && r.U16(t.day) && r.U16(t.hour) && r.U16(t.minute) && r.U16(t.second) &&
           r.U32(t.reserved);
}

bool GetRecord(Reader &r, ScheduleRecord &rec) {
    return r.U32(rec.schedule_index) && r.U32(rec.define_index) && GetTime(r, rec.start) && GetTime(r, rec.end) &&
           r.U32(rec.type) && r.U32(rec.type_data) && r.U8(rec.day_of_week) && r.U8(rec.day) && r.U8(rec.week) &&
           r.U8(rec.month) && r.U8(rec.start_hour) && r.U8(rec.start_minute) && r.U8(rec.start_second) &&
           r.U32(rec.duration_seconds) && r.U32(rec.repeat_minutes) && r.U32(rec.active_minutes) &&
           r.Raw(rec.param.size(), rec.param.data()) && r.Raw(rec.description.size(), rec.description.data());
}

template <size_t N>
std::string TextOf(const std::array<uint8_t, N> &buf) {
    size_t len = 0;
    while (len < N && buf[len] != 0) ++len;
    return std::string(buf.begin(), buf.begin() + len);
}

template <size_t N>
bool SetText(std::array<uint8_t, N> &buf, const std::string &text) {
    if (text.size() >= N) return false;   // the buffer keeps its NUL
    buf.fill(0);
    std::copy(text.begin(), text.end(), buf.begin());
    return true;
}

// Days since 1970-01-01 of a civil date (proleptic Gregorian), and the reverse.
int64_t DaysFromCivil(int64_t y, int64_t m, int64_t d) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const int64_t yoe = y - era * 400;
    const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

void CivilFromDays(int64_t z, int64_t &y, int64_t &m, int64_t &d) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const int64_t doe = z - era * 146097;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp + (mp < 10 ? 3 : -9);
    y += m <= 2;
}

}  // namespace

std::string ParamText(const ScheduleRecord &rec) { return TextOf(rec.param); }
std::string DescriptionText(const ScheduleRecord &rec) { return TextOf(rec.description); }
bool SetParamText(ScheduleRecord &rec, const std::string &text) { return SetText(rec.param, text); }
bool SetDescriptionText(ScheduleRecord &rec, const std::string &text) { return SetText(rec.description, text); }

std::vector<uint8_t> EncodeScheduleRecord(const ScheduleRecord &rec) {
    std::vector<uint8_t> b;
    b.reserve(kScheduleRecordBytes);
    PutU32(b, rec.schedule_index);
    PutU32(b, rec.define_index);
    PutTime(b, rec.start);
    PutTime(b, rec.end);
    PutU32(b, rec.type);
    PutU32(b, rec.type_data);
    PutU8(b, rec.day_of_week);
    PutU8(b, rec.day);
    PutU8(b, rec.week);
    PutU8(b, rec.month);
    PutU8(b, rec.start_hour);
    PutU8(b, rec.start_minute);
    PutU8(b, rec.start_second);
    PutU32(b, rec.duration_seconds);
    PutU32(b, rec.repeat_minutes);
    PutU32(b, rec.active_minutes);
    b.insert(b.end(), rec.param.begin(), rec.param.end());
    b.insert(b.end(), rec.description.begin(), rec.description.end());
    return b;
}

bool DecodeScheduleRecord(const std::vector<uint8_t> &bytes, ScheduleRecord &out) {
    if (bytes.size() != kScheduleRecordBytes) return false;
    Reader r(bytes);
    out = ScheduleRecord{};
    return GetRecord(r, out);
}

// SR_Scheduler.dll FUN_10001fa0 (the console's check before a create).
bool PrepareScheduleRecord(ScheduleRecord &rec, std::string &why) {
    rec.start.hour = rec.start.minute = rec.start.second = 0;
    rec.end.hour = rec.end.minute = rec.end.second = 0;
    const auto positive = [](uint32_t v) { return static_cast<int32_t>(v) > 0; };   // the console compares signed
    if (!positive(rec.duration_seconds)) {
        why = "Duration( 0 ) is wrong";
        return false;
    }
    const char *kTerm = "Type Term Value is wrong";
    switch (rec.type) {
    case 2:
        if (!positive(rec.type_data)) { why = kTerm; return false; }
        if (rec.day == 0) { why = "Day Value is wrong"; return false; }
        break;
    case 3:
        if (rec.day_of_week == 0) { why = "DayOfWeek Value is wrong"; return false; }
        break;
    case 4:
        if (!positive(rec.type_data)) { why = kTerm; return false; }
        if (rec.week == 0) { why = "Week Value is wrong"; return false; }
        if (rec.day_of_week == 0) { why = "DayOfWeek Value is wrong"; return false; }
        break;
    case 5:
        if (rec.week == 0) { why = "Week Value is wrong"; return false; }
        if (rec.day_of_week == 0) { why = "DayOfWeek Value is wrong"; return false; }
        break;
    case 6:
        if (rec.day == 0) { why = "Day Value is wrong"; return false; }
        break;
    case 7:
        if (!positive(rec.type_data)) { why = kTerm; return false; }
        if (rec.month == 0) { why = "Month Value is wrong"; return false; }
        if (rec.week == 0) { why = "Week Value is wrong"; return false; }
        if (rec.day_of_week == 0) { why = "DayOfWeek Value is wrong"; return false; }
        break;
    case 8:
        if (!positive(rec.type_data)) { why = kTerm; return false; }
        if (rec.month == 0) { why = "Month Value is wrong"; return false; }
        if (rec.day == 0) { why = "Day Value is wrong"; return false; }
        break;
    case 9:
        if (!positive(rec.repeat_minutes)) { why = "Repeat Minute Value is wrong"; return false; }
        if (!positive(rec.active_minutes)) { why = "Active Minute Value is wrong"; return false; }
        break;
    case 10: {
        // The start gets its time of day, the end is start + duration + 10 seconds (the console lets a time
        // function normalise the sum).
        rec.start.hour = rec.start_hour;
        rec.start.minute = rec.start_minute;
        rec.start.second = rec.start_second;
        int64_t t = DaysFromCivil(rec.start.year, rec.start.month, rec.start.day) * 86400 +
                    static_cast<int64_t>(rec.start.hour) * 3600 + static_cast<int64_t>(rec.start.minute) * 60 +
                    rec.start.second + static_cast<int64_t>(rec.duration_seconds) + 10;
        int64_t days = t >= 0 ? t / 86400 : -((-t + 86399) / 86400);
        const int64_t rest = t - days * 86400;
        int64_t y = 0, m = 0, d = 0;
        CivilFromDays(days, y, m, d);
        rec.end.year = static_cast<uint16_t>(y);
        rec.end.month = static_cast<uint16_t>(m);
        rec.end.day = static_cast<uint16_t>(d);
        rec.end.hour = static_cast<uint16_t>(rest / 3600);
        rec.end.minute = static_cast<uint16_t>(rest % 3600 / 60);
        rec.end.second = static_cast<uint16_t>(rest % 60);
        break;
    }
    default:
        break;   // type 1 and any other value: no further rule
    }
    return true;
}

// ---- requests -----------------------------------------------------------------------------------

// SR_Scheduler.dll LAB_100033c0 -- the body id and the opcode only.
silkroad::net::Packet BuildScheduleDefineList() {
    silkroad::net::Packet p;
    p.opcode = kOpDefineList;
    return p;
}

// SR_Scheduler.dll FUN_10002fa0 -- [u8 0][u32 define][u32 0][0x913 record].
silkroad::net::Packet BuildScheduleCreate(uint32_t define_index, const ScheduleRecord &record, std::string *why) {
    ScheduleRecord rec = record;
    std::string reason;
    if (!PrepareScheduleRecord(rec, reason)) {
        if (why) *why = reason;
        return silkroad::net::Packet{};
    }
    rec.schedule_index = 0;
    rec.define_index = define_index;
    silkroad::net::Packet p;
    p.opcode = kOpScheduleAction;
    PutU8(p.body, kActionCreate);
    PutU32(p.body, define_index);
    PutU32(p.body, 0);
    const std::vector<uint8_t> bytes = EncodeScheduleRecord(rec);
    p.body.insert(p.body.end(), bytes.begin(), bytes.end());
    return p;
}

// SR_Scheduler.dll FUN_10003c60 -- [u8 1][u32 define][u32 schedule][0x913 zero bytes].
silkroad::net::Packet BuildScheduleDelete(uint32_t define_index, uint32_t schedule_index) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleAction;
    PutU8(p.body, kActionDelete);
    PutU32(p.body, define_index);
    PutU32(p.body, schedule_index);
    p.body.resize(p.body.size() + kScheduleRecordBytes, 0);
    return p;
}

// SR_Scheduler.dll FUN_10003440 -- the definition index only.
silkroad::net::Packet BuildScheduleList(uint32_t define_index) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleList;
    PutU32(p.body, define_index);
    return p;
}

// SR_Scheduler.dll FUN_10007f50 x2 => [u16 len]begin[end].
silkroad::net::Packet BuildScheduleLog(const std::string &begin_time, const std::string &end_time) {
    silkroad::net::Packet p;
    p.opcode = kOpScheduleLog;
    if (!PutStr(p.body, begin_time)) return silkroad::net::Packet{};
    if (!PutStr(p.body, end_time)) return silkroad::net::Packet{};
    return p;
}

// ---- answers ------------------------------------------------------------------------------------

// SR_Scheduler.dll FUN_10003d80 -- [u8 result][u32 server time][u8 more] { [u32 index][124 name][2000 desc][u8 more] }.
bool ParseDefineList(const silkroad::net::Packet &pkt, DefineListResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpDefineListResult, why)) return false;
    Reader r(pkt.body);
    out = DefineListResult{};
    uint8_t more = 0;
    if (!r.U8(out.result) || !r.U32(out.server_time) || !r.U8(more)) {
        why = "truncated 0x8019 header (result, server time, more)";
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

// SR_Scheduler.dll FUN_10003f50 -- [u8 result][u8 more] { [0x913 record][u8 more] }.
bool ParseScheduleList(const silkroad::net::Packet &pkt, ScheduleListResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpScheduleListResult, why)) return false;
    Reader r(pkt.body);
    out = ScheduleListResult{};
    uint8_t more = 0;
    if (!r.U8(out.result) || !r.U8(more)) {
        why = "truncated 0x801a header (result, more)";
        return false;
    }
    while (more != 0) {
        ScheduleRecord rec;
        if (!GetRecord(r, rec)) {
            why = "truncated 0x801a schedule record";
            return false;
        }
        out.rows.push_back(std::move(rec));
        if (!r.U8(more)) {
            why = "truncated 0x801a record terminator";
            return false;
        }
    }
    return true;   // retail stops at the first zero flag
}

// SR_Scheduler.dll -- the handler is a bare label; opcode checked, body kept verbatim.
bool ParseActionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpActionResult, why)) return false;
    out.body = pkt.body;
    return true;
}

// SR_Scheduler.dll LAB_100042f0 -- [u8 result][u8 action][u32 define][u32 schedule][0x913 record].
bool ParseActionAnswer(const silkroad::net::Packet &pkt, ActionAnswer &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpActionResult, why)) return false;
    Reader r(pkt.body);
    out = ActionAnswer{};
    if (!r.U8(out.result) || !r.U8(out.action) || !r.U32(out.define_index) || !r.U32(out.schedule_index) ||
        !GetRecord(r, out.record)) {
        why = "truncated 0x801b body (result, action, define, schedule, record)";
        return false;
    }
    return true;   // retail ignores anything after the record
}

// SR_Scheduler.dll FUN_100078c0 -- six u16 and four reserved bytes.
ScheduleTime ScheduleTimeFromBytes(const std::array<uint8_t, kOccurrenceTimeBytes> &bytes) {
    const std::vector<uint8_t> v(bytes.begin(), bytes.end());
    Reader r(v);
    ScheduleTime t;
    GetTime(r, t);
    return t;
}

std::string FormatScheduleTime(const ScheduleTime &t) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%d-%02d-%02d %02d:%02d:%02d", static_cast<int16_t>(t.year), t.month, t.day, t.hour,
                  t.minute, t.second);
    return buf;
}

// SR_Scheduler.dll -- [u8 result][u8 more] { record; [u8 more] }, record = u32, str, u32, str, u32,
// str, 16 bytes.
bool ParseLogList(const silkroad::net::Packet &pkt, LogResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpLogResult, why)) return false;
    Reader r(pkt.body);
    out = LogResult{};
    uint8_t more = 0;
    if (!r.U8(out.result) || !r.U8(more)) {
        why = "truncated 0x8020 header (result, more)";
        return false;
    }
    if (out.result != 1) return true;   // retail walks rows only when result == 1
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

}  // namespace silkroad::smc