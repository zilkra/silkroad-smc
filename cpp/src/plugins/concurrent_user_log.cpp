#include "silkroad/smc/plugins/concurrent_user_log.h"

#include <chrono>
#include <cstdio>

namespace silkroad::smc::concurrent_user_log {

namespace {

constexpr uint16_t kOpGetLog = 0x7412;

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

// [u16 len][bytes] -- FUN_10006090 (ConcurrentUserLog.dll FUN_10006090, length, bytes).
void PutStr(std::vector<uint8_t> &b, const std::string &s) {
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

// A bounds-checked read cursor; it never reads past the body.
class Reader {
public:
    explicit Reader(const std::vector<uint8_t> &body) : body_(body) {}

    bool U8(uint8_t &v) {
        if (at_ + 1 > body_.size()) return false;
        v = body_[at_++];
        return true;
    }
    bool U16(uint16_t &v) {
        if (at_ + 2 > body_.size()) return false;
        v = static_cast<uint16_t>(body_[at_] | (body_[at_ + 1] << 8));
        at_ += 2;
        return true;
    }
    bool U32(uint32_t &v) {
        if (at_ + 4 > body_.size()) return false;
        v = static_cast<uint32_t>(body_[at_]) | (static_cast<uint32_t>(body_[at_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[at_ + 2]) << 16) | (static_cast<uint32_t>(body_[at_ + 3]) << 24);
        at_ += 4;
        return true;
    }

private:
    const std::vector<uint8_t> &body_;
    size_t at_ = 0;
};

bool ReadTime(Reader &r, LogTime &t) {
    uint16_t year = 0;
    if (!r.U16(year) || !r.U16(t.month) || !r.U16(t.day) || !r.U16(t.hour) || !r.U16(t.minute) || !r.U16(t.second) ||
        !r.U32(t.fraction)) {
        return false;
    }
    t.year = static_cast<int16_t>(year);
    return true;
}

// The 0x26-byte record FUN_10014c10(&rec,0x26) reads: two TIMESTAMP_STRUCTs, a u16 shard id, a u32 user count.
bool ReadRecord(Reader &r, LogRecord &out) {
    return ReadTime(r, out.begin) && ReadTime(r, out.end) && r.U16(out.shard_id) && r.U32(out.users);
}

} // namespace

// FUN_10001510: 0x7412, then the shard id (u16), the period (u8) and the two [u16 len] strings.
silkroad::net::Packet BuildGetConcurrentUserLog(uint16_t shard_id, uint8_t period, const std::string &begin_time,
                                      const std::string &end_time) {
    silkroad::net::Packet p;
    p.opcode = kOpGetLog;
    PutU16(p.body, shard_id);
    p.body.push_back(period);
    PutStr(p.body, begin_time);
    PutStr(p.body, end_time);
    return p;
}

// FUN_100016d0: header u16 (the requested shard id), then one block: flag, record[0x26], flag ... Trailing bytes
// are not read by retail and are accepted.
bool ParseGetConcurrentUserLog(const silkroad::net::Packet &pkt, GetConcurrentUserLogResult &out, std::string &why) {
    out = GetConcurrentUserLogResult();
    why.clear();
    if (pkt.opcode != kOpLogResult) {
        why = "not a 0xb412 concurrent-user-log answer";
        return false;
    }
    Reader r(pkt.body);
    if (!r.U16(out.shard_id)) {
        why = "truncated header";
        return false;
    }
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated row flag";
        return false;
    }
    while (more != 0) {
        LogRecord row;
        if (!ReadRecord(r, row)) {
            why = "truncated 38-byte record";
            return false;
        }
        out.records.push_back(row);
        if (!r.U8(more)) {
            why = "truncated row flag";
            return false;
        }
    }
    return true;
}

} // namespace silkroad::smc::concurrent_user_log
