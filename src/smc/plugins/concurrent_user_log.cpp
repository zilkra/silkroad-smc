#include "smc/plugins/concurrent_user_log.h"

#include <chrono>
#include <cstdio>

namespace smc::concurrent_user_log {

namespace {

constexpr uint16_t kOpGetLog = 0x7412;

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

// [u16 len][bytes] -- FUN_10006090 (ConcurrentUserLog.dll FUN_10006090, length at :6513, bytes at :6515).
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
    bool Bytes(uint8_t *dst, size_t n) {
        if (at_ + n > body_.size()) return false;
        for (size_t i = 0; i < n; ++i) dst[i] = body_[at_ + i];
        at_ += n;
        return true;
    }
    bool AtEnd() const { return at_ >= body_.size(); }

private:
    const std::vector<uint8_t> &body_;
    size_t at_ = 0;
};

// The 0x26-byte record FUN_10014c10(&rec,0x26) reads (:3083, :3384).
bool ReadRecord(Reader &r, LogRecord &out) { return r.Bytes(out.raw, sizeof(out.raw)); }

} // namespace

// FUN_10001510 @ ConcurrentUserLog.dll FUN_10001510: 0x7412, then the period (:2958), the shard index
// (:2959) and the two [u16 len] strings (:2960, :2961) -- order as appended, width of the first
// field CAPTURE_GATED (u16, see the header).
silkroad::net::Packet BuildGetConcurrentUserLog(uint16_t period, uint8_t shard_index, const std::string &begin_time,
                                      const std::string &end_time) {
    silkroad::net::Packet p;
    p.opcode = kOpGetLog;
    PutU16(p.body, period);
    p.body.push_back(shard_index);
    PutStr(p.body, begin_time);
    PutStr(p.body, end_time);
    return p;
}

// FUN_100016d0 @ ConcurrentUserLog.dll FUN_100016d0: header u16 (:3069), then when it is 0 the per-shard
// block (:3079 flag, :3083 record[0x26], :3232 flag), then the per-period block (:3382 flag, :3384
// record[0x26], :3410 flag). Nothing else is read per row (FUN_10005ef0 only formats text). Trailing bytes
// are not read by retail and are accepted.
bool ParseGetConcurrentUserLog(const silkroad::net::Packet &pkt, GetConcurrentUserLogResult &out, std::string &why) {
    out = GetConcurrentUserLogResult();
    why.clear();
    if (pkt.opcode != kOpLogResult) {
        why = "not a 0xb412 concurrent-user-log answer";
        return false;
    }
    Reader r(pkt.body);
    if (!r.U16(out.header)) {
        why = "truncated header";
        return false;
    }
    if (out.header == 0) {
        uint8_t more = 0;
        if (!r.U8(more)) {
            why = "truncated per-shard flag";
            return false;
        }
        while (more != 0) {
            ShardLog row;
            if (!ReadRecord(r, row.record)) {
                why = "truncated 38-byte per-shard record";
                return false;
            }
            out.shards.push_back(row);
            if (!r.U8(more)) {
                why = "truncated per-shard flag";
                return false;
            }
        }
    }
    // Live finding (retail GlobalManager, 2026-12-11): for header 0 the answer ends right after the per-shard
    // block, with no per-period flag at all. That is an empty per-period block, not a truncated answer.
    if (out.header == 0 && r.AtEnd()) return true;
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated per-period flag";
        return false;
    }
    while (more != 0) {
        PeriodLog row;
        if (!ReadRecord(r, row.record)) {
            why = "truncated 38-byte per-period record";
            return false;
        }
        out.periods.push_back(row);
        if (!r.U8(more)) {
            why = "truncated per-period flag";
            return false;
        }
    }
    return true;
}

} // namespace smc::concurrent_user_log