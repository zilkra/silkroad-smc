// the SR_Statistics plugin's wire codec. See cpp/include/silkroad/smc/plugins/sr_statistics.h and docs/plugins/SR_Statistics.md.
#include "silkroad/smc/plugins/sr_statistics.h"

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

namespace sr_statistics {

namespace {

void PutU8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

// [u16 len][bytes] -- FUN_1000f850; false when the string does not fit the u16 prefix.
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
    bool Skip(size_t n) {
        if (pos_ + n > body_.size()) return false;
        pos_ += n;
        return true;
    }
    size_t Pos() const { return pos_; }
    bool AtEnd() const { return pos_ == body_.size(); }
    size_t Left() const { return body_.size() - pos_; }

private:
    const std::vector<uint8_t> &body_;
    size_t pos_ = 0;
};

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

// The record's leading NUL-terminated character buffer (cut at the first NUL inside `cap` bytes).
std::string CString(const std::vector<uint8_t> &rec, size_t off, size_t cap) {
    std::string out;
    for (size_t i = off; i < rec.size() && i < off + cap; ++i) {
        if (rec[i] == 0) break;
        out.push_back(static_cast<char>(rec[i]));
    }
    return out;
}

}  // namespace

// SR_Statistics.dll -- [u8 kind] then the kind's tail (see the header for the per-kind shapes).
silkroad::net::Packet BuildStatisticsQuery(const StatisticsQuery &q) {
    silkroad::net::Packet p;
    p.opcode = kOpReport;
    PutU8(p.body, q.kind);
    switch (q.kind) {
    case kKindLevelDistribution:
        PutU8(p.body, q.distribution);
        break;
    case kKindCharLastLogout:   // FUN_10001c90 writes the constant 5 after the date
        if (!PutStr(p.body, q.date1)) return silkroad::net::Packet{};
        PutU8(p.body, 5);
        break;
    case kKindGoldByLevelBound:   // the constant 5
        PutU8(p.body, 5);
        break;
    case kKindLevelRanking:       // the constant 100 (top 100)
    case kKindCharGoldRanking:
    case kKindUserGoldRanking:
        PutU8(p.body, 100);
        break;
    case kKindCashItemRanking:
        if (!PutStr(p.body, q.date1)) return silkroad::net::Packet{};
        if (!PutStr(p.body, q.date2)) return silkroad::net::Packet{};
        break;
    case kKindGoldIncrementByTrade:
        PutU8(p.body, q.resolution);   // byte compare same slot as the u8 distribution
        if (!PutStr(p.body, q.date1)) return silkroad::net::Packet{};
        if (!PutStr(p.body, q.date2)) return silkroad::net::Packet{};
        break;
    default:   // no case label: the kind byte is the whole payload
        break;
    }
    return p;
}

// SR_ShardManager.exe FUN_00481080 (the size of the row buffer it sends per kind).
size_t RecordSize(uint8_t kind) {
    switch (kind) {
    case kKindGoldAmount: return 0x10;
    case kKindLevelDistribution: return 0x0e;   // the console reads 6, the shard sends 14
    case kKindCharLastLogout: return 0x2a;
    case kKindLevelRanking: return 0x4b;   // the console reads 0x4a, the shard sends 0x4b
    case kKindGoldByLevelBound: return 0x16;
    case kKindGuild: return 0x44;
    case kKindCharGoldRanking: return 0x48;
    case kKindCashItemRanking: return 8;
    case kKindCharTypeDistribution: return 8;
    case kKindUserGoldRanking: return 0x88;
    case kKindCurrentTrijobRewards: return 9;
    case kKindGoldIncrementByTrade: return 0x38;
    case kKindTrainingCampRanking: return 0x45;
    default: return 0;   // no case label -> retail reads nothing after the kind byte
    }
}

// SR_Statistics.dll (result/errorCode/kind) and the per-kind loops.
bool ParseReport(const silkroad::net::Packet &pkt, ReportResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpReportResult, why)) return false;
    Reader r(pkt.body);
    out = ReportResult{};
    if (!r.U8(out.result)) {
        why = "truncated 0x8005 body (result)";
        return false;
    }
    if (out.result == 2) {   // one error byte, then the handler returns
        if (!r.U8(out.error_code)) {
            why = "truncated 0x8005 failure tail (error code)";
            return false;
        }
        return true;
    }
    if (!r.U8(out.kind)) {
        why = "truncated 0x8005 success body (kind)";
        return false;
    }
    out.has_kind = true;
    const size_t record = RecordSize(out.kind);
    if (record == 0) return true;   // no case label: the list stays empty
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated 0x8005 record flag";
        return false;
    }
    while (more != 0) {
        ReportRow row;
        const size_t start = r.Pos();
        if (!r.Skip(record)) {
            why = "0x8005 kind " + std::to_string(out.kind) + " has " + std::to_string(r.Left()) +
                  " bytes left where the shard's record is " + std::to_string(record) + " bytes";
            return false;
        }
        row.bytes.assign(pkt.body.begin() + start, pkt.body.begin() + start + record);
        // The record blob is the fixed struct the shard sent; only the leading name buffer is decoded here.
        if (out.kind == kKindLevelRanking || out.kind == kKindGuild ||
                   out.kind == kKindCharGoldRanking || out.kind == kKindUserGoldRanking) {
            row.name = CString(row.bytes, 0, row.bytes.size());   // column 1 is &record
        } else if (out.kind == kKindTrainingCampRanking) {
            row.name = CString(row.bytes, 4, row.bytes.size() - 4);   // after the leading u32
        }
        out.rows.push_back(std::move(row));
        if (!r.U8(more)) {
            why = "truncated 0x8005 record terminator";
            return false;
        }
    }
    return true;   // retail stops at the first zero flag; any bytes after it are ignored
}

std::string ReportErrorText(uint8_t code) {
    switch (code) {   // SR_Statistics.dll FUN_100040c0 jump table
    case 2: return "unknown";
    case 3: return "invalid operation";
    case 4: return "cannot find target";
    case 5: return "db query failed";
    case 6: return "cannot find character";
    case 7: return "db query failed";
    case 8: return "invalid session id";
    case 9: return "invalid overlap id";
    case 12: return "invalid storage type";
    default: return "invalid Error Code(" + std::to_string(code) + ")";
    }
}

std::string Timestamp16Text(const uint8_t *at) {
    auto u16 = [&](size_t i) { return static_cast<unsigned>(at[i] | (at[i + 1] << 8)); };
    char buf[48];
    std::snprintf(buf, sizeof buf, "%u-%02u-%02u %02u:%02u:%02u", u16(0), u16(2), u16(4), u16(6), u16(8), u16(10));
    return buf;
}

bool DecodeLastLogout(const ReportRow &row, LastLogoutRecord &out) {
    if (row.bytes.size() != 0x2a) return false;
    const uint8_t *b = row.bytes.data();
    out.begin_time = Timestamp16Text(b);
    out.end_time = Timestamp16Text(b + 0x10);
    out.begin_level = b[0x20];
    out.end_level = b[0x21];
    auto u32 = [&](size_t i) {
        return static_cast<uint32_t>(b[i]) | static_cast<uint32_t>(b[i + 1]) << 8 | static_cast<uint32_t>(b[i + 2]) << 16 |
               static_cast<uint32_t>(b[i + 3]) << 24;
    };
    out.logout_count = u32(0x22);
    out.total_count = u32(0x26);
    return true;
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

}  // namespace sr_statistics

}  // namespace silkroad::smc