#pragma once

// ConcurrentUserLog.dll codec: the concurrent-user log viewer (one request, one answer).
// Spec: docs/plugins/ConcurrentUserLog.md.
//
// Request 0x7412 goes straight to the GlobalManager over the console's own link (the plugin sends it
// through its ISMNet, DAT_10081c90), so the caller uses Link::Send, not SendToShard.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <vector>

namespace silkroad::smc::concurrent_user_log {

// The period of a request: the entries of the console's period combo (ConcurrentUserLog.dll window init, 0x100012a0 to
// 0x10001444): "Per Hour" 0, "Per Day" 1, "Per Week" 2, "Per Month" 3.
constexpr uint8_t kPeriodHour = 0;
constexpr uint8_t kPeriodDay = 1;
constexpr uint8_t kPeriodWeek = 2;
constexpr uint8_t kPeriodMonth = 3;

// 0x7412 get concurrent-user log: [u16 shard id, 0 = all shards][u8 period][u16 len]begin[u16 len]end.
// ConcurrentUserLog.dll FUN_10001510: the first value is the item data of the shard combo ("All Shards" = 0, else the
// shard's u16 id), appended 2 bytes wide; the second is the period combo's value, appended 1 byte wide. The
// GlobalManager runs `_GetConcurrentUserLog <shard>, <period>, '<begin>', '<end>'`. The date-times are text like
// "2026-1-2 03:04:05" (the console formats them "%d-%d-%d %02d:%02d:%02d").
silkroad::net::Packet BuildGetConcurrentUserLog(uint16_t shard_id, uint8_t period, const std::string &begin_time,
                                      const std::string &end_time);

// A date-time as the console's database layer returns it (an ODBC TIMESTAMP_STRUCT): 16 bytes,
// i16 year, u16 month, u16 day, u16 hour, u16 minute, u16 second, u32 fraction.
struct LogTime {
    int16_t year = 0;
    uint16_t month = 0;
    uint16_t day = 0;
    uint16_t hour = 0;
    uint16_t minute = 0;
    uint16_t second = 0;
    uint32_t fraction = 0;
};

// One 38-byte row: begin time (+0), end time (+0x10), shard id (+0x20), concurrent users (+0x22).
// ConcurrentUserLog.dll FUN_10005ef0 formats the six time words "%d-%02d-%02d %02d:%02d:%02d"; the single-shard path
// shows +0 as "Begin Time" and +0x10 as "End Time" and the rest as "UserCount"; the all-shards path looks the shard up
// with the u16 at +0x20 and keeps the u32 at +0x22 per time.
struct LogRecord {
    LogTime begin;
    LogTime end;
    uint16_t shard_id = 0;
    uint32_t users = 0;
};

// 0xb412 concurrent-user log result: `[u16 shard id as requested, 0 = all shards]`, then ONE block
// `{ [u8 01][record 38 bytes] }* [u8 00]`. There is no second block (ConcurrentUserLog.dll FUN_100016d0: the all-shards
// path and the single-shard path each read one flag-and-record loop).
struct GetConcurrentUserLogResult {
    uint16_t shard_id = 0;
    std::vector<LogRecord> records;
};

// False with a reason on a wrong opcode or a truncated body (a header, flag or record the handler would
// read past the end). Bytes after the block are accepted, as retail reads leniently.
bool ParseGetConcurrentUserLog(const silkroad::net::Packet &pkt, GetConcurrentUserLogResult &out, std::string &why);


// Opcodes the codec and the verbs both use (one copy, shared here).
constexpr uint16_t kOpLogResult = 0xb412;

} // namespace silkroad::smc::concurrent_user_log
