#pragma once
// the SR_Statistics plugin (per-shard statistics browser) as a pure codec: every
// builder writes exactly the bytes retail's SMPlugins\SR_Statistics.dll writes, every parser reads what the
// shard sends. Layouts and evidence: docs/plugins/SR_Statistics.md.
//
// The request is one shard-relayed message: the builder returns the INNER 0x4005 packet; the caller sends it
// with silkroad::smc::Link::SendToShard(body_id, inner), which writes retail's [u16 body id][u16 inner opcode][payload]
// 0x7203 envelope (SR_Statistics.dll). The answer (0x8005) is a 0x600d multi-part message and
// reaches a handler under its inner opcode (Link reassembles it).
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace silkroad::smc {
namespace sr_statistics {

// ---- opcodes ------------------------------------------------------------------------------------
constexpr uint16_t kOpReport        = 0x4005;   // inner request (SR_Statistics.dll)
constexpr uint16_t kOpReportResult  = 0x8005;   // handler FUN_100040c0 (reg)
constexpr uint16_t kOpRelayError    = 0xb203;   // handler &LAB_10004240; console-session.md c3

// The report kinds, in the combo's order. The numeric value is what the body carries.
constexpr uint8_t kKindGoldAmount           = 1;
constexpr uint8_t kKindLevelDistribution    = 2;
constexpr uint8_t kKindCharLastLogout       = 3;
constexpr uint8_t kKindLevelRanking         = 4;
constexpr uint8_t kKindGoldByLevelBound     = 5;
constexpr uint8_t kKindGuild                = 6;
constexpr uint8_t kKindCharGoldRanking      = 7;
constexpr uint8_t kKindCashItemRanking      = 8;
constexpr uint8_t kKindCharTypeDistribution = 9;
constexpr uint8_t kKindUserGoldRanking      = 10;
constexpr uint8_t kKindCurrentTrijobRewards = 0x0b;
constexpr uint8_t kKindGoldIncrementByTrade = 0x0d;
constexpr uint8_t kKindTrainingCampRanking  = 0x19;

// ---- request ------------------------------------------------------------------------------------
// 0x4005, SR_Statistics.dll FUN_10001c90. After the [u16 body id][u16 0x4005] envelope retail writes
// [u8 kind] and then the tail of that kind:
//   kind 2         [u8 distribution]                      (width of one level bucket, 1..127; the console refuses 0)
//   kind 3         [str date][u8 5]                       (5 = width of one level bucket, always 5 in retail)
//   kind 4,7,10    [u8 100]                               (100 = the top count, always 100 in retail)
//   kind 5         [u8 5]                                 (width of one level bucket, always 5 in retail)
//   kind 8         [str begin][str end]
//   kind 0xd       [u8 resolution][str begin][str end]    (resolution 10..60)
//   every other kind: nothing beyond the kind byte
// The constant bytes are not fields: retail writes them from a constant, so the caller cannot change them.
// A date string is "Y-M-D hh:mm:ss" with year, month and day not zero padded, for example "2026-12-1 00:00:00";
// kind 3 has no time picker in retail, so its date always ends in " 00:00:00".
struct StatisticsQuery {
    uint8_t kind = kKindGoldAmount;
    uint8_t distribution = 0;   // kind 2: 1..127
    uint8_t resolution = 0;     // kind 0xd: 10..60
    std::string date1;          // kind 3 (the date), kinds 8 and 0xd (begin)   ([u16 len], FUN_1000f850)
    std::string date2;          // kinds 8 and 0xd (end)
};
silkroad::net::Packet BuildStatisticsQuery(const StatisticsQuery &q);

// ---- answer -------------------------------------------------------------------------------------
// 0x8005, handler FUN_100040c0: [u8 result]. result == 2 is the query failure and is followed
// by one [u8 errorCode]; anything else is success and the success parser FUN_100021b0
// then reads [u8 kind] and dispatches to the kind's record loop.
//
// A record is a FIXED-SIZE blob, preceded by the kind's `[u8 more]` flag and followed by one more `[u8 more]`
// per record. The size is the one the shard writes (SR_ShardManager.exe FUN_00481080), which is NOT always the
// size the retail console reads: for kind 2 the shard sends 14 bytes (the console reads 6) and for kind 4 it sends
// 0x4b bytes (the console reads 0x4a). The extra bytes are zero padding. Retail therefore shows only the first row
// of these two kinds. This parser uses the shard's size, so it shows every row.
// Field meanings are in docs/plugins/SR_Statistics.md. Only the leading name buffer is decoded here: a NUL-terminated
// char buffer at offset 0 for kinds 4, 6, 7 and 10, and at offset 4 for kind 0x19. Kind 3 has no name (see
// DecodeLastLogout).
struct ReportRow {
    std::string name;   // decoded where the layout has a name; empty otherwise
    std::string detail; // unused, always empty (kept for the vector format)
    std::vector<uint8_t> bytes;   // the whole record, verbatim
};
struct ReportResult {
    uint8_t result = 0;       // 2 = failure
    uint8_t error_code = 0;    // only set when result == 2
    bool has_kind = false;     // only set on success
    uint8_t kind = 0;
    std::vector<ReportRow> rows;
};
bool ParseReport(const silkroad::net::Packet &pkt, ReportResult &out, std::string &why);

// The text retail's console prints after "query error : " for an error code of a 0x8005 failure
// (SR_Statistics.dll FUN_100040c0): 2 "unknown", 3 "invalid operation", 4 "cannot find target", 5 and 7
// "db query failed", 6 "cannot find character", 8 "invalid session id", 9 "invalid overlap id",
// 12 "invalid storage type", every other code "invalid Error Code(<code>)".
// The shard (SR_ShardManager.exe FUN_00481080) sends 4 when the query returned no rows, 7 when running it failed and
// 10 when it does not know the kind.
std::string ReportErrorText(uint8_t code);

// A kind 3 (Char LastLogout) record, 0x2a bytes: two 16-byte timestamps, two level bytes and two u32 counts.
struct LastLogoutRecord {
    std::string begin_time;      // "Y-MM-DD hh:mm:ss"
    std::string end_time;
    uint8_t begin_level = 0;
    uint8_t end_level = 0;
    uint32_t logout_count = 0;
    uint32_t total_count = 0;
};
bool DecodeLastLogout(const ReportRow &row, LastLogoutRecord &out);

// A 16-byte record timestamp (six u16 year, month, day, hour, minute, second and a u32 fraction) written the way
// retail writes it ("%d-%02d-%02d %02d:%02d:%02d"). `at` must have 16 bytes available.
std::string Timestamp16Text(const uint8_t *at);

// The record size per kind: the size the shard writes (SR_ShardManager.exe FUN_00481080).
// 0 means "the switch has no case for this kind", so retail reads nothing after the kind byte and the list stays empty.
size_t RecordSize(uint8_t kind);

// 0xb203 relay failure: [u8 02][u16 body id][u16 inner opcode] (console-session.md c3). Trailing bytes ignored.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace sr_statistics
}  // namespace silkroad::smc
