#pragma once
// the SR_Statistics plugin (per-shard statistics browser) as a pure codec: every
// builder writes exactly the bytes retail's SMPlugins\SR_Statistics.dll writes, every parser reads exactly
// what its handler reads. Layouts and evidence: docs/plugins/SR_Statistics.md and the export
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
// 0x4005, FUN_10001c90. After the [u16 body id][u16 0x4005] envelope retail appends one 1-byte
// field and then the kind's tail; the switch reads the kind out of a register, so the two
// leading/one trailing bytes ("kind" and "flag") are the two 1-byte appends (SR_Statistics.md open Q1).
// CAPTURE_GATED: which of the two is the kind is not fixed by the export; `kind` is the first byte here.
// The per-kind tails follow the append count of the export exactly:
//   kind 2         [u8 distribution]
//   kind 3         [str date1][u8 tail]
//   kinds 4,5,7,10 [u8 tail]
//   kind 8         [str date1][str date2]                 (no trailing byte: is a string free)
//   kind 0xd       [u8 resolution][str date1][str date2]  (byte compare same byte slot as kind 2; no trailing byte: is a string free)
//   every other kind: nothing beyond the kind byte        (no case label -> the body is that one byte)
// CAPTURE_GATED: the numeric widths -- every append goes through FUN_1000e810, which copies `unaff_DI` bytes
// and never shows the DI load. The 10..60 resolution is checked with a byte compare and
// appended from the same byte slot as the u8 distribution, so it is emitted as u8.
// CAPTURE_GATED: the case-tail byte is appended from the same
// `&stack0xfffffef7` source as the kind, so it defaults to the kind value; set `flag` to override it.
struct StatisticsQuery {
    uint8_t kind = kKindGoldAmount;
    uint8_t distribution = 0;   // kind 2: validated 1..127; CAPTURE_GATED width (1 byte)
    std::optional<uint8_t> flag;   // the case-tail byte of kinds 3,4,5,7,10; unset = the kind value (CAPTURE_GATED)
    uint8_t resolution = 0;     // kind 0xd: validated 10..60; u8 per the byte compare
    std::string date1;          // kinds 3, 8, 0xd ([u16 len], FUN_1000f850)
    std::string date2;          // kinds 8, 0xd
};
silkroad::net::Packet BuildStatisticsQuery(const StatisticsQuery &q);

// ---- answer -------------------------------------------------------------------------------------
// 0x8005, handler FUN_100040c0: [u8 result]. result == 2 is the query failure and is followed
// by one [u8 errorCode]; anything else is success and the success parser FUN_100021b0
// then reads [u8 kind] and dispatches to the kind's record loop.
//
// A record is a FIXED-SIZE blob (the size argument of the multi-part read FUN_1001e200), preceded by the
// kind's `[u8 more]` flag and followed by one more `[u8 more]` per record (and the siblings).
// The blob's field meanings are CAPTURE_GATED (the column formats are unnamed data), except that the record's
// leading bytes are the row's name: a NUL-terminated char buffer at offset 0 for kinds 4,6,7,10 
// and a 16-byte name followed by a 16-byte description for kind 3; kind 0x19's
// string starts at offset 4 (after the u32).
struct ReportRow {
    std::string name;   // decoded where the export's field reads fix it; empty otherwise
    std::string detail; // kind 3's second string (the description)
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

// The record size per kind: the literal `FUN_1001e200(dest,n)` argument of that kind's loop .
// 0 means "the switch has no
// case for this kind", so retail reads nothing after the kind byte and the list stays empty.
size_t RecordSize(uint8_t kind);

// 0xb203 relay failure: [u8 02][u16 body id][u16 inner opcode] (console-session.md c3). Trailing bytes ignored.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace sr_statistics
}  // namespace silkroad::smc
