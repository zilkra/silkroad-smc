#pragma once

// ConcurrentUserLog.dll codec: the concurrent-user log viewer (one request, one answer).
// Spec: docs/plugins/ConcurrentUserLog.md. Export: ConcurrentUserLog.dll.
//
// Request 0x7412 goes straight to the GlobalManager over the console's own link (the plugin sends it
// through its ISMNet, DAT_10081c90 @ :2951/:2962), so the caller uses Link::Send, not SendToShard.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <vector>

namespace smc::concurrent_user_log {

// 0x7412 get concurrent-user log (:2951, send :2962): `period`, one shard index, two date-time strings.
// CAPTURE_GATED: the period's width. The append at :2958 reads a stack slot the decompiler resolved to
// `param_1`, so the export fixes neither the width nor even the identity of that slot (inventory open
// question 1); 1-2 bytes are the shape the two combo indices suggest, and u16 is the best-supported width.
silkroad::net::Packet BuildGetConcurrentUserLog(uint16_t period, uint8_t shard_index, const std::string &begin_time,
                                      const std::string &end_time);

// The 38-byte record: the ONLY per-row read between the u8 flags (FUN_10014c10(&rec,0x26) at :3083 in the
// per-shard block and :3384 in the per-period block). FUN_10005ef0 (:6426) only FORMATS text for the list
// view; it reads nothing from the packet. The export shows no formatting arguments (the varargs pushes are
// not decompiled), so the begin/end date-times and the user count cannot be located inside these bytes.
// CAPTURE_GATED: the interpretation of the 38 bytes; they are exposed raw.
struct LogRecord {
    uint8_t raw[38] = {};
};

// One per-shard row (:3083): the raw record.
struct ShardLog {
    LogRecord record;
};

// One per-period row (:3384): the raw record.
struct PeriodLog {
    LogRecord record;
};

// 0xb412 concurrent-user log result (:2987): `header: u16`; when it is 0 the per-shard block follows
// (u8 more, then while more != 0: record[38] + u8 more), then always the per-period block (same shape).
struct GetConcurrentUserLogResult {
    uint16_t header = 0;
    std::vector<ShardLog> shards;
    std::vector<PeriodLog> periods;
};

// False with a reason on a wrong opcode or a truncated body (a header, flag or record the handler would
// read past the end). Bytes after the period block are accepted, as retail reads leniently.
bool ParseGetConcurrentUserLog(const silkroad::net::Packet &pkt, GetConcurrentUserLogResult &out, std::string &why);


// Opcodes the codec and the verbs both use (one copy, shared here).
constexpr uint16_t kOpLogResult = 0xb412;

} // namespace smc::concurrent_user_log
