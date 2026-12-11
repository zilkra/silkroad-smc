#pragma once

// SR_Notice.dll codec: the in-game notice sender (one relayed request per shard, one answer per shard).
// Spec: docs/plugins/SR_Notice.md. Export: SR_Notice.dll.
//
// Retail wraps the request in the shard relay by hand: 0x7203 body `[u16 targetBodyId][u16 0x4004]
// [u16 len][notice]` (:2080-:2085 and :2112-:2116). Link::SendToShard writes that envelope, so the
// builder here produces the INNER packet and the caller passes the body id separately.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>

namespace smc::sr_notice {

// The relayed inner opcode (:2081 writes the literal; the single answer 0x8004 confirms it).
constexpr uint16_t kInnerSendNotice = 0x4004;
// "send-notice result for one shard" (:2136): result u8 then the shard id u16.
constexpr uint16_t kOpSendNoticeResult = 0x8004;
// "notice is too long : 200 byte limit" (:2059, guard :2058).
constexpr size_t kMaxNoticeBytes = 200;

// 0x4004 send notice (:2083-:2085): the notice text as [u16 len]bytes (FUN_100030a0, :3263-:3284).
// `text` must fit the u16 length; the CLI enforces the retail 200-byte limit.
// CAPTURE_GATED: the export passes the text pointer in a register (:3283), so whether it is sent raw
// or after a transformation is unproven; raw ANSI is the best-supported reading (open question 3).
silkroad::net::Packet BuildSendNotice(const std::string &text);

// 0x8004 handler FUN_10001570: result u8 (:2169), shard id u16 (:2179); when result == 1 it then runs
// FUN_10002aa0 (:2183, body :2963-:3003) which reads [u16 len][chars] -- the notice text echoed back -- and
// prints "successfully sent notice [%s] : %s" (:2185). result 1 = success. CAPTURE_GATED: whether the u16 is
// a ServerBody id or a ServerCord id cannot be decided from this DLL (open question 1). Live check 2026-12-11:
// the retail answer to a notice relayed to body 7 carries 3, the shard id (shard-services lists "shard 3"), so
// the answer cannot be matched to the request by this field; the verb takes the first 0x8004 answer.
struct SendNoticeResult {
    uint8_t result = 0;
    uint16_t shard_id = 0;   // the SHARD id (3 for the test server's shard), not the relay body id (7): live check 2026-12-11
    std::string text;   // only read when result == 1
};

// False on a wrong opcode, a missing result byte / shard id, or (result 1) a missing u16 length. Like
// FUN_10002aa0 (:2970-:2985) a length longer than the rest of the body is clamped to what is there, and
// trailing bytes are ignored.
bool ParseSendNoticeResult(const silkroad::net::Packet &pkt, SendNoticeResult &out, std::string &why);

} // namespace smc::sr_notice
