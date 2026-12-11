#include "smc/plugins/sr_notice.h"

#include <chrono>
#include <cstdio>

namespace smc::sr_notice {

namespace {

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

} // namespace

// FUN_100030a0 @ SR_Notice.dll FUN_100030a0: the length from lstrlenA (:3274) then [u16 len][bytes].
silkroad::net::Packet BuildSendNotice(const std::string &text) {
    silkroad::net::Packet p;
    p.opcode = kInnerSendNotice;
    PutU16(p.body, static_cast<uint16_t>(text.size()));
    p.body.insert(p.body.end(), text.begin(), text.end());
    return p;
}

// FUN_10001570 @ SR_Notice.dll FUN_10001570: one result byte (:2169) then a two-byte shard body id (:2179);
// result 1 is the success branch (:2182-:2185) and then reads [u16 len][chars] via FUN_10002aa0 (:2183,
// :2963-:3003). The length is clamped to the remaining bytes (:2976-:2980); trailing bytes are ignored.
bool ParseSendNoticeResult(const silkroad::net::Packet &pkt, SendNoticeResult &out, std::string &why) {
    out = SendNoticeResult();
    why.clear();
    if (pkt.opcode != kOpSendNoticeResult) {
        why = "not a 0x8004 send-notice answer";
        return false;
    }
    if (pkt.body.size() < 1) {
        why = "truncated result byte";
        return false;
    }
    out.result = pkt.body[0];
    if (pkt.body.size() < 3) {
        why = "truncated shard body id";
        return false;
    }
    out.shard_id = static_cast<uint16_t>(pkt.body[1] | (pkt.body[2] << 8));
    if (out.result == 1) {
        if (pkt.body.size() < 5) {
            why = "truncated notice text length";
            return false;
        }
        size_t len = static_cast<size_t>(pkt.body[3] | (pkt.body[4] << 8));
        const size_t left = pkt.body.size() - 5;
        if (len > left) len = left;
        out.text.assign(reinterpret_cast<const char *>(pkt.body.data()) + 5, len);
    }
    return true;
}

} // namespace smc::sr_notice