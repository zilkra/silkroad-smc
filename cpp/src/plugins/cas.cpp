// the CAS plugin's wire codec.
// builder/parser it follows. See cpp/include/silkroad/smc/plugins/cas.h and docs/plugins/CAS.md.
#include "silkroad/smc/plugins/cas.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

namespace cas {

namespace {
constexpr size_t kMassiveChunk = 4090;    // retail GM's 0x600D data-chunk size (console-session.md d3)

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
    bool Str(std::string &v) {
        uint16_t len = 0;
        if (!U16(len)) return false;
        if (pos_ + len > body_.size()) return false;   // length past the end
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + len);
        pos_ += len;
        return true;
    }
    // Retail's FUN_10007600 (CAS.dll FUN_10007600): a missing 2-byte length fails, an over-long length is
    // clamped to the bytes that are left.
    bool StrClamped(std::string &v) {
        uint16_t len = 0;
        if (!U16(len)) return false;
        const size_t take = std::min<size_t>(len, body_.size() - pos_);
        v.assign(body_.begin() + pos_, body_.begin() + pos_ + take);
        pos_ += take;
        return true;
    }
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

// The opaque answers: opcode checked, body kept verbatim.
bool ParseRaw(const silkroad::net::Packet &pkt, uint16_t want, RawResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, want, why)) return false;
    out.body = pkt.body;
    return true;
}

}  // namespace

// ---- requests -----------------------------------------------------------------------------------

// CAS.dll -- inner 0x4009: [u16 len][name] (the body id is the relay envelope's first field).
silkroad::net::Packet BuildCharLookup(const std::string &name) {
    silkroad::net::Packet p;
    p.opcode = kOpCharLookup;
    if (!PutStr(p.body, name)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll -- inner 0x400a: [u8 flag][u16 len][name].
silkroad::net::Packet BuildCharLookupFlagged(uint8_t flag, const std::string &name) {
    silkroad::net::Packet p;
    p.opcode = kOpCharLookupFlagged;
    PutU8(p.body, flag);
    if (!PutStr(p.body, name)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll -- [u8 op][u32 arg] and, for a chat line (op 2), [u16 len][text].
silkroad::net::Packet BuildChatSessionOp(const ChatSessionOp &op) {
    silkroad::net::Packet p;
    p.opcode = kOpChatSession;
    PutU8(p.body, op.op);
    PutU32(p.body, op.arg);
    if (op.op == 2 && !PutStr(p.body, op.text)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll FUN_10005680 -- [u32 serial][u16 shard id][u16 len]character name[u16 len]conversation.
silkroad::net::Packet BuildChatLogRequest(uint32_t serial, uint16_t shard_id, const std::string &character_name,
                                          const std::string &conversation) {
    silkroad::net::Packet p;
    p.opcode = kOpChatLog;
    if (conversation.size() > kMaxChatLogBytes) return silkroad::net::Packet{};
    PutU32(p.body, serial);
    PutU16(p.body, shard_id);
    if (!PutStr(p.body, character_name)) return silkroad::net::Packet{};
    if (!PutStr(p.body, conversation)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll FUN_10010700 -- str begin, str end, u8, u8, u16, u32, str, str, str.
silkroad::net::Packet BuildSearch(const SearchRequest &req) {
    silkroad::net::Packet p;
    p.opcode = kOpSearch;
    if (!PutStr(p.body, req.begin)) return silkroad::net::Packet{};
    if (!PutStr(p.body, req.end)) return silkroad::net::Packet{};
    PutU8(p.body, req.category);
    PutU8(p.body, req.finish_type);
    PutU16(p.body, req.shard_id);
    PutU32(p.body, req.serial);
    if (!PutStr(p.body, req.report_user)) return silkroad::net::Packet{};
    if (!PutStr(p.body, req.report_char)) return silkroad::net::Packet{};
    if (!PutStr(p.body, req.target_char)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll FUN_10007f10 -- [u16 shard id][u8 query by][str query][str begin][str end].
silkroad::net::Packet BuildSearchQuery(uint16_t shard_id, uint8_t query_by, const std::string &query,
                                       const std::string &begin, const std::string &end) {
    silkroad::net::Packet p;
    p.opcode = kOpSearchQuery;
    PutU16(p.body, shard_id);
    PutU8(p.body, query_by);
    if (!PutStr(p.body, query)) return silkroad::net::Packet{};
    if (!PutStr(p.body, begin)) return silkroad::net::Packet{};
    if (!PutStr(p.body, end)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll -- [u8 action][u32 casIndex] + optional [u8 flag] + the tail strings in order.
silkroad::net::Packet BuildItemAction(const ItemAction &action) {
    silkroad::net::Packet p;
    p.opcode = kOpItemAction;
    PutU8(p.body, action.action);
    PutU32(p.body, action.cas_index);
    if (action.has_flag) PutU8(p.body, action.flag);
    for (const std::string &str : action.strings) {
        if (!PutStr(p.body, str)) return silkroad::net::Packet{};
    }
    return p;
}

// 0x600D framing (console-session.md d1): announce [01][u16 chunks][u16 opcode], data [00][bytes].
std::vector<silkroad::net::Packet> MassiveFrames(const silkroad::net::Packet &inner) {
    std::vector<silkroad::net::Packet> frames;
    const size_t chunks = inner.body.empty() ? 0 : (inner.body.size() + kMassiveChunk - 1) / kMassiveChunk;
    if (chunks > 0xffff) return frames;
    silkroad::net::Packet announce;
    announce.opcode = 0x600d;
    PutU8(announce.body, 0x01);
    PutU16(announce.body, static_cast<uint16_t>(chunks));
    PutU16(announce.body, inner.opcode);
    frames.push_back(announce);
    for (size_t i = 0; i < chunks; ++i) {
        silkroad::net::Packet chunk;
        chunk.opcode = 0x600d;
        PutU8(chunk.body, 0x00);
        const size_t end = std::min(inner.body.size(), i * kMassiveChunk + kMassiveChunk);
        chunk.body.insert(chunk.body.end(), inner.body.begin() + i * kMassiveChunk, inner.body.begin() + end);
        frames.push_back(chunk);
    }
    return frames;
}

// CAS.dll 0x100122e4 -- [u8 category][u16 len]begin[u16 len]end; opcode 0x741a from the image (push at 0x100122e4).
silkroad::net::Packet BuildStatistics(uint8_t category, const std::string &begin, const std::string &end) {
    silkroad::net::Packet p;
    p.opcode = kOpStatistics;
    PutU8(p.body, category);
    if (!PutStr(p.body, begin)) return silkroad::net::Packet{};
    if (!PutStr(p.body, end)) return silkroad::net::Packet{};
    return p;
}

// CAS.dll 0x1000b72a: `push 0x7413`, then one zero byte.
silkroad::net::Packet BuildListRequest() {
    silkroad::net::Packet p;
    p.opcode = kOpListRequest;
    PutU8(p.body, 0);
    return p;
}

// ---- answers ------------------------------------------------------------------------------------

// console-session.md c3 -- [u8 02][u16 body id][u16 inner opcode], exactly five bytes.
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

// CAS.dll -- [u8 operation][u8 result]; result == 2 = failure: operation 0 still reads one u32
// other operations nothing; else the operation's tail: 0 = u32,u32; 1 = u32;
// 2 = u32 + [u16 len]text (FUN_10007600 clamped).
bool ParseChatSessionResult(const silkroad::net::Packet &pkt, ChatSessionResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpChatSessionResult, why)) return false;
    Reader r(pkt.body);
    out = ChatSessionResult{};
    if (!r.U8(out.operation) || !r.U8(out.result)) {
        why = "truncated 0xb416 body";
        return false;
    }
    if (out.result == 2) {
        if (out.operation == 0) {
            if (!r.U32(out.id1)) {
                why = "truncated 0xb416 operation 0 failure tail (u32)";
                return false;
            }
            out.has_tail = true;
        }
        return true;
    }
    switch (out.operation) {
    case 0:
        if (!r.U32(out.id1) || !r.U32(out.id2)) {
            why = "truncated 0xb416 operation 0 tail (two u32)";
            return false;
        }
        out.has_tail = true;
        break;
    case 1:
        if (!r.U32(out.id1)) {
            why = "truncated 0xb416 operation 1 tail (u32)";
            return false;
        }
        out.has_tail = true;
        break;
    case 2:
        if (!r.U32(out.id1) || !r.StrClamped(out.text)) {
            why = "truncated 0xb416 operation 2 tail (u32 + string)";
            return false;
        }
        out.has_tail = true;
        out.has_text = true;
        break;
    default:
        break;   // retail reads nothing further for another operation
    }
    return true;
}

// CAS.dll FUN_10005f00 -- [u8 event][u32 gmcallId] and, for event 3, [u16 len][text].
bool ParseGmCallEvent(const silkroad::net::Packet &pkt, GmCallEvent &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpGmCallEvent, why)) return false;
    Reader r(pkt.body);
    out = GmCallEvent{};
    if (!r.U8(out.event) || !r.U32(out.gmcall_id)) {
        why = "truncated 0x3417 body";
        return false;
    }
    if (out.event == 3) {
        if (!r.StrClamped(out.text)) {
            why = "0x3417 event 3 has no readable [u16 len] chat text";
            return false;
        }
        out.has_text = true;
    }
    return true;
}

// CAS.dll FUN_1000d260 -- [u8 code][u8 flag], flag 2 = failure, else by code (see the header).
bool ParseItemUpdate(const silkroad::net::Packet &pkt, ItemUpdate &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpItemUpdate, why)) return false;
    Reader r(pkt.body);
    out = ItemUpdate{};
    if (!r.U8(out.code) || !r.U8(out.flag)) {
        why = "truncated 0x3415 body (code, flag)";
        return false;
    }
    if (out.flag == 2) {
        out.failed = true;
        return true;
    }
    switch (out.code) {
    case 0:
        out.row.assign(pkt.body.begin() + 2, pkt.body.end());
        if (out.row.empty()) {
            why = "0x3415 code 0 has no item row";
            return false;
        }
        break;
    case 1:
        if (!r.U32(out.cas_index) || !r.U8(out.category)) {
            why = "truncated 0x3415 code 1 body (cas index, category)";
            return false;
        }
        break;
    case 2:
    case 3:
    case 4:
        if (!r.U32(out.cas_index) || !r.Str(out.text1) || !r.Str(out.text2)) {
            why = "truncated 0x3415 body (cas index, two strings)";
            return false;
        }
        break;
    case 5:
        if (!r.U32(out.cas_index)) {
            why = "truncated 0x3415 code 5 body (cas index)";
            return false;
        }
        break;
    default:
        break;   // retail reads nothing further for another code
    }
    return true;
}

// CAS.dll -- body never decompiled: opcode checked, body kept verbatim.
bool ParseListResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpListResult, out, why);
}
bool ParseStatisticsResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpStatisticsResult, out, why);
}

// CAS.dll -- body never decompiled.
bool ParseChatLogResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpChatLogResult, out, why);
}

// CAS.dll -- body never decompiled.
bool ParseSearchResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpSearchResult, out, why);
}

// CAS.dll -- body never decompiled.
bool ParseQuerySearchResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpQuerySearchResult, out, why);
}

// CAS.dll -- body never decompiled.
bool ParseCharLookup(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpCharLookupResult, out, why);
}

// CAS.dll -- body never decompiled.
bool ParseCharLookupFlagged(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpCharLookupFlaggedResult, out, why);
}

}  // namespace cas

}  // namespace silkroad::smc