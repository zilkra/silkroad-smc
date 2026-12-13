#pragma once
// the CAS plugin (Customer Assistance Service, the "GM Call" console) as pure
// codec: every builder writes EXACTLY the bytes retail's SMPlugins\CAS.dll writes, every parser reads
// exactly what its handler reads. Layouts and evidence: docs/plugins/CAS.md (export CAS.dll).
//
// Shard-relayed requests: a builder returns the INNER message; the caller sends it with
// silkroad::smc::Link::SendToShard(body_id, inner), which writes the [u16 body id][u16 opcode][payload]
// envelope (docs/console-session.md c1; CAS.dll writes the same three fields).
//
// A builder returns an empty packet (opcode 0, empty body) when a string does not fit its u16 length
// prefix; numbers are fixed-width fields and are not range-checked here (the verbs validate input).
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace silkroad::smc {
namespace cas {

// ---- opcodes ------------------------------------------------------------------------------------
constexpr uint16_t kOpCharLookup            = 0x4009;   // relayed inner request (CAS.dll)
constexpr uint16_t kOpCharLookupFlagged     = 0x400a;   // relayed inner request (CAS.dll)
constexpr uint16_t kOpListRequest           = 0x7413;   // push 0x7413 at CAS.dll 0x1000b72a (button 0x3f5 handler)
constexpr uint16_t kOpStatistics            = 0x741a;   // push 0x741a at CAS.dll 0x100122e4 (FUN_10012070)
constexpr uint16_t kOpItemAction            = 0x3414;   // CAS.dll
constexpr uint16_t kOpChatSession           = 0x7416;   // CAS.dll
constexpr uint16_t kOpChatLog               = 0x7418;   // CAS.dll
constexpr uint16_t kOpSearch                = 0x7419;   // CAS.dll
constexpr uint16_t kOpSearchQuery           = 0x741b;   // CAS.dll

constexpr uint16_t kOpCharLookupResult      = 0x8009;   // handler table slot 0x8025 (CAS.dll)
constexpr uint16_t kOpCharLookupFlaggedResult = 0x800a; // handler table slot 0x8026 (CAS.dll)
constexpr uint16_t kOpItemUpdate            = 0x3415;   // answer / broadcast of 0x3414: table slot 0x3431, CAS.dll FUN_1000d260
constexpr uint16_t kOpGmCallEvent           = 0x3417;   // GM-call chat session event: table slot 0x3433, CAS.dll FUN_10005f00
constexpr uint16_t kOpRelayError            = 0xb203;   // console-session.md c3/c4
constexpr uint16_t kOpListResult            = 0xb413;   // handler table slot 0xb42f (CAS.dll)
constexpr uint16_t kOpChatSessionResult     = 0xb416;   // parser FUN_10005bf0 (CAS.dll FUN_10005bf0)
constexpr uint16_t kOpChatLogResult         = 0xb418;   // handler table slot 0xb434 (CAS.dll)
constexpr uint16_t kOpSearchResult          = 0xb419;   // handler table slot 0xb435 (CAS.dll)
constexpr uint16_t kOpStatisticsResult      = 0xb41a;   // handler table slot 0xb436 (CAS.dll)
constexpr uint16_t kOpQuerySearchResult     = 0xb41b;   // handler table slot 0xb437 (CAS.dll)

// Operator-facing limits the retail UI enforces before it builds the request.
constexpr size_t kMaxAccountChars = 127;   // "The length of User Account must be less than 128" (CAS.dll)
constexpr size_t kMaxNameChars    = 15;    // "The length of character name must be less than 16" (CAS.dll)
constexpr size_t kMaxChatChars    = 100;   // "Chatting Message must be smaller than 100 Bytes" (CAS.dll)
constexpr size_t kMaxQueryChars   = 20;    // "Too long query string!" above 20 bytes (CAS.dll FUN_10007f10)
constexpr size_t kMaxChatLogBytes = 4000;  // the console stops adding chat lines at 0xfa0 bytes (CAS.dll FUN_10005680)

// ---- requests -----------------------------------------------------------------------------------
// 0x7203 inner 0x4009: [u16 len][name] (CAS.dll).
silkroad::net::Packet BuildCharLookup(const std::string &name);

// 0x7203 inner 0x400a: [u8 flag][u16 len][name] (CAS.dll; the same three appends are at
// so this builder covers that site too -- its inner opcode is not visible in the export).
// Unconfirmed: the 1-byte flag's meaning (the two call sites differ only in "ErrCode : OTR"/"OTT").
silkroad::net::Packet BuildCharLookupFlagged(uint8_t flag, const std::string &name);

// 0x7416 chat-session operation. op 0 = invite, 1 = close, 2 = chat line (proven by the result decoder,
// CAS.dll). Body [u8 op][u32 arg], plus [u16 len][text] for op 2.
// Unconfirmed: the tail is rebuilt at three sites with different field lists;
// the u32 arg is the record field every site must identify and the chat text is the
// [u16 len] string FUN_10002dd0 appends. A u32 is the best-supported width.
struct ChatSessionOp {
    uint8_t op = 0;
    uint32_t arg = 0;            // op 0: the character id from the 0x800a answer (flag 2); op 1 and 2: the session id of the 0xb416 answer
    std::string text;            // chat line; only sent for op 2
};
silkroad::net::Packet BuildChatSessionOp(const ChatSessionOp &op);

// 0x7418 chat-log upload: [u32 serial][u16 shard id][u16 len]character name[u16 len]conversation text (CAS.dll FUN_10005680,
// the widths are literal arguments of FUN_1001c3e0). The console sends it when it closes a chat session: serial and
// shard id come from the session, the name is the player's character, and the text is the session's chat lines joined,
// at most 4000 bytes (the loop at 0x100056fd stops adding lines before the text would pass 0xfa0). There is no account
// string. It WRITES: it hands a conversation to the server to be stored. Returns an empty packet when the text is longer
// than kMaxChatLogBytes or a string does not fit its prefix.
// Retail builds it as a CMassiveMsg (FUN_1001c390 / FUN_1001c790(0x7418) / FUN_1001c600), so the wire form is the 0x600d
// multi-part framing: send it with the frames MassiveFrames() returns, never as a plain 0x7418 packet.
silkroad::net::Packet BuildChatLogRequest(uint32_t serial, uint16_t shard_id, const std::string &character_name,
                                          const std::string &conversation);

// 0x7419 search: [u16 len]begin, [u16 len]end, u8 category, u8 finish type, u16 shard id, u32 serial, [u16 len]report user,
// [u16 len]report character, [u16 len]target character (CAS.dll FUN_10010700; the widths are the `edi` loads at 0x1001097d
// to 0x100109b0). Fields come from the search dialog: begin/end = the two date-time pickers ("Period"),
// formatted "%d-%d-%d %02d:%02d:%02d" (month and day NOT zero padded: 2026-1-2 03:04:05); category = combo 0x413
// "Category" (0xff = any); finish_type = combo 0x405 "Type of Fin" (0xff = any); shard_id = combo 0x410 "Shard" (0xffff =
// any); serial = edit 0x3e8 "Serial"; report_user = edit 0x411 "Report User" (an account, under 128 characters);
// report_char = edit 0x412 "Report Char" and target_char = edit 0x414 "Target Char" (names, under 16 characters).
struct SearchRequest {
    std::string begin;
    std::string end;
    uint8_t category = 0xff;
    uint8_t finish_type = 0xff;
    uint16_t shard_id = 0xffff;
    uint32_t serial = 0;
    std::string report_user;
    std::string report_char;
    std::string target_char;
};
silkroad::net::Packet BuildSearch(const SearchRequest &req);

// 0x741b query search: [u16 shard id][u8 query by][u16 len]query[u16 len]begin[u16 len]end (CAS.dll FUN_10007f10):
// shard_id = combo 0x410 "Shard", query_by = combo 0x413 "Query By", query = edit 0x418 "QueryString" (at most 20 bytes),
// begin/end = the two pickers, formatted like 0x7419.
silkroad::net::Packet BuildSearchQuery(uint16_t shard_id, uint8_t query_by, const std::string &query,
                                       const std::string &begin, const std::string &end);

// 0x3414 CAS item action (sent multi-part: 0x600d, CAS.dll). Every shape starts [u8 action][u32 cas index]; the tail is
// chosen by the action (all strings are [u16 len][bytes]):
//   1 update category (FUN_1000b760): [u8 category]            -> has_flag
//   2 take charge (FUN_1000be90): no tail
//   3 drop charge / back to the wait list (FUN_1000ba60): [str GM name][str memo]       -> two strings
//   4 set unable: [str GM name][str memo]                                                -> two strings
//   5 set completed: [str GM name][str memo][str answer]; the console refuses an empty answer -> three strings
// The GM name is the console user's name, the memo is edit 0x40c and the answer edit 0x40d. Action 0 ("Add item") is only
// ever a push from the server (0x3415). The builder does not check the action against the shape, the caller does.
struct ItemAction {
    uint8_t action = 0;
    uint32_t cas_index = 0;
    bool has_flag = false;
    uint8_t flag = 0;
    std::vector<std::string> strings;   // the tail strings, in wire order
};
constexpr size_t kItemThreeStringShape = 3;
constexpr size_t kItemTwoStringShape = 2;
silkroad::net::Packet BuildItemAction(const ItemAction &action);

// The 0x600d multi-part frames for an inner message (console-session.md d1): announce
// [01][u16 chunks][u16 inner opcode], then one data frame [00][<=4090 bytes] per chunk. Empty on overflow.
std::vector<silkroad::net::Packet> MassiveFrames(const silkroad::net::Packet &inner);

// 0x741a statistics: [u8 category][u16 len]begin, [u16 len]end (CAS.dll). The decompile dropped the
// alloc argument; the image has `push 0x741a` at 0x100122e4 right before the call. Answered with 0xb41a.
silkroad::net::Packet BuildStatistics(uint8_t category, const std::string &begin, const std::string &end);

// 0x7413 list request: one byte, 0 (CAS.dll 0x1000b72a `push 0x7413`, then a 1-byte append of a zeroed stack local).
// The handler is the click handler of control 0x3f5 (CAS.dll LAB_1000b6d0, LAB_1000b6d0): it empties the list view and the
// detail fields first, so this is the operator's "reload the list" action. Answered with 0xb413.
silkroad::net::Packet BuildListRequest();

// ---- answers ------------------------------------------------------------------------------------
// 0xb203 relay failure: [u8 02][u16 body id][u16 inner opcode] (console-session.md c3; the success case
// is unwrapped by Link and never reaches here, c4). Trailing bytes are ignored.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};
// CAS.dll registers the handler; the body is the GM's failure triple above.
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

// 0xb416 chat-session result (FUN_10005bf0, CAS.dll FUN_10005bf0): [u8 operation][u8 result].
// result == 2 is the failure: FUN_10005480(operation) prints the failure text, and for operation 0
// the handler STILL reads one u32 (FUN_100073b0); other operations read nothing on failure.
// result != 2 reads the operation tail:
//   operation 0: [u32 a][u32 b]  (two FUN_100073b0 reads; "GMCall[%u] registered")
//   operation 1: [u32 a]         ("GMCall Session[%u] does not exist")
//   operation 2: [u32 a][u16 len]text (u32, then FUN_10007600; the string is clamped)
//   other operations (default branch): nothing further.
// Parsing is no stricter than retail: trailing bytes are ignored; truncation of a fixed field fails.
struct ChatSessionResult {
    uint8_t operation = 0;   // 0 invite, 1 close, 2 chat line
    uint8_t result = 0;      // 2 = failure
    bool has_tail = false;   // a tail was read (also operation 0 with result 2: its single u32)
    uint32_t id1 = 0;        // operations 0, 1, 2 (operation 0 reads it even on failure)
    uint32_t id2 = 0;        // operation 0 only
    bool has_text = false;
    std::string text;        // operation 2 only
};
bool ParseChatSessionResult(const silkroad::net::Packet &pkt, ChatSessionResult &out, std::string &why);

// 0x3417 GM-call chat session event: [u8 event][u32 gmcall id] and, for event 3 only, [u16 len]text (CAS.dll FUN_10005f00,
// then FUN_10007600). FUN_10007600 clamps an over-long length to the bytes left, and throws only when the 2-byte length
// itself is missing. Trailing bytes are ignored. 0 accepted, 1 denied, 2 closed by user, 3 open the chat window.
struct GmCallEvent {
    uint8_t event = 0;
    uint32_t gmcall_id = 0;
    bool has_text = false;
    std::string text;
};
bool ParseGmCallEvent(const silkroad::net::Packet &pkt, GmCallEvent &out, std::string &why);

// 0x3415 CAS item update, the answer / broadcast of 0x3414: [u8 code][u8 flag] (CAS.dll FUN_1000d260). flag 2 is a failure
// and nothing more is read ("Failed To Update ..."). Otherwise by code:
//   0 new item: one CasItem row, as in 0xb413 without its `more` byte (kept raw in `row`);
//   1 category changed: [u32 cas index][u8 category];
//   2, 3, 4 take charge, drop charge, unable: [u32 cas index][u16 len]text1[u16 len]text2 (the 0x3414 request of drop
//     charge and unable carries a GM name and a memo in this order);
//   5 processed: [u32 cas index].
// A code above 5 reads nothing more. Trailing bytes are ignored.
struct ItemUpdate {
    uint8_t code = 0;
    uint8_t flag = 0;
    bool failed = false;          // flag == 2
    uint32_t cas_index = 0;       // codes 1 to 5
    uint8_t category = 0;         // code 1
    std::string text1;            // codes 2 to 4
    std::string text2;            // codes 2 to 4
    std::vector<uint8_t> row;     // code 0: the rest of the body
};
bool ParseItemUpdate(const silkroad::net::Packet &pkt, ItemUpdate &out, std::string &why);

// Answers whose handler bodies the export never decompiled (CAS.dll are LAB_ labels):
// opcode is checked, the body is kept verbatim and must be non-truncated by definition.
struct RawResult {
    std::vector<uint8_t> body;
};
bool ParseListResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);            // 0xb413
bool ParseStatisticsResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);      // 0xb41a
bool ParseChatLogResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);         // 0xb418
bool ParseSearchResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);          // 0xb419
bool ParseQuerySearchResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);     // 0xb41b
bool ParseCharLookup(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);            // 0x8009
bool ParseCharLookupFlagged(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);     // 0x800a

}  // namespace cas
}  // namespace silkroad::smc
