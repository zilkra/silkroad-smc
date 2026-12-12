#pragma once
// the CAS plugin (Customer Assistance Service, the "GM Call" console) as pure
// codec: every builder writes EXACTLY the bytes retail's SMPlugins\CAS.dll writes, every parser reads
// exactly what its handler reads. Layouts and evidence: docs/plugins/CAS.md (export CAS.dll).
//
// Shard-relayed requests: a builder returns the INNER message; the caller sends it with
// smc::Link::SendToShard(body_id, inner), which writes the [u16 body id][u16 opcode][payload]
// envelope (docs/console-session.md c1; CAS.dll writes the same three fields).
//
// A builder returns an empty packet (opcode 0, empty body) when a string does not fit its u16 length
// prefix; numbers are fixed-width fields and are not range-checked here (the verbs validate input).
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc {
namespace cas {

// ---- opcodes ------------------------------------------------------------------------------------
constexpr uint16_t kOpCharLookup            = 0x4009;   // relayed inner request (CAS.dll)
constexpr uint16_t kOpCharLookupFlagged     = 0x400a;   // relayed inner request (CAS.dll, :10200)
constexpr uint16_t kOpListRequest           = 0x7413;   // push 0x7413 at CAS.dll 0x1000b72a (button 0x3f5 handler)
constexpr uint16_t kOpStatistics            = 0x741a;   // push 0x741a at CAS.dll 0x100122e4 (FUN_10012070)
constexpr uint16_t kOpItemAction            = 0x3414;   // CAS.dll, :10278, :10361
constexpr uint16_t kOpChatSession           = 0x7416;   // CAS.dll, :4456, :6201
constexpr uint16_t kOpChatLog               = 0x7418;   // CAS.dll
constexpr uint16_t kOpSearch                = 0x7419;   // CAS.dll
constexpr uint16_t kOpSearchQuery           = 0x741b;   // CAS.dll

constexpr uint16_t kOpCharLookupResult      = 0x8009;   // handler table slot 0x8025 (CAS.dll)
constexpr uint16_t kOpCharLookupFlaggedResult = 0x800a; // handler table slot 0x8026 (CAS.dll)
constexpr uint16_t kOpItemEvent             = 0x3415;   // parser FUN_10005f00 (CAS.dll FUN_10005f00)
constexpr uint16_t kOpItemList              = 0x3417;   // handler table slot 0x3433 (CAS.dll)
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

// ---- requests -----------------------------------------------------------------------------------
// 0x7203 inner 0x4009: [u16 len][name] (CAS.dll).
silkroad::net::Packet BuildCharLookup(const std::string &name);

// 0x7203 inner 0x400a: [u8 flag][u16 len][name] (CAS.dll; the same three appends are at
// :3542-3546, so this builder covers that site too -- its inner opcode is not visible in the export).
// CAPTURE_GATED: the 1-byte flag's meaning (the two call sites differ only in "ErrCode : OTR"/"OTT").
silkroad::net::Packet BuildCharLookupFlagged(uint8_t flag, const std::string &name);

// 0x7416 chat-session operation. op 0 = invite, 1 = close, 2 = chat line (proven by the result decoder,
// CAS.dll). Body [u8 op][u32 arg], plus [u16 len][text] for op 2.
// CAPTURE_GATED: the tail is rebuilt at three sites with different field lists (:4423-4425, :4456-4465,
// :6201-6204); the u32 arg is the record field every site must identify and the chat text is the
// [u16 len] string FUN_10002dd0 appends at :4465. A u32 is the best-supported width.
struct ChatSessionOp {
    uint8_t op = 0;
    uint32_t arg = 0;            // GM-call id / record key (CAPTURE_GATED width)
    std::string text;            // chat line; only sent for op 2
};
silkroad::net::Packet BuildChatSessionOp(const ChatSessionOp &op);

// 0x7418 chat-log request: [u32 key][u16 field][u16 len][account][u16 len][char] (CAS.dll,
// all four widths literal arguments of FUN_1001c3e0). Retail builds it as a CMassiveMsg (FUN_1001c390 /
// FUN_1001c790(0x7418) / FUN_1001c600, :6140-6173), so the wire form is the 0x600d multi-part framing:
// send it with the frames MassiveFrames() returns, never as a plain 0x7418 packet.
silkroad::net::Packet BuildChatLogRequest(uint32_t key, uint16_t field, const std::string &account,
                                const std::string &char_name);

// 0x7419 search: [u16 len]s1, [u16 len]s2, u8, u8, u32, u32, [u16 len]s3, s4, s5 -- exactly FIVE strings
// (CAS.dll FUN_10002dd0: FUN_10002dd0 x2 at :13506-13507, four FUN_10002390 numeric appends at
// :13508-13511, FUN_10002dd0 x3 at :13512-13514).
// CAPTURE_GATED: (a) the four numeric widths are register-borne raw appends; the two adjacent stack bytes
// at :13508-13509 are read as 1-byte locals and the two whole slots at :13510-13511 as u32, the best-supported
// reading; (b) which UI field feeds which string slot: the dialog has three guarded edits (user account
// < 128 :13522, two character names < 16 :13519) plus two more text fields, but the string appends take their
// pointers from registers, so the slots are named neutrally.
struct SearchRequest {
    std::string text1;
    std::string text2;
    uint8_t flag1 = 0;
    uint8_t flag2 = 0;
    uint32_t value1 = 0;
    uint32_t value2 = 0;
    std::string text3;
    std::string text4;
    std::string text5;
};
silkroad::net::Packet BuildSearch(const SearchRequest &req);

// 0x741b free-text search: [u16 category][u8 flag][u16 len]str1, str2, query (CAS.dll).
// CAPTURE_GATED: the two leading appends are pointer expressions; the u16 is the category combo
// (FUN_10020ca0() & 0xffff at :7965-7966) and the u8 is the adjacent byte at :7972.
silkroad::net::Packet BuildSearchQuery(uint16_t category, uint8_t flag, const std::string &str1,
                             const std::string &str2, const std::string &query);

// 0x3414 CAS item action (sent multi-part: 0x600d, CAS.dll, :10338, :10366). Every shape starts
// [u8 action][u32 casIndex]; the tail is chosen by SHAPE (all strings are [u16 len][bytes]: FUN_10007760
// :7630 and FUN_1000f620 :12792 both append that form):
//   - flag shape        (FUN_1000b760, :10133-10135): [u8 flag]                   -> has_flag
//   - three-string shape (:10291-10295: FUN_10007760, FUN_1000f620, FUN_10007760)
//   - two-string shape   (:10304-10307 and :10324-10327)
//   - no-tail shape      (FUN_1000be90, :10361-10364): literal u8 2, u32 only
// The shape is selected by the UI combo index iVar2 = FUN_10020ca0() (:10279 / :10301 / :10318); the action
// byte written is an unshown stack local (:10291 / :10304 / :10324). CAPTURE_GATED: which action value
// goes with which shape, and what each string means -- the action byte is a free input.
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

// 0xb416 chat-session result (FUN_10005bf0, CAS.dll FUN_10005bf0): [u8 operation][u8 result] (:6362-6377).
// result == 2 is the failure (:6379): FUN_10005480(operation) prints the failure text, and for operation 0
// the handler STILL reads one u32 (FUN_100073b0 :6382); other operations read nothing on failure.
// result != 2 reads the operation tail (:6386-6459):
//   operation 0: [u32 a][u32 b]  (two FUN_100073b0 reads :6403-6404; "GMCall[%u] registered" :6423)
//   operation 1: [u32 a]         (:6431-6432; "GMCall Session[%u] does not exist" :6446)
//   operation 2: [u32 a][u16 len]text (u32 :6433, then FUN_10007600 :6434; the string is clamped)
//   other operations (default branch :6427-6448): nothing further.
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

// 0x3415 GMCall event push: [u8 event][u32 gmcallId] and, for event 3 only, [u16 len]text
// (CAS.dll FUN_10007600, then FUN_10007600 at :6537). FUN_10007600 (:7584-7590) clamps an over-long length to
// the bytes left, and throws only when the 2-byte length itself is missing. Trailing bytes are ignored.
// 0 accepted, 1 denied, 2 closed by user, 3 open the chat window (:6518-6541).
struct ItemEvent {
    uint8_t event = 0;
    uint32_t gmcall_id = 0;
    bool has_text = false;
    std::string text;
};
bool ParseItemEvent(const silkroad::net::Packet &pkt, ItemEvent &out, std::string &why);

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
bool ParseItemList(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);              // 0x3417
bool ParseCharLookup(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);            // 0x8009
bool ParseCharLookupFlagged(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);     // 0x800a

}  // namespace cas
}  // namespace smc
