#pragma once
// SR_UserLog.dll (the shard user-log viewer) as pure codec: five log queries and
// their answers. Layouts and evidence: docs/plugins/SR_UserLog.md (export SR_UserLog.dll).
//
// Four of the five requests are 0x7203 relays to a ShardManager: the builders return the INNER message
// (the body id is the relay envelope's first field) and the caller sends it with
// smc::Link::SendToShard(body_id, inner). The SM log (0x7404) goes straight to the division manager, so
// its builder's packet is sent with Link::Send.
//
// A builder returns an empty packet (opcode 0, empty body) when a string does not fit its u16 length
// prefix; fixed-width fields are not range-checked here (the verbs validate input).
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc::sr_user_log {

// ---- opcodes -------------------------------------------------------------------------------------
constexpr uint16_t kInnerCashLog        = 0x400b;   // :3345 and :3524
constexpr uint16_t kInnerGameLog        = 0x4001;   // :15860, :16136, :16642, :23178
constexpr uint16_t kInnerServerEventLog = 0x4018;   // :24436 and :24530
constexpr uint16_t kInnerSiegeLog       = 0x400e;   // :25205 (second site :25377 is CAPTURE_GATED)
constexpr uint16_t kOpSmLog             = 0x7404;   // :26270 -- direct to the division manager

constexpr uint16_t kOpGameLogAnswer        = 0x8001;   // handler FUN_10012f50 (:16244), slot :15330
constexpr uint16_t kOpCashLogAnswer        = 0x800b;   // handler FUN_10001e60 (:3538), slot :3159
constexpr uint16_t kOpServerEventLogAnswer = 0x8018;   // handler FUN_10022e30 (:24547), slot :24090
constexpr uint16_t kOpSiegeLogAnswer       = 0x800e;   // handler FUN_100240d0 (:25243), slot :24928
constexpr uint16_t kOpSmLogAnswer          = 0xb404;   // handler FUN_10025f60 (:26417), slot :25989
constexpr uint16_t kOpRelayError           = 0xb203;   // relay result, registered at :15331

// Every answer starts with one result byte; the export compares it with 2 and stops reading (:3559,
// :16293, :24574, :25274, :26446). No other value is tested anywhere in this DLL.
constexpr uint8_t kQueryFailed = 2;

// Page record sizes the export fixes as literal read lengths.
constexpr size_t kCashRecordBytes  = 0xa0;   // :3569
constexpr size_t kSmLogRecordBytes = 0x191;  // :26457

// ---- requests ------------------------------------------------------------------------------------

// 0x7203 inner 0x400b, cash-log page query: three [u16 len][bytes] strings and nothing else
// (:3348-:3352 and :3526-:3530: the two words are the relay envelope's body id and opcode, then exactly
// three string appends).
// CAPTURE_GATED: which UI control feeds each of the three strings (open question 2) -- :3334 reads one
// text box and :3321-:3323 two picker values, but every append takes its pointer from a register.
silkroad::net::Packet BuildCashLogQuery(const std::string &text1, const std::string &text2,
                              const std::string &text3);

// 0x4001, the game-log query family. Four send sites build the same head -- [u8 a][u8 b] then four
// strings -- and differ only in their tail:
//   * :15885-:15898  selector site; when a == 4 a further marker follows (:15900-:15904)
//   * :16143-:16149  serial-history site; the 30-record limit follows (:16126)
//   * :16657-:16662  account/character site (no tail)
//   * :23205-:23211  item-serial site (`%I64d` at :23176); a u32 limit follows
// The marker is an explicit has_marker field: the serial-history sites (:16141-16149, :23203-23211) end
// with the limit only. CAPTURE_GATED: (a) the marker appended at :15902-:15904 is a two-byte value 0x32 read from the same
// stack slot that held the u16 opcode -- a u16 is the best-supported width; (b) the record limit
// (:16149 and :23211) is an `int` object field (`param_1[0x1004c] = 0x1e` at :16126), so u32; (c) which
// UI control feeds the two selector bytes and the four strings (open question 2).
struct GameLogQuery {
    uint8_t selector_a = 0;      // :15885, compared with 4 at :15900
    uint8_t selector_b = 0;      // :15888
    std::string text1;           // :15892
    std::string text2;           // :15894
    std::string text3;           // :15896
    std::string text4;           // :15898
    bool has_marker = false;     // the 0x32 marker belongs only to the :15900 send site (selector a == 4 there)
    bool has_limit = false;      // serial-history sites append the record limit after the strings
    uint32_t limit = 30;         // 0x1e (:16126)
};
silkroad::net::Packet BuildGameLogQuery(const GameLogQuery &q);

// 0x7203 inner 0x4018, server-event-log page query: three fixed fields then two [u16 len] strings
// (:24439-:24443 and :24533-:24537).
// CAPTURE_GATED (the wire order of the three fields is not independently proven), widths from the export:
// field1 is the paging cursor, assigned the u32 record id read at :24587, so u32; field2 is the shard id,
// masked to 16 bits at :24412, so u16; field3 is stored as a byte at :24405, so u8.
silkroad::net::Packet BuildServerEventLogQuery(uint32_t field1, uint16_t field2, uint8_t field3,
                                     const std::string &text1, const std::string &text2);

// 0x7203 inner 0x400e, siege-log page query: two fixed fields then two [u16 len] strings
// (:25208-:25211 and :25379-:25381).
// CAPTURE_GATED (wire order not independently proven), widths from the export: the first field is the
// same kind of u32 paging cursor as the event query (whole dword stack slot at :25378), so u32; the second
// field is one byte: the window stores it byte-wise (`*(undefined1 *)(param_1 + 0x1003c) = uVar1` at :25197).
silkroad::net::Packet BuildSiegeLogQuery(uint32_t field1, uint8_t field2, const std::string &text1,
                               const std::string &text2);

// 0x7404 SMLog page query (direct): [u16 len]str1, one fixed field, [u16 len]str2, [u16 len]str3
// (:26271-:26274).
// CAPTURE_GATED: the middle field is the whole dword slot uStack_60 (:26272) -- u32 is the
// best-supported width.
silkroad::net::Packet BuildSmLogQuery(const std::string &text1, uint32_t field, const std::string &text2,
                            const std::string &text3);

// ---- answers -------------------------------------------------------------------------------------

// 0x800b cash-log page (FUN_10001e60 :3558-:3575): [u8 result]; when result != 2, a flag byte and then
// per iteration a 160-byte record followed by the next flag byte, the zero flag ending the page.
// CAPTURE_GATED: the 160-byte record's contents -- only the leading five shorts are used, as a
// date/time (`"%d-%d-%d %02d:%02d"` :3580-:3581).
struct CashLogRecord {
    uint16_t date[5] = {0, 0, 0, 0, 0};   // shorts at record +0, +2, +4, +6, +8 (:3580-:3581)
    std::vector<uint8_t> raw;             // the whole 0xa0 record, verbatim
};
struct CashLogResult {
    uint8_t result = 0;
    std::vector<CashLogRecord> records;
};
bool ParseCashLog(const silkroad::net::Packet &pkt, CashLogResult &out, std::string &why);

// 0x8001 game-log page (FUN_10012f50 :16291-:16365): [u8 result]; when result != 2, [u8 type][u8 unused]
// [u16 count], then count records shaped by `type`, then -- when count != 0 -- one trailing
// [u16 len] string (:16363-:16364).
//   type 1 or 3 (:16315-16318): 16 bytes, u8, u32, u32, then two [u16 len] strings (:16319-16320)
//   type 2      (:14872-14882): 8, 16, u32, u32, u8, u8, u8, u8, two strings, then 8 bytes
//   type 4      (:16344-16346): the same 44-byte record as type 2 (FUN_10013670 only initialises the
//                               list object and reads nothing -- corrected in the inventory)
// CAPTURE_GATED: the meaning of every fixed field inside a record (the export only stores them into list
// rows) and of the header's third (dead) byte.
struct GameLogRecord {
    uint8_t type = 0;
    std::vector<uint8_t> head;   // 25 bytes for types 1/3, 36 bytes for types 2/4
    std::string text1;
    std::string text2;
    std::vector<uint8_t> tail;   // types 2/4 only: the final 8 bytes (:14882)
};
struct GameLogResult {
    uint8_t result = 0;
    uint8_t extra = 0;      // the error byte read when result == 2 (:16294)
    uint8_t type = 0;       // the page type: header byte 2 (:16298), the switch selector at :16310
    uint8_t unused = 0;     // header byte 3 (:16299): overwritten at once by the u16 count (:16300), dead
    uint16_t count = 0;
    std::vector<GameLogRecord> records;
    std::string tail;       // the string after the records, when count != 0
    bool has_tail = false;
};
bool ParseGameLog(const silkroad::net::Packet &pkt, GameLogResult &out, std::string &why);

// 0x8018 server-event-log page (FUN_10022e30 :24573-:24601): [u8 result]; when result != 2, [u8 x]
// [u8 count], then count records of u32 + 16 bytes + u8 + u8 + [u16 len] string (:24587-24591), then
// -- when count != 0 -- one trailing [u16 len] string (:24600).
// CAPTURE_GATED: the record fields' meanings and the count byte (retail reads it as one byte; the siege
// answer's count is a u16 -- open question 7).
struct ServerEventLogRecord {
    uint32_t id = 0;             // :24587
    std::vector<uint8_t> data;   // 16 bytes (:24588)
    uint8_t kind = 0;            // :24589
    uint8_t flag = 0;            // :24590
    std::string text;            // :24591
};
struct ServerEventLogResult {
    uint8_t result = 0;
    uint8_t extra = 0;
    uint8_t count = 0;
    std::vector<ServerEventLogRecord> records;
    std::string tail;
    bool has_tail = false;
};
bool ParseServerEventLog(const silkroad::net::Packet &pkt, ServerEventLogResult &out, std::string &why);

// 0x800e siege-log page (FUN_100240d0 :25273-:25315): [u8 result]; when result != 2, [u8 x]
// [u16 count], then count records of u32 + 16 bytes + u8 + u32 + u32 + u32 + [u16 len] string
// (:25289-25295), then -- when count != 0 -- one trailing [u16 len] string (:25312).
// CAPTURE_GATED: the record fields' meanings.
struct SiegeLogRecord {
    uint32_t id = 0;             // :25289
    std::vector<uint8_t> data;   // 16 bytes (:25290)
    uint8_t event = 0;           // :25291; the values :25439-:25526 map to the siege texts
    uint32_t a = 0;              // :25292
    uint32_t b = 0;              // :25293
    uint32_t c = 0;              // :25294
    std::string text;            // :25295
};
struct SiegeLogResult {
    uint8_t result = 0;
    uint8_t extra = 0;
    uint16_t count = 0;
    std::vector<SiegeLogRecord> records;
    std::string tail;
    bool has_tail = false;
};
bool ParseSiegeLog(const silkroad::net::Packet &pkt, SiegeLogResult &out, std::string &why);

// 0xb404 SMLog page (FUN_10025f60 :26445-:26503): [u8 result]; when result != 2, a flag byte and then
// per iteration a 0x191 record followed by the next flag byte, the zero flag ending the page.
// CAPTURE_GATED: the 401-byte record's contents -- only byte +0x80 (the category, :26462) is used.
struct SmLogRecord {
    uint8_t category = 0;         // record byte +0x80 (:26462)
    std::vector<uint8_t> raw;     // the whole 0x191 record, verbatim
};
struct SmLogResult {
    uint8_t result = 0;
    std::vector<SmLogRecord> records;
};
bool ParseSmLog(const silkroad::net::Packet &pkt, SmLogResult &out, std::string &why);

// 0xb203 relay failure: [u8 02][u16 body id][u16 inner opcode] (docs/console-session.md c3).
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace smc::sr_user_log
