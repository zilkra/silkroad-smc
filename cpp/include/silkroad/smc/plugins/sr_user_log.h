#pragma once
// SR_UserLog.dll (the shard user-log viewer) as pure codec: five log queries and
// their answers. Layouts and evidence: docs/plugins/SR_UserLog.md (export SR_UserLog.dll).
//
// Four of the five requests are 0x7203 relays to a ShardManager: the builders return the INNER message
// (the body id is the relay envelope's first field) and the caller sends it with
// silkroad::smc::Link::SendToShard(body_id, inner). The SM log (0x7404) goes straight to the division manager, so
// its builder's packet is sent with Link::Send.
//
// A builder returns an empty packet (opcode 0, empty body) when a string does not fit its u16 length
// prefix; fixed-width fields are not range-checked here (the verbs validate input).
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace silkroad::smc::sr_user_log {

// ---- opcodes -------------------------------------------------------------------------------------
constexpr uint16_t kInnerCashLog        = 0x400b;   // and
constexpr uint16_t kInnerGameLog        = 0x4001;
constexpr uint16_t kInnerServerEventLog = 0x4018;   // and
constexpr uint16_t kInnerSiegeLog       = 0x400e;   // (second site is unconfirmed)
constexpr uint16_t kOpSmLog             = 0x7404;   // direct to the division manager

constexpr uint16_t kOpGameLogAnswer        = 0x8001;   // handler FUN_10012f50, slot
constexpr uint16_t kOpCashLogAnswer        = 0x800b;   // handler FUN_10001e60, slot
constexpr uint16_t kOpServerEventLogAnswer = 0x8018;   // handler FUN_10022e30, slot
constexpr uint16_t kOpSiegeLogAnswer       = 0x800e;   // handler FUN_100240d0, slot
constexpr uint16_t kOpSmLogAnswer          = 0xb404;   // handler FUN_10025f60, slot
constexpr uint16_t kOpRelayError           = 0xb203;   // relay result, registered

// Every answer starts with one result byte; the export compares it with 2 and stops reading .
// No other value is tested anywhere in this DLL.
constexpr uint8_t kQueryFailed = 2;

// Page record sizes the export fixes as literal read lengths.
constexpr size_t kCashRecordBytes  = 0xa0;
constexpr size_t kSmLogRecordBytes = 0x191;

// ---- requests ------------------------------------------------------------------------------------

// 0x7203 inner 0x400b, cash-log page query: three [u16 len][bytes] strings and nothing else
// (and : the two words are the relay envelope's body id and opcode, then exactly
// three string appends).
// Unconfirmed: which UI control feeds each of the three strings (open question 2) -- reads one
// text box and two picker values, but every append takes its pointer from a register.
silkroad::net::Packet BuildCashLogQuery(const std::string &text1, const std::string &text2,
                              const std::string &text3);

// 0x4001, the game-log query family. Four send sites build the same head -- [u8 a][u8 b] then four
// strings -- and differ only in their tail:
//   *  selector site; when a == 4 a further marker follows
//   *  serial-history site; the 30-record limit follows
//   *  account/character site (no tail)
//   *  item-serial site (`%I64d`); a u32 limit follows
// The marker is an explicit has_marker field: the serial-history sites end
// with the limit only. (a) The marker appended is the value 0x32, sent as a u32: the
// ShardManager's type 4 reader takes four bytes. Unconfirmed: (b) the record limit
// is an `int` object field (`param_1[0x1004c] = 0x1e`), so u32; (c) which
// UI control feeds the two selector bytes and the four strings (open question 2).
struct GameLogQuery {
    uint8_t selector_a = 0;      // compared with 4
    uint8_t selector_b = 0;
    std::string text1;
    std::string text2;
    std::string text3;
    std::string text4;
    bool has_marker = false;     // the 0x32 marker belongs only to the send site (selector a == 4 there)
    bool has_limit = false;      // serial-history sites append the record limit after the strings
    uint32_t limit = 30;         // 0x1e
};
silkroad::net::Packet BuildGameLogQuery(const GameLogQuery &q);

// 0x7203 inner 0x4018, server-event-log page query: three fixed fields then two [u16 len] strings.
// Layout settled from the retail ShardManager reader (SR_ShardManager.exe sub_47b390):
// u32 cursor (SQL `ID > %d`), u32 server event id (SQL `ServerEventID = %d`), u8 category (the LogType group: 0 Start And End, 1 Completion,
// 2 Reward, 255 All; SR_UserLog.dll FUN_10022870), then the from and to date strings. The first reading of field2 as u16 (shard id) was wrong: the
// short request made the ShardManager's reader run off the body and the request got no answer.
silkroad::net::Packet BuildServerEventLogQuery(uint32_t field1, uint32_t field2, uint8_t field3,
                                     const std::string &text1, const std::string &text2);

// 0x7203 inner 0x400e, siege-log page query: u32 fortress id, u8 category, then the from and to date strings.
// Settled from the retail ShardManager reader (SR_ShardManager.exe sub_47f340 : u32 into
// +0x54, u8 into +0x50, two strings) and its SELECT (`WHERE FortressID = %d AND EventTime >= '%s' AND
// EventTime <= '%s' AND EventID IN/= (...)`): the u32 is the fortress id (not a paging cursor) and the u8
// selects a group of EventIDs (0 = 1,2; 1 = one id; 2/3 = four ids; ...). Accepted by retail server.
silkroad::net::Packet BuildSiegeLogQuery(uint32_t fortress_id, uint8_t category, const std::string &from,
                               const std::string &to);

// 0x7404 SMLog page query (direct): [u16 len]user id, [u8 category], [u16 len]begin, [u16 len]end.
// Settled from the retail GlobalManager reader (GlobalManager.exe sub_448030 : string, one
// byte, string, string) and its procedure `_GetSMLog @nCatagory, @szUserID, @szBeginDate, @szEndDate`. The
// first reading of the middle field as a u32 (SR_UserLog.dll, width register-borne) was wrong: the
// extra three bytes shifted both date strings and the server answered an empty page.
silkroad::net::Packet BuildSmLogQuery(const std::string &user_id, uint8_t category, const std::string &begin,
                            const std::string &end);

// ---- answers -------------------------------------------------------------------------------------

// 0x800b cash-log page (FUN_10001e60): [u8 result]; when result != 2, a flag byte and then
// per iteration a 160-byte record followed by the next flag byte, the zero flag ending the page.
// Unconfirmed: the 160-byte record's contents -- only the leading five shorts are used, as a
// date/time (`"%d-%d-%d %02d:%02d"`).
struct CashLogRecord {
    uint16_t date[5] = {0, 0, 0, 0, 0};   // shorts at record +0, +2, +4, +6, +8
    std::vector<uint8_t> raw;             // the whole 0xa0 record, verbatim
};
struct CashLogResult {
    uint8_t result = 0;
    std::vector<CashLogRecord> records;
};
bool ParseCashLog(const silkroad::net::Packet &pkt, CashLogResult &out, std::string &why);

// 0x8001 game-log page (FUN_10012f50): [u8 result]; when result != 2, [u8 type][u8 unused]
// [u16 count], then count records shaped by `type`, then -- when count != 0 -- one trailing
// [u16 len] string.
//   type 1 or 3: 16 bytes, u8, u32, u32, then two [u16 len] strings
//   type 2     : 8, 16, u32, u32, u8, u8, u8, u8, two strings, then 8 bytes
//   type 4     : the same 44-byte record as type 2 (FUN_10013670 only initialises the
//                               list object and reads nothing -- corrected in the inventory)
// Unconfirmed: the meaning of every fixed field inside a record (the export only stores them into list
// rows) and of the header's third (dead) byte.
struct GameLogRecord {
    uint8_t type = 0;
    std::vector<uint8_t> head;   // 25 bytes for types 1/3, 36 bytes for types 2/4
    std::string text1;
    std::string text2;
    std::vector<uint8_t> tail;   // types 2/4 only: the final 8 bytes
};
struct GameLogResult {
    uint8_t result = 0;
    uint8_t extra = 0;      // the error byte read when result == 2
    uint8_t type = 0;       // the page type: header byte 2, the switch selector
    uint8_t unused = 0;     // header byte 3: overwritten at once by the u16 count, dead
    uint16_t count = 0;
    std::vector<GameLogRecord> records;
    std::string tail;       // the string after the records, when count != 0
    bool has_tail = false;
};
bool ParseGameLog(const silkroad::net::Packet &pkt, GameLogResult &out, std::string &why);

// Record fields, settled live against the retail ShardManager (2026-12-12): the 16-byte time is an ODBC
// timestamp struct, six u16 (year, month, day, hour, minute, second) then a u32 fraction in nanoseconds; the
// rest follows the server's own SELECT lists (`_LogEventChar`, `_LogEventItem`). Accepted by retail server.
struct LogTimestamp {
    uint16_t year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    uint32_t fraction_ns = 0;
};
// type 1 / 3 record head (25 bytes): time, u8 EventID, u32 Data1, u32 Data2; text1 = EventPos, text2 = strDesc.
struct CharEventFields {
    LogTimestamp time;
    uint8_t event_id = 0;
    uint32_t data1 = 0;
    uint32_t data2 = 0;
};
// type 2 / 4 record head (36 bytes): u64 Serial64, time, u32 ItemRefID, u32 dwData, u8 TargetStorage,
// u8 Operation, u8 Slot_From, u8 Slot_To; text1 = EventPos, text2 = strDesc; the 8-byte tail is Gold (u64).
struct ItemEventFields {
    uint64_t serial = 0;
    LogTimestamp time;
    uint32_t item_ref_id = 0;
    uint32_t data = 0;
    uint8_t target_storage = 0, operation = 0, slot_from = 0, slot_to = 0;
    uint64_t gold = 0;
};
// The ODBC timestamp at `offset` of `bytes`; all zero when fewer than 16 bytes remain.
LogTimestamp DecodeLogTimestamp(const std::vector<uint8_t> &bytes, size_t offset);
bool DecodeCharEvent(const GameLogRecord &rec, CharEventFields &out);
bool DecodeItemEvent(const GameLogRecord &rec, ItemEventFields &out);

// 0x8018 server-event-log page: [u8 result]; when result != 2, [u8 x] [u8 count], then count records of
// u32 ID + 16-byte timestamp + u32 ServerEventID + u8 LogType + [u16 len] strDesc, then -- when count != 0 --
// one trailing [u16 len] string (the time of the last record, `Y-M-D h:m:s.ms`, unpadded).
// Settled live against the retail ShardManager (2026-12-12; the writer is SR_ShardManager.exe sub_47bec0):
// the client export (FUN_10022e30) reads two single bytes where the server
// sends a u32 and a byte, so the field after the timestamp is the u32 server event id, then the u8 log type.
// Accepted by retail server.
struct ServerEventLogRecord {
    uint32_t id = 0;                 // `_LogServerEvent.ID`
    std::vector<uint8_t> data;       // 16 bytes: the ODBC timestamp of EventTime
    uint32_t server_event_id = 0;    // `ServerEventID`
    uint8_t log_type = 0;            // `LogType`
    std::string text;                // `strDesc`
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

// 0x800e siege-log page (FUN_100240d0): [u8 result]; when result != 2, [u8 x]
// [u16 count], then count records of u32 + 16 bytes + u8 + u32 + u32 + u32 + [u16 len] string
// then -- when count != 0 -- one trailing [u16 len] string.
// Field meanings settled from the retail ShardManager's SELECT list and writer (sub_47f430 / :
// FortressID, EventTime, EventID, CharID, Data1, Data2, strDesc) and checked live with fixture rows.
struct SiegeLogRecord {
    uint32_t fortress_id = 0;    // `FortressID` (the request's first field selects it)
    std::vector<uint8_t> data;   // 16 bytes: the ODBC timestamp of EventTime
    uint8_t event = 0;           // `EventID`; the values map to the siege texts
    uint32_t char_id = 0;        // `CharID`
    uint32_t data1 = 0;          // `Data1`
    uint32_t data2 = 0;          // `Data2`
    std::string text;            // `strDesc`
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

// 0xb404 SMLog page (FUN_10025f60): [u8 result]; when result != 2, a flag byte and then
// per iteration a 0x191 record followed by the next flag byte, the zero flag ending the page.
// Unconfirmed: the 401-byte record's contents -- only byte +0x80 (the category) is used.
// Record layout, settled live against the retail GlobalManager (2026-12-12), matches `_SMCLog`:
// char[128] szUserID, u8 Catagory (+0x80), char[256] szLog (+0x81), 16-byte ODBC timestamp dLogDate (+0x181).
struct SmLogRecord {
    uint8_t category = 0;         // record byte +0x80
    std::string user_id;          // +0x00, NUL-terminated
    std::string text;             // +0x81, NUL-terminated
    LogTimestamp time;            // +0x181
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

}  // namespace silkroad::smc::sr_user_log
