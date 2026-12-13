#pragma once
// the SR_Scheduler plugin (shard schedule editor + schedule log viewer) as a pure
// codec: every builder writes exactly the bytes retail's SMPlugins\SR_Scheduler.dll writes, every parser
// reads exactly what its handler reads. Layouts and evidence: docs/plugins/SR_Scheduler.md.
//
// Shard-relayed requests: a builder returns the INNER message; the caller sends it with
// silkroad::smc::Link::SendToShard(body_id, inner), which writes retail's [u16 body id][u16 inner opcode][payload]
// 0x7203 envelope (SR_Scheduler.dll). Answers arrive as
// 0x600d multi-part messages and reach a handler under their inner 0x80xx opcode (Link reassembles them).
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace silkroad::smc {
namespace sr_scheduler {

// ---- opcodes ------------------------------------------------------------------------------------
constexpr uint16_t kOpDefineList          = 0x4019;   // SR_Scheduler.dll LAB_100033c0: asks for the definition list, no payload
constexpr uint16_t kOpScheduleList        = 0x401a;   // SR_Scheduler.dll FUN_10003440
constexpr uint16_t kOpScheduleAction      = 0x401b;   // SR_Scheduler.dll FUN_10002fa0 (create), FUN_10003c60 (delete), FUN_10003060 (update)
constexpr uint16_t kOpScheduleLog         = 0x4020;   // SR_Scheduler.dll FUN_10007020

constexpr uint16_t kOpDefineListResult    = 0x8019;   // handler FUN_10003d80 (SR_Scheduler.dll FUN_10003d80, reg)
constexpr uint16_t kOpScheduleListResult  = 0x801a;   // handler FUN_10003f50 (reg)
constexpr uint16_t kOpActionResult        = 0x801b;   // handler &LAB_100042f0
constexpr uint16_t kOpLogResult           = 0x8020;   // handler FUN_10007450 (reg)
constexpr uint16_t kOpRelayError          = 0xb203;   // console-session.md c3

// The first byte of a 0x401b request. The retail ShardManager runs SQL for 0 and 1 only
// (SR_ShardManager.exe FUN_004729a0); any other value, including the console's "update" (2), is acknowledged
// and changes nothing, so this library has no builder for it.
constexpr uint8_t kActionCreate = 0;
constexpr uint8_t kActionDelete = 1;

// Record widths the 0x8019 handler reads literally.
constexpr size_t kDefineNameBytes = 124;    // 0x7c
constexpr size_t kDefineDescBytes = 2000;   // 2000
constexpr size_t kOccurrenceTimeBytes = 16; // 0x10

// The schedule record of 0x401b, 0x801b and 0x801a: 0x913 bytes.
constexpr size_t kScheduleRecordBytes = 0x913;
constexpr size_t kScheduleParamBytes = 256;          // char[256], "reserved" text
constexpr size_t kScheduleDescriptionBytes = 2000;   // char[2000]

// ---- the schedule record ------------------------------------------------------------------------
// A date-time of the console: six little-endian u16 (year, month, day, hour, minute, second) and four reserved
// bytes (SR_Scheduler.dll FUN_100034e0 writes them, FUN_10003f50 reads them). The year is a signed word in the
// console, a real year is far below 0x8000. The same 16 bytes are the occurrence time of 0x8020.
struct ScheduleTime {
    uint16_t year = 0;
    uint16_t month = 0;
    uint16_t day = 0;
    uint16_t hour = 0;
    uint16_t minute = 0;
    uint16_t second = 0;
    uint32_t reserved = 0;   // the console writes 0; kept so a record that was read can be written back unchanged
};

// One schedule: 0x913 bytes, packed, little endian (SR_Scheduler.dll FUN_100034e0 builds it, FUN_10003f50 reads it,
// SR_ShardManager.exe FUN_004729a0 passes it to `_InsertSchedule`). Names follow the captions of the console dialog.
struct ScheduleRecord {
    uint32_t schedule_index = 0;      // +0x000 ScheduleIdx: 0 in a request, the server's number in an answer
    uint32_t define_index = 0;        // +0x004 ScheduleDefineIdx
    ScheduleTime start;               // +0x008 first day
    ScheduleTime end;                 // +0x018 last day
    uint32_t type = 0;                // +0x028 1..10, see PrepareScheduleRecord
    uint32_t type_data = 0;           // +0x02c "Type Data" (the day / week / month term)
    uint8_t day_of_week = 0;          // +0x030 1 = Sunday .. 7 = Saturday
    uint8_t day = 0;                  // +0x031
    uint8_t week = 0;                 // +0x032
    uint8_t month = 0;                // +0x033
    uint8_t start_hour = 0;           // +0x034 time of day of the start
    uint8_t start_minute = 0;         // +0x035
    uint8_t start_second = 0;         // +0x036
    uint32_t duration_seconds = 0;    // +0x037 days*86400 + hours*3600 + minutes*60 + seconds of the dialog
    uint32_t repeat_minutes = 0;      // +0x03b "Repeat Min"
    uint32_t active_minutes = 0;      // +0x03f "Active Min"
    std::array<uint8_t, kScheduleParamBytes> param{};                  // +0x043 NUL-terminated text
    std::array<uint8_t, kScheduleDescriptionBytes> description{};      // +0x143 NUL-terminated text
};

// The text of param / description up to the first NUL.
std::string ParamText(const ScheduleRecord &rec);
std::string DescriptionText(const ScheduleRecord &rec);
// Stores a text and clears the rest of the buffer; false (nothing changed) when it does not fit with its NUL.
bool SetParamText(ScheduleRecord &rec, const std::string &text);
bool SetDescriptionText(ScheduleRecord &rec, const std::string &text);

// The 0x913 bytes of a record, and the reverse (false unless the input is exactly 0x913 bytes).
std::vector<uint8_t> EncodeScheduleRecord(const ScheduleRecord &rec);
bool DecodeScheduleRecord(const std::vector<uint8_t> &bytes, ScheduleRecord &out);

// The console's own check before it sends a create (SR_Scheduler.dll FUN_10001fa0), with its side effects:
// the hour, minute and second of both dates are cleared; for type 10 the start gets the time of day of
// start_hour/minute/second and the end becomes start + duration + 10 seconds. Rules, in the console's order:
// duration > 0 (signed compare) for every type, then
//   type 2: type_data, day; 3: day_of_week; 4: type_data, week, day_of_week; 5: week, day_of_week; 6: day;
//   7: type_data, month, week, day_of_week; 8: type_data, month, day; 9: repeat_minutes, active_minutes.
// Every listed value must be > 0 (signed compare). Type 1, 10 and any other value have no further rule.
// False with the console's message in `why` when a rule fails; the record is then only partly changed.
bool PrepareScheduleRecord(ScheduleRecord &rec, std::string &why);

// ---- requests -----------------------------------------------------------------------------------
// 0x4019: the list of schedule definitions of the shard. The body is EMPTY (SR_Scheduler.dll LAB_100033c0 appends only the
// body id and the opcode). It reads; it is answered with 0x8019.
silkroad::net::Packet BuildScheduleDefineList();

// 0x401b with action 0, create a schedule: [u8 0][u32 define index][u32 0][0x913-byte record]
// (SR_Scheduler.dll FUN_10002fa0). The record is checked and completed like the console does (PrepareScheduleRecord),
// its schedule_index is sent as 0 and its define_index as `define_index`. Returns an empty packet (opcode 0)
// when the check fails; `why` (may be null) then holds the reason. It writes on a live shard.
silkroad::net::Packet BuildScheduleCreate(uint32_t define_index, const ScheduleRecord &record, std::string *why = nullptr);

// 0x401b with action 1, delete one schedule: [u8 1][u32 define index][u32 schedule index][0x913 zero bytes]
// (SR_Scheduler.dll FUN_10003c60). The server runs `DELETE FROM _Schedule WHERE ScheduleIdx = <schedule index>`.
silkroad::net::Packet BuildScheduleDelete(uint32_t define_index, uint32_t schedule_index);

// 0x401a: the schedule list of one definition, FUN_10003440: one u32, the definition index (the index of a 0x8019 row).
silkroad::net::Packet BuildScheduleList(uint32_t define_index);

// 0x4020: the schedule log of one shard over a period, FUN_10007020. Both times are the
// `%02d-%02d-%02d %02d:%02d:%02d` strings of the two pickers, appended by FUN_10007f50 as
// [u16 len][bytes] (FUN_10007f50 appends the u16 length then the bytes).
silkroad::net::Packet BuildScheduleLog(const std::string &begin_time, const std::string &end_time);

// ---- answers ------------------------------------------------------------------------------------
// 0x8019: FUN_10003d80 reads [u8 result][u32 server time][u8 more] then, while more != 0,
// [u32 index][char name[124]][char description[2000]][u8 more]. The name/description are
// fixed-size NUL-terminated buffers handed straight to the list control. The leading u8 is read
// into local_ca5 and never compared, so it is kept but not interpreted. The u32 is the shard's current time
// as seconds since 1970 (the server writes _time32(0), SR_ShardManager.exe FUN_004721b0; the console shows
// it in its two "Current Time" pickers). It is not a count.
struct DefineRow {
    uint32_t index = 0;
    std::string name;          // kDefineNameBytes bytes, cut at the first NUL
    std::string description;   // kDefineDescBytes bytes, cut at the first NUL
};
struct DefineListResult {
    uint8_t result = 0;        // read, never compared
    uint32_t server_time = 0;  // the shard's clock, seconds since 1970 (UTC)
    std::vector<DefineRow> rows;
};
bool ParseDefineList(const silkroad::net::Packet &pkt, DefineListResult &out, std::string &why);

// 0x801a: FUN_10003f50 reads [u8 result][u8 more] and then, while more != 0, one 0x913-byte schedule record and
// [u8 more] (the server writes [u8 1], then per `_Schedule` row [u8 1][record], then [u8 0],
// SR_ShardManager.exe FUN_004724f0). The console reads the result byte and does not compare it. Trailing bytes after
// the last zero flag are ignored.
struct ScheduleListResult {
    uint8_t result = 0;
    std::vector<ScheduleRecord> rows;
};
bool ParseScheduleList(const silkroad::net::Packet &pkt, ScheduleListResult &out, std::string &why);

// 0x801b: the answer to a create or delete, kept verbatim.
struct RawResult {
    std::vector<uint8_t> body;
};
bool ParseActionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);

// 0x801b typed: [u8 result][u8 action][u32 define index][u32 schedule index][0x913 record] (SR_Scheduler.dll
// LAB_100042f0 reads and ignores all of it and asks for the schedule list again; the server writes the same
// fields, SR_ShardManager.exe FUN_004729a0). result 1 = done. After a create the server puts the new schedule
// number in `schedule_index` and in the record's schedule_index. An action other than 0 and 1 is only echoed.
struct ActionAnswer {
    uint8_t result = 0;
    uint8_t action = 0;
    uint32_t define_index = 0;
    uint32_t schedule_index = 0;
    ScheduleRecord record;
};
bool ParseActionAnswer(const silkroad::net::Packet &pkt, ActionAnswer &out, std::string &why);

// The 16 bytes of an occurrence time or a record date as a ScheduleTime, and its "YYYY-MM-DD hh:mm:ss" text
// (SR_Scheduler.dll FUN_100078c0 prints the 0x8020 time with "%d-%02d-%02d %02d:%02d:%02d").
ScheduleTime ScheduleTimeFromBytes(const std::array<uint8_t, kOccurrenceTimeBytes> &bytes);
std::string FormatScheduleTime(const ScheduleTime &t);

// 0x8020: FUN_10007450 reads [u8 result][u8 more]; result != 1 is a local failure message.
// Then, while more != 0: [u32 logIndex][[u16 len] serverType][u32 serverBodyId]
// [[u16 len] defineName][u32 scheduleIndex][[u16 len] occurrenceType][16-byte occurrenceTime][u8 more].
// The strings are read by FUN_10007a50, a [u16 len] reader.
struct LogRow {
    uint32_t log_index = 0;
    std::string server_type;
    uint32_t server_body_id = 0;
    std::string define_name;
    uint32_t schedule_index = 0;
    std::string occurrence_type;
    // Six u16 (year, month, day, hour, minute, second) and four reserved bytes, see ScheduleTime;
    // kept as the raw 16 bytes, ScheduleTimeFromBytes reads them.
    std::array<uint8_t, kOccurrenceTimeBytes> occurrence_time{};
};
struct LogResult {
    uint8_t result = 0;        // 1 = rows follow, anything else = "Result is Failed !!"
    std::vector<LogRow> rows;
};
bool ParseLogList(const silkroad::net::Packet &pkt, LogResult &out, std::string &why);

// 0xb203 relay failure: [u8 02][u16 body id][u16 inner opcode] (console-session.md c3). Trailing bytes ignored.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace sr_scheduler
}  // namespace silkroad::smc
