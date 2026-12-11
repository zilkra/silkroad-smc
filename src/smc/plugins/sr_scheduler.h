#pragma once
// the SR_Scheduler plugin (shard schedule editor + schedule log viewer) as a pure
// codec: every builder writes exactly the bytes retail's SMPlugins\SR_Scheduler.dll writes, every parser
// reads exactly what its handler reads. Layouts and evidence: docs/plugins/SR_Scheduler.md and the
//
// Shard-relayed requests: a builder returns the INNER message; the caller sends it with
// smc::Link::SendToShard(body_id, inner), which writes retail's [u16 body id][u16 inner opcode][payload]
// 0x7203 envelope (SR_Scheduler.dll, :4101-4113, :4206-4214, :6758-6764). Answers arrive as
// 0x600d multi-part messages and reach a handler under their inner 0x80xx opcode (Link reassembles them).
#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc {
namespace sr_scheduler {

// ---- opcodes ------------------------------------------------------------------------------------
constexpr uint16_t kOpScheduleCreate      = 0x4019;   // inner request; opcode inferred (see ScheduleCreateRequest)
constexpr uint16_t kOpScheduleList        = 0x401a;   // SR_Scheduler.dll
constexpr uint16_t kOpScheduleUpdate      = 0x401b;   // SR_Scheduler.dll
constexpr uint16_t kOpScheduleLog         = 0x4020;   // SR_Scheduler.dll

constexpr uint16_t kOpDefineListResult    = 0x8019;   // handler FUN_10003d80 (SR_Scheduler.dll FUN_10003d80, reg :3746)
constexpr uint16_t kOpScheduleListResult  = 0x801a;   // handler FUN_10003f50 (:4631, reg :3747)
constexpr uint16_t kOpActionResult        = 0x801b;   // handler &LAB_100042f0 (:3748)
constexpr uint16_t kOpLogResult           = 0x8020;   // handler FUN_10007450 (:6794, reg :6514)
constexpr uint16_t kOpRelayError          = 0xb203;   // console-session.md c3

// Record widths the 0x8019 handler reads literally (:4604-:4605).
constexpr size_t kDefineNameBytes = 124;    // 0x7c
constexpr size_t kDefineDescBytes = 2000;   // 2000
constexpr size_t kOccurrenceTimeBytes = 16; // 0x10 (:6849)

// ---- requests -----------------------------------------------------------------------------------
// 0x4019: the "new mode" body of the editor dialog, FUN_10002fa0 (:4066-4082). Retail makes six
// FUN_10006000 appends after the 0x7203 envelope (:4072-4079): the first is the body id and the second the
// inner opcode (both written by Link / the packet opcode), leaving FOUR payload fields. FUN_10002d90 only
// prepares the next value (the selected definition index), as FUN_10002e90 does for 0x401b (:4110-4111).
// The export does not render the append widths (FUN_10006000 copies `unaff_DI` bytes, :5961-:5969), so:
// CAPTURE_GATED: every payload field is emitted as u32, and the 0x4019 opcode is inferred from the handler
// table (:3746) and the sibling literals (:4105, :4210). The export does not say whether this request lists
// definitions or creates a schedule (only that 0x8019 answers it, :4570). SR_Scheduler.md open Q1.
struct ScheduleCreateRequest {
    uint32_t field1 = 0;          // CAPTURE_GATED: a zero-initialised slot (:4075)
    uint32_t define_index = 0;    // CAPTURE_GATED width: FUN_10002d90's `_atol` result (:4077)
    uint32_t field3 = 0;          // CAPTURE_GATED: an unresolved stack slot (:4078)
    uint32_t field4 = 0;          // CAPTURE_GATED: the dialog object treated as a source (:4079)
};
silkroad::net::Packet BuildScheduleCreate(const ScheduleCreateRequest &req);

// 0x401b: update the selected schedule, FUN_10003060 (:4086-4115). The two opcodes are literal (:4105) and
// the schedule index is FUN_10002e90's value (:4110-4111); the other three fields are stack slots.
// CAPTURE_GATED: field1 is emitted as u8 (its source `&stack0xfffffff7` is a byte-sized slot, :4107) and
// field2/field4 as u32 (:4108-4109, :4112); the widths are not shown by the export (SR_Scheduler.md Q2).
struct ScheduleUpdateRequest {
    uint8_t field1 = 0;           // CAPTURE_GATED: byte-sized slot (:4107)
    uint32_t field2 = 0;          // CAPTURE_GATED: the zeroed `uint` slot (:4108-4109)
    uint32_t schedule_index = 0;  // CAPTURE_GATED width: FUN_10002e90's value (:4110-4111)
    uint32_t field4 = 0;          // CAPTURE_GATED: `unaff_retaddr` (:4112)
};
silkroad::net::Packet BuildScheduleUpdate(const ScheduleUpdateRequest &req);

// 0x401a: the schedule list of one definition, FUN_10003440 (:4196-4217). Opcodes are literal (:4210);
// CAPTURE_GATED width of define_index: FUN_10002d90's value stored in a `uint` slot (:4205, :4212), read as
// 1-4 bytes by the export (SR_Scheduler.md Q2) -- emitted as u32.
silkroad::net::Packet BuildScheduleList(uint32_t define_index);

// 0x4020: the schedule log of one shard over a period, FUN_10007020 (:6634-6764). Both times are the
// `%02d-%02d-%02d %02d:%02d:%02d` strings of the two pickers, appended by FUN_10007f50 (:6762-6763) as
// [u16 len][bytes] (FUN_10007f50 appends the u16 length then the bytes, :7317-7328).
silkroad::net::Packet BuildScheduleLog(const std::string &begin_time, const std::string &end_time);

// ---- answers ------------------------------------------------------------------------------------
// 0x8019: FUN_10003d80 (:4570-4618) reads [u8 result][u32 count][u8 more] then, while more != 0,
// [u32 index][char name[124]][char description[2000]][u8 more] (:4599-4611). The name/description are
// fixed-size NUL-terminated buffers handed straight to the list control (:4609-4610). The leading u8 is read
// into local_ca5 and never compared (:4599), so it is kept but not interpreted.
struct DefineRow {
    uint32_t index = 0;
    std::string name;          // kDefineNameBytes bytes, cut at the first NUL
    std::string description;   // kDefineDescBytes bytes, cut at the first NUL
};
struct DefineListResult {
    uint8_t result = 0;        // read, never compared (:4599)
    uint32_t count = 0;        // handed to the list control's item count (:4613)
    std::vector<DefineRow> rows;
};
bool ParseDefineList(const silkroad::net::Packet &pkt, DefineListResult &out, std::string &why);

// 0x801a: FUN_10003f50 (:4631-4673) -- the export keeps only the two 1-byte reads (:4668-4669); the record
// loop was cut ("Removing unreachable block"). CAPTURE_GATED: nothing after the two bytes is interpreted.
// Trailing bytes are ignored, as retail stops reading after them.
struct ScheduleListResult {
    uint8_t field1 = 0;
    uint8_t field2 = 0;
};
bool ParseScheduleList(const silkroad::net::Packet &pkt, ScheduleListResult &out, std::string &why);

// 0x801b: the handler is a bare label and was never decompiled (:3748). Opcode checked, body kept verbatim.
struct RawResult {
    std::vector<uint8_t> body;
};
bool ParseActionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);

// 0x8020: FUN_10007450 (:6794-6902) reads [u8 result][u8 more]; result != 1 is a local failure message
// (:6839, :6895). Then, while more != 0: [u32 logIndex][[u16 len] serverType][u32 serverBodyId]
// [[u16 len] defineName][u32 scheduleIndex][[u16 len] occurrenceType][16-byte occurrenceTime][u8 more]
// (:6843-6889). The strings are read by FUN_10007a50 (:7034-7060), a [u16 len] reader.
struct LogRow {
    uint32_t log_index = 0;
    std::string server_type;
    uint32_t server_body_id = 0;
    std::string define_name;
    uint32_t schedule_index = 0;
    std::string occurrence_type;
    // CAPTURE_GATED: the 16 bytes are decoded as a "%02d-%02d-%02d %02d:%02d:%02d" string by FUN_100078c0
    // (:6872-6880) but the six component widths inside the 16 bytes are not resolved by the export
    // (SR_Scheduler.md Q6); they are kept verbatim.
    std::array<uint8_t, kOccurrenceTimeBytes> occurrence_time{};
};
struct LogResult {
    uint8_t result = 0;        // 1 = rows follow, anything else = "Result is Failed !!" (:6839, :6895)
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
}  // namespace smc
