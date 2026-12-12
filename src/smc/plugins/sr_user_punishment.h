#pragma once
// SR_UserPunishment.dll (the account/user block console) as pure codec: two
// queries, the register/update request and the three answers. Layouts and evidence:
// docs/plugins/SR_UserPunishment.md (export SR_UserPunishment.dll).
//
// The register/update request (inner 0x7408) is a CMassiveMsg: retail sends it as 0x600d framing
// (FUN_1001ab80/FUN_1001af70/FUN_1001adf0, :5614-:5662), so a builder returns the INNER message and the
// sender wraps it with MassiveFrames(). The two queries (0x7407, 0x7405) are plain single frames.
//
// A builder returns an empty packet (opcode 0, empty body) when a string does not fit its u16 length
// prefix or a date field is not 16 bytes; fixed-width fields are not range-checked here (the verbs
// validate input).
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc::sr_user_punishment {

// ---- opcodes -------------------------------------------------------------------------------------
constexpr uint16_t kInnerPunishmentChange = 0x7408;   // :20303 (the massive message's inner opcode)
constexpr uint16_t kOpPunishmentQuery      = 0x7407;   // :4977
constexpr uint16_t kOpUserListQuery        = 0x7405;   // :8443

constexpr uint16_t kOpPunishmentList     = 0xb407;   // handler FUN_10004510 (:5006), slot :4770
constexpr uint16_t kOpPunishmentResult   = 0xb408;   // handler FUN_10006310 (:5962), slot :4771
constexpr uint16_t kOpUserListPage       = 0xb406;   // handler FUN_1000a3c0 (:8474), slot :8266

// The two answer bytes the export fixes.
constexpr uint8_t kPunishmentListOk       = 1;           // :5068 -- the body is parsed only for 1
constexpr uint32_t kPunishmentNoUserJid   = 0xffffffffu;  // -1 = "cannot find user" (:5070-5071)
constexpr uint8_t kPunishmentJobDone      = 1;           // 0xb408 a == 1 (:6000)
constexpr uint8_t kPunishmentJobRegister  = 0;           // b == 0 -> "registered" (:6001-6002)
constexpr uint8_t kPunishmentJobUpdate    = 1;           // b == 1 -> "updated" (:6006-6008)
constexpr uint8_t kUserListPageCheck      = 1;           // 0xb406 status 1 resets the list (:8526)

// Record sizes the export fixes as literal read lengths.
constexpr size_t kPunishmentRecordBytes = 0x84c;   // :5130
constexpr size_t kUserListRecordBytes   = 0xa5;    // :8532

// "user id is under 128 bytes" (:4988), "user id is under 128 bytes" for the search box (:8438-8455).
constexpr size_t kMaxUserIdBytes = 0x80;

// ---- requests ------------------------------------------------------------------------------------

// inner 0x7408, register (job 0) / update (job 1) a punishment. Field order and widths are the literal
// arguments at :5646-:5660 (register) and :5909-:5923 (update), which are byte-identical:
//   u8 job, u32 serialNo, u32 userJid, u8 blockType, [u16 len]template, u16 shardId, five
//   [u16 len]strings, then four 16-byte date-time fields.
// CAPTURE_GATED: the leading `job` value -- the two sites differ only in their pre-checks
// ("SerialNo is not 0" :5605 vs "SerialNo is 0" :5868) and the export never compares the byte it writes.
struct PunishmentChange {
    uint8_t job = 0;                 // 0 = register, 1 = update (CAPTURE_GATED)
    uint32_t serial_no = 0;          // :5647
    uint32_t user_jid = 0;           // :5648
    uint8_t block_type = 0;          // :5649
    std::string template_text;       // :5650
    uint16_t shard_id = 0;           // :5651
    std::string text1;               // :5652
    std::string text2;               // :5653
    std::string text3;               // :5654
    std::string text4;               // :5655
    std::string text5;               // :5656
    // The four date pickers 0x405, 0x407, 0x409, 0x40b (:5569-:5600), 16 raw bytes each.
    // CAPTURE_GATED: the fields inside a date block (the export only copies the picker structure).
    std::array<std::array<uint8_t, 16>, 4> dates{};
};
silkroad::net::Packet BuildPunishmentChange(const PunishmentChange &change);

// The 0x600d frames for an inner message (docs/console-session.md d1): announce
// [01][u16 chunks][u16 inner opcode], then one data frame [00][<=4090 bytes] per chunk.
std::vector<silkroad::net::Packet> MassiveFrames(const silkroad::net::Packet &inner);

// 0x7407, the punishments of one user id: one [u16 len][bytes] string (:4977-4979).
silkroad::net::Packet BuildPunishmentQuery(const std::string &user_id);

// 0x7405, the user list for a search string: one byte then the [u16 len][bytes] query (:8443-8445).
// CAPTURE_GATED: the leading byte's meaning and value -- it is addressed as a byte slot but the value
// stored into it earlier in FUN_1000a200 is not visible in the export (open question 3).
silkroad::net::Packet BuildUserListQuery(uint8_t flag, const std::string &query);

// ---- answers -------------------------------------------------------------------------------------

// 0xb407 punishment list of one user (FUN_10004510 :5067-:5131): [u8 result]; when result == 1,
// [u32 userJid]; when that is not -1, five [u16 len] strings (:5093-5097), then a continuation byte and
// per iteration a 0x84c record followed by the next continuation byte (:5124-5131).
// CAPTURE_GATED: the 2124-byte record's contents. Only byte +0x84b is read as a status (:5138).
struct PunishmentRecord {
    uint8_t status = 0;           // record byte +0x84b (:5138): 0 executing, 1 deleted for update,
                                  // 2 updated, 4 expired, anything else "invalid status"
    std::vector<uint8_t> raw;     // the whole 0x84c record, verbatim
    // The record is the `_Punishment` row packed in column order, settled live against the retail
    // GlobalManager (`select * from _Punishment where UserJID = %d`, 2026-12-12): u32 SerialNo +0, u32 UserJID +4,
    // u8 Type +8, char[128] Executor +9, u16 Shard +0x89, char[64] CharName +0x8b, char[256] CharInfo +0xcb,
    // char[64] PosInfo +0x1cb, char[512] Guide +0x20b, char[1024] Description +0x40b, then four 16-byte
    // timestamps RaiseTime, BlockStartTime, BlockEndTime, PunishTime at +0x80b, +0x81b, +0x82b, +0x83b, then
    // the u8 Status. Filled by ParsePunishmentList; zero for a record that was not 0x84c bytes long.
    uint32_t serial_no = 0;
    uint32_t user_jid = 0;
    uint8_t block_type = 0;
    std::string executor;
    uint16_t shard_id = 0;
    std::string char_name, char_info, pos_info, guide, description;
    std::array<std::array<uint8_t, 16>, 4> dates{};
};
struct PunishmentListResult {
    uint8_t result = 0;
    uint32_t user_jid = 0;        // only meaningful when result == kPunishmentListOk
    std::array<std::string, 5> text;   // the five strings (:5093-5097)
    std::vector<PunishmentRecord> records;
    bool parsed() const { return result == kPunishmentListOk; }
    bool user_found() const { return parsed() && user_jid != kPunishmentNoUserJid; }
};
bool ParsePunishmentList(const silkroad::net::Packet &pkt, PunishmentListResult &out, std::string &why);

// The 16-byte date-time block the register/update request and the 0xb407 record both use: an ODBC timestamp
// struct, six u16 (year, month, day, hour, minute, second) then a u32 fraction in nanoseconds (zero here).
// Accepted by retail server (the server stored 2026-12-05 11:00:00 from such a block).
std::array<uint8_t, 16> MakeDate16(uint16_t year, uint16_t month, uint16_t day, uint16_t hour, uint16_t minute,
                                   uint16_t second);

// "Lift" has no message of its own: the plugin only has register (job 0) and update (job 1). Lifting is an
// update of the existing record with its block end time set to `now`: `_UpdatePunishment` marks the old row
// deleted, drops the user's `_BlockedUser` rows and inserts the new row and block with the new end time.
// Every other field is copied from the record (`executor` goes in the template slot, as at register time).
PunishmentChange BuildLiftChange(const PunishmentRecord &record, const std::array<uint8_t, 16> &now);

// 0xb408 register/update result (FUN_10006310 :5982-:6020): [u8 a][u8 b]; when a != 1 a third byte
// follows with the job/reason index (:6020).
// CAPTURE_GATED: which byte indexes the six-name table (:6014-6019) -- the export loses the arithmetic
// inside FUN_100091c0's caller (open question 6); `reason` keeps the byte verbatim.
struct PunishmentResult {
    uint8_t a = 0;
    uint8_t b = 0;
    uint8_t reason = 0;       // only read when a != 1
    bool has_reason = false;
    bool registered() const { return a == kPunishmentJobDone && b == kPunishmentJobRegister; }
    bool updated() const { return a == kPunishmentJobDone && b == kPunishmentJobUpdate; }
    bool failed() const { return a != kPunishmentJobDone; }
};
bool ParsePunishmentResult(const silkroad::net::Packet &pkt, PunishmentResult &out, std::string &why);

// 0xb406 user-list page (FUN_1000a3c0 :8525-:8533): [u8 status]; only status == 1 reads a continuation
// byte and then (0xa5 record, continuation byte)*; any other status ends the body there.
// CAPTURE_GATED: the rest of the 165-byte record. The used offsets are +4 (the user id string, :8552),
// +0x84 (block state, :8541-8549) and the two block periods at +0x85/+0x89/+0x8b/+0x8f and
// +0x95/+0x99/+0x9b/+0x9f (:8556-8581).
struct UserListRow {
    std::string user_id;          // record +4, a NUL-terminated char buffer (:8552), not length-prefixed
    uint8_t block_state = 0;      // record +0x84: 0 normal, else blocked/expired
    std::vector<uint8_t> raw;     // the whole 0xa5 record, verbatim
};
struct PunishmentUserListResult {
    uint8_t status = 0;
    std::vector<UserListRow> rows;
    bool page() const { return status == kUserListPageCheck; }
};
bool ParseUserListPage(const silkroad::net::Packet &pkt, PunishmentUserListResult &out, std::string &why);

// The `list --json` line (no trailing newline); JsonString supplies its own quotes.
std::string UserListJson(const PunishmentUserListResult &res);

// Human text for the 0xb408 failure reasons and the 0xb407 statuses (:5140-5153); "" for anything else.
// The reason byte is written by the retail GlobalManager (GlobalManager.exe.bn.c sub_4275a0 :50555-50574,
// register/update job sub_426f10 :50230-50555): 1 = db error (the procedure call failed or returned a
// non-negative error), 2 = user already blocked (register procedure returned -1), 3 = invalid serialno
// (update procedure returned -1), 4 = invalid job (job byte is neither 0 nor 1). The client prints
// "punishment job[<job name>] is failed : <name>" from the six-name list (:6014-6019), where the job name is
// entry `job` and the reason name is entry `reason + 1`.
const char *PunishmentReasonText(uint8_t reason);
const char *PunishmentJobText(uint8_t job);
const char *PunishmentStatusText(uint8_t status);

}  // namespace smc::sr_user_punishment
