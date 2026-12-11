#pragma once
// Security.dll (the SMC console's account / permission manager) as pure codec: every
// builder writes EXACTLY the bytes retail's SMPlugins\Security.dll writes, every parser reads exactly what its
// handler reads. Layouts and evidence: docs/plugins/Security.md (export Security.dll) and the retail
// GlobalManager's request readers, which fix the field widths the console export lost to dropped registers
// the server-side reader).
//
// Two windows, both with table base 0x1f (byte 0x7c), so opcode = table index - 0x1f:
//   CSecurityDescriptionWindow  registers 0xb300-0xb305, 0xb307 (:2982-:2988 -> &LAB_10001ae0) and 0x3306 (:2989)
//   CUserSecurityGroupWindow    registers 0xb400-0xb403 (:5018-:5021)
// Nothing in this DLL relays through 0x7203 and nothing uses the 0x600d path: every request goes straight to the
// plugin's ISMNet (DAT_10084dd0, vtable +8 alloc / +0x10 send).
//
// A builder returns an empty packet (opcode 0, empty body) when a string does not fit its u16 length prefix or a
// user record is not exactly kUserRecordSize bytes; numbers are fixed-width fields and are not range-checked here
// (the verbs validate input).
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc {
namespace security {

// ---- opcodes -----------------------------------------------------------------------------------------------
// description page
constexpr uint16_t kOpAddDescription      = 0x7300;   // Security.dll (menu case 1)
constexpr uint16_t kOpDeleteDescription   = 0x7301;   // Security.dll (menu case 2)
constexpr uint16_t kOpAssignDescription   = 0x7304;   // Security.dll (menu case 3)
constexpr uint16_t kOpUnassignDescription = 0x7305;   // Security.dll ("Delete Assign")
constexpr uint16_t kOpEditDescription     = 0x7307;   // Security.dll (menu case 4)
// user page
constexpr uint16_t kOpQueryUsers          = 0x7400;   // Security.dll
constexpr uint16_t kOpAddUser             = 0x7401;   // Security.dll
constexpr uint16_t kOpDeleteUser          = 0x7402;   // Security.dll
constexpr uint16_t kOpChangeUser          = 0x7403;   // Security.dll (password and group share the site)
// answers (registered slots :2982-:2989 and :5018-:5021)
constexpr uint16_t kOpAddDescriptionResult      = 0xb300;
constexpr uint16_t kOpDeleteDescriptionResult   = 0xb301;
constexpr uint16_t kOpAssignDescriptionResult   = 0xb304;
constexpr uint16_t kOpUnassignDescriptionResult = 0xb305;
constexpr uint16_t kOpEditDescriptionResult     = 0xb307;
constexpr uint16_t kOpDescriptionRefreshed      = 0x3306;   // Security.dll FUN_10002450 -> FUN_10002450
constexpr uint16_t kOpUserList                  = 0xb400;   // Security.dll FUN_10005020 -> FUN_10005020
constexpr uint16_t kOpAddUserResult             = 0xb401;   // Security.dll FUN_100052a0 -> FUN_100052a0
constexpr uint16_t kOpDeleteUserResult          = 0xb402;   // Security.dll FUN_10005340 -> FUN_10005340
constexpr uint16_t kOpChangeUserResult          = 0xb403;   // Security.dll FUN_100053e0 -> FUN_100053e0

// NOT modelled (recorded, not hidden): 0xb302 (:2984) and 0xb303 (:2985) are registered with no sender anywhere in
// this DLL (their requests are the server-side-only "Add Group"/"Delete Group", Security.dll), and
// 0xb306 is not registered at all, so no parser is written for them -- a guessed layout would be worse than an
// unhandled frame.

// Result byte shared by every 0xb400-0xb403 answer: 2 = failure, followed by exactly one error-code byte
// (:5195-:5197, :5253-:5256, :5282-:5285, :5311-:5314).
constexpr uint8_t kResultFailure = 2;

// The console-user record: 0x206 bytes in BOTH directions (the dialog buffer, Security.dll, and the 0xb400
// record, :5203). Offsets below are the ones the export reads (:5205-:5218) and the ones retail's GlobalManager
// formats (_AddUser/_EditUser, GlobalManager.exe.bn.c :93090 / :93250; the clone's SmcUserRecord is the same struct).
constexpr size_t kUserRecordSize = 0x206;   // 518
constexpr size_t kRecordJid      = 0x000;   // u32   (printed "%d" as Serial, Security.dll)
constexpr size_t kRecordUserId   = 0x004;   // char[128] (:5207)
constexpr size_t kRecordPassword = 0x084;   // char[32]
constexpr size_t kRecordName     = 0x0a4;   // char[16]  (:5209)
constexpr size_t kRecordSs1      = 0x0b4;   // char[32]
constexpr size_t kRecordSs2      = 0x0d4;   // char[32]
constexpr size_t kRecordOrg      = 0x0f4;   // char[128] (:5212)
constexpr size_t kRecordRole     = 0x174;   // char[128] (:5213)
constexpr size_t kRecordSecPrimary = 0x1f4; // u8        (:5214, value 500 = 0x1f4)
constexpr size_t kRecordSecContent = 0x1f5; // u8        (:5216)
constexpr size_t kRecordIp       = 0x1f6;   // char[16]

// Operator-facing caps the peer enforces (a longer field is dropped by its reader, so the console refuses first):
// _SecurityDescription szName varchar(64) / szDesc varchar(256), _QueryUser @QueryString varchar(128)
//
constexpr size_t kMaxDescriptionName = 64;
constexpr size_t kMaxDescriptionText = 256;
constexpr size_t kMaxQueryText       = 128;

// ---- requests ----------------------------------------------------------------------------------------------
// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7300: [u16 len]name[u16 len]description -- two FUN_10003a20 string appends (Security.dll FUN_10003a20).
silkroad::net::Packet BuildAddDescription(const std::string &name, const std::string &description);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7301: [u32 description id] -- one FUN_10002d80 append of the selected row (Security.dll FUN_10002d80). The width is the
// peer's u32 reader (sub_446fc0 "ID:u32", GlobalManager.exe.bn.c) and matches the row's
// leading int that the delete guard compares (:3387 `*(int *)(...) == *piVar8`).
silkroad::net::Packet BuildDeleteDescription(uint32_t description_id);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7304: [u8 group id][u32 description id] -- two FUN_10002d80 appends of the two list selections
// (Security.dll). Field order and widths are the peer's reader: sub_4474d0 "GroupID:u8, DescID:u32"
// -- the group byte first, exactly like sub_447650.
silkroad::net::Packet BuildAssignDescription(uint8_t group_id, uint32_t description_id);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7305: [u8 group id][u32 description id] -- two byte-adjacent appends, `FUN_10002d80(unaff_ESI)` and
// `FUN_10002d80((int)unaff_ESI + 1)` (Security.dll FUN_10002d80): a packed {u8 group; u32 desc} source, matching the
// peer's sub_447650 reader.
silkroad::net::Packet BuildUnassignDescription(uint8_t group_id, uint32_t description_id);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7307: [u32 description id][u16 len]description -- one raw append of the row plus one string append
// (Security.dll); the peer reads u32 then a string (sub_4477d0).
silkroad::net::Packet BuildEditDescription(uint32_t description_id, const std::string &description);

// 0x7400: [u16 len]query -- one FUN_10003a20 append of the dialog's query statement (Security.dll FUN_10003a20).
silkroad::net::Packet BuildQueryUsers(const std::string &query);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7401: the 0x206-byte dialog record verbatim -- one FUN_10002d80 append of the record the dialog filled
// (Security.dll; the record is `_memset(...,0x206)` at :4535 and the answer record is also 0x206, :5203).
// The peer needs exactly one record. Empty packet unless record.size() == 0x206.
silkroad::net::Packet BuildAddUser(const std::vector<uint8_t> &record);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7402: [u32 user id] -- one append of the selection's leading int (Security.dll); the peer reads one u32
//
silkroad::net::Packet BuildDeleteUser(uint32_t user_id);

// CAPTURE_GATED: width/order from our GlobalManager reader, console export loses the width register
// 0x7403: the 0x206-byte dialog record verbatim, same site as 0x7401 (Security.dll). Password change
// (dialog mode 2, :5409) and group change (mode 1, :5413) differ only inside the record.
silkroad::net::Packet BuildChangeUser(const std::vector<uint8_t> &record);

// ---- answers -----------------------------------------------------------------------------------------------
// The seven 0xb30x slots share &LAB_10001ae0, which the export never decompiled, so the body is opaque to the
// console. The GlobalManager answers {01} on success and {02 00} on a refused statement
// but the console side of that shape is unproven -- these parsers check the
// opcode and keep the body verbatim, never rejecting trailing bytes.
struct RawResult {
    std::vector<uint8_t> body;
};
bool ParseAddDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);      // 0xb300
bool ParseDeleteDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);   // 0xb301
bool ParseAssignDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);   // 0xb304
bool ParseUnassignDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why); // 0xb305
bool ParseEditDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why);     // 0xb307

// 0x3306 "security description data refreshed" push: the handler reads nothing at all and only refreshes the lists
// and logs "security description data ^4refreshed" (Security.dll), so every body is acceptable and its
// size is all we can report.
struct DescriptionRefreshed {
    size_t body_size = 0;
};
bool ParseDescriptionRefreshed(const silkroad::net::Packet &pkt, DescriptionRefreshed &out, std::string &why);

// One 0x206 console-user record of the 0xb400 page. Kept verbatim: only the offsets above are used by the export.
struct UserRecord {
    std::array<uint8_t, kUserRecordSize> raw{};
};
// The record's fields the export reads, decoded for display. A field with no NUL inside its width yields "" (retail
// prints it with %s and would run into the next field; the clip below stops at the field's end instead).
uint32_t UserRecordId(const UserRecord &record);                                   // +0x000, u32
std::string UserRecordText(const UserRecord &record, size_t offset, size_t width); // a char[width] at +offset

// 0xb400: [u8 result] ([u8 error code] when result == 2) [u8 more] (record[0x206] [u8 more])* -- Security.dll.
// The continuation byte after the (optional) error code is read unconditionally (:5199) and again after every record
// (:5204); bytes after the final zero flag are ignored, as retail returns straight after the loop (:5228).
struct UserListResult {
    uint8_t result = 0;      // 2 = "query user fail [%d]" (:5195-:5197); any other value is a normal page
    uint8_t error_code = 0;  // result == 2 only
    std::vector<UserRecord> records;
    bool refused() const { return result == kResultFailure; }
};
bool ParseUserList(const silkroad::net::Packet &pkt, UserListResult &out, std::string &why);

// 0xb401 / 0xb402 / 0xb403, one shape: [u8 result]; result == 2 -> [u8 error code] (:5250-:5258, :5279-:5287,
// :5308-:5316). Trailing bytes are ignored.
struct AccountResult {
    uint8_t result = 0;
    uint8_t error_code = 0;   // meaningful when result == kResultFailure
    bool failed() const { return result == kResultFailure; }
};
bool ParseAddUserResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why);      // 0xb401
bool ParseDeleteUserResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why);   // 0xb402
bool ParseChangeUserResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why);   // 0xb403

}  // namespace security

}  // namespace smc
