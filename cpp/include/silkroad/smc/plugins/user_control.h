#pragma once
// UserControl.dll (the SMC console's "logged-in users" viewer with one ban action) as pure
// codec. Layouts and evidence: docs/plugins/UserControl.md (export UserControl.dll).
//
// The plugin builds two requests and registers three handlers. The request opcodes are `push` immediates in the
// retail DLL image (the decompile drops them): 0x7200 at 0x10001fe5 (query button) and 0x7201 at 0x1000216d (ban
// button), both followed by the same string append at 0x100041b0 -- [u16 len][bytes]. The text comes from the edit
// control and must be 1..0x80 bytes (the dialog refuses an empty or longer text before it allocates the message).
// The ban asks "yes/no" first (MessageBoxA, IDYES = 6, 0x1000215c).
//
// Handler table: cleared with `_memset(param_1 + 0x1c, 0, 0x3fffc)` and dispatched at
// `*(code **)(param_1 + 0x70 + opcode*4)`, so opcode = slot - 0x1c: param_1[0xb21c] -> 0xB200,
// param_1[0xb21d] -> 0xB201, param_1[0xb439] -> 0xB41D (the handler is a bare `ret 8` at 0x100013f0:
// the message is consumed and ignored). Read helper is FUN_100147b0(dest, n), which spans 0x600d parts and
// throws (retail aborts) when the message has no bytes left -- every truncation below is a parse failure.
//
// Strings are the framework's [u16 len][bytes] form (the row string is read by FUN_10003cb0 : a u16 length
// and that many bytes).
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace silkroad::smc {
namespace user_control {

constexpr uint16_t kOpUserQuery = 0x7200;   // push 0x7200 at UserControl.dll 0x10001fe5
constexpr uint16_t kOpBan       = 0x7201;   // push 0x7201 at UserControl.dll 0x1000216d
constexpr uint16_t kOpIgnored   = 0xb41d;   // registered, handler = `ret 8`
constexpr size_t kMaxRequestText = 0x80;    // cmp eax, 0x80 / jbe at 0x10001fb3 and 0x1000210b
constexpr uint16_t kOpUserList  = 0xb200;   // UserControl.dll FUN_100022b0 (parser FUN_100022b0)
constexpr uint16_t kOpBanResult = 0xb201;   // UserControl.dll FUN_10002550 (parser FUN_10002550)

// 0xB200 result byte: 1 = a page follows; any other value makes the handler read one further byte and
// return without touching the list.
constexpr uint8_t kPageFollows = 1;
// 0xB201 result byte: 2 = ban failed, the reason byte follows.
constexpr uint8_t kBanFailed = 2;
constexpr uint8_t kBanReasonNoUser = 1;    // "content user ban failed : cannot find user"
constexpr uint8_t kBanReasonRelay  = 2;    // "content user ban failed : relay failed"

// 0x7200 query: [u16 len][text], text 1..0x80 bytes. The retail GlobalManager treats exactly "*" as "every user" and
// otherwise matches the text as a wildcard on the user name. Opcode 0 = text empty or too long (retail sends nothing).
silkroad::net::Packet BuildUserQuery(const std::string &text);
// 0x7201 ban: [u16 len][account name], same limits. The GlobalManager answers 0xB201.
silkroad::net::Packet BuildBan(const std::string &name);

// The login time of a row: a Windows SYSTEMTIME, eight little-endian u16 (UserControl.dll list code at 0x10004a3f to
// 0x10004ae1 prints year, month, day, hour, minute, second and skips the day of week).
struct LoginTime {
    uint16_t year = 0, month = 0, day_of_week = 0, day = 0, hour = 0, minute = 0, second = 0, milliseconds = 0;
};

// One row of the 0xB200 page. Every width is a literal argument of FUN_100147b0 in FUN_100022b0; the
// field order is the read order. Names follow the console's list columns (UserControl.dll list code and the GlobalManager
// writer that fills the row).
struct UserRow {
    uint32_t client_ip = 0;    // column "IP": the four bytes in memory order are the dotted address (Ipv4Text)
    uint32_t jid = 0;          // column "Index[jid]"; the ban relay uses the same number
    uint8_t grade = 0;         // column "UserGrade": 0 invalid, 1 official, 2 charged, 3 franchised (pcbang), 4 gratis
    std::string user_id;       // column "UserID", [u16 len][bytes]; the text a ban must match exactly
    uint8_t content_id = 0;    // column "Content": the console turns it into a name with its own table
    uint16_t shard_id = 0;     // column "Shard": the console resolves it with its shard table
    std::array<uint8_t, 16> login_time{};   // a SYSTEMTIME, see LoginTime
};

// The dotted text of a client_ip ("1.2.3.4" for the bytes 01 02 03 04).
std::string Ipv4Text(uint32_t client_ip);
// The login time of a row, and its text "YYYY-MM-DD hh:mm:ss".
LoginTime LoginTimeOf(const UserRow &row);
std::string LoginTimeText(const UserRow &row);
// The meaning of the grade byte as the console shows it ("invalid", "official", "charged", "franchised (pcbang)", "gratis (free)",
// "unknown").
const char *GradeText(uint8_t grade);

// 0xB200 / FUN_100022b0:
//   [u8 result]  -- when result != 1: [u8 discarded] and the body ends there
//                  when result == 1: [u8 more] (row [u8 more])*
// One wire row is client ip(4) jid(4) grade u8 [u16 len]user id content u8 shard u16 login time(16), and the trailing u8 is the
// continuation flag: 31 + user id size bytes before the flag. Bytes after the final zero flag are ignored (retail
// returns); a truncated field retail reads fails.
struct UserListResult {
    uint8_t result = 0;
    uint8_t extra = 0;         // result != kPageFollows only; meaning not decoded by the export
    std::vector<UserRow> rows;
    bool page() const { return result == kPageFollows; }
};
bool ParseUserList(const silkroad::net::Packet &pkt, UserListResult &out, std::string &why);

// 0xB201 / FUN_10002550: [u8 result] and, when result == 2, [u8 reason].
// Every other result byte is the success text. Trailing bytes are ignored.
struct BanResult {
    uint8_t result = 0;
    uint8_t reason = 0;        // meaningful when result == kBanFailed
    bool failed() const { return result == kBanFailed; }
};
bool ParseBanResult(const silkroad::net::Packet &pkt, BanResult &out, std::string &why);

// Human text for the two reason values the export names; "" for anything else.
const char *BanReasonText(uint8_t reason);

}  // namespace user_control

}  // namespace silkroad::smc
