#pragma once
// UserControl.dll (the SMC console's "logged-in users" viewer with one ban action) as pure
// codec. Layouts and evidence: docs/plugins/UserControl.md (export UserControl.dll).
//
// RECEIVE-ONLY plugin: no 0x7xxx/0x72xx/0x73xx/0x74xx literal exists anywhere in the export, no message is allocated
// and the plugin's ISMNet (DAT_10081dd0) is only touched in CreatePlugin (:2944, :2946). Both messages below are
// registered handlers, so this file has parsers only -- the ban request that a 0xB201 answers is not built by this
// DLL (UserControl.md open question 2), and no builder is guessed for it.
//
// Handler table: cleared with `_memset(param_1 + 0x1c, 0, 0x3fffc)` (:2755) and dispatched at
// `*(code **)(param_1 + 0x70 + opcode*4)` (:2856), so opcode = slot - 0x1c: param_1[0xb21c] -> 0xB200 (:2756),
// param_1[0xb21d] -> 0xB201 (:2757). Read helper is FUN_100147b0(dest, n) (:16408), which spans 0x600d parts and
// throws (retail aborts) when the message has no bytes left -- every truncation below is a parse failure.
//
// Strings are the framework's [u16 len][bytes] form (the row string is read by FUN_10003cb0 :4506-4531: a u16 length
// at :4514 and that many bytes at :4527/:4530).
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc {
namespace user_control {

constexpr uint16_t kOpUserList  = 0xb200;   // UserControl.dll FUN_100022b0 (parser FUN_100022b0 :3475)
constexpr uint16_t kOpBanResult = 0xb201;   // UserControl.dll FUN_10002550 (parser FUN_10002550 :3576)

// 0xB200 result byte: 1 = a page follows (:3493-:3494); any other value makes the handler read one further byte and
// return without touching the list (:3495-:3496).
constexpr uint8_t kPageFollows = 1;
// 0xB201 result byte: 2 = ban failed (:3592), the reason byte follows (:3593).
constexpr uint8_t kBanFailed = 2;
constexpr uint8_t kBanReasonNoUser = 1;    // "content user ban failed : cannot find user" (:3595)
constexpr uint8_t kBanReasonRelay  = 2;    // "content user ban failed : relay failed" (:3599)

// One row of the 0xB200 page. Every width is a literal argument of FUN_100147b0 in FUN_100022b0 (:3538-:3545); the
// field order is the read order.
struct UserRow {
    uint32_t account_id = 0;   // +0x00, u32  (:3538)
    uint32_t char_id = 0;      // +0x04, u32  (:3539)
    uint8_t grade = 0;         // +0x28, u8   (:3540)
                               // CAPTURE_GATED: which column this is -- the export stores it into row+0x28 of the
                               // 0x3c-byte row buffer (:3528) without naming it (UserControl.md open question 4).
    std::string text;          // the row's std::string at +0xc, [u16 len][bytes] (:3541 -> FUN_10003cb0 :4506)
                               // CAPTURE_GATED: likely the account/user id column; the export only stores it.
    uint8_t class_byte = 0;    // +0x24, u8   (:3542)  CAPTURE_GATED: grade vs tariff class (open question 4)
    uint16_t tariff = 0;       // +0x26, u16  (:3543)  CAPTURE_GATED: the other of grade / tariff class
    std::string ip;            // +0x2a, 16 bytes, char[16] (client IP string, :3544)
};

// 0xB200 / FUN_100022b0 (:3493-:3545):
//   [u8 result]  -- when result != 1: [u8 discarded] and the body ends there (:3495-3496)
//                  when result == 1: [u8 more] (row [u8 more])*
// One wire row is accountId(4) charId(4) u8(1) [u16 len]text u8(1) u16(2) 16 bytes, and the trailing u8 is the
// continuation flag: 31 + text.size() bytes before the flag. Bytes after the final zero flag are ignored (retail
// returns at :3555); a truncated field retail reads fails.
struct UserListResult {
    uint8_t result = 0;
    uint8_t extra = 0;         // result != kPageFollows only (:3495); meaning not decoded by the export
    std::vector<UserRow> rows;
    bool page() const { return result == kPageFollows; }
};
bool ParseUserList(const silkroad::net::Packet &pkt, UserListResult &out, std::string &why);

// 0xB201 / FUN_10002550 (:3582-3606): [u8 result] and, when result == 2, [u8 reason] (:3593).
// Every other result byte is the success text (:3604). Trailing bytes are ignored.
struct BanResult {
    uint8_t result = 0;
    uint8_t reason = 0;        // meaningful when result == kBanFailed
    bool failed() const { return result == kBanFailed; }
};
bool ParseBanResult(const silkroad::net::Packet &pkt, BanResult &out, std::string &why);

// Human text for the two reason values the export names (:3595, :3599); "" for anything else.
const char *BanReasonText(uint8_t reason);

}  // namespace user_control

}  // namespace smc
