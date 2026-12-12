#pragma once

// SR_UserData.dll codec: the shard user-data browser (read-only searches and page queries).
// Spec: docs/plugins/SR_UserData.md. Export: SR_UserData.dll.
//
// Retail sends every request as a 0x7203 relay to one shard body (the shard record word +0x226, read
// through DAT_100bf3a0 +0x24 and appended first at every site, e.g. :13202 / :14086 / :18574), so the
// builders below produce the INNER packet and the caller passes the shard body id to
// Link::SendToShard.
//
// Only three inner opcodes are written into the export (0x4001 :14302/:16454, 0x4002 :18573, 0x4008
// :21685); at the other send sites the value comes from a stack slot whose store the decompiler
// dropped (inventory open question 1). Those builders therefore take the inner opcode as an argument
// and the same for the selector bytes. Likewise FUN_1000fb10 copies DI bytes and no call site shows
// the DI load (open question 2), so a selector byte is the best-supported width where the export
// shows a byte-sized stack slot.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace smc::sr_user_data {

// Inner opcodes the export fixes literally.
constexpr uint16_t kInnerHistory = 0x4001;   // :14302 (send :14298) and :16454 (send :16451)
constexpr uint16_t kInnerDetail = 0x4002;    // :18573 (send :18572)
constexpr uint16_t kInnerNick = 0x4008;      // raw cursor write :21685 (send :21721)

// Answers (handler table :3188-:3193, opcode = tableIndex - 0x1c).
constexpr uint16_t kOpPageData = 0x8002;     // FUN_10001840 @ :3432
constexpr uint16_t kOpNickPage = 0x8008;     // FUN_10001ce0 @ :3579
constexpr uint16_t kOpItemPage = 0x800c;     // FUN_10001c10 @ :3553
constexpr uint16_t kOpUnionPage = 0x8010;    // FUN_10001b30 @ :3521
constexpr uint16_t kOpRelayError = 0xb203; // &LAB_10001dc0 @ :3190 (console-session.md c3)

// Every name guard rejects a key of 0x21 bytes or more (:13199, :14083, :15828, :18132, :19427, :21215).
constexpr size_t kMaxNameBytes = 0x20;
// "user name is under 128 bytes"-style guards do not exist here; the string prefix is u16.

// ---- requests -----------------------------------------------------------------------------------

// "Show History by Serial" (:14311-:14319, second entry point :16479-:16487). Appends: target body id
// (:14311), 0x4001 (:14312), the byte 4 (:14313, uStack_ce = 4), the byte 0 (:14314, uStack_cd = 0),
// four [u16 len] strings (:14315-:14318 -- the serial text, "" and "" and "SMC"), then the dword 0x32
// (:14319, uStack_cc = 0x32).
// CAPTURE_GATED: the 4 / 0 / 0x32 widths (FUN_1000fb10's DI is dropped; the stack slots are
// undefined1, undefined1 and undefined4) -- 1, 1 and 4 bytes are implemented.
silkroad::net::Packet BuildHistoryBySerial(const std::string &serial);

// "Show Detail Information" (:18574-:18578): target body id, 0x4002 (:18573), the page byte
// (:18576, &stack0xffffffb3), the character name as a C-string append (:18577, FUN_1000fba0), then
// four raw bytes from auStack_4c (:18578).
// CAPTURE_GATED: `page` and the four-byte trailer (the inventory read it as a second string; the
// export shows FUN_1000fb10 over an undefined1[4], i.e. a fixed four-byte field).
silkroad::net::Packet BuildCharDetail(uint8_t page, const std::string &char_name, uint32_t extra);

// Nickname search on every shard (:21674-:21720): target body id, 0x4008 (:21685), the mode byte
// (:21694), then [u16 len]nickname (:21701-:21719; a NULL name is sent as a zero length).
silkroad::net::Packet BuildNickSearch(uint8_t mode, const std::string &nickname);

// The one-string searches: character (:13202-:13205, :18137-:18140, :20297-:20300) and guild
// (:15835-:15838, :19434-:19437, :21218-:21221). Appends: target body id, the two-byte inner opcode,
// one selector byte, then the [u16 len]name.
// CAPTURE_GATED: the opcode and the selector value (their stores are missing from the export).
silkroad::net::Packet BuildNameSearch(uint16_t inner_opcode, uint8_t selector, const std::string &name);

// Item search (:14086-:14090). Appends: target body id, the two-byte inner opcode (&stack0xffffffc0),
// one selector byte, the [u16 len]key, then &stack0xffffffc0 -- the opcode slot -- again (:14090), so the
// inner opcode is re-appended as 2 bytes after the key.
// CAPTURE_GATED: the opcode, the selector, and the width of the re-appended opcode slot (2 bytes assumed).
silkroad::net::Packet BuildItemSearch(uint16_t inner_opcode, uint8_t selector, const std::string &key);

// Character item-page search (:16257-:16263): target body id, the two-byte inner opcode, one selector
// byte, the [u16 len]char name and -- only when the page selector is 7 -- the opcode slot
// (&stack0xffffffc0) re-appended as 2 bytes (:16261-:16263).
// CAPTURE_GATED: the opcode/selector and the width of the re-appended opcode slot.
silkroad::net::Packet BuildCharItemSearch(uint16_t inner_opcode, uint8_t selector, const std::string &char_name,
                                bool page7);

// Siege-fortress page request (:20012-:20015, guard "please type siege fortress name or select shard"
// :20026): target body id, the two-byte inner opcode, one selector byte, then eight raw bytes from
// auStack_c (:20015).
// CAPTURE_GATED: the opcode/selector and the eight-byte field (the inventory read it as four bytes;
// the export appends undefined1[8]).
silkroad::net::Packet BuildSiegeSearch(uint16_t inner_opcode, uint8_t selector, uint64_t value);

// Three-combo refresh (:21433-:21436): target body id, the two-byte inner opcode, then the two bytes at
// &stack0xfffffff2 / &stack0xfffffff3.
// CAPTURE_GATED: the opcode and both bytes (three FUN_1003c9e0 combo reads at :21428-:21431).
silkroad::net::Packet BuildTwoKeyRefresh(uint16_t inner_opcode, uint8_t first, uint8_t second);

// ---- answers ------------------------------------------------------------------------------------

// The user/character page (0x8002 page 1), read field by field by FUN_1000ea60 (:13354-:13408). The fields with a name
// were matched to one `_Char` row in a live run (2026-12-12, SR_UserData.md); the others were zero or empty there and
// keep the letters of the read order.
struct UserPage {
    uint8_t a = 0;
    std::string ref_code;          // code name of the character model (CHAR_EU_MAN_PRIEST), not the character name
    std::string b;
    uint8_t level = 0;             // CurLevel
    uint8_t max_level = 0;         // MaxLevel
    uint64_t exp = 0;              // ExpOffset; :13362, printed %I64d :13423
    uint32_t skill_exp = 0;        // SExpOffset
    uint16_t strength = 0;
    uint16_t intellect = 0;
    uint64_t gold = 0;             // RemainGold; :13370, printed %I64d :13432
    uint32_t skill_points = 0;     // RemainSkillPoint
    uint16_t j = 0;
    uint8_t hwan_count = 0;        // RemainHwanCount
    uint32_t hp = 0;
    uint32_t mp = 0;
    std::string region_name;
    uint16_t region = 0;           // LatestRegion
    float pos_x = 0;
    float pos_y = 0;
    float pos_z = 0;
    uint8_t s = 0;
    uint16_t t = 0;
    uint32_t u = 0;
    std::string last_logout;       // LastLogout as text
    std::string w;
    std::string x;
    uint8_t y = 0;
    uint8_t z = 0;
    uint32_t aa = 0;
    uint32_t ab = 0;
    uint32_t ac = 0;
};

// 0x8002 (:3448-:3513): result u8; 2 means failure and is followed by one error-code byte (:3450).
// Otherwise the page number follows (:3466) and the payload belongs to it: page 1 is UserPage, every
// other page is kept raw (CAPTURE_GATED -- only FUN_1000ea60 was decoded field by field).
struct PageDataResult {
    uint8_t result = 0;
    bool failed = false;
    uint8_t error_code = 0;   // only when failed
    uint8_t page = 0;
    bool has_user_page = false;
    UserPage user;
    std::vector<uint8_t> payload;   // every page except 1
};

// False on a wrong opcode, a truncated result/error/page byte, or a page-1 body that ends inside a
// field FUN_1000ea60 reads. Trailing bytes are accepted (retail reads nothing after the page).
bool ParsePageData(const silkroad::net::Packet &pkt, PageDataResult &out, std::string &why);

// One 0x8008 record: the parser reads 0xc0 = 192 raw bytes (:21984) and copies the first 128 as the
// character name and the next 64 as the nickname (:21989-:21990), both NUL-terminated.
struct NickEntry {
    std::string name;
    std::string nick;
};

// 0x8008 (:3585-:3603): result u8; 2 -> error-code byte and every page is cleared. Otherwise one flag
// byte follows (:3602) and FUN_1001cd40 (:21949) reads a u16 (:21981), a continuation byte (:21982) and
// then one 192-byte record + continuation byte per entry.
struct NickPageResult {
    uint8_t result = 0;
    bool failed = false;
    uint8_t error_code = 0;
    uint8_t flag = 0;
    uint16_t shard = 0;
    std::vector<NickEntry> entries;
};

bool ParseNickPage(const silkroad::net::Packet &pkt, NickPageResult &out, std::string &why);

// 0x800c (:3556-:3573): result u8; 2 -> error-code byte. Otherwise FUN_1001c140 (:21483-:21494) reads
// two leading bytes, a continuation byte, then one 0x17 = 23-byte record + continuation byte per entry.
struct ItemPageResult {
    uint8_t result = 0;
    bool failed = false;
    uint8_t error_code = 0;
    uint8_t first = 0;
    uint8_t second = 0;
    std::vector<std::vector<uint8_t>> records;   // each 23 raw bytes (CAPTURE_GATED layout)
};

bool ParseItemPage(const silkroad::net::Packet &pkt, ItemPageResult &out, std::string &why);

// The union (alliance) member ranks FUN_10019110 decodes (:19794-:19822): 1 Commander, 2 Vice
// Commander, 4 Officer, 8 Manufacturer, 0x10 Tamer, 0x20 Engineer, anything else "Unknown".
const char *UnionRankName(uint8_t rank);

struct UnionMember {
    std::string name;
    uint8_t rank = 0;
};

// 0x8010 (:3527-:3547): result u8; 2 -> error code and every page is cleared. Otherwise one flag byte
// (:3544); when that flag is 1 FUN_10019110 (:19696) reads the union name (:19769), a u16 (:19770),
// eight bytes (:19771, printed %I64d :19778), a u32 member count (:19780), the members (:19788-:19789)
// and a second u32 count (:19848) followed by that many u32 records (:19852).
struct UnionPageResult {
    uint8_t result = 0;
    bool failed = false;
    uint8_t error_code = 0;
    uint8_t flag = 0;
    bool has_union = false;
    std::string union_name;
    uint16_t field = 0;
    uint64_t value = 0;
    uint32_t member_count = 0;
    std::vector<UnionMember> members;   // CAPTURE_GATED: nothing after the rank byte
    std::vector<uint32_t> records;
    // SR_UserData.dll u8 (bits 1/2/4 = siege manager/smith/tamer, :19887-:19910), :19912 u32 count,
    // then per entry a u8 (:19924) and a [u16 len] string (:19925, FUN_1000f5d0).
    uint8_t siege_flags = 0;
    std::vector<std::pair<uint8_t, std::string>> siege_entries;
};

bool ParseUnionPage(const silkroad::net::Packet &pkt, UnionPageResult &out, std::string &why);

// The GlobalManager's own relay failure (console-session.md c3): {u8 02, u16 target, u16 inner opcode}.
// Link rewrites a successful (result != 2) 0xb203 reply to the inner opcode, so a 0xb203 that reaches
// a handler is a failure.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};

bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace smc::sr_user_data
