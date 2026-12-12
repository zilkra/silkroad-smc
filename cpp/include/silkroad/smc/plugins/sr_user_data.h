#pragma once

// SR_UserData.dll codec: the shard user-data browser (read-only searches and page queries).
// Spec: docs/plugins/SR_UserData.md. Export: SR_UserData.dll.
//
// Retail sends every request as a 0x7203 relay to one shard body (the shard record word +0x226, read
// through DAT_100bf3a0 +0x24 and appended first at every site, e.g. /), so the
// builders below produce the INNER packet and the caller passes the shard body id to
// Link::SendToShard.
//
// Only three inner opcodes are written into the export (0x4001/0x4002, 0x4008);
// at the other send sites the value comes from a stack slot whose store the decompiler
// dropped (inventory open question 1). Those builders therefore take the inner opcode as an argument
// and the same for the selector bytes. Likewise FUN_1000fb10 copies DI bytes and no call site shows
// the DI load (open question 2), so a selector byte is the best-supported width where the export
// shows a byte-sized stack slot.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_data {

// Inner opcodes the export fixes literally.
constexpr uint16_t kInnerHistory = 0x4001;   // and
constexpr uint16_t kInnerDetail = 0x4002;
constexpr uint16_t kInnerNick = 0x4008;      // raw cursor write

// Answers (handler table, opcode = tableIndex - 0x1c).
constexpr uint16_t kOpPageData = 0x8002;     // FUN_10001840
constexpr uint16_t kOpNickPage = 0x8008;     // FUN_10001ce0
constexpr uint16_t kOpItemPage = 0x800c;     // FUN_10001c10
constexpr uint16_t kOpUnionPage = 0x8010;    // FUN_10001b30
constexpr uint16_t kOpRelayError = 0xb203; // &LAB_10001dc0 (console-session.md c3)

// Every name guard rejects a key of 0x21 bytes or more.
constexpr size_t kMaxNameBytes = 0x20;
// "user name is under 128 bytes"-style guards do not exist here; the string prefix is u16.

// ---- requests -----------------------------------------------------------------------------------

// "Show History by Serial" (second entry point). Appends: target body id
// 0x4001, the byte 4 (uStack_ce = 4), the byte 0 (uStack_cd = 0),
// four [u16 len] strings (-- the serial text, "" and "" and "SMC"), then the dword 0x32
// (uStack_cc = 0x32).
// CAPTURE_GATED: the 4 / 0 / 0x32 widths (FUN_1000fb10's DI is dropped; the stack slots are
// undefined1, undefined1 and undefined4) -- 1, 1 and 4 bytes are implemented.
silkroad::net::Packet BuildHistoryBySerial(const std::string &serial);

// "Show Detail Information": target body id, 0x4002, the page byte
// (&stack0xffffffb3), the character name as a C-string append (FUN_1000fba0), then
// four raw bytes from auStack_4c.
// CAPTURE_GATED: `page` and the four-byte trailer (the inventory read it as a second string; the
// export shows FUN_1000fb10 over an undefined1[4], i.e. a fixed four-byte field).
silkroad::net::Packet BuildCharDetail(uint8_t page, const std::string &char_name, uint32_t extra);

// Nickname search on every shard: target body id, 0x4008, the mode byte
// then [u16 len]nickname (a NULL name is sent as a zero length).
silkroad::net::Packet BuildNickSearch(uint8_t mode, const std::string &nickname);

// The one-string searches: character and guild.
// Appends: target body id, the two-byte inner opcode,
// one selector byte, then the [u16 len]name.
// CAPTURE_GATED: the opcode and the selector value (their stores are missing from the export).
silkroad::net::Packet BuildNameSearch(uint16_t inner_opcode, uint8_t selector, const std::string &name);

// Item search. Appends: target body id, the two-byte inner opcode (&stack0xffffffc0),
// one selector byte, the [u16 len]key, then &stack0xffffffc0 -- the opcode slot -- again, so the
// inner opcode is re-appended as 2 bytes after the key.
// CAPTURE_GATED: the opcode, the selector, and the width of the re-appended opcode slot (2 bytes assumed).
silkroad::net::Packet BuildItemSearch(uint16_t inner_opcode, uint8_t selector, const std::string &key);

// Character item-page search: target body id, the two-byte inner opcode, one selector
// byte, the [u16 len]char name and -- only when the page selector is 7 -- the opcode slot
// (&stack0xffffffc0) re-appended as 2 bytes.
// CAPTURE_GATED: the opcode/selector and the width of the re-appended opcode slot.
silkroad::net::Packet BuildCharItemSearch(uint16_t inner_opcode, uint8_t selector, const std::string &char_name,
                                bool page7);

// Siege-fortress page request (guard "please type siege fortress name or select shard"):
// target body id, the two-byte inner opcode, one selector byte, then eight raw bytes from
// auStack_c.
// CAPTURE_GATED: the opcode/selector and the eight-byte field (the inventory read it as four bytes;
// the export appends undefined1[8]).
silkroad::net::Packet BuildSiegeSearch(uint16_t inner_opcode, uint8_t selector, uint64_t value);

// Three-combo refresh: target body id, the two-byte inner opcode, then the two bytes at
// &stack0xfffffff2 / &stack0xfffffff3.
// CAPTURE_GATED: the opcode and both bytes (three FUN_1003c9e0 combo reads).
silkroad::net::Packet BuildTwoKeyRefresh(uint16_t inner_opcode, uint8_t first, uint8_t second);

// ---- answers ------------------------------------------------------------------------------------

// The user/character page (0x8002 page 1), read field by field by FUN_1000ea60. The fields with a name
// were matched to one `_Char` row in a live run (2026-12-12, SR_UserData.md); the others were zero or empty there and
// keep the letters of the read order.
struct UserPage {
    uint8_t a = 0;
    std::string ref_code;          // code name of the character model (CHAR_EU_MAN_PRIEST), not the character name
    std::string b;
    uint8_t level = 0;             // CurLevel
    uint8_t max_level = 0;         // MaxLevel
    uint64_t exp = 0;              // ExpOffset, printed %I64d
    uint32_t skill_exp = 0;        // SExpOffset
    uint16_t strength = 0;
    uint16_t intellect = 0;
    uint64_t gold = 0;             // RemainGold, printed %I64d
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

// 0x8002: result u8; 2 means failure and is followed by one error-code byte.
// Otherwise the page number follows and the payload belongs to it: page 1 is UserPage, every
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

// One 0x8008 record: the parser reads 0xc0 = 192 raw bytes and copies the first 128 as the
// character name and the next 64 as the nickname, both NUL-terminated.
struct NickEntry {
    std::string name;
    std::string nick;
};

// 0x8008: result u8; 2 -> error-code byte and every page is cleared. Otherwise one flag
// byte follows and FUN_1001cd40 reads a u16, a continuation byte and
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

// 0x800c: result u8; 2 -> error-code byte. Otherwise FUN_1001c140 reads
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

// The union (alliance) member ranks FUN_10019110 decodes: 1 Commander, 2 Vice
// Commander, 4 Officer, 8 Manufacturer, 0x10 Tamer, 0x20 Engineer, anything else "Unknown".
const char *UnionRankName(uint8_t rank);

struct UnionMember {
    std::string name;
    uint8_t rank = 0;
};

// 0x8010: result u8; 2 -> error code and every page is cleared. Otherwise one flag byte
// when that flag is 1 FUN_10019110 reads the union name, a u16,
// eight bytes (printed %I64d), a u32 member count, the members
// and a second u32 count followed by that many u32 records.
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
    // SR_UserData.dll u8 (bits 1/2/4 = siege manager/smith/tamer) u32 count,
    // then per entry a u8 and a [u16 len] string (FUN_1000f5d0).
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

}  // namespace silkroad::smc::sr_user_data
