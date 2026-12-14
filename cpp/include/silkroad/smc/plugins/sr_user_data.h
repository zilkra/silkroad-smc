#pragma once

// SR_UserData.dll codec: the shard user-data browser. Every request of this plugin is a read: the shard registers
// the six inner opcodes below as selectors (SR_ShardManager.exe: 0x4001 FUN_004117a0, 0x4002 FUN_00411960,
// 0x4008 FUN_00411ab0, 0x400c FUN_004119d0, 0x4010 FUN_00411880) and nothing in the plugin writes data.
// Spec: docs/plugins/SR_UserData.md.
//
// Retail sends every request as a 0x7203 relay to one shard body (the shard record word +0x226, read through the
// server list and appended first at every site), so the builders below produce the INNER packet and the caller
// passes the shard body id to Link::SendToShard. The inner opcode is a literal at every send site and is fixed in
// each builder; no builder takes an opcode.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_data {

// The inner opcodes of the six requests.
constexpr uint16_t kInnerHistory = 0x4001;   // FUN_10010380, FUN_10013a30
constexpr uint16_t kInnerDetail = 0x4002;    // the page requests, one send site per page
constexpr uint16_t kInnerNick = 0x4008;      // FUN_1001c5b0
constexpr uint16_t kInnerRanking = 0x400c;   // FUN_1001c000
constexpr uint16_t kInnerSiege = 0x4010;     // FUN_10019a90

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

// "Show History by Serial" (FUN_10010380 and FUN_10013a30, identical): opcode 0x4001, u8 4, u8 0, then four
// strings in this order: "SMC", "", "", the serial, then the u32 0x32. The serial is the decimal text of a u64
// (the plugin formats the list row with %I64d). The older builder put the serial in the first string and "SMC" in
// the last; the shard reads the serial from the fourth string.
silkroad::net::Packet BuildHistoryBySerial(const std::string &serial);

// The 0x4002 page requests. Opcode 0x4002, then `page` (u8), `name` as a [u16 len] string and a tail that depends on
// the page. The pages retail sends and what `name` is:
//   1, 5, 6, 9           character name (FUN_1000e840, FUN_10018910, FUN_1001a1d0, FUN_10016480), no tail; 5 is the quest list
//   8, 0xc               guild name (FUN_10012cc0, FUN_1001b9f0), no tail
//   2, 3, 4, 0xe         character name (FUN_100135c0, the "target" combo), no tail
//   7                    character name (the same site), tail u32 0
//   0xa                  character name (FUN_10017340, "Show Detail Information"), tail u32 `extra`, the item data of the
//                        selected list row (what it holds is not decoded)
//   0xb                  guild name (FUN_1000ff00, the guild storage page), tail u32 0
// Any other page gives an empty packet, and so does a non-zero `extra` for a page that does not take it. The old
// builder always appended four bytes; retail does that only for pages 7, 0xa and 0xb.
silkroad::net::Packet BuildCharDetail(uint8_t page, const std::string &name, uint32_t extra);

// Nickname search on every shard (FUN_1001c5b0): u16 shard record word, opcode 0x4008, u8 mode, [u16 len]nickname
// (a NULL name is sent as a zero length). One message per shard in the list.
silkroad::net::Packet BuildNickSearch(uint8_t mode, const std::string &nickname);

// The fortress / union page (FUN_10019a90): opcode 0x4010, u8 1 (the shard's "QueryTarget", 1 = fortress), then the u32
// item data of the fortress combo. The plugin refuses a zero locally.
silkroad::net::Packet BuildSiegeSearch(uint32_t fortress_id);

// The trijob ranking request (FUN_1001c000): opcode 0x400c, then the two bytes read from the second and third combo
// (the body id comes from the first combo). The answer is 0x800c.
silkroad::net::Packet BuildTwoKeyRefresh(uint8_t first, uint8_t second);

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
// other page is kept raw (unconfirmed -- only FUN_1000ea60 was decoded field by field).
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
    std::vector<std::vector<uint8_t>> records;   // each 23 raw bytes (unconfirmed layout)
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
// when that flag is 1 the page follows: the name of the guild that holds the fortress, a u16, eight bytes
// (printed %I64d), the introduction text, a u8, a u32 member count, the members and a second u32 count
// followed by that many u32 records.
// The layout is the writer's, SR_ShardManager.exe sub_47dfd0. The retail plugin (FUN_10019110) is older than that
// server: it does not know the introduction and the byte after it, and misreads the rest of the page.
struct UnionPageResult {
    uint8_t result = 0;
    bool failed = false;
    uint8_t error_code = 0;
    uint8_t flag = 0;
    bool has_union = false;
    std::string union_name;
    uint16_t field = 0;
    uint64_t value = 0;
    std::string introduction;
    uint8_t introduction_flag = 0;      // the byte after the introduction; its meaning is not settled
    uint32_t member_count = 0;
    std::vector<UnionMember> members;   // Unconfirmed: nothing after the rank byte
    std::vector<uint32_t> records;
    // SR_UserData.dll u8 (bits 1/2/4 = siege manager/smith/tamer) u32 count,
    // then per entry a u8 and a [u16 len] string (FUN_1000f5d0). The server counts every requesting guild but leaves
    // out the ones it cannot find, so the body may end before the count is reached.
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
