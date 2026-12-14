#pragma once

// SR_UserEdit.dll codec: the character editor / repair tool (relayed 0x4007 edits plus one direct
// 0x7411 account lookup). Spec: docs/plugins/SR_UserEdit.md.
//
// Every 0x4007 message is built as
//     targetBodyId: u16 | innerOpcode: u16 = 0x4007 | mode: u8 | page: u8 | [sub: u8] | payload
// The body id is written by Link's relay, so the builders below produce the INNER packet and the
// caller uses Link::SendToShard. Selector bytes, settled from the machine code of every send site
// of SR_UserEdit.dll and from SR_ShardManager.exe (AQ_CharDataEditor FUN_00466630):
//   mode 0 = read  (CCharDataSelector, cannot change anything)
//   mode 1 = write (CCharDataEditor, runs the _Edit*/_SMC_* procedures)
//   any other mode is refused by the shard ("Invalid CharDataEdit Request Message Query Type!!").
// The page byte picks the table (0 position, 1 rename, 2 delete, 3 character stats, 4 guild stats,
// 6 PK, 7 trijob, 9/0x13/0xa inventory, avatar and storage items, 0xb guild storage, 0xc timed job, 0xd guild
// member, 0xe-0x12 trijob nickname and training camp). The item and page-4 messages carry a third
// "sub" byte (items: 1 by name or delete, 2 add, 3 by serial or modify, 4 gold).
//
// The library keeps the selector bytes as arguments of the generic builders, so a caller can still
// build a write with them. The console never does: its verbs use fixed selectors.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <vector>

namespace silkroad::smc::sr_user_edit {

constexpr uint16_t kInnerEdit = 0x4007;        // literal at every send site of the plugin
constexpr uint16_t kOpAccountLookup = 0x7411;  // sent straight to the division manager, no body id
constexpr uint16_t kOpEditResult = 0x8007;     // SR_UserEdit.dll FUN_100018a0
constexpr uint16_t kOpAccountResult = 0xb411;  // SR_UserEdit.dll FUN_10015460
constexpr uint16_t kOpRelayError = 0xb203;     // SR_UserEdit.dll 0x10001740 (console-session.md c3)

constexpr uint8_t kModeRead = 0;    // CCharDataSelector
constexpr uint8_t kModeWrite = 1;   // CCharDataEditor

// "character name is under %d bytes" with the guard `< 0x21`;
// "user name is under 128 bytes" with the guard `< 0x81`.
constexpr size_t kMaxCharNameBytes = 0x20;
constexpr size_t kMaxUserNameBytes = 0x80;

// One field of an 0x4007 body, in wire order.
struct Part {
    enum class Kind { Byte, Text, Number };
    Kind kind = Kind::Number;
    uint8_t byte = 0;      // Kind::Byte
    std::string text;      // Kind::Text
    uint8_t width = 1;     // Kind::Number: 1, 2, 4 or 8
    uint64_t number = 0;   // Kind::Number
};

Part BytePart(uint8_t value);
Part TextPart(const std::string &text);              // [u16 len]bytes
Part NumberPart(uint8_t width, uint64_t value);      // little-endian, width 1/2/4/8

// The generic 0x4007 builder: opcode 0x4007, then `parts` verbatim. It can build any message, writes
// included; the console does not use it.
silkroad::net::Packet BuildEdit(const std::vector<Part> &parts);

// The generic builder with an explicit inner opcode.
silkroad::net::Packet BuildEdit(uint16_t inner_opcode, const std::vector<Part> &parts);

// 0x7411 account lookup (SR_UserEdit.dll FUN_10015990): the user name as the only field, no body id, no
// inner opcode.
silkroad::net::Packet BuildAccountLookup(const std::string &user_name);

// A read with a name: opcode, `mode`, `page`, [u16 len]name. This is the shape of the character lookup
// (mode 0, page 3, FUN_1000edd0), of the position (0), PK (6), trijob (7), timed-job (0xc) lookups and of
// the trijob nickname lookup (0xe). A lookup is a read: a `mode` other than 0 gives an empty packet, so
// this function cannot build a delete or an edit.
silkroad::net::Packet BuildCharLookup(uint8_t mode, uint8_t page, const std::string &char_name);

// The character delete (FUN_1000f7c0, after the "delete this character permanantly" question): opcode,
// mode 1, page 2, [u16 len]name. The shard runs _ForceDeleteCharacter. Any other `mode`/`page` gives an
// empty packet.
silkroad::net::Packet BuildCharDelete(uint8_t mode, uint8_t page, const std::string &char_name);

// The character stat update (FUN_1000f8b0, the editor's "Update" button): opcode, mode 1, page 3,
// [u16 len]name, then u8, u8, u16, u16, u16, u32, u64, u64. The shard runs
// _EditCharStat 'name', %d x6, %I64d x2, so widths and order are settled. By the order of the dialog
// checks the first u8 is the current level and the second the maximum level, the u64 at the end of the
// two is RemainGold then ExpOffset; which of the three u16 and the u32 is which stat is NOT settled, so
// the parameters are named by position only. The console has no verb for this message.
silkroad::net::Packet BuildCharStatEdit(const std::string &name, uint8_t byte_a, uint8_t byte_b, uint16_t word_a,
                                        uint16_t word_b, uint16_t word_c, uint32_t dword, uint64_t qword_a,
                                        uint64_t qword_b);

// The PK edit (FUN_10016c10) and any other write that is `mode, page, [u16 len]name`, then fixed fields:
// opcode, `mode`, `page`, the name, then `tail`. For the PK edit (mode 1, page 6) the tail is u8, u16, u32
// (the shard runs _EditCharPK 'name', %d, %d, %d). The dialog labels read Daily PK, PK Penalty Level, PK
// Penalty Point, but the machine code does not tie a label to a field, so no console verb sends it.
silkroad::net::Packet BuildCharEdit(uint8_t mode, uint8_t page, const std::string &name, const std::vector<Part> &tail);

// The position change (FUN_100178f0, mode 1, page 0): [u16 len]name, u16 region, f32 x, f32 y, f32 z, u16.
// The three 4-byte values are IEEE floats (the plugin loads them with fld); they are passed as raw bits.
// The shard runs _ModifyCharPos 'name', %d, %f, %f, %f, %d. Builder only.
silkroad::net::Packet BuildRecordEdit(const std::string &name, uint16_t region, uint32_t x_bits, uint32_t y_bits,
                                      uint32_t z_bits, uint16_t last);

// Item search (mode 0, sub 1 = by owner name): opcode, 0, page, 1, [u16 len]name. `page` is 9 (character
// inventory), 0x13 (avatar inventory), 0xa (character storage) or 0xb (guild storage, the name is then the guild
// name), as FUN_10012850 and FUN_1001da30 map the view. Any other page gives an empty packet.
silkroad::net::Packet BuildItemSearch(uint8_t page, const std::string &owner_name);

// Item search by serial (mode 0, sub 3): opcode, 0, page, 3, u64 serial. The serial is a binary 8-byte
// number, not text (FUN_10012850 parses the text of the dialog with FUN_1000ff40 first).
silkroad::net::Packet BuildItemSearchBySerial(uint8_t page, uint64_t serial);

// Item delete (mode 1, sub 1): opcode, `mode`, `page`, `sub`, [u16 len]OWNER NAME (not a serial), then
// `tail`. Retail sends, for a character item (page 9, 0x13, 0xa; FUN_10012ed0), u8 slot, u32, u64 taken
// from the selected list row; for guild storage (page 0xb; FUN_1001e090) only the u8 slot. The shard runs
// _SMC_DEL_ITEM kind, 'owner', slot and uses the slot only. Builder only: what the u32 and the u64 hold is
// not settled.
silkroad::net::Packet BuildItemDelete(uint8_t mode, uint8_t page, uint8_t sub, const std::string &owner_name,
                                      const std::vector<Part> &tail);

// Add item (mode 1, page 9/0x13/0xa/0xb, sub 2; FUN_10013490, FUN_1001e610): opcode, `mode`, `page`, `sub`,
// [u16 len]OWNER NAME, then a 0x143-byte item record (not decoded here). Builder only.
silkroad::net::Packet BuildAddItem(uint8_t mode, uint8_t page, uint8_t sub, const std::string &owner_name,
                                   const std::vector<Part> &tail);

// Rename (mode 1, page 1; FUN_10015d60): opcode, `mode`, `page`, then `before`, then the new name. Retail
// `before` is u32 user JID, u32 0, u32 character id, [u16 len]old name. The shard runs
// _RenameCharNameByID charid, 'new name'.
silkroad::net::Packet BuildRenameChar(uint8_t mode, uint8_t page, const std::vector<Part> &before,
                                      const std::string &new_name);

// A guild read with a name: opcode, `mode`, `page`, [u16 len]name. The guild lookup is mode 0, page 0xd
// (FUN_1001f5e0). A `mode` other than 0 gives an empty packet. The page 4 lookups carry a third selector
// byte and are not built here.
silkroad::net::Packet BuildGuildLookup(uint8_t mode, uint8_t page, const std::string &guild_name);

// The characters of an account (the Char Name tab, FUN_10015ab0): opcode, 0, 1, u32 user JID. The shard runs _QueryCharName.
silkroad::net::Packet BuildAccountCharacters(uint32_t user_jid);

// The guild data (the Guild tab): opcode, 0, 4, [u8 key], name. The key says what the name is.
enum class GuildKey : uint8_t { CharacterName = 1, GuildName = 2 };
silkroad::net::Packet BuildGuildData(GuildKey key, const std::string &name);

// "Modify Selected Member Nick" (mode 1, page 0xd; FUN_1001fb80): opcode, `mode`, `page`, then three
// strings in this order: guild name, character name, new nickname (the order is the shard log line "Update
// GuildMember Nickname(guild: %s, char: %s, nick: %s)").
silkroad::net::Packet BuildMemberNick(uint8_t mode, uint8_t page, const std::vector<std::string> &nicks);

// The guild edit (mode 1, page 4; FUN_10022120): opcode, 1, 4, [u16 len]text of box 0x403, [u16 len]text of
// box 0x406, u8, u32, u32, u32 (13 tail bytes; the last two dwords were 2 and 4 bytes before). The shard runs
// _EditGuildStat 'name', %d x4 and _RenameGuildName 'old', 'new'. Which edit box is which number and which
// string is the old or new name is not settled, so the parameters are named by position. Builder only.
silkroad::net::Packet BuildNumericEdit(const std::string &text1, const std::string &text2, uint8_t flag,
                                       uint32_t value_a, uint32_t value_b, uint32_t value_c);

// ---- answers ------------------------------------------------------------------------------------

// The 0x8007 answer (SR_UserEdit.dll FUN_100018a0): u8 result. Result 2 is a failure and is followed by one
// error code byte. Any other result is followed by u8 mode (0 lookup answer, 1 edit answer), u8 page and the
// page payload, which is kept raw.
struct EditResult {
    std::vector<uint8_t> body;      // the whole body
    uint8_t result = 0;
    bool failed = false;            // result == 2
    uint8_t error_code = 0;         // only when failed
    uint8_t mode = 0;               // only when not failed
    uint8_t page = 0;               // only when not failed
    std::vector<uint8_t> payload;   // only when not failed
};

// False on a wrong opcode or a body that ends inside the result, error code, mode or page byte.
bool ParseEditResult(const silkroad::net::Packet &pkt, EditResult &out, std::string &why);

// The text retail prints for an error code ("query error : ..."), or nullptr when it prints nothing for it.
const char *EditErrorText(uint8_t code);

// The 0xb411 answer to the 0x7411 lookup (SR_UserEdit.dll FUN_10015460): u8 result. Result 2 is followed by one
// code byte (1 "cannot find user", any other "internal error"). Otherwise the user JID (u32) and a character
// list follow; the rest of the body is kept raw.
struct AccountResult {
    std::vector<uint8_t> body;
    uint8_t result = 0;
    bool failed = false;
    uint8_t error_code = 0;
    uint32_t jid = 0;   // the user's JID, when not failed
};

bool ParseAccountResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why);

// The GlobalManager's own relay failure (console-session.md c3): {u8 02, u16 target, u16 inner opcode}.
// Link rewrites a successful 0xb203 reply to the inner opcode, so one that reaches a handler failed.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};

bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace silkroad::smc::sr_user_edit
