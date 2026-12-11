#pragma once

// SR_UserEdit.dll codec: the character editor / repair tool (36 relayed 0x4007 edits plus one direct
// 0x7411 account lookup). Spec: docs/plugins/SR_UserEdit.md. Export: SR_UserEdit.dll.
//
// Every 0x4007 message is built as
//     targetBodyId: u16 | innerOpcode: u16 = 0x4007 | 2..4 selector bytes | optional [u16 len]text
//     | optional further fixed-size fields
// (the shape the inventory summarises as "H bN S + F"); the target body id is written by Link's relay,
// so BuildEdit below produces the INNER packet and the caller uses Link::SendToShard.
//
// CAPTURE_GATED, and it is most of this plugin: FUN_10010240 copies DI bytes (:14556) and no call site
// shows the DI load, so the selector bytes' values and every field width that is not spelled out by
// the pointer type are unknown (inventory open questions 2-3). The selectors are therefore arguments.
// One site does write them literally -- 0x4007 then 0x01 then 0x00 (:19650-:19663) -- and that site's
// tail widths are visible in the pointer types (:19666-:19674), which is the shape BuildEdit follows.

#include "silkroad/net/packet.h"

#include <cstdint>
#include <string>
#include <vector>

namespace smc::sr_user_edit {

// CAPTURE_GATED at the sites where the export dropped the opcode store (:13833, :14178, :19174).
constexpr uint16_t kInnerEdit = 0x4007;        // literal at 20 send sites (:16286 ... :36820), raw-written :19650
constexpr uint16_t kOpAccountLookup = 0x7411;  // :18325, sent straight through the plugin's ISMNet
constexpr uint16_t kOpEditResult = 0x8007;     // &LAB_100018a0, registered :3363
constexpr uint16_t kOpAccountResult = 0xb411;  // &LAB_10001720, registered :3364
constexpr uint16_t kOpRelayError = 0xb203;   // &LAB_10001740, registered :3362 (console-session.md c3)

// "character name is under %d bytes" (:13841) with the guard `< 0x21` (:13829);
// "user name is under 128 bytes" (:18332) with the guard `< 0x81` (:18324).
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

// The generic 0x4007 builder: opcode 0x4007, then `parts` verbatim.
silkroad::net::Packet BuildEdit(const std::vector<Part> &parts);

// The generic builder with an explicit inner opcode, for a site whose opcode store the export drops.
silkroad::net::Packet BuildEdit(uint16_t inner_opcode, const std::vector<Part> &parts);

// 0x7411 account lookup (:18325-:18326): the user name as the only field, no body id, no inner opcode.
silkroad::net::Packet BuildAccountLookup(const std::string &user_name);

// Character lookup (:13832-:13836) and the confirmed delete (:14177-:14181): opcode, two selector bytes,
// then the character name.
silkroad::net::Packet BuildCharLookup(uint8_t sel1, uint8_t sel2, const std::string &char_name);
silkroad::net::Packet BuildCharDelete(uint8_t sel1, uint8_t sel2, const std::string &char_name);

// The full-record delete (:14228-:14240): opcode, two selectors, the name, then eight further appends
// read from the editor object (`param_1+0x30`, `+0xc1`, `+0xc2`, `+0x31`, `+0xc6`, `+0x32`, `+0x33`,
// and one register value); their widths are CAPTURE_GATED, so the caller supplies them.
silkroad::net::Packet BuildCharDeleteFull(uint8_t sel1, uint8_t sel2, const std::string &char_name,
                                const std::vector<Part> &tail);

// Character edit (:19172-:19181): after 0x7203 the body id, the opcode slot (:19174), selector c2, selector c3,
// the name string (FUN_10010630), then three object fields (+0xa7, +0x2a, +0xaa).
// CAPTURE_GATED: kInnerEdit at this site (opcode store dropped) and the widths of the three tail fields.
silkroad::net::Packet BuildCharEdit(uint8_t sel1, uint8_t sel2, const std::string &name, const std::vector<Part> &tail);

// The literal edit site (FUN_100178f0, :19644-:19674): 0x4007, 0x01, 0x00, a string, u16, u32, u32, u32, u16.
// Builder only; no CLI verb (its purpose is not shown by the export, and `send` already covers raw bodies).
silkroad::net::Packet BuildRecordEdit(const std::string &text, uint16_t f0, uint32_t f1, uint32_t f2, uint32_t f3,
                            uint16_t f4);

// Item edit by serial (:16286-:16293): the literal opcode then three selector bytes, then the serial
// text (:16276 "ItemSerial must be numeric").
silkroad::net::Packet BuildItemEdit(uint8_t sel1, uint8_t sel2, uint8_t sel3, const std::string &serial);

// Item delete (:23934-:23940) and add item (:24106-:24112): opcode, three selectors, the serial text, then
// the trailing fields.
silkroad::net::Packet BuildItemDelete(uint8_t sel1, uint8_t sel2, uint8_t sel3, const std::string &serial,
                            const std::vector<Part> &tail);
silkroad::net::Packet BuildAddItem(uint8_t sel1, uint8_t sel2, uint8_t sel3, const std::string &serial,
                         const std::vector<Part> &tail);

// Rename (:18512-:18520): opcode, two selectors (:18514-:18515), then fields taken from the editor object
// (`param_1+0x23` :18516, a zero dword :18517, `param_1+0x24` :18518) and one text appended from a register
// by FUN_10016350 (:18519, the old name -- a Part::Text in `before` expresses it), then the new name as a
// second string append (:18520).
silkroad::net::Packet BuildRenameChar(uint8_t sel1, uint8_t sel2, const std::vector<Part> &before,
                            const std::string &new_name);

// Guild lookup (:24789-:24793): opcode, two selectors, then the guild name (one C-string append).
// CAPTURE_GATED: the inventory read this as "b2 + F"; FUN_10016350 is a [u16 len]string append, so it
// is the guild name here.
silkroad::net::Packet BuildGuildLookup(uint8_t sel1, uint8_t sel2, const std::string &guild_name);

// "Modify Selected Member Nick" (:25020-:25026): opcode, two selectors, then three C-string appends.
silkroad::net::Packet BuildMemberNick(uint8_t sel1, uint8_t sel2, const std::vector<std::string> &nicks);

// Numeric edit (:26883-:26892, decls :26758-:26764, "Invalid Values!!" :26819): opcode, two selectors, two
// C-string appends, then u8 (ff2a), u32 (`long` is 4 bytes on Win32), u16 (auStack_d0[2]), u32 (auStack_c4[4]).
// CAPTURE_GATED: the FUN_10010240 copy width is not shown; widths follow the declared types (11 tail bytes).
silkroad::net::Packet BuildNumericEdit(uint8_t sel1, uint8_t sel2, const std::string &text1,
                             const std::string &text2, uint8_t flag, uint32_t value, uint16_t mid,
                             uint32_t last);

// ---- answers ------------------------------------------------------------------------------------

// The 0x8007 answer. `&LAB_100018a0` was never decompiled into a function (label declared :1570), so no
// field of it is recoverable: the body is kept verbatim and nothing is read from it.
struct EditResult {
    std::vector<uint8_t> body;
};

bool ParseEditResult(const silkroad::net::Packet &pkt, EditResult &out, std::string &why);

// The 0xb411 answer to the 0x7411 lookup; `&LAB_10001720` (:1568) is unresolved for the same reason.
struct AccountResult {
    std::vector<uint8_t> body;
};

bool ParseAccountResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why);

// The GlobalManager's own relay failure (console-session.md c3): {u8 02, u16 target, u16 inner opcode}.
// Link rewrites a successful 0xb203 reply to the inner opcode, so one that reaches a handler failed.
struct RelayError {
    uint16_t body_id = 0;
    uint16_t opcode = 0;
};

bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why);

}  // namespace smc::sr_user_edit
