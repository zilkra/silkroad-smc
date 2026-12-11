// SR_UserEdit.dll codec.
// the append it follows. See src/smc/plugins/sr_user_edit.h and docs/plugins/SR_UserEdit.md.
#include "smc/plugins/sr_user_edit.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace smc::sr_user_edit {

namespace {

void PutU8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PutU32(std::vector<uint8_t> &b, uint32_t v) {
    for (int shift = 0; shift < 32; shift += 8) b.push_back(static_cast<uint8_t>(v >> shift));
}

void PutU64(std::vector<uint8_t> &b, uint64_t v) {
    for (int shift = 0; shift < 64; shift += 8) b.push_back(static_cast<uint8_t>(v >> shift));
}

// [u16 len][bytes] (FUN_10010630 @ :14687 from a std::string, FUN_10016350 @ :18717 from a C string);
// false when the string does not fit the u16 prefix.
bool PutStr(std::vector<uint8_t> &b, const std::string &s) {
    if (s.size() > 0xffff) return false;
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
    return true;
}

bool PutNumber(std::vector<uint8_t> &b, uint8_t width, uint64_t value) {
    switch (width) {
        case 1: PutU8(b, static_cast<uint8_t>(value)); return true;
        case 2: PutU16(b, static_cast<uint16_t>(value)); return true;
        case 4: PutU32(b, static_cast<uint32_t>(value)); return true;
        case 8: PutU64(b, value); return true;
        default: return false;
    }
}

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

}  // namespace

// ---- parts --------------------------------------------------------------------------------------

Part BytePart(uint8_t value) {
    Part p;
    p.kind = Part::Kind::Byte;
    p.byte = value;
    return p;
}

Part TextPart(const std::string &text) {
    Part p;
    p.kind = Part::Kind::Text;
    p.text = text;
    return p;
}

Part NumberPart(uint8_t width, uint64_t value) {
    Part p;
    p.kind = Part::Kind::Number;
    p.width = width;
    p.number = value;
    return p;
}

// ---- requests -----------------------------------------------------------------------------------

// SR_UserEdit.dll -- body id, 0x4007, then the parts verbatim.
silkroad::net::Packet BuildEdit(uint16_t inner_opcode, const std::vector<Part> &parts) {
    silkroad::net::Packet p;
    p.opcode = inner_opcode;
    for (const Part &part : parts) {
        switch (part.kind) {
            case Part::Kind::Byte:
                PutU8(p.body, part.byte);
                break;
            case Part::Kind::Text:
                if (!PutStr(p.body, part.text)) return silkroad::net::Packet{};
                break;
            case Part::Kind::Number:
                if (!PutNumber(p.body, part.width, part.number)) return silkroad::net::Packet{};
                break;
        }
    }
    return p;
}

// SR_UserEdit.dll / :16601 / :20752 ... -- the inner opcode is the literal 0x4007.
silkroad::net::Packet BuildEdit(const std::vector<Part> &parts) { return BuildEdit(kInnerEdit, parts); }

// SR_UserEdit.dll -- 0x7411, one [u16 len]user name.
silkroad::net::Packet BuildAccountLookup(const std::string &user_name) {
    silkroad::net::Packet p;
    p.opcode = kOpAccountLookup;
    if (!PutStr(p.body, user_name)) return silkroad::net::Packet{};
    return p;
}

// SR_UserEdit.dll -- opcode, two selectors (:13833-:13834), then the name (:13836).
// CAPTURE_GATED: kInnerEdit (0x4007) at this site -- the export dropped the opcode store.
silkroad::net::Packet BuildCharLookup(uint8_t sel1, uint8_t sel2, const std::string &char_name) {
    return BuildEdit({BytePart(sel1), BytePart(sel2), TextPart(char_name)});
}

// SR_UserEdit.dll -- the same shape as the lookup.
// CAPTURE_GATED: kInnerEdit (0x4007) at this site (:14178) -- the export dropped the opcode store.
silkroad::net::Packet BuildCharDelete(uint8_t sel1, uint8_t sel2, const std::string &char_name) {
    return BuildEdit({BytePart(sel1), BytePart(sel2), TextPart(char_name)});
}

// SR_UserEdit.dll -- opcode, two selectors, the name, then the eight object fields.
silkroad::net::Packet BuildCharDeleteFull(uint8_t sel1, uint8_t sel2, const std::string &char_name,
                                const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(sel1), BytePart(sel2), TextPart(char_name)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll -- after 0x7203: body id (+0x226), opcode slot (c4, :19174), selector c2
// (:19175), selector c3 (:19176), the name string (FUN_10010630, :19177), then three object fields
// (+0xa7 :19178, +0x2a :19179, +0xaa :19180).
// CAPTURE_GATED: kInnerEdit (0x4007) at this site (the opcode store is dropped) and the widths of the three
// tail fields (FUN_10010240 copies DI bytes, the DI load is not shown).
silkroad::net::Packet BuildCharEdit(uint8_t sel1, uint8_t sel2, const std::string &name,
                          const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(sel1), BytePart(sel2), TextPart(name)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll FUN_100178f0 (FUN_100178f0) -- the literal site: body id, 0x4007, 0x01, 0x00, a string
// (FUN_10010630, :19664), then u16 (+0xc), u32 (+0x10), u32 (+0x14), u32 (+0x18), u16 (+0x1c).
// CAPTURE_GATED: the u16/u32 widths come from the pointer types (:19666-:19674), the string content is unknown.
silkroad::net::Packet BuildRecordEdit(const std::string &text, uint16_t f0, uint32_t f1, uint32_t f2, uint32_t f3,
                            uint16_t f4) {
    return BuildEdit({BytePart(0x01), BytePart(0x00), TextPart(text), NumberPart(2, f0), NumberPart(4, f1),
                      NumberPart(4, f2), NumberPart(4, f3), NumberPart(2, f4)});
}

// SR_UserEdit.dll -- the literal opcode, three selectors (:16290-:16292), the serial (:16293).
silkroad::net::Packet BuildItemEdit(uint8_t sel1, uint8_t sel2, uint8_t sel3, const std::string &serial) {
    return BuildEdit({BytePart(sel1), BytePart(sel2), BytePart(sel3), TextPart(serial)});
}

// SR_UserEdit.dll -- opcode, three selectors (:23936-:23938), the serial (:23939), one field.
silkroad::net::Packet BuildItemDelete(uint8_t sel1, uint8_t sel2, uint8_t sel3, const std::string &serial,
                            const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(sel1), BytePart(sel2), BytePart(sel3), TextPart(serial)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll -- the same shape as the item delete (:24108-:24110, :24112).
silkroad::net::Packet BuildAddItem(uint8_t sel1, uint8_t sel2, uint8_t sel3, const std::string &serial,
                         const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(sel1), BytePart(sel2), BytePart(sel3), TextPart(serial)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll -- opcode, two selectors (:18514-:18515), the object fields (:18516-:18519),
// then the new name (:18520).
silkroad::net::Packet BuildRenameChar(uint8_t sel1, uint8_t sel2, const std::vector<Part> &before,
                            const std::string &new_name) {
    std::vector<Part> parts = {BytePart(sel1), BytePart(sel2)};
    parts.insert(parts.end(), before.begin(), before.end());
    parts.push_back(TextPart(new_name));
    return BuildEdit(parts);
}

// SR_UserEdit.dll -- opcode, two selectors, then the guild name.
silkroad::net::Packet BuildGuildLookup(uint8_t sel1, uint8_t sel2, const std::string &guild_name) {
    return BuildEdit({BytePart(sel1), BytePart(sel2), TextPart(guild_name)});
}

// SR_UserEdit.dll -- opcode, two selectors (:25022-:25023), then three strings (:25024-:25026).
silkroad::net::Packet BuildMemberNick(uint8_t sel1, uint8_t sel2, const std::vector<std::string> &nicks) {
    std::vector<Part> parts = {BytePart(sel1), BytePart(sel2)};
    for (const std::string &n : nicks) parts.push_back(TextPart(n));
    return BuildEdit(parts);
}

// SR_UserEdit.dll (declarations :26758-:26764) -- body id, the opcode slot (uStack_cc, :26884),
// two selectors (:26885-:26886), two C-string appends (:26887-:26888), then the byte ff2a (:26889), `long
// lStack_c8` (:26890, 4 bytes on Win32), auStack_d0[2] (:26891) and auStack_c4[4] (:26892): u8, u32, u16, u32.
// CAPTURE_GATED: the FUN_10010240 copy width is not shown; the tail widths follow the declared types.
silkroad::net::Packet BuildNumericEdit(uint8_t sel1, uint8_t sel2, const std::string &text1,
                             const std::string &text2, uint8_t flag, uint32_t value, uint16_t mid,
                             uint32_t last) {
    return BuildEdit({BytePart(sel1), BytePart(sel2), TextPart(text1), TextPart(text2), BytePart(flag),
                      NumberPart(4, value), NumberPart(2, mid), NumberPart(4, last)});
}

// ---- answers ------------------------------------------------------------------------------------

// &LAB_100018a0 (registered :3363, declared :1570) was never turned into a function: no field is
// recoverable, so only the opcode is checked and the body is kept verbatim.
bool ParseEditResult(const silkroad::net::Packet &pkt, EditResult &out, std::string &why) {
    out = EditResult();
    if (!ExpectOpcode(pkt, kOpEditResult, why)) return false;
    out.body = pkt.body;
    return true;
}

// &LAB_10001720 (registered :3364, declared :1568), same situation.
bool ParseAccountResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why) {
    out = AccountResult();
    if (!ExpectOpcode(pkt, kOpAccountResult, why)) return false;
    out.body = pkt.body;
    return true;
}

// console-session.md c3: {u8 02, u16 target, u16 inner opcode}.
bool ParseRelayError(const silkroad::net::Packet &pkt, RelayError &out, std::string &why) {
    out = RelayError();
    if (!ExpectOpcode(pkt, kOpRelayError, why)) return false;
    if (pkt.body.size() < 5) {
        why = "truncated 0xb203 failure body";
        return false;
    }
    if (pkt.body[0] != 0x02) {
        why = "0xb203 body is not a relay failure (first byte is not 02)";
        return false;
    }
    out.body_id = static_cast<uint16_t>(pkt.body[1] | (pkt.body[2] << 8));
    out.opcode = static_cast<uint16_t>(pkt.body[3] | (pkt.body[4] << 8));
    return true;
}

}  // namespace smc::sr_user_edit