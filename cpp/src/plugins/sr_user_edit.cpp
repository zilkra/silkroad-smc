// SR_UserEdit.dll codec. See cpp/include/silkroad/smc/plugins/sr_user_edit.h and docs/plugins/SR_UserEdit.md.
#include "silkroad/smc/plugins/sr_user_edit.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc::sr_user_edit {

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

// [u16 len][bytes] (FUN_10010630 from a std::string, FUN_10016350 from a C string);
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

// SR_UserEdit.dll -- the inner opcode is the literal 0x4007.
silkroad::net::Packet BuildEdit(const std::vector<Part> &parts) { return BuildEdit(kInnerEdit, parts); }

// SR_UserEdit.dll -- 0x7411, one [u16 len]user name.
silkroad::net::Packet BuildAccountLookup(const std::string &user_name) {
    silkroad::net::Packet p;
    p.opcode = kOpAccountLookup;
    if (!PutStr(p.body, user_name)) return silkroad::net::Packet{};
    return p;
}

// SR_UserEdit.dll FUN_1000edd0 (and the other lookups): opcode, mode 0, page, name. A mode other than 0 is
// refused, so a lookup cannot be turned into a write.
silkroad::net::Packet BuildCharLookup(uint8_t mode, uint8_t page, const std::string &char_name) {
    if (mode != kModeRead) return silkroad::net::Packet{};
    return BuildEdit({BytePart(mode), BytePart(page), TextPart(char_name)});
}

// SR_UserEdit.dll FUN_1000f7c0: opcode, 1, 2, name. Nothing else is a delete.
silkroad::net::Packet BuildCharDelete(uint8_t mode, uint8_t page, const std::string &char_name) {
    if (mode != kModeWrite || page != 2) return silkroad::net::Packet{};
    return BuildEdit({BytePart(mode), BytePart(page), TextPart(char_name)});
}

// SR_UserEdit.dll FUN_1000f8b0: opcode, 1, 3, name, u8, u8, u16, u16, u16, u32, u64, u64.
silkroad::net::Packet BuildCharStatEdit(const std::string &name, uint8_t byte_a, uint8_t byte_b, uint16_t word_a,
                                        uint16_t word_b, uint16_t word_c, uint32_t dword, uint64_t qword_a,
                                        uint64_t qword_b) {
    return BuildEdit({BytePart(kModeWrite), BytePart(3), TextPart(name), BytePart(byte_a), BytePart(byte_b),
                      NumberPart(2, word_a), NumberPart(2, word_b), NumberPart(2, word_c), NumberPart(4, dword),
                      NumberPart(8, qword_a), NumberPart(8, qword_b)});
}

// SR_UserEdit.dll FUN_10016c10 (PK edit, 1, 6) and every other `mode, page, name, fixed fields` write.
silkroad::net::Packet BuildCharEdit(uint8_t mode, uint8_t page, const std::string &name,
                                    const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(mode), BytePart(page), TextPart(name)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll FUN_100178f0: opcode, 1, 0, name, u16, f32, f32, f32, u16.
silkroad::net::Packet BuildRecordEdit(const std::string &name, uint16_t region, uint32_t x_bits, uint32_t y_bits,
                                      uint32_t z_bits, uint16_t last) {
    return BuildEdit({BytePart(0x01), BytePart(0x00), TextPart(name), NumberPart(2, region), NumberPart(4, x_bits),
                      NumberPart(4, y_bits), NumberPart(4, z_bits), NumberPart(2, last)});
}

namespace {

bool IsItemPage(uint8_t page) { return page == 9 || page == 0x13 || page == 0xa || page == 0xb; }

}  // namespace

// SR_UserEdit.dll FUN_10012850 (pages 9, 0x13, 0xa) and FUN_1001da30 (page 0xb), search by owner name.
silkroad::net::Packet BuildItemSearch(uint8_t page, const std::string &owner_name) {
    if (!IsItemPage(page)) return silkroad::net::Packet{};
    return BuildEdit({BytePart(kModeRead), BytePart(page), BytePart(1), TextPart(owner_name)});
}

// The same two functions, search by serial: the serial is a u64, not text.
silkroad::net::Packet BuildItemSearchBySerial(uint8_t page, uint64_t serial) {
    if (!IsItemPage(page)) return silkroad::net::Packet{};
    return BuildEdit({BytePart(kModeRead), BytePart(page), BytePart(3), NumberPart(8, serial)});
}

// SR_UserEdit.dll FUN_10012ed0 (character item) and FUN_1001e090 (guild storage item).
silkroad::net::Packet BuildItemDelete(uint8_t mode, uint8_t page, uint8_t sub, const std::string &owner_name,
                                      const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(mode), BytePart(page), BytePart(sub), TextPart(owner_name)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll FUN_10013490 and FUN_1001e610: the same shape as the item delete, sub 2.
silkroad::net::Packet BuildAddItem(uint8_t mode, uint8_t page, uint8_t sub, const std::string &owner_name,
                                   const std::vector<Part> &tail) {
    std::vector<Part> parts = {BytePart(mode), BytePart(page), BytePart(sub), TextPart(owner_name)};
    parts.insert(parts.end(), tail.begin(), tail.end());
    return BuildEdit(parts);
}

// SR_UserEdit.dll FUN_10015d60: opcode, 1, 1, u32 jid, u32 0, u32 char id, old name, new name.
silkroad::net::Packet BuildRenameChar(uint8_t mode, uint8_t page, const std::vector<Part> &before,
                                      const std::string &new_name) {
    std::vector<Part> parts = {BytePart(mode), BytePart(page)};
    parts.insert(parts.end(), before.begin(), before.end());
    parts.push_back(TextPart(new_name));
    return BuildEdit(parts);
}

// SR_UserEdit.dll FUN_1001f5e0: opcode, 0, 0xd, guild name. A mode other than 0 is refused.
silkroad::net::Packet BuildGuildLookup(uint8_t mode, uint8_t page, const std::string &guild_name) {
    if (mode != kModeRead) return silkroad::net::Packet{};
    return BuildEdit({BytePart(mode), BytePart(page), TextPart(guild_name)});
}

// SR_UserEdit.dll FUN_10015ab0: opcode, 0, 1, u32 user JID.
silkroad::net::Packet BuildAccountCharacters(uint32_t user_jid) {
    return BuildEdit({BytePart(kModeRead), BytePart(1), NumberPart(4, user_jid)});
}

// SR_UserEdit.dll, the Guild tab: opcode, 0, 4, u8 key, name.
silkroad::net::Packet BuildGuildData(GuildKey key, const std::string &name) {
    if (key != GuildKey::CharacterName && key != GuildKey::GuildName) return silkroad::net::Packet{};
    return BuildEdit({BytePart(kModeRead), BytePart(4), BytePart(static_cast<uint8_t>(key)), TextPart(name)});
}

// SR_UserEdit.dll FUN_1001fb80: opcode, 1, 0xd, guild, character, nickname.
silkroad::net::Packet BuildMemberNick(uint8_t mode, uint8_t page, const std::vector<std::string> &nicks) {
    std::vector<Part> parts = {BytePart(mode), BytePart(page)};
    for (const std::string &n : nicks) parts.push_back(TextPart(n));
    return BuildEdit(parts);
}

// SR_UserEdit.dll FUN_10022120: opcode, 1, 4, text, text, u8, u32, u32, u32 (disassembly 0x100224a8..0x100224d1).
silkroad::net::Packet BuildNumericEdit(const std::string &text1, const std::string &text2, uint8_t flag,
                                       uint32_t value_a, uint32_t value_b, uint32_t value_c) {
    return BuildEdit({BytePart(kModeWrite), BytePart(4), TextPart(text1), TextPart(text2), BytePart(flag),
                      NumberPart(4, value_a), NumberPart(4, value_b), NumberPart(4, value_c)});
}

// ---- answers ------------------------------------------------------------------------------------

// SR_UserEdit.dll FUN_100018a0: u8 result; 2 -> u8 error code; otherwise u8 mode, u8 page, payload.
bool ParseEditResult(const silkroad::net::Packet &pkt, EditResult &out, std::string &why) {
    out = EditResult();
    if (!ExpectOpcode(pkt, kOpEditResult, why)) return false;
    out.body = pkt.body;
    if (pkt.body.empty()) {
        why = "truncated result byte";
        return false;
    }
    out.result = pkt.body[0];
    if (out.result == 2) {
        out.failed = true;
        if (pkt.body.size() < 2) {
            why = "truncated error code";
            return false;
        }
        out.error_code = pkt.body[1];
        return true;
    }
    if (pkt.body.size() < 3) {
        why = "truncated mode or page byte";
        return false;
    }
    out.mode = pkt.body[1];
    out.page = pkt.body[2];
    out.payload.assign(pkt.body.begin() + 3, pkt.body.end());
    return true;
}

// SR_UserEdit.dll FUN_10001760.
const char *EditErrorText(uint8_t code) {
    switch (code) {
        case 3: return "invalid operation";
        case 4: return "cannot find target";
        case 5: return "invalid request message";
        case 6: return "cannot find character";
        case 7: return "database query failed";
        case 8: return "invalid session id";
        case 9: return "invalid overlap id";
        case 12: return "invalid storage type";
        case 14: return "user in game";
        case 15: return "servers are in standby state";
        default: return "unknown";
    }
}

// SR_UserEdit.dll FUN_10015460: u8 result; 2 -> u8 code; otherwise the user JID (u32).
bool ParseAccountResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why) {
    out = AccountResult();
    if (!ExpectOpcode(pkt, kOpAccountResult, why)) return false;
    out.body = pkt.body;
    if (pkt.body.empty()) {
        why = "truncated result byte";
        return false;
    }
    out.result = pkt.body[0];
    if (out.result == 2) {
        out.failed = true;
        if (pkt.body.size() < 2) {
            why = "truncated error code";
            return false;
        }
        out.error_code = pkt.body[1];
        return true;
    }
    if (pkt.body.size() < 5) {
        why = "truncated user JID";
        return false;
    }
    for (size_t i = 0; i < 4; ++i) out.jid |= static_cast<uint32_t>(pkt.body[1 + i]) << (8 * i);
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

}  // namespace silkroad::smc::sr_user_edit