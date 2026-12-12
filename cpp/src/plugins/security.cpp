// Security.dll codec.
// registers, from the retail GlobalManager's readers); the line cited on each function is the builder/parser it
// follows. See cpp/include/silkroad/smc/plugins/security.h and docs/plugins/Security.md.
#include "silkroad/smc/plugins/security.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace silkroad::smc {

namespace security {

namespace {

void PutU8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }

void PutU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PutU32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 24));
}

// [u16 len][bytes]; false when the string does not fit the u16 prefix.
bool PutStr(std::vector<uint8_t> &b, const std::string &s) {
    if (s.size() > 0xffff) return false;
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
    return true;
}

// A strict little-endian body reader: every take checks the bytes are still inside the body.
class Reader {
public:
    explicit Reader(const std::vector<uint8_t> &body) : body_(body) {}

    bool U8(uint8_t &v) {
        if (pos_ + 1 > body_.size()) return false;
        v = body_[pos_++];
        return true;
    }
    bool U32(uint32_t &v) {
        if (pos_ + 4 > body_.size()) return false;
        v = static_cast<uint32_t>(body_[pos_]) | (static_cast<uint32_t>(body_[pos_ + 1]) << 8) |
            (static_cast<uint32_t>(body_[pos_ + 2]) << 16) | (static_cast<uint32_t>(body_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }
    // One whole fixed-size record.
    bool Record(UserRecord &v) {
        if (pos_ + kUserRecordSize > body_.size()) return false;
        std::copy(body_.begin() + pos_, body_.begin() + pos_ + kUserRecordSize, v.raw.begin());
        pos_ += kUserRecordSize;
        return true;
    }

private:
    const std::vector<uint8_t> &body_;
    size_t pos_ = 0;
};

bool ExpectOpcode(const silkroad::net::Packet &pkt, uint16_t want, std::string &why) {
    if (pkt.opcode == want) return true;
    why = "wrong opcode";
    return false;
}

// The opaque 0xb30x answers: opcode checked, body kept verbatim.
bool ParseRaw(const silkroad::net::Packet &pkt, uint16_t want, RawResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, want, why)) return false;
    out.body = pkt.body;
    return true;
}

// 0x206-byte record -> one field. A field with no NUL inside its width is clipped at the width (retail would print it
// with %s and run into the next field; the console shows the field it has instead).
uint32_t ReadU32At(const UserRecord &record, size_t offset) {
    return static_cast<uint32_t>(record.raw[offset]) | (static_cast<uint32_t>(record.raw[offset + 1]) << 8) |
           (static_cast<uint32_t>(record.raw[offset + 2]) << 16) |
           (static_cast<uint32_t>(record.raw[offset + 3]) << 24);
}

std::string ReadTextAt(const UserRecord &record, size_t offset, size_t width) {
    size_t n = 0;
    while (n < width && record.raw[offset + n] != 0) ++n;
    return std::string(record.raw.begin() + offset, record.raw.begin() + offset + n);
}

}  // namespace

// ---- requests ----------------------------------------------------------------------------------------------

// Security.dll FUN_10003a20 -- [u16 len]name then [u16 len]description (two FUN_10003a20 appends).
silkroad::net::Packet BuildAddDescription(const std::string &name, const std::string &description) {
    silkroad::net::Packet p;
    p.opcode = kOpAddDescription;
    if (!PutStr(p.body, name)) return silkroad::net::Packet{};
    if (!PutStr(p.body, description)) return silkroad::net::Packet{};
    return p;
}

// Security.dll FUN_10002d80 -- [u32 description id] (one FUN_10002d80 append).
silkroad::net::Packet BuildDeleteDescription(uint32_t description_id) {
    silkroad::net::Packet p;
    p.opcode = kOpDeleteDescription;
    PutU32(p.body, description_id);
    return p;
}

// Security.dll FUN_10002d80 -- [u8 group id][u32 description id] (two FUN_10002d80 appends).
silkroad::net::Packet BuildAssignDescription(uint8_t group_id, uint32_t description_id) {
    silkroad::net::Packet p;
    p.opcode = kOpAssignDescription;
    PutU8(p.body, group_id);
    PutU32(p.body, description_id);
    return p;
}

// Security.dll -- [u8 group id][u32 description id] (the two byte-adjacent appends).
silkroad::net::Packet BuildUnassignDescription(uint8_t group_id, uint32_t description_id) {
    silkroad::net::Packet p;
    p.opcode = kOpUnassignDescription;
    PutU8(p.body, group_id);
    PutU32(p.body, description_id);
    return p;
}

// Security.dll -- [u32 description id][u16 len]description (one raw append, then a string append).
silkroad::net::Packet BuildEditDescription(uint32_t description_id, const std::string &description) {
    silkroad::net::Packet p;
    p.opcode = kOpEditDescription;
    PutU32(p.body, description_id);
    if (!PutStr(p.body, description)) return silkroad::net::Packet{};
    return p;
}

// Security.dll FUN_10003a20 -- [u16 len]query (one FUN_10003a20 append).
silkroad::net::Packet BuildQueryUsers(const std::string &query) {
    silkroad::net::Packet p;
    p.opcode = kOpQueryUsers;
    if (!PutStr(p.body, query)) return silkroad::net::Packet{};
    return p;
}

// Security.dll -- the 0x206-byte dialog record, verbatim (site shared with 0x7403).
silkroad::net::Packet BuildAddUser(const std::vector<uint8_t> &record) {
    if (record.size() != kUserRecordSize) return silkroad::net::Packet{};
    silkroad::net::Packet p;
    p.opcode = kOpAddUser;
    p.body = record;
    return p;
}

// Security.dll FUN_10002d80 -- [u32 user id] (one FUN_10002d80 append of the selection's leading int).
silkroad::net::Packet BuildDeleteUser(uint32_t user_id) {
    silkroad::net::Packet p;
    p.opcode = kOpDeleteUser;
    PutU32(p.body, user_id);
    return p;
}

// Security.dll -- the 0x206-byte dialog record, verbatim (dialog mode 1/2 selects inside the record).
silkroad::net::Packet BuildChangeUser(const std::vector<uint8_t> &record) {
    if (record.size() != kUserRecordSize) return silkroad::net::Packet{};
    silkroad::net::Packet p;
    p.opcode = kOpChangeUser;
    p.body = record;
    return p;
}

// ---- answers -----------------------------------------------------------------------------------------------

// Security.dll LAB_10001ae0 -- seven slots, one undecompiled handler (&LAB_10001ae0): the body is opaque.
bool ParseAddDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpAddDescriptionResult, out, why);
}

// Security.dll.
bool ParseDeleteDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpDeleteDescriptionResult, out, why);
}

// Security.dll.
bool ParseAssignDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpAssignDescriptionResult, out, why);
}

// Security.dll.
bool ParseUnassignDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpUnassignDescriptionResult, out, why);
}

// Security.dll.
bool ParseEditDescriptionResult(const silkroad::net::Packet &pkt, RawResult &out, std::string &why) {
    return ParseRaw(pkt, kOpEditDescriptionResult, out, why);
}

// Security.dll -- the handler calls no read helper at all (only list refreshes and the log line).
bool ParseDescriptionRefreshed(const silkroad::net::Packet &pkt, DescriptionRefreshed &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpDescriptionRefreshed, why)) return false;
    out.body_size = pkt.body.size();
    return true;
}

uint32_t UserRecordId(const UserRecord &record) { return ReadU32At(record, kRecordJid); }

std::string UserRecordText(const UserRecord &record, size_t offset, size_t width) {
    if (offset >= kUserRecordSize) return std::string();
    if (width > kUserRecordSize - offset) width = kUserRecordSize - offset;
    return ReadTextAt(record, offset, width);
}

// Security.dll -- result byte, an error byte when it is 2, then flag/record/flag.
bool ParseUserList(const silkroad::net::Packet &pkt, UserListResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, kOpUserList, why)) return false;
    Reader r(pkt.body);
    UserListResult result;
    if (!r.U8(result.result)) {
        why = "truncated: missing the result byte";
        return false;
    }
    if (result.result == kResultFailure && !r.U8(result.error_code)) {
        why = "truncated: missing the error-code byte";
        return false;
    }
    // Read unconditionally, even after a failure.
    uint8_t more = 0;
    if (!r.U8(more)) {
        why = "truncated: missing the list continuation byte";
        return false;
    }
    while (more != 0) {
        UserRecord record;
        if (!r.Record(record)) {
            why = "truncated: incomplete 0x206-byte user record";
            return false;
        }
        result.records.push_back(record);
        if (!r.U8(more)) {
            why = "truncated: missing the record continuation byte";
            return false;
        }
    }
    out = std::move(result);   // bytes after the final zero flag are ignored, as retail returns
    return true;
}

namespace {

// 0xb401 / 0xb402 / 0xb403, one shape: [u8 result], then [u8 error code] when result == 2.
bool ParseAccount(const silkroad::net::Packet &pkt, uint16_t want, AccountResult &out, std::string &why) {
    if (!ExpectOpcode(pkt, want, why)) return false;
    Reader r(pkt.body);
    AccountResult result;
    if (!r.U8(result.result)) {
        why = "truncated: missing the result byte";
        return false;
    }
    if (result.result == kResultFailure && !r.U8(result.error_code)) {
        why = "truncated: missing the error-code byte";
        return false;
    }
    out = result;
    return true;
}

}  // namespace

// Security.dll.
bool ParseAddUserResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why) {
    return ParseAccount(pkt, kOpAddUserResult, out, why);
}

// Security.dll.
bool ParseDeleteUserResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why) {
    return ParseAccount(pkt, kOpDeleteUserResult, out, why);
}

// Security.dll.
bool ParseChangeUserResult(const silkroad::net::Packet &pkt, AccountResult &out, std::string &why) {
    return ParseAccount(pkt, kOpChangeUserResult, out, why);
}

}  // namespace security

}  // namespace silkroad::smc