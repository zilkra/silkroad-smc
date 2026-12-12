// ModulePatch.dll codec. Layout and evidence: docs/plugins/ModulePatch.md
#include "silkroad/smc/plugins/module_patch.h"

#include <chrono>
#include <cstdio>
#include <fstream>
#include <utility>

namespace silkroad::smc {

namespace module_patch {

namespace {

constexpr size_t kVersionModuleIdOffset = 0x06;   //   one byte
constexpr size_t kVersionValueOffset    = 0x07;   //   u32
constexpr size_t kVersionNameOffset     = 0x0b;   //   C string
constexpr size_t kFileIdOffset          = 0x000;  // CAPTURE_GATED, see the header
constexpr size_t kFileNameOffset        = 0x00b;  // (and), C string
constexpr size_t kFilePathOffset        = 0x10b;  // (and), C string

uint16_t ReadU16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t ReadU32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

// A C string inside a fixed-width record field. False when no NUL appears inside the field: retail prints it
// with %s and would run into the next field, the parser refuses instead.
bool FixedCString(const uint8_t *field, size_t width, std::string &out) {
    size_t n = 0;
    while (n < width && field[n] != 0) ++n;
    if (n == width) return false;
    out.assign(reinterpret_cast<const char *>(field), n);
    return true;
}

// [u8 more] then (record, u8 more)* -- the shape retail reads for both 0xb003 lists and both
// 0xb104 lists.
template <typename Record, size_t Size, typename Decode>
bool ReadRecordList(const std::vector<uint8_t> &body, size_t &pos, std::vector<Record> &out, Decode decode,
                    std::string &why) {
    if (pos >= body.size()) {
        why = "truncated: missing the list continuation flag";
        return false;
    }
    uint8_t more = body[pos++];
    while (more != 0) {
        if (pos + Size > body.size()) {
            why = "truncated record";
            return false;
        }
        Record record;
        if (!decode(body.data() + pos, Size, record, why)) return false;
        out.push_back(std::move(record));
        pos += Size;
        if (pos >= body.size()) {
            why = "truncated: missing the record continuation flag";
            return false;
        }
        more = body[pos++];
    }
    return true;
}

} // namespace

silkroad::net::Packet BuildModuleVersionListRequest() {
    // ModulePatch.dll (and): alloc 0x7003, send -- nothing is appended.
    silkroad::net::Packet packet;
    packet.opcode = kOpModuleVersionListRequest;
    return packet;
}

silkroad::net::Packet BuildPreparePatchRequest(uint8_t first_byte_module_key, uint8_t second_byte_menu_choice) {
    // ModulePatch.dll: two one-byte stores, (undefined1)uStack_4 then (undefined1)param_1.
    // CAPTURE_GATED: meaning from (call site) / (0xb104 compares record +6 with +0x40ec4), not a capture.
    silkroad::net::Packet packet;
    packet.opcode = kOpPreparePatchRequest;
    packet.body.push_back(first_byte_module_key);
    packet.body.push_back(second_byte_menu_choice);
    return packet;
}

silkroad::net::Packet BuildPatchUpload(const ModuleVersionRecordRaw &current, const std::string &description,
                             const std::vector<PatchUploadFile> &files) {
    constexpr size_t kDescriptionField = 0x40;   // strcpy_s(.., 0x40, ..) at ModulePatch.dll region
    if (description.size() >= kDescriptionField || files.size() > 0xffff) return silkroad::net::Packet{};
    ModuleVersionRecordRaw record = current;
    const uint32_t version = ReadU32(&record[kVersionValueOffset]) + 1;
    for (int i = 0; i < 4; ++i) record[kVersionValueOffset + i] = static_cast<uint8_t>(version >> (8 * i));
    for (size_t i = 0; i < kDescriptionField; ++i) {
        record[kVersionNameOffset + i] = i < description.size() ? static_cast<uint8_t>(description[i]) : 0;
    }
    silkroad::net::Packet packet;
    packet.opcode = kOpPatchUpload;
    packet.body.assign(record.begin(), record.end());
    packet.body.push_back(static_cast<uint8_t>(files.size()));
    packet.body.push_back(static_cast<uint8_t>(files.size() >> 8));
    uint32_t id = 0;
    for (const PatchUploadFile &f : files) {
        const std::string dir = f.directory.empty() ? "." : f.directory;
        if (f.name.size() >= 0x100 || dir.size() >= 0x100) return silkroad::net::Packet{};
        std::array<uint8_t, kPatchFileRecordSize> r{};
        auto put32 = [&](size_t at, uint32_t v) {
            for (int i = 0; i < 4; ++i) r[at + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put32(0x000, id++);
        put32(0x004, version);
        r[0x008] = record[4];
        r[0x009] = record[5];
        r[0x00a] = record[6];
        for (size_t i = 0; i < f.name.size(); ++i) r[kFileNameOffset + i] = static_cast<uint8_t>(f.name[i]);
        for (size_t i = 0; i < dir.size(); ++i) r[kFilePathOffset + i] = static_cast<uint8_t>(dir[i]);
        put32(0x20b, f.compressed_size);
        r[0x225] = 1;
        packet.body.insert(packet.body.end(), r.begin(), r.end());
    }
    return packet;
}

bool ParsePatchUploadAck(const silkroad::net::Packet &pkt, PatchUploadAckResult &out, std::string &why) {
    if (pkt.opcode != kOpPatchUploadAck) {
        why = "wrong opcode";
        return false;
    }
    if (pkt.body.size() != 1) {
        why = "the body is not exactly one byte";
        return false;
    }
    out.result = pkt.body[0];
    return true;
}

silkroad::net::Packet BuildPatchFileAck(uint8_t status) {
    // ModulePatch.dll FUN_10005800 (status 0, FUN_10005800 failure paths) and (status 1, FUN_10006bd0),
    // both FUN_1000fa30 over one byte.
    silkroad::net::Packet packet;
    packet.opcode = kOpPatchFileAck;
    packet.body.push_back(status);
    return packet;
}

bool DecodeModuleVersionRecord(const uint8_t *data, size_t len, ModuleVersionRecord &out, std::string &why) {
    out = ModuleVersionRecord();
    if (data == nullptr || len < kModuleVersionRecordSize) {
        why = "truncated module version record";
        return false;
    }
    std::copy(data, data + kModuleVersionRecordSize, out.raw.begin());
    out.module_id = data[kVersionModuleIdOffset];
    out.version = ReadU32(data + kVersionValueOffset);
    // CAPTURE_GATED: the export fixes only +0x6/+0x7/+0xb of the 0x14c record; the name runs to the record end.
    if (!FixedCString(data + kVersionNameOffset, kModuleVersionRecordSize - kVersionNameOffset, out.name)) {
        why = "module version record name is not NUL-terminated before the record ends";
        return false;
    }
    return true;
}

bool DecodePatchFileRecord(const uint8_t *data, size_t len, PatchFileRecord &out, std::string &why) {
    out = PatchFileRecord();
    if (data == nullptr || len < kPatchFileRecordSize) {
        why = "truncated patch file record";
        return false;
    }
    std::copy(data, data + kPatchFileRecordSize, out.raw.begin());
    out.file_id = ReadU32(data + kFileIdOffset);           // CAPTURE_GATED: matches the DownloadServer record
    // The export builds "<dest>\patch_upload_temp[\<dir>]\<name>" from +0x10b and +0xb and
    // compares +0x10b with "."; both are C strings. Each one is bounded by the end of the 0x226 record
    // (the export fixes no field width). The record layout is CAPTURE_GATED, see the header.
    if (!FixedCString(data + kFileNameOffset, kPatchFileRecordSize - kFileNameOffset, out.name)) {
        why = "patch file record name is not NUL-terminated before the record ends";
        return false;
    }
    if (!FixedCString(data + kFilePathOffset, kPatchFileRecordSize - kFilePathOffset, out.directory)) {
        why = "patch file record directory is not NUL-terminated before the record ends";
        return false;
    }
    return true;
}

bool ParseModuleVersionList(const silkroad::net::Packet &pkt, ModuleVersionListResult &out, std::string &why) {
    out = ModuleVersionListResult();
    why.clear();
    if (pkt.opcode != kOpModuleVersionList) {
        why = "not a 0xb003 message";
        return false;
    }
    const std::vector<uint8_t> &body = pkt.body;
    if (body.empty()) {
        why = "empty body";
        return false;
    }
    size_t pos = 0;
    out.result = body[pos++];
    if (out.result == kModuleVersionListError) {
        if (pos != body.size()) {
            why = "trailing bytes after the error result";
            return false;
        }
        return true;
    }
    if (!ReadRecordList<ModuleVersionRecord, kModuleVersionRecordSize>(body, pos, out.modules,
                                                                       DecodeModuleVersionRecord, why))
        return false;
    if (pos != body.size()) {
        why = "trailing bytes after the last continuation flag";
        return false;
    }
    return true;
}

bool ParsePreparePatchResult(const silkroad::net::Packet &pkt, PreparePatchResult &out, std::string &why) {
    out = PreparePatchResult();
    why.clear();
    if (pkt.opcode != kOpPreparePatchResult) {
        why = "not a 0xb104 message";
        return false;
    }
    const std::vector<uint8_t> &body = pkt.body;
    if (body.empty()) {
        why = "empty body";
        return false;
    }
    size_t pos = 0;
    out.result = body[pos++];
    if (out.result == kPreparePatchFailure) {
        if (pos >= body.size()) {
            why = "truncated: missing the prepare error code";
            return false;
        }
        out.error_code = body[pos++];
        if (pos != body.size()) {
            why = "trailing bytes after the error code";
            return false;
        }
        return true;
    }
    if (!ReadRecordList<ModuleVersionRecord, kModuleVersionRecordSize>(
            body, pos, out.versions, DecodeModuleVersionRecord, why))
        return false;
    if (!ReadRecordList<PatchFileRecord, kPatchFileRecordSize>(body, pos, out.files, DecodePatchFileRecord, why))
        return false;
    if (pos != body.size()) {
        why = "trailing bytes after the last continuation flag";
        return false;
    }
    return true;
}

bool ParsePatchProgress(const silkroad::net::Packet &pkt, PatchProgressResult &out, std::string &why) {
    out = PatchProgressResult();
    why.clear();
    if (pkt.opcode != kOpPatchProgress) {
        why = "not a 0x3101 message";
        return false;
    }
    const std::vector<uint8_t> &body = pkt.body;
    if (body.empty()) {
        why = "empty body";
        return false;
    }
    size_t pos = 0;
    out.flags = body[pos++];                              // one byte
    // Flag bits other than 1 and 2 carry no payload in retail (are the only tests), so they are
    // ignored; trailing bytes after the fields read here are ignored too.
    if ((out.flags & 1) != 0) {
        if (pos >= body.size()) {
            why = "truncated: missing the relay phase";
            return false;
        }
        out.relay_phase = body[pos++];
        if (out.relay_phase == 2) {
            if (pos + 4 > body.size()) {
                why = "truncated: missing the relay status values";
                return false;
            }
            out.relay_done = ReadU16(body.data() + pos);  // FUN_1000dba0 reads a u16
            out.relay_total = ReadU16(body.data() + pos + 2);
            pos += 4;
        }
    }
    if ((out.flags & 2) != 0) {
        if (pos >= body.size()) {
            why = "truncated: missing the db phase";
            return false;
        }
        out.db_phase = body[pos++];
        if (out.db_phase == 2) {
            if (pos >= body.size()) {
                why = "truncated: missing the db percent";
                return false;
            }
            out.db_percent = body[pos++];                 // FUN_1000db50 reads one byte
        }
    }
    return true;
}

bool ParsePatchResult(const silkroad::net::Packet &pkt, PatchResultPush &out, std::string &why) {
    out = PatchResultPush();
    why.clear();
    if (pkt.opcode != kOpPatchResult) {
        why = "not a 0x3102 message";
        return false;
    }
    const std::vector<uint8_t> &body = pkt.body;
    if (body.empty()) {
        why = "empty body";
        return false;
    }
    size_t pos = 0;
    out.status = body[pos++];                             // one byte
    if (out.status != kPatchStatusSuccess) {              // FUN_1000db50 = one byte
        if (pos >= body.size()) {
            why = "truncated: missing the failure reason";
            return false;
        }
        out.reason = body[pos++];
    }
    if (pos != body.size()) {
        why = "trailing bytes after the result";
        return false;
    }
    return true;
}

bool ParsePatchFileRequest(const silkroad::net::Packet &pkt, PatchFileRequestResult &out, std::string &why) {
    out = PatchFileRequestResult();
    why.clear();
    if (pkt.opcode != kOpPatchFileRequest) {
        why = "not a 0x6004 message";
        return false;
    }
    if (pkt.body.size() != 8) {                           // two u32 reads
        why = "body is not 8 bytes";
        return false;
    }
    out.file_id = ReadU32(pkt.body.data());
    out.offset = ReadU32(pkt.body.data() + 4);
    return true;
}

bool ParseFramework1004(const silkroad::net::Packet &pkt, Framework1004Result &out, std::string &why) {
    out = Framework1004Result();
    why.clear();
    if (pkt.opcode != kOpFramework1004) {
        why = "not a 0x1004 message";
        return false;
    }
    if (pkt.body.size() != 8) {                           // two u32 cursor advances
        why = "body is not 8 bytes";
        return false;
    }
    out.a = ReadU32(pkt.body.data());
    out.b = ReadU32(pkt.body.data() + 4);
    return true;
}

const char *PrepareErrorText(uint8_t error_code) {
    switch (error_code) {
    case 1: return "another user patch in progress";
    case 2: return "front server prepare patch fail";
    case 3: return "DB error";
    default: return "";
    }
}

const char *PatchReasonText(uint8_t reason) {
    switch (reason) {
    case 1: return "relay server offline";
    case 2: return "fail to transfer patch data to relay server";
    case 3: return "service operating";
    case 4: return "recording db failed";
    default: return "";
    }
}

} // namespace module_patch

} // namespace silkroad::smc