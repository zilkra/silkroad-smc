#pragma once
// ModulePatch.dll (the SMC console's module patch uploader): wire codec.
//
// Evidence: docs/plugins/ModulePatch.md and the cited lines of
// Every builder produces exactly the retail bytes. The answer parsers refuse a wrong opcode, a body shorter
// than the layout, a string with no NUL before its record ends, or bytes the layout leaves unused. The one
// exception is the 0x3101 progress parser, which ignores unknown flag bits and trailing bytes the way retail
// does (:5482-5521). Little-endian throughout.
//
// The plugin talks to the GlobalManager directly (its ISMNet, DAT_1009ff10 -> vtable +0x10 send,
// ModulePatch.dll), NOT through the 0x7203 shard relay: the GM answers 0x7003 and 0x7104 itself
// and the 0x6004 file pull reaches the console as a plain push.
//
//   send 0x7003  (empty)                          FUN_10001cc0 :3647-3648, also :5586-5587
//   send 0x7104  [u8 first byte][u8 second byte]  FUN_10002fc0 :4142-4158 (CAPTURE_GATED meaning)
//   send 0xa004  [u8 status]                      0 = FUN_10005800 failure paths (:5745-5749),
//                                                 1 = FUN_10006bd0 (:6582-6585)
//   recv 0xb003  module version list              FUN_10002830 :3850-3891
//   recv 0xb104  prepare patch result             FUN_100031c0 :4187-4415
//   recv 0x3101  relay / DB progress push         FUN_10005230 :5482-5521
//   recv 0x3102  terminal patch result push       FUN_10005350 :5529-5618
//   recv 0x6004  server asks for one patch file   FUN_10005800 :5661-5749, body = two u32
//   recv 0x1004  console framework message        FUN_100055d0 :5630-5654, two u32, both discarded
//
//   send 0x7100  patch upload manifest (massive)  FUN_10004580 :4999 (opcode set by FUN_1001e560, a `mov word
//                                                 [eax+0x1e], 0x7100` at image 0x1001e560), sent by FUN_1001e3e0
//   recv 0xb100  patch upload ack                 handler image 0x10005550: [u8 result], 1 logs "start upload patch data"
//
// NOT modelled (recorded, not hidden): 0x1005/0x1006 (:3164-3165) are entries of the handler table whose bodies
// the export never decompiled, so no parser is written for them -- a guessed layout would be worse than an
// unhandled frame.
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "silkroad/net/packet.h"

namespace smc {
namespace module_patch {

// Opcodes (the handler table at ModulePatch.dll indexes by `opcode = slot - 0x1a6`).
constexpr uint16_t kOpModuleVersionListRequest = 0x7003;   // send, empty
constexpr uint16_t kOpPreparePatchRequest     = 0x7104;    // send, [u8][u8]
constexpr uint16_t kOpPatchFileAck            = 0xa004;    // send, [u8]
constexpr uint16_t kOpModuleVersionList       = 0xb003;    // recv
constexpr uint16_t kOpPatchUpload             = 0x7100;    // send, massive: [record 0x14c][u16 n][n * record 0x226]
constexpr uint16_t kOpPatchUploadAck          = 0xb100;    // recv, [u8 result]
constexpr uint16_t kOpPreparePatchResult      = 0xb104;    // recv
constexpr uint16_t kOpPatchProgress           = 0x3101;    // recv push
constexpr uint16_t kOpPatchResult             = 0x3102;    // recv push (terminal)
constexpr uint16_t kOpPatchFileRequest        = 0x6004;    // recv, server -> console
constexpr uint16_t kOpFramework1004           = 0x1004;    // recv, two u32 (discarded by retail)
constexpr uint16_t kOpFileData                = 0x1001;    // send, one chunk of a served file (see below)

// Record sizes the export fixes with explicit FUN_1001e260 reads (:3879, :4276, :4282).
constexpr size_t kModuleVersionRecordSize = 0x14c;   // 332 bytes
constexpr size_t kPatchFileRecordSize     = 0x226;   // 550 bytes

// One 0x1001 body: the console's framework file transfer moves at most 4090 bytes per frame
//
constexpr size_t kPatchFileChunkSize = 4090;

// 0xb003 result byte: 2 = "cannot retrieve module version data" (:3865-3866); any other value succeeds.
constexpr uint8_t kModuleVersionListError = 2;
// 0xb104 result byte: 2 = failure, followed by one error code (:4404-4414).
constexpr uint8_t kPreparePatchFailure = 2;
// 0x3102 status byte: 1 = "patch upload is successfully completed" (:5555-5556).
constexpr uint8_t kPatchStatusSuccess = 1;
// 0xa004 status byte (one byte, HIGH width). 0 is sent only on the FUN_10005800 failure paths (:5745-5749);
// 1 is sent from FUN_10006bd0 (:6582-6585). FUN_10005800 sends no 0xa004 when its stream succeeds (the
// `goto LAB_10005964` at :5743 skips the send). The export never compares the two values, so which one
// means "missing" and which "bad offset" is not resolved. The CLI acks a served file with 1 (CAPTURE_GATED).
constexpr uint8_t kFileAckServed   = 1;   // FUN_10006bd0 value (:6582); see CAPTURE_GATED note above
constexpr uint8_t kFileAckAbnormal = 0;   // FUN_10005800 failure value (:5747)

using ModuleVersionRecordRaw = std::array<uint8_t, kModuleVersionRecordSize>;

// ---- requests ------------------------------------------------------------------------------------------------

// 0x7003, empty body (nothing is appended between alloc and send).
silkroad::net::Packet BuildModuleVersionListRequest();
// 0x7104, two single-byte stores: ModulePatch.dll (first wire byte, from uStack_4) and
// :4153-4155 (second wire byte, from param_1). Both are one-byte writes; the 0x40ec4 store at :4140 is the
// byte the 0xb104 handler compares with record +6 (:4239) and is not proven to be the first wire byte.
// CAPTURE_GATED: meaning from :3984 (call site) / :4239 (0xb104 compares record +6 with +0x40ec4), not a capture
// (first byte: module key, second byte: menu choice)
silkroad::net::Packet BuildPreparePatchRequest(uint8_t first_byte_module_key, uint8_t second_byte_menu_choice);
// 0xa004, one status byte (written by FUN_1000fa30 over a 1-byte local, :5747-5749, :6582-6585).
silkroad::net::Packet BuildPatchFileAck(uint8_t status);

// 0x7100: the manifest the console sends when the operator starts an upload, as a 0x600d massive message (the sender
// FUN_1001e3e0 announces [01][u16 chunks][u16 0x7100], then data frames). Body, in the order FUN_10004580 appends it
// (:4999 and the 0x14c / 2 / 0x226 appends of FUN_1001e1c0):
//   [record 0x14c]  a copy of the module's current version record with the u32 at +7 raised by one and the 0x40 bytes
//                   at +0xb replaced by the patch description (NUL terminated; strcpy_s limit 0x40, byte +0x4b = 0)
//   [u16 n]         the number of file records
//   n * [record 0x226]  +0x000 u32 file id (0,1,2,...), +0x004 u32 the new version, +0x008..+0x00a the record bytes
//                   +4,+5,+6 of the version record (the last is the module id), +0x00b file name, +0x10b directory
//                   ("." for none), +0x20b u32 compressed size, +0x225 u8 = 1
// The GlobalManager reads the same three parts (GlobalManager.exe.bn.c sub_445820: 0x14c, 2, 0x226 each). CAPTURE_GATED:
// the meaning of the version record bytes +4/+5 and of the byte at +0x225. A real upload is NOT run by the CLI: it
// would patch the server, so there is no verb for it.
struct PatchUploadFile {
    std::string name;            // +0x00b, at most 0xff bytes
    std::string directory;       // +0x10b, at most 0xff bytes; empty is sent as "."
    uint32_t compressed_size = 0;   // +0x20b
};
// Opcode 0 when the description (> 0x3f bytes), a name or a directory is too long, or there are over 0xffff files.
silkroad::net::Packet BuildPatchUpload(const ModuleVersionRecordRaw &current, const std::string &description,
                             const std::vector<PatchUploadFile> &files);

// ---- records -------------------------------------------------------------------------------------------------

// One 0x14c module-version record. Only +0x6 (module id, 1 byte), +0x7 (version, u32) and +0xb (name, a
// NUL-terminated string) are used by the export (:3880, :3883); the rest is opaque and kept in `raw`.
struct ModuleVersionRecord {
    uint8_t module_id = 0;      // +0x006            (:3880)
    uint32_t version = 0;       // +0x007, u32       (:3883 "%s [%d]")
    std::string name;           // +0x00b, C string  (:3883)
    std::array<uint8_t, kModuleVersionRecordSize> raw{};
};

// One 0x226 file record of the 0xb104 success body. The export uses +0xb (file name) and +0x10b
// (directory) to build "<dest>\patch_upload_temp\<dir>\<name>" (:5725-5739) and treats +0x10b == "." as
// "no sub-directory"; the rest is opaque. file_id sits at +0x000 in the same 0x226 record the DownloadServer
// queues from its own 0x6305 request and later pulls with 0x6004: the
// GM sends _ModuleVersionFile rows straight through, so the two records are the same struct.
// CAPTURE_GATED: +0x000/+0x00b/+0x10b are not read by THIS export; they follow the DownloadServer record.
struct PatchFileRecord {
    uint32_t file_id = 0;       // +0x000, u32
    std::string name;           // +0x00b, C string, runs to the end of the record
    std::string directory;      // +0x10b, C string, runs to the end of the record, "." = the temp root
    std::array<uint8_t, kPatchFileRecordSize> raw{};
};

// Decode one record from `len` bytes (at least the record size). A string that has no NUL before the record
// ends fails (retail would read past the record with %s; this parser refuses instead).
bool DecodeModuleVersionRecord(const uint8_t *data, size_t len, ModuleVersionRecord &out, std::string &why);
bool DecodePatchFileRecord(const uint8_t *data, size_t len, PatchFileRecord &out, std::string &why);

// ---- answers and pushes --------------------------------------------------------------------------------------

// 0xb100: [u8 result]; 1 = "start upload patch data". Other values are consumed without a message. Exactly one byte.
struct PatchUploadAckResult {
    uint8_t result = 0;
    bool started() const { return result == 1; }
};
bool ParsePatchUploadAck(const silkroad::net::Packet &pkt, PatchUploadAckResult &out, std::string &why);

// 0xb003: [u8 result] then, unless result == 2, [u8 more] and (record[0x14c], u8 more)* (:3864-3891).
struct ModuleVersionListResult {
    uint8_t result = 0;
    std::vector<ModuleVersionRecord> modules;
    bool error() const { return result == kModuleVersionListError; }
};
bool ParseModuleVersionList(const silkroad::net::Packet &pkt, ModuleVersionListResult &out, std::string &why);

// 0xb104: [u8 result]; if result == 2 [u8 error code] and nothing else; otherwise the 0x14c version list
// (flag + records, :4268-4278) and then the 0x226 file list (flag + records, :4279-4339).
struct PreparePatchResult {
    uint8_t result = 0;
    uint8_t error_code = 0;      // meaningful when result == kPreparePatchFailure
    std::vector<ModuleVersionRecord> versions;
    std::vector<PatchFileRecord> files;
    bool failed() const { return result == kPreparePatchFailure; }
};
bool ParsePreparePatchResult(const silkroad::net::Packet &pkt, PreparePatchResult &out, std::string &why);

// 0x3101: [u8 flags]; bit0 -> [u8 phase] and, when phase == 2, two values read with FUN_1000dba0 (a u16
// each: it reads an `undefined2` and advances the cursor by 2, ModulePatch.dll); bit1 ->
// [u8 phase] and, when phase == 2, one value read with FUN_1000db50 (a u8: :11237-11252). Other flag bits
// and any trailing bytes are ignored, as retail's handler ignores them (:5482-5521); truncation of a field
// the parser reads still fails.
struct PatchProgressResult {
    uint8_t flags = 0;
    uint8_t relay_phase = 0;     // bit0 payload; 1 = "start relay patch data to DownloadServer" (:5503)
    uint16_t relay_done = 0;     // phase 2, first "%d" of "relay patch data status : %d - %d"
    uint16_t relay_total = 0;    // phase 2, second "%d"
    uint8_t db_phase = 0;        // bit1 payload; 1 = "start recording patch data to db" (:5514)
    uint8_t db_percent = 0;      // phase 2, "recording patch data status : %d%%" (:5519)
};
bool ParsePatchProgress(const silkroad::net::Packet &pkt, PatchProgressResult &out, std::string &why);

// 0x3102: [u8 status]; status != 1 -> [u8 reason] (:5544-5618, reason read by FUN_1000db50 = one byte).
struct PatchResultPush {
    uint8_t status = 0;
    uint8_t reason = 0;          // meaningful when status != kPatchStatusSuccess
    bool success() const { return status == kPatchStatusSuccess; }
};
bool ParsePatchResult(const silkroad::net::Packet &pkt, PatchResultPush &out, std::string &why);

// 0x6004: [u32 file id][u32 offset/part], exactly 8 bytes (:5686-5700). The second value is passed to the
// file writer (:5741-5742) and is read as a byte offset by the framework's client-side server
// (the server-side reader ignores it); the CLI treats it as the start offset.
// CAPTURE_GATED: offset vs part index -- the export does not distinguish them.
struct PatchFileRequestResult {
    uint32_t file_id = 0;
    uint32_t offset = 0;
};
bool ParsePatchFileRequest(const silkroad::net::Packet &pkt, PatchFileRequestResult &out, std::string &why);

// 0x1004: [u32 a][u32 b], both read and discarded by the handler (:5640-5650). CAPTURE_GATED: meaning.
struct Framework1004Result {
    uint32_t a = 0;
    uint32_t b = 0;
};
bool ParseFramework1004(const silkroad::net::Packet &pkt, Framework1004Result &out, std::string &why);

// Human text for the result bytes the export enumerates.
const char *PrepareErrorText(uint8_t error_code);   // 1 another user patch, 2 front server fail, 3 DB error
const char *PatchReasonText(uint8_t reason);        // 1 relay offline, 2 transfer failed, 3 operating, 4 DB

} // namespace module_patch

} // namespace smc
