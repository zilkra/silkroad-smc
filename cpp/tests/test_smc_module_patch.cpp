// ModulePatch.dll codec + verbs (an implementation). Golden bytes come from the inventory
// (docs/plugins/ModulePatch.md); the verb tests drive RunCli through the SessionOpener seam over a
// transport that scripts the GlobalManager's answers, the same style as test_smc_cli.cpp.
#include "check.h"
#include "cli.h"
#include "silkroad/smc/plugins/module_patch.h"
#include "plugins/module_patch_verbs.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace mp = silkroad::smc::module_patch;

#define CHECK(c) check::is_true((c), "smc_module_patch: " #c)
void EqImpl(const std::string &a, const std::string &b, const char *w) { check::eq(a, b, w); }
void EqImpl(long a, long b, const char *w) { check::eq(std::to_string(a), std::to_string(b), w); }
#define CHECK_EQ(a, b) EqImpl((a), (b), "smc_module_patch: " #a)

std::vector<uint8_t> Bytes(std::initializer_list<uint8_t> bytes) { return std::vector<uint8_t>(bytes); }

std::string Hex(const std::vector<uint8_t> &bytes) {
    static const char *digits = "0123456789abcdef";
    std::string out;
    for (const uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0f]);
    }
    return out;
}

void ExpectPacket(const silkroad::net::Packet &packet, uint16_t opcode, const std::vector<uint8_t> &body,
                  const char *what) {
    check::eq_u(packet.opcode, opcode, what);
    check::eq(Hex(packet.body), Hex(body), what);
}

void Append(std::vector<uint8_t> &out, const std::vector<uint8_t> &bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}

// One 0x14c record: +6 module id, +7 u32 version, +0xb name (the export's offsets).
std::vector<uint8_t> VersionRecord(uint8_t module_id, uint32_t version, const std::string &name) {
    std::vector<uint8_t> record(mp::kModuleVersionRecordSize, 0);
    record[6] = module_id;
    record[7] = static_cast<uint8_t>(version);
    record[8] = static_cast<uint8_t>(version >> 8);
    record[9] = static_cast<uint8_t>(version >> 16);
    record[10] = static_cast<uint8_t>(version >> 24);
    std::copy(name.begin(), name.end(), record.begin() + 0x0b);
    return record;
}

// One 0x226 record: +0 file id, +0xb name, +0x10b directory.
std::vector<uint8_t> FileRecord(uint32_t file_id, const std::string &name, const std::string &directory) {
    std::vector<uint8_t> record(mp::kPatchFileRecordSize, 0);
    record[0] = static_cast<uint8_t>(file_id);
    record[1] = static_cast<uint8_t>(file_id >> 8);
    record[2] = static_cast<uint8_t>(file_id >> 16);
    record[3] = static_cast<uint8_t>(file_id >> 24);
    std::copy(name.begin(), name.end(), record.begin() + 0x0b);
    std::copy(directory.begin(), directory.end(), record.begin() + 0x10b);
    return record;
}

// ---- golden bytes -------------------------------------------------------------------------------------------

void test_smc_module_patch_build_versions_request() {
    const silkroad::net::Packet packet = mp::BuildModuleVersionListRequest();
    ExpectPacket(packet, 0x7003, {}, "0x7003 has an empty body");
}

void test_smc_module_patch_build_prepare_patch() {
    ExpectPacket(mp::BuildPreparePatchRequest(0x16, 0x09), 0x7104, Bytes({0x16, 0x09}),
                 "0x7104 is [first byte][second byte] (CAPTURE_GATED meanings)");
    ExpectPacket(mp::BuildPreparePatchRequest(0xff, 0x00), 0x7104, Bytes({0xff, 0x00}),
                 "0x7104 carries the full byte range");
}

void test_smc_module_patch_build_file_ack() {
    ExpectPacket(mp::BuildPatchFileAck(mp::kFileAckServed), 0xa004, Bytes({0x01}), "0xa004 served = 1");
    ExpectPacket(mp::BuildPatchFileAck(mp::kFileAckAbnormal), 0xa004, Bytes({0x00}), "0xa004 abnormal = 0");
}

// ---- 0xb003 --------------------------------------------------------------------------------------------------

void test_smc_module_patch_parse_versions() {
    silkroad::net::Packet packet;
    packet.opcode = 0xb003;
    packet.body = Bytes({0x01, 0x01});
    Append(packet.body, VersionRecord(9, 283, "SR_Client"));
    packet.body.push_back(0x01);
    Append(packet.body, VersionRecord(0x16, 1, "GatewayServer"));
    packet.body.push_back(0x00);

    mp::ModuleVersionListResult out;
    std::string why;
    CHECK(mp::ParseModuleVersionList(packet, out, why));
    CHECK(why.empty());
    CHECK_EQ(static_cast<long>(out.result), 1);
    CHECK_EQ(static_cast<long>(out.modules.size()), 2);
    if (out.modules.size() == 2) {
        CHECK_EQ(static_cast<long>(out.modules[0].module_id), 9);
        CHECK_EQ(static_cast<long>(out.modules[0].version), 283);
        CHECK_EQ(out.modules[0].name, std::string("SR_Client"));
        CHECK_EQ(static_cast<long>(out.modules[1].module_id), 0x16);
        CHECK_EQ(static_cast<long>(out.modules[1].version), 1);
        CHECK_EQ(out.modules[1].name, std::string("GatewayServer"));
        CHECK_EQ(static_cast<long>(out.modules[0].raw[6]), 9);
        CHECK_EQ(static_cast<long>(out.modules[0].raw.size()), 332);
    }

    // result 2 = "cannot retrieve module version data", one byte only.
    silkroad::net::Packet refused;
    refused.opcode = 0xb003;
    refused.body = Bytes({0x02});
    CHECK(mp::ParseModuleVersionList(refused, out, why));
    CHECK(out.error());
    CHECK(out.modules.empty());
    refused.body.push_back(0x00);   // the layout has nothing after the refusal byte
    CHECK(!mp::ParseModuleVersionList(refused, out, why));

    // an empty list: flag 0 straight after the result byte.
    silkroad::net::Packet empty;
    empty.opcode = 0xb003;
    empty.body = Bytes({0x01, 0x00});
    CHECK(mp::ParseModuleVersionList(empty, out, why));
    CHECK(out.modules.empty());
    CHECK(!out.error());

    // wrong opcode.
    empty.opcode = 0xb104;
    CHECK(!mp::ParseModuleVersionList(empty, out, why));
}

void test_smc_module_patch_parse_versions_truncated() {
    mp::ModuleVersionListResult out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0xb003;
    packet.body = Bytes({0x01});   // no continuation flag
    CHECK(!mp::ParseModuleVersionList(packet, out, why));
    CHECK(!why.empty());

    packet.body = Bytes({0x01, 0x01});   // flag says a record follows, none does
    CHECK(!mp::ParseModuleVersionList(packet, out, why));

    packet.body = Bytes({0x01, 0x01});
    const std::vector<uint8_t> record = VersionRecord(9, 283, "SR_Client");
    packet.body.insert(packet.body.end(), record.begin(), record.begin() + 100);   // short record
    CHECK(!mp::ParseModuleVersionList(packet, out, why));
}

void test_smc_module_patch_parse_versions_bad_name() {
    // A name that runs to the end of its record without a NUL would make retail's %s read past the record;
    // the parser refuses instead.
    std::vector<uint8_t> record = VersionRecord(9, 283, "");
    std::fill(record.begin() + 0x0b, record.end(), 'X');
    silkroad::net::Packet packet;
    packet.opcode = 0xb003;
    packet.body = Bytes({0x01, 0x01});
    Append(packet.body, record);
    packet.body.push_back(0x00);

    mp::ModuleVersionListResult out;
    std::string why;
    CHECK(!mp::ParseModuleVersionList(packet, out, why));
    CHECK(why.find("NUL") != std::string::npos);
}

// ---- 0xb104 --------------------------------------------------------------------------------------------------

void test_smc_module_patch_parse_prepare_ok() {
    silkroad::net::Packet packet;
    packet.opcode = 0xb104;
    packet.body = Bytes({0x01, 0x01});
    Append(packet.body, VersionRecord(9, 283, "SR_Client"));
    packet.body.push_back(0x00);
    packet.body.push_back(0x01);
    Append(packet.body, FileRecord(1234, "patch.zip", "9_22"));
    packet.body.push_back(0x00);

    mp::PreparePatchResult out;
    std::string why;
    CHECK(mp::ParsePreparePatchResult(packet, out, why));
    CHECK(why.empty());
    CHECK(!out.failed());
    CHECK_EQ(static_cast<long>(out.versions.size()), 1);
    CHECK_EQ(static_cast<long>(out.files.size()), 1);
    if (out.files.size() == 1) {
        CHECK_EQ(static_cast<long>(out.files[0].file_id), 1234);
        CHECK_EQ(out.files[0].name, std::string("patch.zip"));
        CHECK_EQ(out.files[0].directory, std::string("9_22"));
    }

    // both lists empty (the plain "prepared, no files" answer).
    silkroad::net::Packet empty;
    empty.opcode = 0xb104;
    empty.body = Bytes({0x01, 0x00, 0x00});
    CHECK(mp::ParsePreparePatchResult(empty, out, why));
    CHECK(out.versions.empty());
    CHECK(out.files.empty());
}

void test_smc_module_patch_parse_prepare_error() {
    mp::PreparePatchResult out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0xb104;
    for (uint8_t code = 1; code <= 3; ++code) {
        packet.body = Bytes({0x02, code});
        CHECK(mp::ParsePreparePatchResult(packet, out, why));
        CHECK(out.failed());
        CHECK_EQ(static_cast<long>(out.error_code), static_cast<long>(code));
        CHECK_EQ(std::string(mp::PrepareErrorText(code)).empty(), false);
    }
    CHECK_EQ(std::string(mp::PrepareErrorText(1)), std::string("another user patch in progress"));
    CHECK_EQ(std::string(mp::PrepareErrorText(2)), std::string("front server prepare patch fail"));
    CHECK_EQ(std::string(mp::PrepareErrorText(3)), std::string("DB error"));
    packet.body = Bytes({0x02, 0x03, 0x00});   // the failure form has exactly two bytes
    CHECK(!mp::ParsePreparePatchResult(packet, out, why));
}

void test_smc_module_patch_parse_prepare_truncated() {
    mp::PreparePatchResult out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0xb104;
    packet.body.clear();
    CHECK(!mp::ParsePreparePatchResult(packet, out, why));
    packet.body = Bytes({0x02});   // failure without the error code
    CHECK(!mp::ParsePreparePatchResult(packet, out, why));
    packet.body = Bytes({0x01, 0x01});
    const std::vector<uint8_t> record = VersionRecord(9, 283, "SR_Client");
    packet.body.insert(packet.body.end(), record.begin(), record.end() - 1);   // 331 of 332 bytes
    CHECK(!mp::ParsePreparePatchResult(packet, out, why));
    // the file list is cut short
    packet.body = Bytes({0x01, 0x00, 0x01});
    const std::vector<uint8_t> file = FileRecord(7, "a.dat", ".");
    packet.body.insert(packet.body.end(), file.begin(), file.begin() + 549);
    CHECK(!mp::ParsePreparePatchResult(packet, out, why));
    // a file record whose directory is not NUL-terminated
    std::vector<uint8_t> unterminated = FileRecord(7, "a.dat", "");
    std::fill(unterminated.begin() + 0x10b, unterminated.end(), 'Y');
    silkroad::net::Packet bad;
    bad.opcode = 0xb104;
    bad.body = Bytes({0x01, 0x00, 0x01});
    Append(bad.body, unterminated);
    bad.body.push_back(0x00);
    CHECK(!mp::ParsePreparePatchResult(bad, out, why));
}

// ---- 0x3101 / 0x3102 -----------------------------------------------------------------------------------------

void test_smc_module_patch_parse_progress() {
    mp::PatchProgressResult out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0x3101;

    packet.body = Bytes({0x01, 0x01});   // relay phase 1 = "start relay patch data to DownloadServer"
    CHECK(mp::ParsePatchProgress(packet, out, why));
    CHECK_EQ(static_cast<long>(out.flags), 1);
    CHECK_EQ(static_cast<long>(out.relay_phase), 1);

    packet.body = Bytes({0x03, 0x02, 0x10, 0x00, 0x20, 0x00, 0x02, 0x64});
    CHECK(mp::ParsePatchProgress(packet, out, why));
    CHECK_EQ(static_cast<long>(out.relay_phase), 2);
    CHECK_EQ(static_cast<long>(out.relay_done), 0x10);
    CHECK_EQ(static_cast<long>(out.relay_total), 0x20);
    CHECK_EQ(static_cast<long>(out.db_phase), 2);
    CHECK_EQ(static_cast<long>(out.db_percent), 100);

    packet.body = Bytes({0x02, 0x01});   // db phase 1 = "start recording patch data to db"
    CHECK(mp::ParsePatchProgress(packet, out, why));
    CHECK_EQ(static_cast<long>(out.db_phase), 1);

    packet.body = Bytes({0x01, 0x02, 0x10, 0x00});   // phase 2 needs two u16
    CHECK(!mp::ParsePatchProgress(packet, out, why));
    packet.body = Bytes({0x01, 0x01, 0x00});         // trailing byte: retail never reads it, so it is ignored
    CHECK(mp::ParsePatchProgress(packet, out, why));
    CHECK_EQ(static_cast<long>(out.relay_phase), 1);
    packet.body = Bytes({0x04});                     // unknown flag bit: no payload in retail, so ignored
    CHECK(mp::ParsePatchProgress(packet, out, why));
    CHECK_EQ(static_cast<long>(out.flags), 4);
    // bit0 + bit1 payloads, unknown bit 2, then two trailing bytes: all parse, the trailing bytes are ignored.
    packet.body = Bytes({0x07, 0x01, 0x01, 0xAA, 0xBB});
    CHECK(mp::ParsePatchProgress(packet, out, why));
    CHECK_EQ(static_cast<long>(out.relay_phase), 1);
    CHECK_EQ(static_cast<long>(out.db_phase), 1);
    packet.body = Bytes({0x01});                     // missing the phase
    CHECK(!mp::ParsePatchProgress(packet, out, why));
}

void test_smc_module_patch_parse_result() {
    mp::PatchResultPush out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0x3102;

    packet.body = Bytes({0x01});
    CHECK(mp::ParsePatchResult(packet, out, why));
    CHECK(out.success());
    CHECK_EQ(static_cast<long>(out.status), 1);

    packet.body = Bytes({0x02, 0x03});
    CHECK(mp::ParsePatchResult(packet, out, why));
    CHECK(!out.success());
    CHECK_EQ(static_cast<long>(out.reason), 3);
    CHECK_EQ(std::string(mp::PatchReasonText(3)), std::string("service operating"));

    packet.body = Bytes({0x02});         // a failure without its reason
    CHECK(!mp::ParsePatchResult(packet, out, why));
    packet.body = Bytes({0x01, 0x00});   // success carries no reason byte
    CHECK(!mp::ParsePatchResult(packet, out, why));
    packet.opcode = 0x3101;
    packet.body = Bytes({0x01});
    CHECK(!mp::ParsePatchResult(packet, out, why));
}

// ---- 0x6004 / 0x1004 -----------------------------------------------------------------------------------------

void test_smc_module_patch_parse_file_request() {
    mp::PatchFileRequestResult out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0x6004;
    packet.body = Bytes({0xd2, 0x04, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00});
    CHECK(mp::ParsePatchFileRequest(packet, out, why));
    CHECK_EQ(static_cast<long>(out.file_id), 1234);
    CHECK_EQ(static_cast<long>(out.offset), 16);
    packet.body.pop_back();
    CHECK(!mp::ParsePatchFileRequest(packet, out, why));
    packet.body = Bytes({0, 0, 0, 0, 0, 0, 0, 0, 0});
    CHECK(!mp::ParsePatchFileRequest(packet, out, why));
}

void test_smc_module_patch_parse_framework_1004() {
    mp::Framework1004Result out;
    std::string why;
    silkroad::net::Packet packet;
    packet.opcode = 0x1004;
    packet.body = Bytes({0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00});
    CHECK(mp::ParseFramework1004(packet, out, why));
    CHECK_EQ(static_cast<long>(out.a), 1);
    CHECK_EQ(static_cast<long>(out.b), 2);
    packet.body.pop_back();
    CHECK(!mp::ParseFramework1004(packet, out, why));
}

// ---- verbs ---------------------------------------------------------------------------------------------------

struct ScriptedTransport : silkroad::net::ByteTransport {
    std::deque<uint8_t> rx;
    std::vector<uint8_t> sent;

    bool SendAll(const uint8_t *data, int len) override {
        sent.insert(sent.end(), data, data + len);
        return true;
    }
    bool RecvAll(uint8_t *data, int len) override {
        if (rx.size() < static_cast<size_t>(len)) return false;
        for (int i = 0; i < len; ++i) {
            data[i] = rx.front();
            rx.pop_front();
        }
        return true;
    }
    bool WaitReadable(int) override { return !rx.empty(); }
    void Close() override {}

    void Feed(const silkroad::net::Packet &packet) {
        const std::vector<uint8_t> frame = packet.Frame(nullptr, false);
        rx.insert(rx.end(), frame.begin(), frame.end());
    }
    void Reset() {
        rx.clear();
        sent.clear();
    }
};

ScriptedTransport g_transport;

void InstallOpener() {
    silkroad::smc::SetSessionOpener([](const std::string &, unsigned, const std::string &, const std::string &,
                             std::ostream &, const std::function<int(silkroad::smc::Link &)> &body) {
        silkroad::smc::Link::Options options;
        options.security_handshake = false;
        silkroad::smc::Link link(g_transport, options);
        return body(link);
    });
}

void SetEnv(const char *key, const char *value) {
#ifdef _WIN32
    _putenv_s(key, value);
#else
    if (*value) setenv(key, value, 1); else unsetenv(key);
#endif
}

int Run(const std::vector<std::string> &words, std::string &text) {
    std::vector<std::string> store = words;
    store.insert(store.begin(), "smc");
    std::vector<char *> argv;
    for (std::string &word : store) argv.push_back(word.data());
    std::ostringstream out;
    const int rc = silkroad::smc::RunCli(static_cast<int>(argv.size()), argv.data(), out);
    text = out.str();
    return rc;
}

const std::vector<std::string> kConn = {"--gm", "127.0.0.1:15779", "--user", "op",
                                        "--pass-env", "SMC_PATCH_TEST_PASS"};

std::vector<std::string> Cmd(std::vector<std::string> rest) {
    std::vector<std::string> words = kConn;
    words.insert(words.end(), rest.begin(), rest.end());
    return words;
}

// The frames a verb wrote, in order (Link sends one complete plain frame per Send).
std::vector<silkroad::net::Packet> Frames(const std::vector<uint8_t> &bytes) {
    std::vector<silkroad::net::Packet> frames;
    size_t pos = 0;
    while (pos + 2 <= bytes.size()) {
        const size_t length = static_cast<size_t>(bytes[pos] | (bytes[pos + 1] << 8)) & 0x7fffu;
        const size_t total = 2 + 4 + length;
        if (pos + total > bytes.size()) break;
        frames.push_back(silkroad::net::Packet::Parse(
            std::vector<uint8_t>(bytes.begin() + static_cast<std::ptrdiff_t>(pos),
                                 bytes.begin() + static_cast<std::ptrdiff_t>(pos + total))));
        pos += total;
    }
    return frames;
}

std::string TempPath(const char *name) {
    std::string dir;
    if (const char *temp = std::getenv("TEMP")) dir = temp;
    else dir = ".";
    return dir + "\\smc_module_patch_test_" + name + ".bin";
}

void test_smc_module_patch_verbs_versions() {
    silkroad::smc::RegisterModulePatchVerbs();
    InstallOpener();
    SetEnv("SMC_PATCH_TEST_PASS", "pw");

    silkroad::net::Packet answer;
    answer.opcode = 0xb003;
    answer.body = Bytes({0x01, 0x01});
    Append(answer.body, VersionRecord(9, 283, "SR_Client"));
    answer.body.push_back(0x00);

    g_transport.Reset();
    g_transport.Feed(answer);
    std::string text;
    CHECK_EQ(Run(Cmd({"module-patch", "versions"}), text), 0);
    CHECK(text.find("1 module(s)") != std::string::npos);
    CHECK(text.find("SR_Client") != std::string::npos);
    CHECK(text.find("283") != std::string::npos);
    const std::vector<silkroad::net::Packet> frames = Frames(g_transport.sent);
    CHECK_EQ(static_cast<long>(frames.size()), 1);
    if (frames.size() == 1) ExpectPacket(frames[0], 0x7003, {}, "versions sends an empty 0x7003");

    g_transport.Reset();
    g_transport.Feed(answer);
    CHECK_EQ(Run(Cmd({"module-patch", "versions", "--json"}), text), 0);
    CHECK(text.find("\"modules\":[") != std::string::npos);
    CHECK(text.find("\"module\":9") != std::string::npos);
    CHECK(text.find("\"version\":283") != std::string::npos);
    CHECK(text.find("\"name\":\"SR_Client\"") != std::string::npos);

    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_module_patch_verb_upload_serves_file() {
    silkroad::smc::RegisterModulePatchVerbs();
    InstallOpener();
    SetEnv("SMC_PATCH_TEST_PASS", "pw");

    const std::string path = TempPath("upload");
    std::vector<uint8_t> content(4500);
    for (size_t i = 0; i < content.size(); ++i) content[i] = static_cast<uint8_t>('A' + (i % 26));
    {
        std::ofstream out(path.c_str(), std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char *>(content.data()),
                  static_cast<std::streamsize>(content.size()));
    }

    g_transport.Reset();
    silkroad::net::Packet prepared;
    prepared.opcode = 0xb104;
    prepared.body = Bytes({0x01, 0x00, 0x00});
    silkroad::net::Packet pull;
    pull.opcode = 0x6004;
    pull.body = Bytes({0xd2, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});   // file 1234, offset 0
    silkroad::net::Packet terminal;
    terminal.opcode = 0x3102;
    terminal.body = Bytes({0x01});
    g_transport.Feed(prepared);
    g_transport.Feed(pull);
    g_transport.Feed(terminal);

    std::string text;
    CHECK_EQ(Run(Cmd({"module-patch", "upload", "22", "9", path, "--yes"}), text), 0);
    CHECK(text.find("prepare patch: 0 module version(s), 0 file(s)") != std::string::npos);
    CHECK(text.find("served 4500 byte(s)") != std::string::npos);
    CHECK(text.find("patch upload complete") != std::string::npos);

    const std::vector<silkroad::net::Packet> frames = Frames(g_transport.sent);
    CHECK_EQ(static_cast<long>(frames.size()), 4);   // 0x7104, two 0x1001 chunks, 0xa004
    if (frames.size() == 4) {
        ExpectPacket(frames[0], 0x7104, Bytes({22, 9}), "upload sends 0x7104");
        check::eq_u(frames[1].opcode, 0x1001, "first file-data frame");
        check::eq_u(static_cast<unsigned>(frames[1].body.size()), 4090u, "first chunk is a full frame");
        check::eq_u(frames[2].opcode, 0x1001, "second file-data frame");
        check::eq_u(static_cast<unsigned>(frames[2].body.size()), 410u, "second chunk is the tail");
        ExpectPacket(frames[3], 0xa004, Bytes({0x01}), "upload acks the served file");
        std::vector<uint8_t> served = frames[1].body;
        served.insert(served.end(), frames[2].body.begin(), frames[2].body.end());
        CHECK(served == content);
    }

    // --json reports the same result as one object.
    g_transport.Reset();
    g_transport.Feed(prepared);
    g_transport.Feed(pull);
    g_transport.Feed(terminal);
    CHECK_EQ(Run(Cmd({"module-patch", "upload", "22", "9", path, "--yes", "--json"}), text), 0);
    CHECK(text.find("\"ok\":true") != std::string::npos);
    CHECK(text.find("\"bytes\":4500") != std::string::npos);

    std::remove(path.c_str());
    silkroad::smc::SetSessionOpener(nullptr);
}

void test_smc_module_patch_verb_upload_bad_args() {
    silkroad::smc::RegisterModulePatchVerbs();
    InstallOpener();
    SetEnv("SMC_PATCH_TEST_PASS", "pw");
    g_transport.Reset();
    std::string text;
    // missing arguments
    CHECK_EQ(Run(Cmd({"module-patch", "upload", "--yes"}), text), 2);
    // ids must fit one byte
    CHECK_EQ(Run(Cmd({"module-patch", "upload", "300", "1", "x.bin", "--yes"}), text), 2);
    CHECK_EQ(Run(Cmd({"module-patch", "upload", "1", "-1", "x.bin", "--yes"}), text), 2);
    // the local file must be readable
    CHECK_EQ(Run(Cmd({"module-patch", "upload", "1", "1", "smc_no_such_file.bin", "--yes"}), text), 1);
    // a read verb takes no positional argument
    CHECK_EQ(Run(Cmd({"module-patch", "versions", "extra"}), text), 2);
    CHECK(g_transport.sent.empty());
    CHECK(g_transport.rx.empty());
    silkroad::smc::SetSessionOpener(nullptr);
}

} // namespace

void test_smc_module_patch_build_upload() {
    mp::ModuleVersionRecordRaw cur{};
    cur[4] = 0x11; cur[5] = 0x22; cur[6] = 0x07;
    cur[7] = 0xff; cur[8] = 0x00; cur[9] = 0; cur[10] = 0;
    for (size_t i = 0; i < 0x40; ++i) cur[0x0b + i] = 'x';
    mp::PatchUploadFile f1; f1.name = "a.dll"; f1.directory = ""; f1.compressed_size = 0x01020304;
    mp::PatchUploadFile f2; f2.name = "b.txt"; f2.directory = "sub";
    const silkroad::net::Packet p = mp::BuildPatchUpload(cur, "fix", {f1, f2});
    CHECK_EQ(p.opcode, 0x7100);
    CHECK_EQ(long(p.body.size()), long(0x14c + 2 + 2 * 0x226));
    CHECK_EQ(long(p.body[7]), 0x00);               // 0x00ff + 1 = 0x0100
    CHECK_EQ(long(p.body[8]), 0x01);
    CHECK_EQ(long(p.body[0x0b]), long('f'));
    CHECK_EQ(long(p.body[0x0b + 3]), 0);           // description NUL-padded, old 'x' bytes gone
    CHECK_EQ(long(p.body[0x0b + 0x3f]), 0);
    CHECK_EQ(long(p.body[0x14c]), 2);              // file count u16
    const uint8_t *r0 = p.body.data() + 0x14e;
    const uint8_t *r1 = r0 + 0x226;
    CHECK_EQ(long(r0[0]), 0);
    CHECK_EQ(long(r1[0]), 1);                      // sequential file id
    CHECK_EQ(long(r0[5]), 0x01);                   // new version 0x100, u32 at +4
    CHECK_EQ(long(r0[8]), 0x11);
    CHECK_EQ(long(r0[9]), 0x22);
    CHECK_EQ(long(r0[0xa]), 0x07);
    CHECK_EQ(std::string(reinterpret_cast<const char *>(r0 + 0x0b)), std::string("a.dll"));
    CHECK_EQ(std::string(reinterpret_cast<const char *>(r0 + 0x10b)), std::string("."));
    CHECK_EQ(std::string(reinterpret_cast<const char *>(r1 + 0x10b)), std::string("sub"));
    CHECK_EQ(long(r0[0x20b]), 0x04);
    CHECK_EQ(long(r0[0x225]), 1);
    CHECK(mp::BuildPatchUpload(cur, std::string(0x40, 'd'), {}).opcode == 0);
    mp::PatchUploadAckResult ack; std::string why;
    silkroad::net::Packet a;
    a.opcode = 0xb100;
    a.body = {0x01};
    CHECK(mp::ParsePatchUploadAck(a, ack, why) && ack.started());
    a.body.clear();
    CHECK(!mp::ParsePatchUploadAck(a, ack, why));
}

int run_smc_module_patch_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_smc_module_patch_build_versions_request(); done("test_smc_module_patch_build_versions_request");
    test_smc_module_patch_build_prepare_patch(); done("test_smc_module_patch_build_prepare_patch");
    test_smc_module_patch_build_file_ack(); done("test_smc_module_patch_build_file_ack");
    test_smc_module_patch_parse_versions(); done("test_smc_module_patch_parse_versions");
    test_smc_module_patch_parse_versions_truncated(); done("test_smc_module_patch_parse_versions_truncated");
    test_smc_module_patch_parse_versions_bad_name(); done("test_smc_module_patch_parse_versions_bad_name");
    test_smc_module_patch_parse_prepare_ok(); done("test_smc_module_patch_parse_prepare_ok");
    test_smc_module_patch_parse_prepare_error(); done("test_smc_module_patch_parse_prepare_error");
    test_smc_module_patch_parse_prepare_truncated(); done("test_smc_module_patch_parse_prepare_truncated");
    test_smc_module_patch_parse_progress(); done("test_smc_module_patch_parse_progress");
    test_smc_module_patch_parse_result(); done("test_smc_module_patch_parse_result");
    test_smc_module_patch_parse_file_request(); done("test_smc_module_patch_parse_file_request");
    test_smc_module_patch_parse_framework_1004(); done("test_smc_module_patch_parse_framework_1004");
    test_smc_module_patch_verbs_versions(); done("test_smc_module_patch_verbs_versions");
    test_smc_module_patch_verb_upload_serves_file(); done("test_smc_module_patch_verb_upload_serves_file");
    test_smc_module_patch_verb_upload_bad_args(); done("test_smc_module_patch_verb_upload_bad_args");
    test_smc_module_patch_build_upload(); done("test_smc_module_patch_build_upload");
    return 0;
}
