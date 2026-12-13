// SR_UserPunishment plugin codec: golden bytes for every builder, layout-built
// answers, truncation and buffer-edge cases for every parser (docs/plugins/SR_UserPunishment.md;
// the export lines are cited in the codec).
#include "check.h"
#include "silkroad/smc/plugins/sr_user_punishment.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace {

void PushU16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}

void PushU32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v >> 16));
    b.push_back(static_cast<uint8_t>(v >> 24));
}

void PushStr(std::vector<uint8_t> &b, const std::string &s) {
    PushU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

silkroad::net::Packet Pkt(uint16_t op, std::vector<uint8_t> body) {
    silkroad::net::Packet p;
    p.opcode = op;
    p.body = std::move(body);
    return p;
}

bool Same(const std::vector<uint8_t> &a, const std::vector<uint8_t> &b) { return a == b; }

// ---- builders -----------------------------------------------------------------------------------

// SR_UserPunishment.dll -- u8 job, u32 serial, u32 jid, u8 block, string, u16 shard,
// five strings, four 16-byte date blocks.
void test_sr_user_punishment_build_change_golden() {
    silkroad::smc::sr_user_punishment::PunishmentChange c;
    c.job = 1;
    c.serial_no = 0x11223344u;
    c.user_jid = 0x55667788u;
    c.block_type = 2;
    c.template_text = "t";
    c.shard_id = 0x0102;
    c.text1 = "a";
    const silkroad::net::Packet p = silkroad::smc::sr_user_punishment::BuildPunishmentChange(c);
    std::vector<uint8_t> want = {0x01,                                     // job
                                 0x44, 0x33, 0x22, 0x11,                   // serialNo
                                 0x88, 0x77, 0x66, 0x55,                   // userJid
                                 0x02,                                     // blockType
                                 0x01, 0x00, 't',                          // template
                                 0x02, 0x01,                               // shardId
                                 0x01, 0x00, 'a',                          // text1
                                 0x00, 0x00,                               // text2
                                 0x00, 0x00,                               // text3
                                 0x00, 0x00,                               // text4
                                 0x00, 0x00};                              // text5
    want.insert(want.end(), 64, 0x00);                                     // four zero date blocks
    check::eq_u(p.opcode, 0x7408, "sr_user_punishment change opcode");
    check::eq_u(static_cast<unsigned>(p.body.size()), static_cast<unsigned>(want.size()),
                "sr_user_punishment change size");
    check::is_true(Same(p.body, want), "sr_user_punishment change body");
}

// The four date blocks are raw 16-byte copies.
void test_sr_user_punishment_build_change_dates() {
    silkroad::smc::sr_user_punishment::PunishmentChange c;
    c.dates[0] = {0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    c.dates[3] = {0xff, 0xee, 0xdd, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const silkroad::net::Packet p = silkroad::smc::sr_user_punishment::BuildPunishmentChange(c);
    // 1 + 4 + 4 + 1 + 2 (template) + 2 (shard) + 5*2 (strings) = 24 bytes before the dates.
    check::eq_u(static_cast<unsigned>(p.body.size()), 24u + 64u, "sr_user_punishment dates size");
    if (p.body.size() == 88) {
        check::eq_u(p.body[24], 0xde, "sr_user_punishment date1 first byte");
        check::eq_u(p.body[24 + 15], 12, "sr_user_punishment date1 last byte");
        check::eq_u(p.body[24 + 48], 0xff, "sr_user_punishment date4 first byte");
        check::eq_u(p.body[24 + 49], 0xee, "sr_user_punishment date4 second byte");
        check::eq_u(p.body[24 + 16], 0x00, "sr_user_punishment date2 first byte");
    }
}

// SR_UserPunishment.dll -- announce [01][u16 chunks][u16 0x7408] then one data frame.
void test_sr_user_punishment_build_massive_frames() {
    silkroad::net::Packet inner;
    inner.opcode = 0x7408;
    inner.body = {0xaa, 0xbb, 0xcc};
    const std::vector<silkroad::net::Packet> frames = silkroad::smc::sr_user_punishment::MassiveFrames(inner);
    check::eq_u(static_cast<unsigned>(frames.size()), 2u, "sr_user_punishment massive frame count");
    if (frames.size() == 2) {
        check::eq_u(frames[0].opcode, 0x600d, "sr_user_punishment announce opcode");
        const std::vector<uint8_t> announce = {0x01, 0x01, 0x00, 0x08, 0x74};
        check::is_true(Same(frames[0].body, announce), "sr_user_punishment announce body");
        check::eq_u(frames[1].opcode, 0x600d, "sr_user_punishment data opcode");
        const std::vector<uint8_t> data = {0x00, 0xaa, 0xbb, 0xcc};
        check::is_true(Same(frames[1].body, data), "sr_user_punishment data body");
    }
    // An empty body is an announce of zero chunks and nothing else.
    silkroad::net::Packet empty;
    empty.opcode = 0x7408;
    const std::vector<silkroad::net::Packet> one = silkroad::smc::sr_user_punishment::MassiveFrames(empty);
    check::eq_u(static_cast<unsigned>(one.size()), 1u, "sr_user_punishment empty massive frames");
}

// SR_UserPunishment.dll -- 0x7407: one [u16 len] user id.
void test_sr_user_punishment_build_query_golden() {
    const silkroad::net::Packet p = silkroad::smc::sr_user_punishment::BuildPunishmentQuery("u1");
    const std::vector<uint8_t> want = {0x02, 0x00, 'u', '1'};
    check::eq_u(p.opcode, 0x7407, "sr_user_punishment query opcode");
    check::is_true(Same(p.body, want), "sr_user_punishment query body");
}

// SR_UserPunishment.dll 0x1000a300 / 0x1000a824 / 0x1000a8b4 -- 0x7405: flag 1 carries the [u16 len] query,
// flags 2 and 3 are one byte only.
void test_sr_user_punishment_build_user_list_golden() {
    namespace sp = silkroad::smc::sr_user_punishment;
    const silkroad::net::Packet p = sp::BuildUserListQuery(1, "ab");
    const std::vector<uint8_t> want = {0x01, 0x02, 0x00, 'a', 'b'};
    check::eq_u(p.opcode, 0x7405, "sr_user_punishment list opcode");
    check::is_true(Same(p.body, want), "sr_user_punishment list body");
    check::is_true(Same(sp::BuildUserListQuery(2, "ignored").body, std::vector<uint8_t>{0x02}), "sr_user_punishment blocked list body");
    check::is_true(Same(sp::BuildUserListQuery(3, "").body, std::vector<uint8_t>{0x03}), "sr_user_punishment expired list body");
}

// ---- 0xb407 punishment list ---------------------------------------------------------------------

std::vector<uint8_t> PunishmentListBody() {
    std::vector<uint8_t> body = {0x01};
    PushU32(body, 0x0000abcd);
    PushStr(body, "name");
    PushStr(body, "type");
    PushStr(body, "start");
    PushStr(body, "end");
    PushStr(body, "extra");
    body.push_back(0x01);   // one record follows
    std::vector<uint8_t> rec(0x84c, 0x00);
    rec[0x84b] = 2;         // "updated"
    body.insert(body.end(), rec.begin(), rec.end());
    body.push_back(0x00);   // page ends
    return body;
}

void test_sr_user_punishment_parse_list_golden() {
    silkroad::smc::sr_user_punishment::PunishmentListResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb407, PunishmentListBody()), r, why),
                   "sr_user_punishment list parse");
    check::eq_u(r.result, 1, "sr_user_punishment list result");
    check::eq_u(r.user_jid, 0x0000abcdu, "sr_user_punishment list user jid");
    check::is_true(r.user_found(), "sr_user_punishment list user found");
    check::eq(r.text[0], "name", "sr_user_punishment list text 1");
    check::eq(r.text[4], "extra", "sr_user_punishment list text 5");
    check::eq_u(static_cast<unsigned>(r.records.size()), 1u, "sr_user_punishment list record count");
    if (!r.records.empty()) {
        check::eq_u(r.records[0].status, 2, "sr_user_punishment list record status");
        check::eq_u(static_cast<unsigned>(r.records[0].raw.size()), 0x84cu, "sr_user_punishment list record size");
    }
}

void test_sr_user_punishment_parse_list_branches() {
    silkroad::smc::sr_user_punishment::PunishmentListResult r;
    std::string why;
    // result != 1 reads nothing else.
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb407, {0x00}), r, why) && !r.parsed() &&
                       r.records.empty(),
                   "sr_user_punishment list not-ok");
    // userJid == -1 is "cannot find user" and ends the body.
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb407, {0x01, 0xff, 0xff, 0xff, 0xff}), r, why),
                   "sr_user_punishment list no user");
    check::is_true(r.parsed() && !r.user_found() && r.records.empty(), "sr_user_punishment list no user flags");
    check::is_true(!silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb408, PunishmentListBody()), r, why),
                   "sr_user_punishment list wrong opcode");
}

void test_sr_user_punishment_parse_list_truncated() {
    const std::vector<uint8_t> full = PunishmentListBody();
    silkroad::smc::sr_user_punishment::PunishmentListResult r;
    std::string why;
    int accepted = 0;
    for (size_t cut = 0; cut + 1 < full.size(); ++cut) {
        if (silkroad::smc::sr_user_punishment::ParsePunishmentList(
                Pkt(0xb407, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r, why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0u, "sr_user_punishment list truncated accepted");
}

void test_sr_user_punishment_parse_list_string_edge() {
    std::vector<uint8_t> body = {0x01};
    PushU32(body, 7);
    PushU16(body, 0x00ff);   // length past the end
    body.push_back('x');
    silkroad::smc::sr_user_punishment::PunishmentListResult r;
    std::string why;
    check::is_true(!silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb407, body), r, why),
                   "sr_user_punishment list string past end");
    // A zero-length string is legal and the following fields still parse.
    std::vector<uint8_t> zero = {0x01};
    PushU32(zero, 7);
    for (int i = 0; i < 5; ++i) PushU16(zero, 0);
    zero.push_back(0x00);
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb407, zero), r, why) && r.records.empty() &&
                       r.text[0].empty(),
                   "sr_user_punishment list empty strings");
}


// The 0x84c record is the _Punishment row packed in column order (settled live 2026-12-12).
void test_sr_user_punishment_record_fields() {
    std::vector<uint8_t> rec(0x84c, 0);
    rec[0] = 7;                               // SerialNo
    rec[4] = 32;                              // UserJID
    rec[8] = 1;                               // Type
    const char *exec = "T";
    rec[9] = static_cast<uint8_t>(exec[0]);   // Executor
    rec[0x89] = 3;                            // Shard
    rec[0x8b] = 'C';                          // CharName
    rec[0x20b] = 'G';                         // Guide
    rec[0x40b] = 'D';                         // Description
    const auto end = silkroad::smc::sr_user_punishment::MakeDate16(2026, 12, 5, 11, 0, 0);
    std::copy(end.begin(), end.end(), rec.begin() + 0x82b);   // BlockEndTime
    rec[0x84b] = 2;                           // Status
    std::vector<uint8_t> body = {0x01, 0x20, 0x00, 0x00, 0x00};
    for (int i = 0; i < 5; ++i) {
        body.push_back(0);
        body.push_back(0);
    }
    body.push_back(1);
    body.insert(body.end(), rec.begin(), rec.end());
    body.push_back(0);
    silkroad::smc::sr_user_punishment::PunishmentListResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentList(Pkt(0xb407, body), r, why) && r.records.size() == 1,
                   "sr_user_punishment record parse");
    if (r.records.size() != 1) return;
    const auto &p = r.records[0];
    check::eq_u(p.serial_no, 7u, "punishment record serial");
    check::eq_u(p.user_jid, 32u, "punishment record jid");
    check::eq_u(p.block_type, 1u, "punishment record type");
    check::eq(p.executor, "T", "punishment record executor");
    check::eq_u(p.shard_id, 3u, "punishment record shard");
    check::eq(p.char_name, "C", "punishment record char name");
    check::eq(p.guide, "G", "punishment record guide");
    check::eq(p.description, "D", "punishment record description");
    check::eq_u(p.status, 2u, "punishment record status");
    check::is_true(p.dates[2] == end, "punishment record end time");
    // Lifting = update (job 1) of the same record with the end time replaced.
    const auto now = silkroad::smc::sr_user_punishment::MakeDate16(2026, 12, 12, 17, 30, 0);
    const silkroad::smc::sr_user_punishment::PunishmentChange c = silkroad::smc::sr_user_punishment::BuildLiftChange(p, now);
    check::eq_u(c.job, 1u, "lift is an update");
    check::eq_u(c.serial_no, 7u, "lift keeps the serial");
    check::eq_u(c.user_jid, 32u, "lift keeps the jid");
    check::eq(c.template_text, "T", "lift keeps the executor");
    check::is_true(c.dates[2] == now && c.dates[1] == p.dates[1], "lift replaces only the end time");
}

// ---- 0xb408 register/update result --------------------------------------------------------------

void test_sr_user_punishment_parse_result() {
    silkroad::smc::sr_user_punishment::PunishmentResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(0xb408, {0x01, 0x00}), r, why) &&
                       r.registered(),
                   "sr_user_punishment result registered");
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(0xb408, {0x01, 0x01}), r, why) &&
                       r.updated(),
                   "sr_user_punishment result updated");
    check::is_true(silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(0xb408, {0x00, 0x00, 0x04}), r, why) &&
                       r.failed() && r.has_reason && r.reason == 4,
                   "sr_user_punishment result failed");
    // The retail GlobalManager writes 1 db error, 2 user already blocked, 3 invalid serialno, 4 invalid job.
    check::eq(std::string(silkroad::smc::sr_user_punishment::PunishmentReasonText(1)), "db error", "sr_user_punishment reason text 1");
    check::eq(std::string(silkroad::smc::sr_user_punishment::PunishmentReasonText(2)), "user already blocked",
              "sr_user_punishment reason text 2");
    check::eq(std::string(silkroad::smc::sr_user_punishment::PunishmentReasonText(3)), "invalid serialno",
              "sr_user_punishment reason text 3");
    check::eq(std::string(silkroad::smc::sr_user_punishment::PunishmentReasonText(4)), "invalid job",
              "sr_user_punishment reason text 4");
    check::is_true(!*silkroad::smc::sr_user_punishment::PunishmentReasonText(9), "sr_user_punishment reason text unknown");
    check::is_true(!silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(0xb408, {0x01}), r, why),
                   "sr_user_punishment result truncated b");
    check::is_true(!silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(0xb408, {0x00, 0x00}), r, why),
                   "sr_user_punishment result missing reason");
    check::is_true(!silkroad::smc::sr_user_punishment::ParsePunishmentResult(Pkt(0xb407, {0x01, 0x00}), r, why),
                   "sr_user_punishment result wrong opcode");
}

// ---- 0xb406 user list page ----------------------------------------------------------------------

std::vector<uint8_t> UserListBody(uint8_t status, bool nul_terminated) {
    std::vector<uint8_t> body = {status};
    if (status != 1) return body;
    body.push_back(0x01);   // one record follows
    std::vector<uint8_t> rec(0xa5, 0x00);
    const char id[] = "carol";
    for (int i = 0; i < 5; ++i) rec[4 + i] = static_cast<uint8_t>(id[i]);
    if (!nul_terminated) {
        for (size_t i = 4; i < rec.size(); ++i) rec[i] = 'x';
    }
    rec[0x84] = 3;          // block state != 0
    body.insert(body.end(), rec.begin(), rec.end());
    body.push_back(0x00);   // page ends
    return body;
}

void test_sr_user_punishment_parse_user_list() {
    silkroad::smc::sr_user_punishment::PunishmentUserListResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_punishment::ParseUserListPage(Pkt(0xb406, UserListBody(1, true)), r, why),
                   "sr_user_punishment user list parse");
    check::is_true(r.page(), "sr_user_punishment user list page flag");
    check::eq_u(static_cast<unsigned>(r.rows.size()), 1u, "sr_user_punishment user list rows");
    if (!r.rows.empty()) {
        check::eq(r.rows[0].user_id, "carol", "sr_user_punishment user list id");
        check::eq_u(r.rows[0].block_state, 3, "sr_user_punishment user list block state");
        check::eq_u(static_cast<unsigned>(r.rows[0].raw.size()), 0xa5u, "sr_user_punishment user list record size");
    }
    // status != 1 ends the body at once.
    check::is_true(silkroad::smc::sr_user_punishment::ParseUserListPage(Pkt(0xb406, {0x02}), r, why) && r.rows.empty() &&
                       !r.page(),
                   "sr_user_punishment user list no page");
    check::is_true(!silkroad::smc::sr_user_punishment::ParseUserListPage(Pkt(0xb407, {0x01}), r, why),
                   "sr_user_punishment user list wrong opcode");
}

// The `list --json` line: JsonString already quotes, so the user value must be "carol", never ""carol"".
void test_sr_user_punishment_list_json_exact() {
    silkroad::smc::sr_user_punishment::PunishmentUserListResult r;
    r.status = 1;
    silkroad::smc::sr_user_punishment::UserListRow row;
    row.user_id = "carol";
    row.block_state = 3;
    row.raw = {0xab};
    r.rows.push_back(row);
    check::eq(silkroad::smc::sr_user_punishment::UserListJson(r),
              "{\"plugin\":\"sr-user-punishment\",\"verb\":\"list\",\"opcode\":\"0xb406\",\"status\":1,"
              "\"rows\":[{\"user\":\"carol\",\"block\":3,\"raw\":\"ab\"}]}",
              "sr_user_punishment list json exact");
}

void test_sr_user_punishment_parse_user_list_truncated() {
    const std::vector<uint8_t> full = UserListBody(1, true);
    silkroad::smc::sr_user_punishment::PunishmentUserListResult r;
    std::string why;
    int accepted = 0;
    for (size_t cut = 0; cut + 1 < full.size(); ++cut) {
        if (silkroad::smc::sr_user_punishment::ParseUserListPage(
                Pkt(0xb406, std::vector<uint8_t>(full.begin(), full.begin() + cut)), r, why)) {
            ++accepted;
        }
    }
    check::eq_u(static_cast<unsigned>(accepted), 0u, "sr_user_punishment user list truncated accepted");
    check::is_true(!silkroad::smc::sr_user_punishment::ParseUserListPage(Pkt(0xb406, {}), r, why),
                   "sr_user_punishment user list no status");
}

void test_sr_user_punishment_parse_user_list_unterminated_id() {
    // +4 is a NUL-terminated char buffer; without a NUL the id runs to the end of the record.
    silkroad::smc::sr_user_punishment::PunishmentUserListResult r;
    std::string why;
    check::is_true(silkroad::smc::sr_user_punishment::ParseUserListPage(Pkt(0xb406, UserListBody(1, false)), r, why),
                   "sr_user_punishment user list unterminated id");
    if (!r.rows.empty()) {
        check::eq_u(static_cast<unsigned>(r.rows[0].user_id.size()), 0xa5u - 4u,
                    "sr_user_punishment user list id length");
    }
}

}   // namespace

int run_smc_sr_user_punishment_tests() {
    int mark = check::g_failures;
    auto done = [&](const char *name) {
        if (check::g_failures == mark) std::printf("PASS %s\n", name);
        mark = check::g_failures;
    };
    test_sr_user_punishment_list_json_exact(); done("test_sr_user_punishment_list_json_exact");
    test_sr_user_punishment_build_change_golden(); done("test_sr_user_punishment_build_change_golden");
    test_sr_user_punishment_build_change_dates(); done("test_sr_user_punishment_build_change_dates");
    test_sr_user_punishment_build_massive_frames(); done("test_sr_user_punishment_build_massive_frames");
    test_sr_user_punishment_build_query_golden(); done("test_sr_user_punishment_build_query_golden");
    test_sr_user_punishment_build_user_list_golden(); done("test_sr_user_punishment_build_user_list_golden");
    test_sr_user_punishment_parse_list_golden(); done("test_sr_user_punishment_parse_list_golden");
    test_sr_user_punishment_parse_list_branches(); done("test_sr_user_punishment_parse_list_branches");
    test_sr_user_punishment_parse_list_truncated(); done("test_sr_user_punishment_parse_list_truncated");
    test_sr_user_punishment_parse_list_string_edge(); done("test_sr_user_punishment_parse_list_string_edge");
    test_sr_user_punishment_parse_result(); done("test_sr_user_punishment_parse_result");
    test_sr_user_punishment_record_fields(); done("test_sr_user_punishment_record_fields");
    test_sr_user_punishment_parse_user_list(); done("test_sr_user_punishment_parse_user_list");
    test_sr_user_punishment_parse_user_list_truncated(); done("test_sr_user_punishment_parse_user_list_truncated");
    test_sr_user_punishment_parse_user_list_unterminated_id();
    done("test_sr_user_punishment_parse_user_list_unterminated_id");
    return 0;
}
